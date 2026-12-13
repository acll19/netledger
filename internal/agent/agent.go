package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/acll19/netledger/internal/agent/bpf"
	"github.com/acll19/netledger/internal/agent/cgroup"
	"github.com/acll19/netledger/internal/agent/kubernetes"
	"github.com/acll19/netledger/internal/network"
	"github.com/acll19/netledger/internal/payload"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	v1 "k8s.io/api/core/v1"
)

type podEvent struct {
	eventType string
	pod       *v1.Pod
}

type Agent struct {
	Node              string
	Server            string
	StartupTime       int64
	Interval          time.Duration
	cgroupToPodCache  map[uint64]*kubernetes.PodMeta
	podToCgroupsCache map[string][]uint64 // map of pod UID to slice of cgroup IDs for handling pod deletions
	podIPToPodCache   map[string]map[string]*kubernetes.PodMeta
	podToPodIPsCache  map[string]map[string]struct{}
	podEventsCh       chan podEvent
	httpClient        *http.Client
	mLock             *sync.RWMutex

	objs *bpf.NetLedgerObjects
}

func NewAgent(c Config, startupTime int64) *Agent {
	var httpClient = &http.Client{
		Timeout: c.HttpClient.Timeout,
		Transport: &http.Transport{
			DialContext: (&net.Dialer{
				KeepAliveConfig: net.KeepAliveConfig{
					Enable: true,
				},
			}).DialContext,
		},
	}

	return &Agent{
		Node:              c.Node,
		Server:            c.ClassifierEndpoint,
		StartupTime:       startupTime,
		Interval:          c.StatsPollInterval,
		cgroupToPodCache:  make(map[uint64]*kubernetes.PodMeta),
		podToCgroupsCache: make(map[string][]uint64),
		podIPToPodCache:   make(map[string]map[string]*kubernetes.PodMeta),
		podToPodIPsCache:  make(map[string]map[string]struct{}),
		podEventsCh:       make(chan podEvent, c.MaxPodEventsAtOnce),
		httpClient:        httpClient,
		mLock:             &sync.RWMutex{},
	}
}

func (a *Agent) LoadEBPF() (*bpf.NetLedgerObjects, []link.Link, error) {
	// Remove resource limits for kernels <5.11.
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, nil, fmt.Errorf("removing memlock: %w", err)
	}

	spec, err := bpf.LoadNetLedger()
	if err != nil {
		return nil, nil, fmt.Errorf("loading netledger: %w", err)
	}

	if err := os.MkdirAll("/sys/fs/bpf/netledger", 0755); err != nil {
		return nil, nil, fmt.Errorf("error creating directory for pinning eBPF maps: %w", err)
	}
	if err := preparePinnedMaps(spec); err != nil {
		return nil, nil, err
	}

	var objs bpf.NetLedgerObjects
	opts := &ebpf.CollectionOptions{
		Maps: ebpf.MapOptions{
			PinPath: "/sys/fs/bpf/netledger",
		},
	}
	if err := spec.LoadAndAssign(&objs, opts); err != nil {
		return nil, nil, fmt.Errorf("load eBPF objects: %w", err)
	}

	a.objs = &objs

	activeLinks := make([]link.Link, 0)
	cgroupEgressLink, err := bpf.AttachRootCgroup(objs.CgEgress, ebpf.AttachCGroupInetEgress)
	if err != nil {
		return nil, nil, fmt.Errorf("attach cgroup skb: %w", err)
	}
	activeLinks = append(activeLinks, cgroupEgressLink)

	cgroupIngressLink, err := bpf.AttachRootCgroup(objs.CgIngress, ebpf.AttachCGroupInetIngress)
	if err != nil {
		return nil, nil, fmt.Errorf("attach cgroup skb: %w", err)
	}
	activeLinks = append(activeLinks, cgroupIngressLink)

	slog.Info("Number of active links", "count", len(activeLinks))

	return &objs, activeLinks, nil
}

func preparePinnedMaps(spec *ebpf.CollectionSpec) error {
	const pinDir = "/sys/fs/bpf/netledger"

	if err := os.Remove(pinDir + "/conn_meta"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove obsolete conn_meta map pin: %w", err)
	}

	const connStatsPin = pinDir + "/conn_stats"
	pinnedMap, err := ebpf.LoadPinnedMap(connStatsPin, nil)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("load pinned conn_stats map: %w", err)
	}

	if err := spec.Maps["conn_stats"].Compatible(pinnedMap); err != nil {
		if closeErr := pinnedMap.Close(); closeErr != nil {
			return fmt.Errorf("close incompatible pinned conn_stats map: %w", closeErr)
		}
		if removeErr := os.Remove(connStatsPin); removeErr != nil {
			return fmt.Errorf("remove incompatible pinned conn_stats map: %w", removeErr)
		}
		slog.Info("Removed incompatible pinned conn_stats map")
		return nil
	}

	if err := pinnedMap.Close(); err != nil {
		return fmt.Errorf("close pinned conn_stats map: %w", err)
	}
	return nil
}

func (a *Agent) Start() error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	watcherStopCh := make(chan struct{})
	go kubernetes.WatchPods(watcherStopCh, a.Node, a.onPodAdd, a.onPodDelete, a.onPodUpdate)
	go a.processPodEvents(ctx)

	// Channel to listen to interrupt signals
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)

	ticker := time.NewTicker(a.Interval)
	defer ticker.Stop()

	const batch = 4096
	sKeys := make([]bpf.NetLedgerConnStatsKey, batch)
	stats := make([]bpf.NetLedgerConnStatsValue, batch)

	for {
		select {
		case <-stop:
			slog.Info("Shutting down...")
			close(watcherStopCh)
			return nil
		case <-ctx.Done():
			slog.Info("Shutting down...")
			return nil
		case <-ticker.C:
			opts := &ebpf.BatchOptions{}
			cursor := new(ebpf.MapBatchCursor)

			maxIterations := a.objs.ConnStats.MaxEntries() / batch
			for i := 0; i < int(maxIterations); i++ {
				n, err := a.objs.ConnStats.BatchLookup(cursor, sKeys, stats, opts)
				if n <= 0 {
					slog.Debug("no data, skipping")
					break
				}

				batchStats := stats[:n]

				slog.Debug("debug printing", "keys", n)

				entries := make([]payload.FlowEntry, 0, n)
				for sIdx := range batchStats {
					key := sKeys[sIdx]
					if batchStats[sIdx].Bytes == 0 {
						continue
					}

					var srcPod, srcNs, dstPod, dstNs string
					var srcIp, dstIp net.IP
					var sport, dport uint16
					var pod *kubernetes.PodMeta

					a.mLock.RLock()
					pod = a.podForFlow(key)
					a.mLock.RUnlock()
					if pod == nil {
						slog.Debug(
							"pod not found for flow",
							"cgroupID", key.CgroupId,
							"src:port", fmt.Sprintf("%s:%d", network.Uint32ToIP(key.Tuple.SrcIp).To4().String(), key.Tuple.SrcPort),
							"dst:port", fmt.Sprintf("%s:%d", network.Uint32ToIP(key.Tuple.DstIp).To4().String(), key.Tuple.DstPort),
						)
						continue
					}

					srcIp = network.Uint32ToIP(key.Tuple.SrcIp)
					dstIp = network.Uint32ToIP(key.Tuple.DstIp)
					sport = key.Tuple.SrcPort
					dport = key.Tuple.DstPort

					direction := key.ConnDirection
					if direction == network.Egress {
						srcPod = pod.Name
						srcNs = pod.Namespace
					} else {
						dstPod = pod.Name
						dstNs = pod.Namespace
					}

					var txBytes, rxBytes uint64
					if direction == network.Egress {
						txBytes = batchStats[sIdx].Bytes
					} else {
						rxBytes = batchStats[sIdx].Bytes
					}

					slog.Debug(fmt.Sprintf("[Direction %d] %s -> %s: %d tx bytes, %d rx bytes (srcPod: %s/%s, dstPod: %s/%s)",
						direction,
						fmt.Sprintf("%s:%d", srcIp.To4().String(), sport),
						fmt.Sprintf("%s:%d", dstIp.To4().String(), dport),
						txBytes,
						rxBytes,
						srcNs,
						srcPod,
						dstNs,
						dstPod,
					))

					entry := payload.FlowEntry{
						Direction:         direction,
						SrcIP:             srcIp.To4().String(),
						SrcPort:           sport,
						DstIP:             dstIp.To4().String(),
						DstPort:           dport,
						CgroupID:          key.CgroupId,
						Protocol:          key.Tuple.Proto,
						CounterGeneration: batchStats[sIdx].Generation,
						TxBytes:           txBytes,
						RxBytes:           rxBytes,
						SrcPodName:        srcPod,
						SrcPodNamespace:   srcNs,
						DstPodName:        dstPod,
						DstPodNamespace:   dstNs,
					}
					entries = append(entries, entry)
				}

				if len(entries) > 0 {
					slog.Debug(fmt.Sprintf("Sending %d entries to classifier", len(entries)))
					serverCtx := context.WithoutCancel(context.Background())
					if err := a.sendDataToServer(serverCtx, entries, a.StartupTime); err != nil {
						slog.Error(err.Error())
					}
				}

				// BatchLookup can return both a positive count and ErrKeyNotExist when the final batch is partial.
				if errors.Is(err, ebpf.ErrKeyNotExist) {
					break
				} // reached the end
				if err != nil {
					slog.Error(err.Error())
					break
				}
			}
		}
	}
}

func (a *Agent) sendDataToServer(ctx context.Context, flowEntries []payload.FlowEntry, startupTime int64) error {
	content := payload.Encode(payload.Flow{
		AgentNode:   a.Node,
		StartupTime: startupTime,
		Entries:     flowEntries,
	})
	req, err := http.NewRequest("POST", a.Server, bytes.NewReader(content))
	if err != nil {
		return fmt.Errorf("new request: %w", err)
	}

	req = req.WithContext(ctx)
	res, err := a.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("do request: %w", err)
	}
	defer res.Body.Close()

	respContent, err := io.ReadAll(res.Body)
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}

	if res.StatusCode != 200 {
		return fmt.Errorf("write not successful: %s", string(respContent))
	}

	return nil
}

func (a *Agent) podForFlow(key bpf.NetLedgerConnStatsKey) *kubernetes.PodMeta {
	cgroupPod := a.cgroupToPodCache[key.CgroupId]
	if cgroupPod != nil && cgroupPod.HostNetwork {
		return cgroupPod
	}

	var endpointIP uint32
	switch key.ConnDirection {
	case network.Egress:
		endpointIP = key.Tuple.SrcIp
	case network.Ingress:
		endpointIP = key.Tuple.DstIp
	default:
		return nil
	}

	if endpointIP != 0 {
		pods := a.podIPToPodCache[network.Uint32ToIP(endpointIP).To4().String()]
		if len(pods) == 1 {
			for _, pod := range pods {
				return pod
			}
		}
	}

	return cgroupPod
}

func (a *Agent) cachePodIPs(pod *v1.Pod) {
	uid := string(pod.UID)
	a.removePodIPs(uid)

	podMeta := &kubernetes.PodMeta{
		Name:        pod.Name,
		Namespace:   pod.Namespace,
		UID:         pod.UID,
		HostNetwork: pod.Spec.HostNetwork,
	}
	ips := make(map[string]struct{})
	rawIPs := []string{pod.Status.PodIP}
	for _, podIP := range pod.Status.PodIPs {
		rawIPs = append(rawIPs, podIP.IP)
	}
	for _, rawIP := range rawIPs {
		ip := net.ParseIP(rawIP)
		if ip == nil || ip.To4() == nil {
			continue
		}
		ips[ip.To4().String()] = struct{}{}
	}

	for ip := range ips {
		pods := a.podIPToPodCache[ip]
		if pods == nil {
			pods = make(map[string]*kubernetes.PodMeta)
			a.podIPToPodCache[ip] = pods
		}
		pods[uid] = podMeta
	}
	a.podToPodIPsCache[uid] = ips
}

func (a *Agent) removePodIPs(uid string) {
	for ip := range a.podToPodIPsCache[uid] {
		pods := a.podIPToPodCache[ip]
		delete(pods, uid)
		if len(pods) == 0 {
			delete(a.podIPToPodCache, ip)
		}
	}
	delete(a.podToPodIPsCache, uid)
}

func (a *Agent) onPodAdd(obj any) {
	pod := obj.(*v1.Pod)
	if pod.Status.Phase != v1.PodRunning {
		slog.Debug("ignoring pod that is not in running state", "namespace", pod.Namespace, "pod", pod.Name, "status", pod.Status)
		return
	}
	a.podEventsCh <- podEvent{eventType: "add", pod: pod}
}

func (a *Agent) onPodDelete(obj any) {
	a.podEventsCh <- podEvent{eventType: "delete", pod: obj.(*v1.Pod)}
}

func (a *Agent) onPodUpdate(oldObj, newObj any) {
	newPod := newObj.(*v1.Pod)

	var et string
	switch newPod.Status.Phase {
	case v1.PodRunning:
		et = "update"
	case v1.PodSucceeded:
		et = "delete" // trigger cleanup of cgroup cache and stale entries in ebpf maps
	case v1.PodFailed:
		et = "delete"
	default:
		slog.Debug("ignoring updated pod that is not in relevant state (running, succeeded or failed)", "namespace", newPod.Namespace, "pod", newPod.Name, "status", newPod.Status)
		return
	}

	a.podEventsCh <- podEvent{eventType: et, pod: newPod}
}

func (a *Agent) processPodEvents(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			slog.Info("Stopping pod event processor")
			return
		case evt := <-a.podEventsCh:
			a.mLock.Lock()
			switch evt.eventType {
			case "add":
				slog.Debug("Pod added", "namespace", evt.pod.Namespace, "pod", evt.pod.Name)
				a.cachePodIPs(evt.pod)
				err := cgroup.CacheCgroupIDToPod(evt.pod, a.cgroupToPodCache, a.podToCgroupsCache)
				if err != nil {
					slog.Error("Error caching cgroup ID to pod", "error", err.Error())
				}
			case "update":
				slog.Debug("Pod updated", "namespace", evt.pod.Namespace, "pod", evt.pod.Name)
				a.cachePodIPs(evt.pod)
				err := cgroup.CacheCgroupIDToPod(evt.pod, a.cgroupToPodCache, a.podToCgroupsCache)
				if err != nil {
					slog.Error("Error caching cgroup ID to pod", "error", err.Error())
				}
			case "delete":
				slog.Debug("Pod deleted", "namespace", evt.pod.Namespace, "pod", evt.pod.Name)
				uid := string(evt.pod.UID)
				if cgroupIDs, exists := a.podToCgroupsCache[uid]; exists {
					for _, cgroupID := range cgroupIDs {
						delete(a.cgroupToPodCache, cgroupID)
					}
					delete(a.podToCgroupsCache, uid)
				}
				a.removePodIPs(uid)
			default:
				slog.Error("Unknown event type", "eventType", evt.eventType, "namespace", evt.pod.Namespace, "pod", evt.pod.Name)
			}
			a.mLock.Unlock()
		}
	}
}
