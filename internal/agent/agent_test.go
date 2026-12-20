package agent

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/acll19/netledger/internal/agent/bpf"
	"github.com/acll19/netledger/internal/agent/kubernetes"
	"github.com/acll19/netledger/internal/classifier"
	httpmetricsserver "github.com/acll19/netledger/internal/classifier/server"
	"github.com/acll19/netledger/internal/network"
	"github.com/acll19/netledger/internal/payload"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/types"
)

func TestClassifySnapshotUsesAgentLocalMetadataAndReplacesMetrics(t *testing.T) {
	matcher, err := classifier.NewMatcher(classifier.Destinations{
		Internet: []string{"8.8.8.0/24"},
	})
	require.NoError(t, err)

	a := NewAgent(Config{Node: "node-1"}, 0)
	a.matcherHolder = classifier.NewMatcherHolder(classifier.ConfigSnapshot{
		Matcher: matcher,
		SHA256:  "test",
	})
	a.nodeInfo = classifier.NodeInfo{Region: "region-1", Zone: "zone-1"}
	a.httpMetricsServer, err = httpmetricsserver.NewHTTPMetricsServer(a.matcherHolder)
	require.NoError(t, err)
	a.cgroupToPodCache[42] = &kubernetes.PodMeta{
		Name:      "pod-1",
		Namespace: "default",
	}

	entry := payload.FlowEntry{
		Direction:       network.Egress,
		SrcIP:           "10.0.0.1",
		DstIP:           "8.8.8.8",
		TxBytes:         100,
		SrcPodName:      "pod-1",
		SrcPodNamespace: "default",
	}
	a.classifySnapshot(payload.Flow{Entries: []payload.FlowEntry{entry}})

	entry.TxBytes = 150
	a.classifySnapshot(payload.Flow{Entries: []payload.FlowEntry{entry}})

	registry := prometheus.NewRegistry()
	registry.MustRegister(a.httpMetricsServer)
	families, err := registry.Gather()
	require.NoError(t, err)
	for _, family := range families {
		if family.GetName() != "netledger_pod_network_egress_bytes_total" {
			continue
		}
		require.Len(t, family.GetMetric(), 1)
		metric := family.GetMetric()[0]
		labels := make(map[string]string, len(metric.GetLabel()))
		for _, label := range metric.GetLabel() {
			labels[label.GetName()] = label.GetValue()
		}
		require.Equal(t, "default", labels["namespace"])
		require.Equal(t, "pod-1", labels["pod_name"])
		require.Equal(t, 150.0, metric.GetCounter().GetValue())
		return
	}
	t.Fatal("egress metric was not exposed")
}

func TestPodForFlowUsesEndpointIPWhenCgroupDoesNotMatch(t *testing.T) {
	classifierPod := &kubernetes.PodMeta{
		Name:      "classifier",
		Namespace: "netledger",
		UID:       types.UID("classifier-uid"),
	}
	agentPod := &kubernetes.PodMeta{
		Name:      "agent",
		Namespace: "netledger",
		UID:       types.UID("agent-uid"),
	}
	a := &Agent{
		cgroupToPodCache: map[uint64]*kubernetes.PodMeta{
			42: agentPod,
		},
		podIPToPodCache: map[string]map[string]*kubernetes.PodMeta{
			"10.244.2.169": {
				string(classifierPod.UID): classifierPod,
			},
		},
	}
	key := bpf.NetLedgerConnStatsKey{
		ConnDirection: network.Ingress,
		CgroupId:      42,
	}
	key.Tuple.DstIp = binary.LittleEndian.Uint32(net.ParseIP("10.244.2.169").To4())

	require.Same(t, classifierPod, a.podForFlow(key))
}

func TestPodForFlowPrefersCgroupForHostNetworkPod(t *testing.T) {
	hostNetworkPod := &kubernetes.PodMeta{
		Name:        "host-network",
		Namespace:   "default",
		UID:         types.UID("host-network-uid"),
		HostNetwork: true,
	}
	otherPod := &kubernetes.PodMeta{
		Name:      "other",
		Namespace: "default",
		UID:       types.UID("other-uid"),
	}
	a := &Agent{
		cgroupToPodCache: map[uint64]*kubernetes.PodMeta{
			42: hostNetworkPod,
		},
		podIPToPodCache: map[string]map[string]*kubernetes.PodMeta{
			"10.244.2.169": {
				string(otherPod.UID): otherPod,
			},
		},
	}
	key := bpf.NetLedgerConnStatsKey{
		ConnDirection: network.Ingress,
		CgroupId:      42,
	}
	key.Tuple.DstIp = binary.LittleEndian.Uint32(net.ParseIP("10.244.2.169").To4())

	require.Same(t, hostNetworkPod, a.podForFlow(key))
}

func TestPodForFlowFallsBackToUniqueEndpointIP(t *testing.T) {
	classifierPod := &kubernetes.PodMeta{
		Name:      "classifier",
		Namespace: "netledger",
		UID:       types.UID("classifier-uid"),
	}
	a := &Agent{
		cgroupToPodCache: map[uint64]*kubernetes.PodMeta{},
		podIPToPodCache: map[string]map[string]*kubernetes.PodMeta{
			"10.244.2.169": {
				string(classifierPod.UID): classifierPod,
			},
		},
	}
	key := bpf.NetLedgerConnStatsKey{
		ConnDirection: network.Ingress,
		CgroupId:      42,
	}
	key.Tuple.DstIp = binary.LittleEndian.Uint32(net.ParseIP("10.244.2.169").To4())

	require.Same(t, classifierPod, a.podForFlow(key))
}

func TestPodForFlowFallsBackToEgressSourceIP(t *testing.T) {
	classifierPod := &kubernetes.PodMeta{
		Name:      "classifier",
		Namespace: "netledger",
		UID:       types.UID("classifier-uid"),
	}
	a := &Agent{
		cgroupToPodCache: map[uint64]*kubernetes.PodMeta{},
		podIPToPodCache: map[string]map[string]*kubernetes.PodMeta{
			"10.244.2.169": {
				string(classifierPod.UID): classifierPod,
			},
		},
	}
	key := bpf.NetLedgerConnStatsKey{
		ConnDirection: network.Egress,
		CgroupId:      42,
	}
	key.Tuple.SrcIp = binary.LittleEndian.Uint32(net.ParseIP("10.244.2.169").To4())
	key.Tuple.DstIp = binary.LittleEndian.Uint32(net.ParseIP("10.244.2.170").To4())

	require.Same(t, classifierPod, a.podForFlow(key))
}

func TestPodForFlowUsesCgroupForAmbiguousEndpointIP(t *testing.T) {
	agentPod := &kubernetes.PodMeta{
		Name:      "agent",
		Namespace: "netledger",
		UID:       types.UID("agent-uid"),
	}
	otherPod := &kubernetes.PodMeta{
		Name:      "other",
		Namespace: "netledger",
		UID:       types.UID("other-uid"),
	}
	a := &Agent{
		cgroupToPodCache: map[uint64]*kubernetes.PodMeta{
			42: agentPod,
		},
		podIPToPodCache: map[string]map[string]*kubernetes.PodMeta{
			"10.244.2.169": {
				string(agentPod.UID): agentPod,
				string(otherPod.UID): otherPod,
			},
		},
	}
	key := bpf.NetLedgerConnStatsKey{
		ConnDirection: network.Ingress,
		CgroupId:      42,
	}
	key.Tuple.DstIp = binary.LittleEndian.Uint32(net.ParseIP("10.244.2.169").To4())

	require.Same(t, agentPod, a.podForFlow(key))
}

func TestPodForFlowReturnsNilForAmbiguousIPWithoutCgroup(t *testing.T) {
	agentPod := &kubernetes.PodMeta{
		Name:      "agent",
		Namespace: "netledger",
		UID:       types.UID("agent-uid"),
	}
	otherPod := &kubernetes.PodMeta{
		Name:      "other",
		Namespace: "netledger",
		UID:       types.UID("other-uid"),
	}
	a := &Agent{
		cgroupToPodCache: map[uint64]*kubernetes.PodMeta{},
		podIPToPodCache: map[string]map[string]*kubernetes.PodMeta{
			"10.244.2.169": {
				string(agentPod.UID): agentPod,
				string(otherPod.UID): otherPod,
			},
		},
	}
	key := bpf.NetLedgerConnStatsKey{
		ConnDirection: network.Ingress,
		CgroupId:      42,
	}
	key.Tuple.DstIp = binary.LittleEndian.Uint32(net.ParseIP("10.244.2.169").To4())

	require.Nil(t, a.podForFlow(key))
}
