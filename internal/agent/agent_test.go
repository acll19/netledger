package agent

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/acll19/netledger/internal/agent/bpf"
	"github.com/acll19/netledger/internal/agent/kubernetes"
	"github.com/acll19/netledger/internal/network"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/types"
)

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
