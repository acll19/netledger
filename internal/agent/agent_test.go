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

func TestPodForFlowFallsBackToCgroupForAmbiguousEndpointIP(t *testing.T) {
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
