package classifier

import (
	"sync"
	"testing"

	"github.com/acll19/netledger/internal/classifier/metrics"
	"github.com/acll19/netledger/internal/network"
	"github.com/acll19/netledger/internal/payload"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func createFlowEntry(srcIP, dstIP string, srcPort, dstPort uint16, direction uint8, txBytes, rxBytes uint64) payload.FlowEntry {
	return payload.FlowEntry{
		SrcIP:     srcIP,
		DstIP:     dstIP,
		SrcPort:   srcPort,
		DstPort:   dstPort,
		Direction: direction,
		TxBytes:   txBytes,
		RxBytes:   rxBytes,
	}
}

func createFlowEntryWithPods(srcIP, dstIP string, srcPort, dstPort uint16, direction uint8, txBytes, rxBytes uint64,
	srcPodName, srcPodNamespace, dstPodName, dstPodNamespace string) payload.FlowEntry {
	entry := createFlowEntry(srcIP, dstIP, srcPort, dstPort, direction, txBytes, rxBytes)
	entry.SrcPodName = srcPodName
	entry.SrcPodNamespace = srcPodNamespace
	entry.DstPodName = dstPodName
	entry.DstPodNamespace = dstPodNamespace

	return entry
}

func createPodIndex() map[metrics.PodKey]PodInfo {
	return map[metrics.PodKey]PodInfo{
		{Name: "pod-1", Namespace: "default"}:  {Node: "node-1", IPs: []uint32{167838209}},
		{Name: "pod-2", Namespace: "default"}:  {Node: "node-2", IPs: []uint32{167838210}},
		{Name: "pod-3", Namespace: "kube-sys"}: {Node: "node-1", IPs: []uint32{167838211}},
	}
}

func createNodeIndex() map[string]NodeInfo {
	return map[string]NodeInfo{
		"node-1": {Zone: "us-east-1a", Region: "us-east-1", InternalIp: "10.0.0.1"},
		"node-2": {Zone: "us-west-1a", Region: "us-west-1", InternalIp: "10.0.0.2"},
	}
}

func createDefaultConfig() Config {
	return Config{
		Destinations: Destinations{
			InZone:      []string{"10.0.1.0/24"},
			InRegion:    []string{"10.0.0.0/8"},
			CrossRegion: []string{"172.16.0.0/12"},
			Internet:    []string{"8.8.8.0/24"},
			DirectClassification: []DirectClassification{
				{
					Region: "eu-west-1",
					Zone:   "eu-west-1a",
					IPs:    []string{"192.168.0.0/16"},
				},
			},
		},
	}
}

func createTestClassifyOptions(config Config) ClassifyOptions {
	matcher, err := NewMatcher(config.Destinations)
	if err != nil {
		panic(err)
	}

	return ClassifyOptions{
		PodIndex:      createPodIndex(),
		PodIpIndex:    map[uint32]metrics.PodKey{},
		NodeIndex:     createNodeIndex(),
		NodeIpIndex:   map[uint32]string{},
		IngStatistics: make(metrics.StatisticMap),
		EgStatistics:  make(metrics.StatisticMap),
		Matcher:       matcher,
		Mutex:         &sync.RWMutex{},
	}
}

func assertTraffic(t *testing.T, statistics metrics.StatisticMap, key metrics.FlowKey, expected uint64) {
	t.Helper()
	flowSize, exists := statistics[key]
	require.True(t, exists, "expected flow key %#v", key)
	assert.Equal(t, expected, flowSize.Traffic)
}

func classifyEntries(entries []payload.FlowEntry, opts ClassifyOptions) {
	for _, entry := range entries {
		Classify(entry, opts)
	}
}

func TestClassify(t *testing.T) {
	t.Run("empty input leaves statistics empty", func(t *testing.T) {
		opts := createTestClassifyOptions(createDefaultConfig())

		classifyEntries(nil, opts)

		assert.Empty(t, opts.IngStatistics)
		assert.Empty(t, opts.EgStatistics)
	})

	t.Run("classifies egress traffic using embedded pod metadata", func(t *testing.T) {
		opts := createTestClassifyOptions(createDefaultConfig())
		entry := createFlowEntryWithPods(
			"10.0.1.1", "10.0.1.2", 8000, 9000, network.Egress, 1000, 500,
			"pod-1", "default", "pod-2", "default",
		)

		Classify(entry, opts)

		assertTraffic(t, opts.EgStatistics, metrics.FlowKey{
			PodName: "pod-1", Namespace: "default", SameZone: true, SameRegion: true,
		}, 1000)
		assert.Empty(t, opts.IngStatistics)
	})

	t.Run("classifies ingress traffic using the destination pod", func(t *testing.T) {
		opts := createTestClassifyOptions(createDefaultConfig())
		entry := createFlowEntryWithPods(
			"10.0.1.2", "10.0.1.1", 9000, 8000, network.Ingress, 500, 1000,
			"pod-2", "default", "pod-1", "default",
		)

		Classify(entry, opts)

		assertTraffic(t, opts.IngStatistics, metrics.FlowKey{
			PodName: "pod-1", Namespace: "default", SameZone: true, SameRegion: true,
		}, 1000)
		assert.Empty(t, opts.EgStatistics)
	})

	t.Run("classifies egress destinations", func(t *testing.T) {
		tests := []struct {
			name       string
			dstIP      string
			internet   bool
			sameZone   bool
			sameRegion bool
		}{
			{name: "in-zone", dstIP: "10.0.1.100", sameZone: true, sameRegion: true},
			{name: "in-region", dstIP: "10.1.0.1", sameRegion: true},
			{name: "cross-region", dstIP: "172.16.0.1"},
			{name: "internet CIDR", dstIP: "8.8.8.8", internet: true},
		}

		for _, test := range tests {
			t.Run(test.name, func(t *testing.T) {
				opts := createTestClassifyOptions(createDefaultConfig())
				entry := createFlowEntryWithPods(
					"10.0.1.1", test.dstIP, 8000, 80, network.Egress, 2000, 1000,
					"pod-1", "default", "external-pod", "external",
				)

				Classify(entry, opts)

				assertTraffic(t, opts.EgStatistics, metrics.FlowKey{
					PodName: "pod-1", Namespace: "default",
					SameZone: test.sameZone, SameRegion: test.sameRegion, Internet: test.internet,
				}, 2000)
			})
		}
	})

	t.Run("classifies ingress sources", func(t *testing.T) {
		tests := []struct {
			name       string
			srcIP      string
			internet   bool
			sameZone   bool
			sameRegion bool
		}{
			{name: "in-zone", srcIP: "10.0.1.100", sameZone: true, sameRegion: true},
			{name: "internet CIDR", srcIP: "8.8.8.8", internet: true},
		}

		for _, test := range tests {
			t.Run(test.name, func(t *testing.T) {
				opts := createTestClassifyOptions(createDefaultConfig())
				entry := createFlowEntryWithPods(
					test.srcIP, "10.0.1.1", 80, 8000, network.Ingress, 1000, 2000,
					"external-pod", "external", "pod-1", "default",
				)

				Classify(entry, opts)

				assertTraffic(t, opts.IngStatistics, metrics.FlowKey{
					PodName: "pod-1", Namespace: "default",
					SameZone: test.sameZone, SameRegion: test.sameRegion, Internet: test.internet,
				}, 2000)
			})
		}
	})

	t.Run("direct classification takes precedence", func(t *testing.T) {
		config := createDefaultConfig()
		config.Destinations.DirectClassification = append(config.Destinations.DirectClassification, DirectClassification{
			Region: "eu-central-1",
			Zone:   "eu-central-1a",
			IPs:    []string{"8.8.8.0/24"},
		})
		opts := createTestClassifyOptions(config)
		entry := createFlowEntryWithPods(
			"10.0.1.1", "8.8.8.8", 8000, 53, network.Egress, 2000, 1000,
			"pod-1", "default", "external-pod", "external",
		)

		Classify(entry, opts)

		assertTraffic(t, opts.EgStatistics, metrics.FlowKey{
			PodName: "pod-1", Namespace: "default",
		}, 2000)
	})

	t.Run("aggregates entries sharing a metric key", func(t *testing.T) {
		opts := createTestClassifyOptions(createDefaultConfig())
		entries := []payload.FlowEntry{
			createFlowEntryWithPods("10.0.1.1", "10.0.1.2", 8000, 9000, network.Egress, 1000, 500,
				"pod-1", "default", "pod-2", "default"),
			createFlowEntryWithPods("10.0.1.1", "10.0.1.2", 8001, 9000, network.Egress, 2000, 1000,
				"pod-1", "default", "pod-2", "default"),
		}

		classifyEntries(entries, opts)

		assertTraffic(t, opts.EgStatistics, metrics.FlowKey{
			PodName: "pod-1", Namespace: "default", SameZone: true, SameRegion: true,
		}, 3000)
	})

	t.Run("accumulates ingress and egress separately", func(t *testing.T) {
		opts := createTestClassifyOptions(createDefaultConfig())
		entries := []payload.FlowEntry{
			createFlowEntryWithPods("10.0.1.1", "10.0.1.2", 8000, 9000, network.Egress, 1000, 500,
				"pod-1", "default", "pod-2", "default"),
			createFlowEntryWithPods("10.0.1.2", "10.0.1.1", 9000, 8000, network.Ingress, 500, 2000,
				"pod-2", "default", "pod-1", "default"),
		}

		classifyEntries(entries, opts)

		key := metrics.FlowKey{
			PodName: "pod-1", Namespace: "default", SameZone: true, SameRegion: true,
		}
		assertTraffic(t, opts.EgStatistics, key, 1000)
		assertTraffic(t, opts.IngStatistics, key, 2000)
	})

	t.Run("looks up pod metadata by IP when names are absent", func(t *testing.T) {
		opts := createTestClassifyOptions(createDefaultConfig())
		opts.PodIpIndex[167772417] = metrics.PodKey{Name: "pod-1", Namespace: "default"}
		opts.PodIpIndex[167772418] = metrics.PodKey{Name: "pod-2", Namespace: "default"}
		entry := createFlowEntry("10.0.1.1", "10.0.1.2", 8000, 9000, network.Egress, 1000, 500)

		Classify(entry, opts)

		assertTraffic(t, opts.EgStatistics, metrics.FlowKey{
			PodName: "pod-1", Namespace: "default", SameZone: true, SameRegion: true,
		}, 1000)
	})
}
