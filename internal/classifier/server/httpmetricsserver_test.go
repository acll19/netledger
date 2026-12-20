package server

import (
	"testing"

	"github.com/acll19/netledger/internal/classifier"
	"github.com/acll19/netledger/internal/classifier/metrics"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
)

func TestHTTPMetricsServerExposesLatestStatistics(t *testing.T) {
	matcher, err := classifier.NewMatcher(classifier.Destinations{})
	require.NoError(t, err)
	holder := classifier.NewMatcherHolder(classifier.ConfigSnapshot{
		Matcher: matcher,
		SHA256:  "test",
	})
	httpMetricsServer, err := NewHTTPMetricsServer(holder)
	require.NoError(t, err)

	registry := prometheus.NewRegistry()
	registry.MustRegister(httpMetricsServer)
	key := metrics.FlowKey{Namespace: "default", PodName: "pod-1"}
	httpMetricsServer.SetStatistics(nil, metrics.StatisticMap{
		key: {Traffic: 100},
	})
	assertEgressMetricValue(t, registry, 100)

	httpMetricsServer.SetStatistics(nil, metrics.StatisticMap{
		key: {Traffic: 150},
	})
	assertEgressMetricValue(t, registry, 150)
}

func assertEgressMetricValue(t *testing.T, registry *prometheus.Registry, want float64) {
	t.Helper()
	families, err := registry.Gather()
	require.NoError(t, err)

	for _, family := range families {
		if family.GetName() != "netledger_pod_network_egress_bytes_total" {
			continue
		}
		require.Len(t, family.GetMetric(), 1)
		require.Equal(t, want, family.GetMetric()[0].GetCounter().GetValue())
		return
	}
	t.Fatal("egress metric was not exposed")
}
