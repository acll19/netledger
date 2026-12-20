package metrics

import "github.com/prometheus/client_golang/prometheus"

type FlowSize struct {
	Traffic uint64
}

type FlowKey struct {
	PodName    string
	Namespace  string
	Internet   bool
	SameZone   bool
	SameRegion bool
	NatGateway bool
}

type StatisticMap = map[FlowKey]FlowSize

type PodKey struct {
	Namespace string
	Name      string
}

var (
	IngressDesc = prometheus.NewDesc(
		"netledger_pod_network_ingress_bytes_total",
		"The amount of traffic ingressed to the pod",
		[]string{"namespace", "pod_name", "internet", "nat_gateway", "same_region", "same_zone"},
		nil,
	)

	EgressDesc = prometheus.NewDesc(
		"netledger_pod_network_egress_bytes_total",
		"The amount of traffic egressed from the pod",
		[]string{"namespace", "pod_name", "internet", "nat_gateway", "same_region", "same_zone"},
		nil,
	)

	ConfigReloadsDesc = prometheus.NewDesc(
		"netledger_config_reloads_total",
		"Number of classification config reload attempts by result",
		[]string{"result"},
		nil,
	)

	ConfigHashDesc = prometheus.NewDesc(
		"netledger_config_info",
		"Current classification configuration identified by its SHA-256 hash",
		[]string{"sha256"},
		nil,
	)
)
