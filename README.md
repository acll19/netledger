# NetLedger

NetLedger is a network telemetry system that leverages eBPF (extended Berkeley Packet Filter) to provide network flow classification in Kubernetes environments. It captures pod network traffic and can help monitor Internet bandwidth and NAT gateway costs in cloud providers. See the metrics for more details on classification.

## Overview

NetLedger runs an agent on each Kubernetes node:

- **Agent**: Uses eBPF to capture connection tuples and directional byte counters, classifies the node's flows locally, and exposes Prometheus metrics.

## Features

- **eBPF-based Monitoring**: Captures network flows with minimal overhead using kernel-level eBPF programs
- **Kubernetes Integration**: Native awareness of Kubernetes workloads
- **Flow Classification**: Classifies TCP and UDP traffic locally using the configured destination rules
- **Byte Accounting**: Tracking of ingress and egress bytes per connection

## Requirements

- Linux kernel v6.4 or above.
- Cilium 1.18.4 or above with kube-proxy replacement mode on (`cilium-dbg status` should show `KubeProxyReplacement:    True`).
- Kubernetes 1.27.3 or above
- cgroup v2 enabled in the nodes.

## Limitations

- Only IPv4 traffic is currently supported.
- Only TCP and UDP traffic is currently supported.
- The pinned flow-statistics map keeps cumulative counters and uses LRU eviction. Each agent rebuilds its pod metrics by summing counters from the entries currently retained in the map. Bytes on entries evicted before a poll may be lost, and evictions can make an exported aggregate decrease, which Prometheus may interpret as a counter reset.

## Deploy

NetLedger is designed to be deployed on Kubernetes. Apply the sample manifests in the [deploy](./deploy/) directory to create the **netledger-agent** DaemonSet. The agent runs privileged and requires permission to watch pods and read its node's topology labels. If you use the Prometheus Operator, apply [netledger-podmonitor.yaml](./deploy/netledger-podmonitor.yaml) to scrape every agent pod directly. Modify the `netledger-classifier-config` ConfigMap to change classification rules.

## Metrics

| Metric                                    | Description                                 | Labels                                                               | Unit  |
|-------------------------------------------|---------------------------------------------|----------------------------------------------------------------------|-------|
| netledger_pod_network_egress_bytes_total  | The amount of traffic egressed from the pod | namespace, pod_name, internet, nat_gateway, same_region, same_zone | bytes |
| netledger_pod_network_ingress_bytes_total | The amount of traffic ingressed to the pod  | namespace, pod_name, internet, nat_gateway, same_region, same_zone | bytes |

With the exception of `namespace` and `pod_name`, all labels are boolean.
`nat_gateway` is always false.
Each agent exposes metrics for pods running on its node at `/metrics` on port `8080`.


## Building

The project uses eBPF programs compiled with libbpf. Build artifacts are generated from the eBPF source code.

```bash
make [-f Makefile.local] build-agent
```

## Acknowledgments / Origin

This project is a fork of [polarsignals/kubezonnet](https://github.com/polarsignals/kubezonnet)

Key changes from the original:
- Restructured project layout
- Added internet classification
- Changed exported metrics name and description
- Replaced netfilter eBPF program with a set of cgroup programs

## License

This project is licensed under the Apache License 2.0 (see the [LICENSE](LICENSE) file for details). The eBPF program has a dual license (MIT and GPL).
