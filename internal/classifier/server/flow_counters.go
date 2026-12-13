package server

import (
	"github.com/acll19/netledger/internal/network"
	"github.com/acll19/netledger/internal/payload"
)

func cumulativeFlowDeltas(agent string, entries []payload.FlowEntry, totals map[flowCounterKey]uint64) []payload.FlowEntry {
	deltas := make([]payload.FlowEntry, 0, len(entries))
	for _, entry := range entries {
		if entry.CounterGeneration == 0 && entry.CgroupID == 0 && entry.Protocol == 0 {
			deltas = append(deltas, entry)
			continue
		}

		var cumulative uint64
		switch entry.Direction {
		case network.Egress:
			cumulative = entry.TxBytes
		case network.Ingress:
			cumulative = entry.RxBytes
		default:
			continue
		}

		key := flowCounterKey{
			agent:      agent,
			cgroupID:   entry.CgroupID,
			srcIP:      entry.SrcIP,
			dstIP:      entry.DstIP,
			srcPort:    entry.SrcPort,
			dstPort:    entry.DstPort,
			protocol:   entry.Protocol,
			direction:  entry.Direction,
			generation: entry.CounterGeneration,
		}

		previous, found := totals[key]
		if found && cumulative <= previous {
			continue
		}

		delta := cumulative
		if found {
			delta -= previous
		}
		totals[key] = cumulative

		if entry.Direction == network.Egress {
			entry.TxBytes = delta
			entry.RxBytes = 0
		} else {
			entry.TxBytes = 0
			entry.RxBytes = delta
		}
		deltas = append(deltas, entry)
	}

	return deltas
}
