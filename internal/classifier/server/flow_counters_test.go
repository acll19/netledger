package server

import (
	"testing"

	"github.com/acll19/netledger/internal/network"
	"github.com/acll19/netledger/internal/payload"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCumulativeFlowDeltas(t *testing.T) {
	totals := make(map[flowCounterKey]uint64)
	entry := payload.FlowEntry{
		SrcIP:             "10.0.0.1",
		DstIP:             "8.8.8.8",
		SrcPort:           12345,
		DstPort:           443,
		CgroupID:          42,
		Protocol:          6,
		CounterGeneration: 100,
		Direction:         network.Egress,
		TxBytes:           100,
	}

	first := cumulativeFlowDeltas("node-1", []payload.FlowEntry{entry}, totals)
	require.Len(t, first, 1)
	assert.Equal(t, uint64(100), first[0].TxBytes)

	duplicate := cumulativeFlowDeltas("node-1", []payload.FlowEntry{entry}, totals)
	assert.Empty(t, duplicate)

	entry.TxBytes = 175
	increment := cumulativeFlowDeltas("node-1", []payload.FlowEntry{entry}, totals)
	require.Len(t, increment, 1)
	assert.Equal(t, uint64(75), increment[0].TxBytes)

	entry.CounterGeneration = 200
	entry.TxBytes = 25
	recreated := cumulativeFlowDeltas("node-1", []payload.FlowEntry{entry}, totals)
	require.Len(t, recreated, 1)
	assert.Equal(t, uint64(25), recreated[0].TxBytes)

	entry.CounterGeneration = 100
	entry.TxBytes = 150
	staleRetry := cumulativeFlowDeltas("node-1", []payload.FlowEntry{entry}, totals)
	assert.Empty(t, staleRetry)
}
