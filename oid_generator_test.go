package GoSNMPServer

import (
	"errors"
	"fmt"
	"testing"

	"github.com/gosnmp/gosnmp"
	"github.com/stretchr/testify/require"
)

func TestGeneratedOIDsRefreshBeforeLookup(t *testing.T) {
	// Each input represents the next state of the same connection table.
	var ids []int
	var failed bool
	calls := 0
	sub := &SubAgent{Logger: NewDiscardLogger(), OIDsSyncOnWalkStart: true}
	sub.OIDsGenerator = func() ([]*PDUValueControlItem, error) {
		calls++
		if failed {
			return nil, errors.New("source unavailable")
		}
		var items []*PDUValueControlItem
		for _, id := range ids {
			items = append(items, integerItem(fmt.Sprintf(".1.2.%d", id), id))
		}
		return items, nil
	}
	require.NoError(t, sub.SyncConfig())
	check := func(op gosnmp.PDUType, name string, want int) {
		t.Helper()
		before := calls
		reply, err := sub.Serve(readPacket(op, name, name))
		require.NoError(t, err)
		require.Equal(t, before+1, calls)
		require.Equal(t, gosnmp.NoError, reply.Error)
		require.Len(t, reply.Variables, 2)
		require.Equal(t, want, reply.Variables[0].Value)
		require.Equal(t, want, reply.Variables[1].Value)
	}
	ids = []int{10}
	check(gosnmp.GetNextRequest, "1.2", 10)
	ids = []int{10, 2}
	check(gosnmp.GetNextRequest, "1.2", 2)
	ids = []int{10}
	check(gosnmp.GetNextRequest, "1.2", 10)
	ids = []int{10, 3}
	check(gosnmp.GetBulkRequest, "1.2", 3)
	ids = []int{10, 4}
	check(gosnmp.GetRequest, "1.2.4", 4)
	ids = []int{1, 1}
	require.Error(t, sub.SyncConfig())
	check(gosnmp.GetNextRequest, "1.2", 4)
	failed = true
	require.Error(t, sub.SyncConfig())
	check(gosnmp.GetNextRequest, "1.2", 4)
	before := calls
	for _, p := range []*gosnmp.SnmpPacket{readPacket(gosnmp.GetRequest), readPacket(gosnmp.SetRequest, "1.2.3")} {
		_, err := sub.Serve(p)
		require.NoError(t, err)
	}
	require.Equal(t, before, calls)
}

func TestGeneratedOIDsExplicitRefresh(t *testing.T) {
	var sub SubAgent
	first := integerItem("1.2.1", 1)
	last := integerItem("1.2.10", 10)
	items := []*PDUValueControlItem{last, first}
	sub.OIDsGenerator = func() ([]*PDUValueControlItem, error) { return items, nil }
	first.OnGet = func() (interface{}, error) {
		items = []*PDUValueControlItem{integerItem("1.2.2", 2)}
		return 1, sub.SyncConfig()
	}
	require.NoError(t, sub.SyncConfig())
	require.Same(t, last, items[0])
	require.Nil(t, first.nextPDU)
	published := sub.OIDs[0]
	require.Equal(t, last.OID, sub.NextPDU(published, 0).OID)
	req := readPacket(gosnmp.GetBulkRequest, "1.2")
	req.MaxRepetitions = 2
	reply, err := sub.Serve(req)
	require.NoError(t, err)
	require.Equal(t, []gosnmp.SnmpPDU{
		{Name: "1.2.1", Type: gosnmp.Integer, Value: 1},
		{Name: "1.2.10", Type: gosnmp.Integer, Value: 10},
	}, reply.Variables)
	require.Len(t, sub.OIDs, 1)
	require.Nil(t, sub.NextPDU(sub.OIDs[0], 0))
	require.Equal(t, last.OID, sub.NextPDU(published, 0).OID)
	next, err := sub.Serve(req)
	require.NoError(t, err)
	require.Equal(t, 2, next.Variables[0].Value)
	require.Equal(t, gosnmp.EndOfMibView, next.Variables[1].Type)
}
