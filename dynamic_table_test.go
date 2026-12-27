package GoSNMPServer

import (
	"errors"
	"sync"
	"testing"

	"github.com/gosnmp/gosnmp"
	"github.com/stretchr/testify/require"
)

func integerItem(oid string, value int) *PDUValueControlItem {
	return &PDUValueControlItem{OID: oid, Type: gosnmp.Integer, OnGet: func() (interface{}, error) { return value, nil }}
}

func readPacket(op gosnmp.PDUType, names ...string) *gosnmp.SnmpPacket {
	req := &gosnmp.SnmpPacket{Version: gosnmp.Version2c, Community: "public", PDUType: op, MaxRepetitions: 1, RequestID: 77}
	for _, name := range names {
		req.Variables = append(req.Variables, gosnmp.SnmpPDU{Name: name, Type: gosnmp.Null})
	}
	return req
}

func TestDynamicTableReplace(t *testing.T) {
	var table DynamicTable
	req := readPacket(gosnmp.GetRequest, ".1.3.1.2")
	check := func(view ReadView, query string, want gosnmp.Asn1BER, value interface{}) {
		t.Helper()
		got, status := view.Get(query)
		require.Equal(t, gosnmp.NoError, status)
		require.Equal(t, want, got.Type)
		require.Equal(t, value, got.Value)
	}
	empty := table.OpenReadView(req)
	check(empty, ".1.3.1.2", gosnmp.NoSuchObject, nil)

	input := []*PDUValueControlItem{integerItem("1.3.1.10", 10), integerItem(".1.3.1.2", 2)}
	require.NoError(t, table.Replace(input))
	require.Equal(t, "1.3.1.10", input[0].OID)
	require.Nil(t, input[1].nextPDU)
	old := table.OpenReadView(req)
	input[1].OID = "1.3.1.99"
	input[1].OnGet = nil
	input[0] = nil
	check(old, "1.3.1.2", gosnmp.Integer, 2)
	check(old, "1.3.1.1", gosnmp.NoSuchInstance, nil)
	check(old, "1.3.10.1", gosnmp.NoSuchObject, nil)
	check(empty, "1.3.1.2", gosnmp.NoSuchObject, nil)
	for _, bad := range [][]*PDUValueControlItem{
		{nil}, {integerItem("", 0)}, {integerItem(".1..3", 0)}, {integerItem("1.3.4294967296", 0)},
		{integerItem(".1.3.2", 1), integerItem("1.3.02", 2)},
		{{OID: "1.3.12.4", ObjectOID: "1.3.1"}},
	} {
		require.Error(t, table.Replace(bad))
		check(table.OpenReadView(req), "1.3.1.10", gosnmp.Integer, 10)
	}
	require.Error(t, table.Replace(nil, "1..2"))
	check(table.OpenReadView(req), "1.3.1.2", gosnmp.Integer, 2)
	require.NoError(t, table.Replace(nil, ".1.3.1"))
	current := table.OpenReadView(req)
	check(current, "1.3.1.2", gosnmp.NoSuchInstance, nil)
	check(old, "1.3.1.2", gosnmp.Integer, 2)
	last, status := current.Next("1.3")
	require.Equal(t, gosnmp.NoError, status)
	require.Equal(t, gosnmp.EndOfMibView, last.Type)
}

func TestDynamicTableOrderingAndVisibility(t *testing.T) {
	const column = "1.3.6.1.2.1.4.20.1.2"
	hidden := integerItem("1.2.1", 1)
	hidden.OnCheckPermission = func(v gosnmp.SnmpVersion, op gosnmp.PDUType, context string) PermissionAllowance {
		require.Equal(t, gosnmp.Version3, v)
		require.Equal(t, "ops", context)
		return PermissionAllowanceDenied
	}
	hidden.OnGet = func() (interface{}, error) {
		t.Fatal("denied getter called")
		return nil, nil
	}
	direct := integerItem("1.2.2.0", 2)
	direct.NonWalkable = true
	ip := integerItem(column+".192.0.2.1", 3)
	ip.ObjectOID = "." + column
	table := NewDynamicTable()
	require.NoError(t, table.Replace([]*PDUValueControlItem{
		ip, hidden, direct, integerItem("1.4.4294967295", 4), integerItem("1.4.10", 10),
		integerItem("1.4.2", 2), {OID: "1.2.3.0", OnSet: func(interface{}) error { return nil }},
	}))
	sub := SubAgent{OpenReadView: table.OpenReadView}
	req := readPacket(gosnmp.GetRequest, hidden.OID, direct.OID, column+".198.51.100.7", column+".192.0.2.1")
	req.Version, req.ContextName = gosnmp.Version3, "ops"
	reply, err := sub.Serve(req)
	require.NoError(t, err)
	require.Equal(t, gosnmp.NoError, reply.Error)
	require.Len(t, reply.Variables, 4)
	require.Equal(t, gosnmp.NoSuchObject, reply.Variables[0].Type)
	require.Equal(t, 2, reply.Variables[1].Value)
	require.Equal(t, gosnmp.NoSuchInstance, reply.Variables[2].Type)
	require.Equal(t, 3, reply.Variables[3].Value)
	req = readPacket(gosnmp.GetBulkRequest, ".1.2")
	req.Version, req.ContextName, req.MaxRepetitions = gosnmp.Version3, "ops", 12
	reply, err = sub.Serve(req)
	require.NoError(t, err)
	var names []string
	for _, v := range reply.Variables {
		names = append(names, v.Name)
	}
	require.Equal(t, []string{ip.OID, "1.4.2", "1.4.10", "1.4.4294967295", "1.4.4294967295"}, names)
	require.Equal(t, gosnmp.EndOfMibView, reply.Variables[4].Type)
}

func TestDynamicTablePublishDuringBulk(t *testing.T) {
	table := NewDynamicTable()
	first := integerItem("1.2.2", 2)
	first.OnGet = func() (interface{}, error) {
		return 2, table.Replace([]*PDUValueControlItem{integerItem("1.2.7", 7)})
	}
	require.NoError(t, table.Replace([]*PDUValueControlItem{integerItem("1.2.10", 10), first}))
	sub := &SubAgent{OpenReadView: table.OpenReadView}
	req := readPacket(gosnmp.GetBulkRequest, "1.2")
	req.MaxRepetitions = 2
	old, err := sub.Serve(req)
	require.NoError(t, err)
	require.Equal(t, []gosnmp.SnmpPDU{
		{Name: "1.2.2", Type: gosnmp.Integer, Value: 2},
		{Name: "1.2.10", Type: gosnmp.Integer, Value: 10},
	}, old.Variables)
	current, err := sub.Serve(req)
	require.NoError(t, err)
	require.Len(t, current.Variables, 2)
	require.Equal(t, 7, current.Variables[0].Value)
	require.Equal(t, gosnmp.EndOfMibView, current.Variables[1].Type)
}

func TestDynamicTableGetterFailure(t *testing.T) {
	for _, getter := range []FuncPDUControlGet{
		func() (interface{}, error) { return nil, errors.New("unavailable") },
		func() (interface{}, error) { panic("unavailable") },
	} {
		table := NewDynamicTable()
		require.NoError(t, table.Replace([]*PDUValueControlItem{
			integerItem("1.2.1", 1), {OID: "1.2.2", OnGet: getter, Type: gosnmp.Integer},
		}))
		sub := &SubAgent{OpenReadView: table.OpenReadView}
		req := readPacket(gosnmp.GetNextRequest, "1.2", "1.2.1")
		reply, err := sub.Serve(req)
		require.NoError(t, err)
		require.Equal(t, gosnmp.GenErr, reply.Error)
		require.Equal(t, uint8(2), reply.ErrorIndex)
		require.Equal(t, req.Variables, reply.Variables)
	}
}

func TestDynamicTableConcurrentReaders(t *testing.T) {
	var table DynamicTable
	version := 0
	sub := &SubAgent{OpenReadView: table.OpenReadView}
	checkConcurrentSnapshots(t, sub, func() error {
		version++
		return table.Replace([]*PDUValueControlItem{integerItem("1.2.1", version), integerItem("1.2.2", version)})
	})
}

// Each publication gives both OIDs the same version. A reply must never
// combine the first OID from one publication with the second from another.
func checkConcurrentSnapshots(t *testing.T, sub *SubAgent, update func() error) {
	t.Helper()
	require.NoError(t, update())
	req := readPacket(gosnmp.GetRequest, "1.2.1", "1.2.2")
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := 0; n < 200; n++ {
				r, err := sub.Serve(req)
				if err != nil || r.Error != gosnmp.NoError || len(r.Variables) != 2 || r.Variables[0].Value != r.Variables[1].Value {
					t.Errorf("inconsistent reply %v (error %v)", r, err)
					return
				}
			}
		}()
	}
	defer wg.Wait()
	for n := 0; n < 200; n++ {
		require.NoError(t, update())
	}
}
