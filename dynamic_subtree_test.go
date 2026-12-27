package GoSNMPServer

import (
	"fmt"
	"testing"

	"github.com/gosnmp/gosnmp"
	"github.com/stretchr/testify/require"
)

func subtreeItems(items ...*PDUValueControlItem) FuncPDUControlDynamicSubtree {
	return func() (*[]*PDUValueControlItem, error) { return &items, nil }
}

func bindingNames(vars []gosnmp.SnmpPDU) []string {
	names := make([]string, len(vars))
	for i, item := range vars {
		names[i] = item.Name
	}
	return names
}

func TestSubtreeMixedReads(t *testing.T) {
	const (
		before = "1.2.3.13"
		root   = "1.2.3.14"
		empty  = "1.2.3.15"
		after  = "1.2.3.140"
		tail   = "1.2.4"
	)
	var calls, emptyCalls, tailCalls int
	children := []*PDUValueControlItem{integerItem(root+".1.10", 10), integerItem(root+".1.2", 2)}
	sub := &SubAgent{OIDs: []*PDUValueControlItem{
		{OID: root, OnDynamicSubtree: func() (*[]*PDUValueControlItem, error) {
			calls++
			return &children, nil
		}},
		{OID: empty, OnDynamicSubtree: func() (*[]*PDUValueControlItem, error) {
			emptyCalls++
			return nil, ErrNoData
		}},
		integerItem(before, 13), integerItem(after, 140),
		{OID: tail, OnDynamicSubtree: func() (*[]*PDUValueControlItem, error) {
			tailCalls++
			return &[]*PDUValueControlItem{integerItem(tail+".2.0", 42)}, nil
		}},
	}}
	require.NoError(t, sub.SyncConfig())
	read := func(req *gosnmp.SnmpPacket) []gosnmp.SnmpPDU {
		t.Helper()
		reply, err := sub.Serve(req)
		require.NoError(t, err)
		require.Equal(t, gosnmp.NoError, reply.Error)
		require.Zero(t, reply.ErrorIndex)
		return reply.Variables
	}
	// A static lookup, even one sharing a text prefix, needs no generator.
	v := read(readPacket(gosnmp.GetRequest, "."+after, before))
	require.Equal(t, 140, v[0].Value)
	require.Zero(t, calls+emptyCalls+tailCalls)

	v = read(readPacket(gosnmp.GetRequest, "."+root+".1.2", root+".1.10", root+".1.3", root+".2.1", tail+".2.0"))
	require.Len(t, v, 5)
	require.Equal(t, 2, v[0].Value)
	require.Equal(t, 10, v[1].Value)
	require.Equal(t, gosnmp.NoSuchInstance, v[2].Type)
	require.Equal(t, gosnmp.NoSuchObject, v[3].Type)
	require.Equal(t, 42, v[4].Value)
	require.Equal(t, 1, calls)
	require.Equal(t, 0, emptyCalls)
	require.Equal(t, 1, tailCalls)

	v = read(readPacket(gosnmp.GetNextRequest, before, root, root+".1.2", root+".1.9", root+".1.10", empty, tail+".9"))
	require.Equal(t, []string{root + ".1.2", root + ".1.2", root + ".1.10", root + ".1.10", after, after, tail + ".9"}, bindingNames(v))
	require.Equal(t, gosnmp.EndOfMibView, v[len(v)-1].Type)
	require.Equal(t, 2, calls)
	require.Equal(t, 1, emptyCalls)
	require.Equal(t, 2, tailCalls)

	// Each non-repeater and each repeater starts from its own name.
	req := readPacket(gosnmp.GetBulkRequest, root+".1.2", before, empty)
	req.NonRepeaters, req.MaxRepetitions = 1, 3
	v = read(req)
	require.Equal(t, []string{root + ".1.10", root + ".1.2", after, root + ".1.10", tail + ".2.0", after, tail + ".2.0"}, bindingNames(v))
	require.Equal(t, gosnmp.EndOfMibView, v[6].Type)
	require.Equal(t, 3, calls)
	require.Equal(t, 2, emptyCalls)
	require.Equal(t, 3, tailCalls)
	require.Equal(t, root+".1.10", children[0].OID)
	require.Nil(t, children[0].nextPDU)
	require.Nil(t, children[1].nextPDU)

	children = nil
	v = read(readPacket(gosnmp.GetNextRequest, before))
	require.Equal(t, after, v[0].Name)
	children = []*PDUValueControlItem{integerItem(root+".1.7", 7)}
	v = read(readPacket(gosnmp.GetNextRequest, before))
	require.Equal(t, 7, v[0].Value)
	require.Equal(t, 5, calls)
}

func TestSubtreeAccess(t *testing.T) {
	deny := func(v gosnmp.SnmpVersion, op gosnmp.PDUType, context string) PermissionAllowance {
		require.Equal(t, gosnmp.Version2c, v)
		require.Equal(t, "public", context)
		return PermissionAllowanceDenied
	}
	hidden := integerItem("1.3.1.1", 1)
	hidden.OnCheckPermission = deny
	hidden.OnGet = func() (interface{}, error) {
		t.Fatal("denied getter")
		return nil, nil
	}
	direct := integerItem("1.3.2.1", 2)
	direct.NonWalkable = true
	agent := &SubAgent{OIDs: []*PDUValueControlItem{
		{OID: "1.2", OnCheckPermission: deny, OnDynamicSubtree: func() (*[]*PDUValueControlItem, error) {
			t.Fatal("denied subtree opened")
			return nil, nil
		}},
		{OID: "1.3", OnDynamicSubtree: subtreeItems(hidden, direct, integerItem("1.3.3.0", 3))},
		{OID: "1.4", NonWalkable: true, OnDynamicSubtree: subtreeItems(integerItem("1.4.1", 4))},
		integerItem("1.5", 5),
	}}
	require.NoError(t, agent.SyncConfig())
	get, err := agent.Serve(readPacket(gosnmp.GetRequest, "1.2.1", hidden.OID, direct.OID, "1.4.1"))
	require.NoError(t, err)
	require.Equal(t, gosnmp.NoError, get.Error)
	require.Equal(t, gosnmp.NoSuchObject, get.Variables[0].Type)
	require.Equal(t, gosnmp.NoSuchObject, get.Variables[1].Type)
	require.Equal(t, 2, get.Variables[2].Value)
	require.Equal(t, 4, get.Variables[3].Value)
	for _, op := range []gosnmp.PDUType{gosnmp.GetNextRequest, gosnmp.GetBulkRequest} {
		reply, err := agent.Serve(readPacket(op, "1.1", "1.3.3.0"))
		require.NoError(t, err)
		require.Equal(t, gosnmp.NoError, reply.Error)
		require.Equal(t, []string{"1.3.3.0", "1.5"}, bindingNames(reply.Variables))
	}
}

func TestSubtreeErrors(t *testing.T) {
	for _, tc := range []struct {
		name     string
		provider FuncPDUControlDynamicSubtree
	}{
		{"provider error", func() (*[]*PDUValueControlItem, error) { return nil, fmt.Errorf("offline") }},
		{"provider panic", func() (*[]*PDUValueControlItem, error) { panic("offline") }},
		{"wrong prefix", subtreeItems(integerItem("1.20.1", 1))},
		{"one outside", subtreeItems(integerItem("1.2.1", 1), integerItem("1.3.1", 2))},
		{"root itself", subtreeItems(integerItem("1.2", 1))},
		{"duplicate", subtreeItems(integerItem(".1.2.1", 1), integerItem("1.2.1", 2))},
		{"nil entry", subtreeItems(nil)},
		{"nested provider", subtreeItems(&PDUValueControlItem{OID: "1.2.1", OnDynamicSubtree: subtreeItems()})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			agent := &SubAgent{OIDs: []*PDUValueControlItem{integerItem("1.1", 1), {OID: "1.2", OnDynamicSubtree: tc.provider}}}
			require.NoError(t, agent.SyncConfig())
			for _, op := range []gosnmp.PDUType{gosnmp.GetRequest, gosnmp.GetNextRequest, gosnmp.GetBulkRequest} {
				req := readPacket(op, "1.0", "1.2.1")
				if op == gosnmp.GetRequest {
					req.Variables[0].Name = "1.1"
				}
				reply, err := agent.Serve(req)
				require.NoError(t, err)
				require.Equal(t, gosnmp.GenErr, reply.Error)
				require.Equal(t, uint8(2), reply.ErrorIndex)
				require.Equal(t, req.Variables, reply.Variables)
			}
		})
	}
}

// Capture a prebuilt subtree before touching the first static getter. The
// getter publishes a new generation before the first dynamic lookup.
func TestSubtreeTablePinsAtRequestStart(t *testing.T) {
	table := NewDynamicTable()
	require.NoError(t, table.Replace([]*PDUValueControlItem{integerItem("1.2.1.2", 2)}))
	before := integerItem("1.1", 1)
	before.OnGet = func() (interface{}, error) {
		return 1, table.Replace([]*PDUValueControlItem{integerItem("1.2.1.7", 7)})
	}
	sub := &SubAgent{OIDs: []*PDUValueControlItem{
		before, {OID: ".1.2", DynamicTable: table}, integerItem("1.3", 3),
	}}
	require.NoError(t, sub.SyncConfig())
	req := readPacket(gosnmp.GetBulkRequest, "1.0")
	req.MaxRepetitions = 10
	original, err := sub.Serve(req)
	require.NoError(t, err)
	require.Equal(t, []string{"1.1", "1.2.1.2", "1.3", "1.3"}, bindingNames(original.Variables))
	latest, err := sub.Serve(req)
	require.NoError(t, err)
	require.Equal(t, []string{"1.1", "1.2.1.7", "1.3", "1.3"}, bindingNames(latest.Variables))
	require.NoError(t, table.Replace(nil, "1.2.1"))
	empty, err := sub.Serve(readPacket(gosnmp.GetRequest, "1.2.1.7"))
	require.NoError(t, err)
	require.Equal(t, gosnmp.NoSuchInstance, empty.Variables[0].Type)
	// A table can also be used unmounted. Check its range on every read
	// even if an out-of-range generation appears after startup.
	require.NoError(t, table.Replace([]*PDUValueControlItem{integerItem("1.20.1", 1)}))
	bad, err := sub.Serve(readPacket(gosnmp.GetNextRequest, "1.2"))
	require.NoError(t, err)
	require.Equal(t, gosnmp.GenErr, bad.Error)
	require.Equal(t, uint8(1), bad.ErrorIndex)
}

func TestSubtreeConfig(t *testing.T) {
	root := &PDUValueControlItem{OID: "1.2", OnDynamicSubtree: subtreeItems()}
	for _, items := range [][]*PDUValueControlItem{
		{root, integerItem(".1.2.3", 1)},
		{root, {OID: "1.2.3", OnDynamicSubtree: subtreeItems()}},
		{{OID: "1.2", OnDynamicSubtree: subtreeItems(), DynamicTable: NewDynamicTable()}},
		{{OID: "1.2", OnDynamicSubtree: subtreeItems(), OnGet: func() (interface{}, error) { return 1, nil }}},
	} {
		agent := &SubAgent{OIDs: items}
		require.Error(t, agent.SyncConfig())
	}
	require.Error(t, NewDynamicTable().Replace([]*PDUValueControlItem{root}))
	wrong := NewDynamicTable()
	require.NoError(t, wrong.Replace([]*PDUValueControlItem{integerItem("1.20.1", 1)}))
	bad := SubAgent{OIDs: []*PDUValueControlItem{{OID: "1.2", DynamicTable: wrong}}}
	require.Error(t, bad.SyncConfig())
	agent := &SubAgent{OIDs: []*PDUValueControlItem{root, integerItem("1.20.1", 1)}}
	require.NoError(t, agent.SyncConfig())
}

func TestSubtreeStaticOperations(t *testing.T) {
	sets, traps := 0, 0
	item := integerItem("1.2.0", 1)
	item.OnSet = func(interface{}) error {
		sets++
		return nil
	}
	item.OnTrap = func(bool, gosnmp.SnmpPDU) (interface{}, error) {
		traps++
		return 1, nil
	}
	sub := &SubAgent{Logger: NewDiscardLogger(), OIDs: []*PDUValueControlItem{item, {
		OID: "1.3", OnDynamicSubtree: func() (*[]*PDUValueControlItem, error) {
			t.Fatal("unexpected subtree call")
			return nil, nil
		},
	}}}
	require.NoError(t, sub.SyncConfig())
	for _, op := range []gosnmp.PDUType{gosnmp.SetRequest, gosnmp.SNMPv2Trap} {
		_, err := sub.Serve(readPacket(op, "1.2.0", "1.3.1"))
		require.NoError(t, err)
	}
	require.Equal(t, 1, sets)
	require.Equal(t, 1, traps)
	sub.OpenReadView = NewDynamicTable().OpenReadView
	reply, err := sub.Serve(readPacket(gosnmp.GetRequest, "1.2.0", "1.3.1"))
	require.NoError(t, err)
	for _, v := range reply.Variables {
		require.Equal(t, gosnmp.NoSuchObject, v.Type)
	}
}
