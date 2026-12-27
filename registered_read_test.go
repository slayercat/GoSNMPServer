package GoSNMPServer

import (
	"errors"
	"testing"

	"github.com/gosnmp/gosnmp"
	"github.com/stretchr/testify/require"
)

// The same registered handler must behave identically when the registry is
// generated or a neighboring subtree is added. Walks cross the empty root.
func TestRegisteredReadPolicy(t *testing.T) {
	for _, source := range []string{"static", "generated", "auto", "table", "callback"} {
		t.Run(source, func(t *testing.T) {
			first := integerItem("1.2.1", 1)
			failed := integerItem("1.2.3", 3)
			failed.OnGet = func() (interface{}, error) { return nil, errors.New("sample failed") }
			panics := integerItem("1.2.4", 4)
			panics.OnGet = func() (interface{}, error) { panic("sample failed") }
			denied := integerItem("1.2.5", 5)
			denied.OnCheckPermission = func(gosnmp.SnmpVersion, gosnmp.PDUType, string) PermissionAllowance {
				return PermissionAllowanceDenied
			}
			denied.OnGet = func() (interface{}, error) {
				t.Fatal("called a denied getter")
				return nil, nil
			}
			items := []*PDUValueControlItem{first, failed, panics, denied, {OID: "1.2.6"}, integerItem("1.2.7", 7)}
			sub := &SubAgent{OIDs: items}
			switch source {
			case "generated", "auto":
				sub.OIDs = nil
				sub.OIDsGenerator = func() ([]*PDUValueControlItem, error) { return items, nil }
				sub.OIDsSyncOnWalkStart = source == "auto"
			case "table":
				sub.OIDs = append(items, &PDUValueControlItem{OID: "1.2.2", DynamicTable: NewDynamicTable()})
			case "callback":
				sub.OIDs = append(items, &PDUValueControlItem{OID: "1.2.2", OnDynamicSubtree: subtreeItems()})
			}
			require.NoError(t, sub.SyncConfig())
			checkError := func(op gosnmp.PDUType, name string, want gosnmp.SNMPError) {
				t.Helper()
				start := first.OID
				if op != gosnmp.GetRequest {
					start = "1.2"
				}
				req := readPacket(op, start, name)
				reply, err := sub.Serve(req)
				require.NoError(t, err)
				require.Equal(t, want, reply.Error)
				require.Equal(t, uint8(2), reply.ErrorIndex)
				require.Equal(t, req.Variables, reply.Variables)
			}
			for _, op := range []gosnmp.PDUType{gosnmp.GetRequest, gosnmp.GetNextRequest} {
				req := readPacket(op, failed.OID, panics.OID)
				if op == gosnmp.GetNextRequest {
					req = readPacket(op, first.OID, failed.OID)
				}
				reply, err := sub.Serve(req)
				require.NoError(t, err)
				require.Equal(t, gosnmp.NoError, reply.Error)
				require.Equal(t, []gosnmp.SnmpPDU{
					{Name: failed.OID, Type: gosnmp.OctetString, Value: "ERROR: sample failed"},
					{Name: panics.OID, Type: gosnmp.OctetString, Value: "ERROR: sample failed"},
				}, reply.Variables)
			}
			checkError(gosnmp.GetRequest, denied.OID, gosnmp.NoAccess)
			checkError(gosnmp.GetRequest, "1.2.6", gosnmp.ResourceUnavailable)
			checkError(gosnmp.GetNextRequest, panics.OID, gosnmp.NoAccess)
			checkError(gosnmp.GetBulkRequest, first.OID, gosnmp.GenErr)
			bulk, err := sub.Serve(readPacket(gosnmp.GetBulkRequest, panics.OID))
			require.NoError(t, err)
			require.Equal(t, gosnmp.NoError, bulk.Error)
			require.Equal(t, 7, bulk.Variables[0].Value)

			sub.UserErrorMarkPacket = true
			checkError(gosnmp.GetRequest, failed.OID, gosnmp.GenErr)
			checkError(gosnmp.GetNextRequest, failed.OID, gosnmp.GenErr)
		})
	}
}

func TestSubtreeRowsKeepViewPolicy(t *testing.T) {
	row := integerItem("1.2.1", 1)
	row.OnGet = func() (interface{}, error) { return nil, errors.New("read failed") }
	table := NewDynamicTable()
	require.NoError(t, table.Replace([]*PDUValueControlItem{row}))
	for _, root := range []*PDUValueControlItem{
		{OID: "1.2", DynamicTable: table},
		{OID: "1.2", OnDynamicSubtree: subtreeItems(row)},
	} {
		sub := &SubAgent{OIDs: []*PDUValueControlItem{integerItem("1.1", 1), root}}
		require.NoError(t, sub.SyncConfig())
		for _, op := range []gosnmp.PDUType{gosnmp.GetRequest, gosnmp.GetNextRequest, gosnmp.GetBulkRequest} {
			req := readPacket(op, "1.0", "1.1")
			if op == gosnmp.GetRequest {
				req = readPacket(op, "1.1", row.OID)
			}
			reply, err := sub.Serve(req)
			require.NoError(t, err)
			require.Equal(t, gosnmp.GenErr, reply.Error)
			require.Equal(t, uint8(2), reply.ErrorIndex)
			require.Equal(t, req.Variables, reply.Variables)
		}
	}
}

func TestRegisteredReadV1SubtreeExceptions(t *testing.T) {
	sub := SubAgent{OIDs: []*PDUValueControlItem{
		integerItem("1.1.0", 1),
		{OID: "1.2", OnDynamicSubtree: subtreeItems(integerItem("1.2.1", 2))},
		{OID: "1.3", OnDynamicSubtree: subtreeItems(integerItem("1.3.1", 3))},
	}}
	require.NoError(t, sub.SyncConfig())
	for _, req := range []*gosnmp.SnmpPacket{
		readPacket(gosnmp.GetRequest, "1.1.0", "1.2.7"),
		readPacket(gosnmp.GetNextRequest, "1.2.1", "1.3.1"),
	} {
		req.Version = gosnmp.Version1
		reply, err := sub.Serve(req)
		require.NoError(t, err)
		require.Equal(t, gosnmp.NoSuchName, reply.Error)
		require.Equal(t, uint8(2), reply.ErrorIndex)
		require.Equal(t, req.Variables, reply.Variables)
	}
}
