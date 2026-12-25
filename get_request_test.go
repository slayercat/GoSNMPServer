package GoSNMPServer

import (
	"errors"
	"testing"

	"github.com/gosnmp/gosnmp"
	"github.com/stretchr/testify/require"
)

func TestGetMissingInstanceDoesNotFailRequest(t *testing.T) {
	const object = ".1.3.6.1.2.1.1.5"
	const instance = object + ".0"
	const unknown = ".1.3.6.1.2.1.1.50.0"
	subAgent := &SubAgent{
		Logger: NewDiscardLogger(),
		OIDs: []*PDUValueControlItem{{
			OID: instance, Type: gosnmp.OctetString,
			OnGet: func() (interface{}, error) { return "fixture", nil },
		}},
	}
	require.NoError(t, subAgent.SyncConfig())

	for _, version := range []gosnmp.SnmpVersion{gosnmp.Version2c, gosnmp.Version3} {
		t.Run(version.String(), func(t *testing.T) {
			request := &gosnmp.SnmpPacket{
				Version: version, PDUType: gosnmp.GetRequest,
				SecurityParameters: &gosnmp.UsmSecurityParameters{},
				Variables: []gosnmp.SnmpPDU{
					{Name: object, Type: gosnmp.Null},
					{Name: unknown, Type: gosnmp.Null},
					{Name: object + ".1", Type: gosnmp.Null},
					{Name: instance, Type: gosnmp.Null},
				},
			}
			response, err := subAgent.Serve(request)
			require.NoError(t, err)
			require.Equal(t, gosnmp.NoError, response.Error)
			require.Zero(t, response.ErrorIndex)
			require.Equal(t, []gosnmp.SnmpPDU{
				{Name: object, Type: gosnmp.NoSuchInstance},
				{Name: unknown, Type: gosnmp.NoSuchObject},
				{Name: object + ".1", Type: gosnmp.NoSuchInstance},
				{Name: instance, Type: gosnmp.OctetString, Value: "fixture"},
			}, response.Variables)
		})
	}
}

func TestGetMissingCompositeIndex(t *testing.T) {
	const column = "1.3.6.1.2.1.4.20.1.2"
	item := &PDUValueControlItem{
		OID: column + ".192.0.2.1", ObjectOID: "." + column,
		Type: gosnmp.Integer,
		OnGet: func() (interface{}, error) {
			t.Fatal("missing instance invoked OnGet")
			return nil, nil
		},
		OnCheckPermission: func(_ gosnmp.SnmpVersion, _ gosnmp.PDUType, community string) PermissionAllowance {
			if community == "public" {
				return PermissionAllowanceAllowed
			}
			return PermissionAllowanceDenied
		},
	}
	agent := &SubAgent{Logger: NewDiscardLogger(), OIDs: []*PDUValueControlItem{item}}
	require.NoError(t, agent.SyncConfig())
	request := &gosnmp.SnmpPacket{
		Version: gosnmp.Version2c, PDUType: gosnmp.GetRequest, Community: "public",
		SecurityParameters: &gosnmp.UsmSecurityParameters{},
		Variables:          []gosnmp.SnmpPDU{{Name: "." + column + ".198.51.100.1", Type: gosnmp.Null}},
	}
	check := func(want gosnmp.Asn1BER) {
		t.Helper()
		response, err := agent.Serve(request)
		require.NoError(t, err)
		require.Equal(t, gosnmp.NoError, response.Error)
		require.Equal(t, want, response.Variables[0].Type)
	}
	check(gosnmp.NoSuchInstance)
	request.Community = "restricted"
	check(gosnmp.NoSuchObject)
	request.Community = "public"
	agent.OIDs = nil
	require.NoError(t, agent.SyncConfig())
	check(gosnmp.NoSuchObject)

	item.ObjectOID = column + ".19" // Partial subidentifier of 192.
	agent.OIDs = []*PDUValueControlItem{item}
	require.Error(t, agent.SyncConfig())
}

func TestGetErrorIndex(t *testing.T) {
	const object = ".1.3.6.1.2.1.1.5"
	agent := &SubAgent{
		Logger: NewDiscardLogger(), UserErrorMarkPacket: true,
		OIDs: []*PDUValueControlItem{{
			OID: object + ".0", Type: gosnmp.OctetString,
			OnGet: func() (interface{}, error) { return nil, errors.New("read failed") },
		}},
	}
	require.NoError(t, agent.SyncConfig())

	for _, version := range []gosnmp.SnmpVersion{gosnmp.Version1, gosnmp.Version2c, gosnmp.Version3} {
		t.Run(version.String(), func(t *testing.T) {
			request := &gosnmp.SnmpPacket{
				Version: version, PDUType: gosnmp.GetRequest,
				SecurityParameters: &gosnmp.UsmSecurityParameters{},
				Variables: []gosnmp.SnmpPDU{
					{Name: object, Type: gosnmp.Null},
					{Name: object + ".0", Type: gosnmp.Null},
				},
			}
			response, err := agent.Serve(request)
			require.NoError(t, err)
			if version == gosnmp.Version1 {
				require.Equal(t, gosnmp.NoSuchName, response.Error)
				require.Equal(t, uint8(1), response.ErrorIndex)
			} else {
				require.Equal(t, gosnmp.GenErr, response.Error)
				require.Equal(t, uint8(2), response.ErrorIndex)
			}
			require.Equal(t, request.Variables, response.Variables)
		})
	}
}
