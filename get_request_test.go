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
					{Name: instance, Type: gosnmp.Null},
				},
			}
			response, err := subAgent.Serve(request)
			require.NoError(t, err)
			require.Equal(t, gosnmp.NoError, response.Error)
			require.Zero(t, response.ErrorIndex)
			require.Equal(t, []gosnmp.SnmpPDU{
				{Name: object, Type: gosnmp.NoSuchInstance},
				{Name: instance, Type: gosnmp.OctetString, Value: "fixture"},
			}, response.Variables)
		})
	}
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
