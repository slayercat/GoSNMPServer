package GoSNMPServer

import (
	"testing"

	"github.com/gosnmp/gosnmp"
	"github.com/stretchr/testify/require"
)

func TestWalkRequestBoundaries(t *testing.T) {
	agent := SubAgent{
		Logger: NewDiscardLogger(),
		OIDs: []*PDUValueControlItem{
			{OID: "0.1.1", Type: gosnmp.Integer, OnGet: func() (interface{}, error) { return 1, nil }},
		},
	}
	require.NoError(t, agent.SyncConfig())
	request := []gosnmp.SnmpPDU{{Name: ".1.3"}, {Name: ".0.1.0"}}
	expected := []gosnmp.SnmpPDU{
		{Name: ".1.3", Type: gosnmp.EndOfMibView},
		{Name: "0.1.1", Type: gosnmp.Integer, Value: 1},
	}
	for _, operation := range []gosnmp.PDUType{gosnmp.GetNextRequest, gosnmp.GetBulkRequest} {
		t.Run(operation.String(), func(t *testing.T) {
			packet := &gosnmp.SnmpPacket{PDUType: operation, Variables: request, NonRepeaters: 3, MaxRepetitions: 1}
			response, err := agent.Serve(packet)
			require.NoError(t, err)
			require.Equal(t, expected, response.Variables)

			packet.Variables = nil
			response, err = agent.Serve(packet)
			require.NoError(t, err)
			require.Empty(t, response.Variables)
		})
	}

	agent.OIDs[0].OnCheckPermission = func(gosnmp.SnmpVersion, gosnmp.PDUType, string) PermissionAllowance {
		return PermissionAllowanceDenied
	}
	for _, packet := range []*gosnmp.SnmpPacket{
		{PDUType: gosnmp.GetNextRequest, Variables: request},
		{PDUType: gosnmp.GetBulkRequest, Variables: request, NonRepeaters: 2},
		{PDUType: gosnmp.GetBulkRequest, Variables: request, NonRepeaters: 1, MaxRepetitions: 1},
	} {
		response, err := agent.Serve(packet)
		require.NoError(t, err)
		if packet.PDUType == gosnmp.GetNextRequest {
			require.Equal(t, gosnmp.NoAccess, response.Error)
			require.Equal(t, uint8(2), response.ErrorIndex)
		} else {
			require.Equal(t, gosnmp.NoError, response.Error)
			require.Equal(t, uint8(0), response.ErrorIndex)
			require.Equal(t, []gosnmp.SnmpPDU{
				{Name: ".1.3", Type: gosnmp.EndOfMibView},
				{Name: ".0.1.0", Type: gosnmp.EndOfMibView},
			}, response.Variables)
		}
	}
}
