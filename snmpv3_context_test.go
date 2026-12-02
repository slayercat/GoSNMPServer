package GoSNMPServer

import (
	"net"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
	"github.com/stretchr/testify/require"
)

func TestSNMPv3AESGetDefaultContext(t *testing.T) {
	const oid = ".1.3.6.1.4.1.9999.1.0"
	master := MasterAgent{
		SecurityConfig: SecurityConfig{
			AuthoritativeEngineID:    SNMPEngineID{EngineIDData: "test-engine"},
			AuthoritativeEngineBoots: 1,
			Users: []gosnmp.UsmSecurityParameters{{
				UserName: "reader", AuthenticationProtocol: gosnmp.SHA, AuthenticationPassphrase: "test-auth",
				PrivacyProtocol: gosnmp.AES, PrivacyPassphrase: "test-privacy",
			}},
		},
		SubAgents: []*SubAgent{{OIDs: []*PDUValueControlItem{{
			OID: oid, Type: gosnmp.Integer, OnGet: func() (interface{}, error) { return 42, nil },
		}}}},
	}
	server := NewSNMPServer(master)
	require.NoError(t, server.ListenUDP("udp4", "127.0.0.1:0"))
	done := make(chan error, 1)
	go func() { done <- server.ServeForever() }()
	defer func() {
		server.Shutdown()
		require.NoError(t, <-done)
	}()

	addr := server.Address().(*net.UDPAddr)
	client := gosnmp.GoSNMP{
		Target: addr.IP.String(), Port: uint16(addr.Port), Timeout: 2 * time.Second,
		Version: gosnmp.Version3, SecurityModel: gosnmp.UserSecurityModel, MsgFlags: gosnmp.AuthPriv,
		SecurityParameters: master.SecurityConfig.Users[0].Copy(),
	}
	require.NoError(t, client.Connect())
	defer client.Conn.Close()
	response, err := client.Get([]string{oid})
	require.NoError(t, err)
	require.Equal(t, gosnmp.NoError, response.Error)
	require.Len(t, response.Variables, 1)
	require.Equal(t, oid, response.Variables[0].Name)
	require.Equal(t, 42, response.Variables[0].Value)
}

func TestDefaultSubAgentRejectsUnmappedContextsAndCommunities(t *testing.T) {
	master := MasterAgent{SubAgents: []*SubAgent{{}}}
	require.NoError(t, master.ReadyForWork())
	for _, packet := range []gosnmp.SnmpPacket{
		{Version: gosnmp.Version3, ContextName: "unknown"},
		{Version: gosnmp.Version2c, Community: ""},
		{Version: gosnmp.Version2c, Community: "unknown"},
		{Version: gosnmp.Version1, Community: ""},
	} {
		packet.PDUType = gosnmp.GetNextRequest
		_, err := master.ResponseForPkt(&packet)
		require.ErrorIs(t, err, ErrNoSNMPInstance)
	}
}
