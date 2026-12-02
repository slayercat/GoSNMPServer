package GoSNMPServer

import (
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
	"github.com/stretchr/testify/require"
)

func TestBulkResponseSize(t *testing.T) {
	const base = ".1.3.6.1.4.1.9999"
	var reads int32
	agent := &SubAgent{CommunityIDs: []string{"public"}}
	for i := 1; i <= 20; i++ {
		agent.OIDs = append(agent.OIDs, &PDUValueControlItem{
			OID: fmt.Sprintf("%s.%d", base, i), Type: gosnmp.OctetString,
			OnGet: func() (interface{}, error) {
				atomic.AddInt32(&reads, 1)
				return strings.Repeat("x", 80), nil
			},
		})
	}
	master := MasterAgent{
		MaxBulkResponseBytes: 600,
		SubAgents:            []*SubAgent{agent},
		SecurityConfig: SecurityConfig{
			AuthoritativeEngineID: SNMPEngineID{EngineIDData: "size-test"},
			Users: []gosnmp.UsmSecurityParameters{{
				UserName: "reader", AuthenticationProtocol: gosnmp.SHA, AuthenticationPassphrase: "test-auth",
				PrivacyProtocol: gosnmp.AES, PrivacyPassphrase: "test-privacy",
			}},
		},
	}
	user := master.SecurityConfig.Users[0].Copy().(*gosnmp.UsmSecurityParameters)
	server := NewSNMPServer(master)
	require.NoError(t, server.ListenUDP("udp4", "127.0.0.1:0"))
	done := make(chan error, 1)
	go func() { done <- server.ServeForever() }()
	defer func() {
		server.Shutdown()
		require.NoError(t, <-done)
	}()

	client, err := net.DialUDP("udp4", nil, server.Address().(*net.UDPAddr))
	require.NoError(t, err)
	defer client.Close()
	user.AuthoritativeEngineID = string(master.SecurityConfig.AuthoritativeEngineID.Marshal())
	GenKeys(user)
	packet := gosnmp.SnmpPacket{
		Version: gosnmp.Version3, MsgFlags: gosnmp.AuthPriv | gosnmp.Reportable, SecurityModel: gosnmp.UserSecurityModel,
		SecurityParameters: user, ContextName: "public", MsgID: 2, MsgMaxSize: 484,
		RequestID: 11, PDUType: gosnmp.GetBulkRequest, MaxRepetitions: 12,
		Variables: []gosnmp.SnmpPDU{{Name: base, Type: gosnmp.Null}},
	}
	for _, tc := range []struct {
		name         string
		version      gosnmp.SnmpVersion
		peer         uint32
		wantLimit    int
		wantBindings int
	}{
		{"v3 peer limit", gosnmp.Version3, 484, 484, 3},
		{"v3 local limit", gosnmp.Version3, 1500, 600, 5},
		{"v2c local limit", gosnmp.Version2c, 0, 600, 6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			GenSalt(user)
			atomic.StoreInt32(&reads, 0)
			packet.Version, packet.MsgMaxSize, packet.Community = tc.version, tc.peer, "public"
			wire, err := packet.MarshalMsg()
			require.NoError(t, err)
			require.NoError(t, client.SetDeadline(time.Now().Add(2*time.Second)))
			_, err = client.Write(wire)
			require.NoError(t, err)
			buf := make([]byte, 4096)
			n, err := client.Read(buf)
			require.NoError(t, err)
			decoder := gosnmp.GoSNMP{SecurityParameters: user.Copy()}
			reply, err := decoder.SnmpDecodePacket(buf[:n])
			require.NoError(t, err)
			t.Logf("%d wire bytes, %d bindings, %d OnGet calls", n, len(reply.Variables), atomic.LoadInt32(&reads))
			require.Equal(t, packet.RequestID, reply.RequestID)
			require.Equal(t, gosnmp.NoError, reply.Error)
			require.NotEmpty(t, reply.Variables)
			for i, v := range reply.Variables {
				require.Equal(t, fmt.Sprintf("%s.%d", base, i+1), v.Name)
			}
			require.LessOrEqual(t, n, tc.wantLimit)
			require.Len(t, reply.Variables, tc.wantBindings)
			if packet.Version == gosnmp.Version3 {
				require.Equal(t, uint32(udpReceiveBytes), reply.MsgMaxSize)
				require.Equal(t, gosnmp.AuthPriv, reply.MsgFlags)
			}
			require.Less(t, atomic.LoadInt32(&reads), int32(packet.MaxRepetitions))
		})
	}
}

func TestBulkWireSizeBoundaries(t *testing.T) {
	master := &MasterAgent{}
	pkt := gosnmp.SnmpPacket{
		Version: gosnmp.Version2c, PDUType: gosnmp.GetResponse, Community: "public",
		Variables: []gosnmp.SnmpPDU{{Name: ".1.2.3", Type: gosnmp.OctetString, Value: strings.Repeat("v", 512)}},
	}
	full, err := pkt.MarshalMsg()
	require.NoError(t, err)
	wire, err := master.marshalBulkResponse(&pkt, len(full))
	require.NoError(t, err)
	require.Equal(t, full, wire)

	wire, err = master.marshalBulkResponse(&pkt, len(full)-1)
	require.NoError(t, err)
	reply, err := new(gosnmp.GoSNMP).SnmpDecodePacket(wire)
	require.NoError(t, err)
	require.Empty(t, reply.Variables)
	require.Equal(t, gosnmp.NoError, reply.Error)

	pkt.Variables = nil
	wire, err = master.marshalBulkResponse(&pkt, len(wire)-1)
	require.NoError(t, err)
	require.Nil(t, wire)
	require.Equal(t, uint32(1), master.priv.bulkSilentDrops)
}

func TestBulkKeepsColumnOrderAtEndOfMIB(t *testing.T) {
	agent := &SubAgent{Logger: NewDiscardLogger()}
	for _, name := range []string{"1.2.1", "1.2.2"} {
		agent.OIDs = append(agent.OIDs, &PDUValueControlItem{OID: name, Type: gosnmp.Integer,
			OnGet: func() (interface{}, error) { return 7, nil }})
	}
	require.NoError(t, agent.SyncConfig())
	reply, err := agent.Serve(&gosnmp.SnmpPacket{
		PDUType: gosnmp.GetBulkRequest, MaxRepetitions: 4,
		Variables: []gosnmp.SnmpPDU{{Name: "1.2.2"}, {Name: "1.2.1"}},
	})
	require.NoError(t, err)
	require.Equal(t, []gosnmp.SnmpPDU{
		{Name: "1.2.2", Type: gosnmp.EndOfMibView}, {Name: "1.2.2", Type: gosnmp.Integer, Value: 7},
		{Name: "1.2.2", Type: gosnmp.EndOfMibView}, {Name: "1.2.2", Type: gosnmp.EndOfMibView},
	}, reply.Variables)
}

func TestBulkProcessingErrorPreservesRequest(t *testing.T) {
	agent := &SubAgent{Logger: NewDiscardLogger(), OIDs: []*PDUValueControlItem{{
		OID: "1.2.2", Type: gosnmp.Integer, OnGet: func() (interface{}, error) {
			return nil, fmt.Errorf("reading unavailable")
		},
	}}}
	require.NoError(t, agent.SyncConfig())
	request := &gosnmp.SnmpPacket{
		Version: gosnmp.Version2c, PDUType: gosnmp.GetBulkRequest, RequestID: 19,
		Variables:    []gosnmp.SnmpPDU{{Name: "1.3", Type: gosnmp.Null}, {Name: "1.2.1", Type: gosnmp.Null}},
		NonRepeaters: 1, MaxRepetitions: 1,
	}
	reply, err := agent.Serve(request)
	require.NoError(t, err)
	require.Equal(t, gosnmp.GenErr, reply.Error)
	require.Equal(t, uint8(2), reply.ErrorIndex)
	require.Equal(t, request.RequestID, reply.RequestID)
	require.Equal(t, request.Variables, reply.Variables)

	encoded, err := reply.MarshalMsg()
	require.NoError(t, err)
	master := &MasterAgent{}
	wire, err := master.marshalBulkResponse(reply, len(encoded)-1)
	require.NoError(t, err)
	require.Nil(t, wire)
	require.Equal(t, uint32(1), master.priv.bulkSilentDrops)
}

func TestBulkTruncatesWithinRepetition(t *testing.T) {
	const base = ".1.3.6.1.4.1.9999"
	agent := &SubAgent{CommunityIDs: []string{"public"}}
	for i := 1; i <= 8; i++ {
		agent.OIDs = append(agent.OIDs, &PDUValueControlItem{
			OID: fmt.Sprintf("%s.%d", base, i), Type: gosnmp.OctetString,
			OnGet: func() (interface{}, error) { return strings.Repeat("x", 100), nil },
		})
	}
	master := MasterAgent{MaxBulkResponseBytes: 500, SubAgents: []*SubAgent{agent}}
	require.NoError(t, master.ReadyForWork())
	request := gosnmp.SnmpPacket{
		Version: gosnmp.Version2c, Community: "public", RequestID: 31, PDUType: gosnmp.GetBulkRequest,
		NonRepeaters: 1, MaxRepetitions: 3, Variables: []gosnmp.SnmpPDU{
			{Name: base, Type: gosnmp.Null}, {Name: base + ".1", Type: gosnmp.Null}, {Name: base + ".4", Type: gosnmp.Null},
		},
	}
	wire, err := request.MarshalMsg()
	require.NoError(t, err)
	wire, err = master.ResponseForBuffer(wire)
	require.NoError(t, err)
	require.LessOrEqual(t, len(wire), master.MaxBulkResponseBytes)
	reply, err := new(gosnmp.GoSNMP).SnmpDecodePacket(wire)
	require.NoError(t, err)
	var names []string
	for _, v := range reply.Variables {
		names = append(names, v.Name)
	}
	require.Equal(t, []string{base + ".1", base + ".2", base + ".5", base + ".3"}, names)
}
