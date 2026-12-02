package GoSNMPServer

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
	"github.com/stretchr/testify/require"
)

// Shutdown is called from a goroutine other than the one running
// ServeForever, wherever that goroutine is in its loop: before its first
// read, blocked in a read, or between two. Each time ServeForever must
// return nil.
func TestShutdownStopsServeForeverCleanly(t *testing.T) {
	for n := 0; n < 50; n++ {
		s := NewSNMPServer(MasterAgent{
			Logger:    NewDiscardLogger(),
			SubAgents: []*SubAgent{{CommunityIDs: []string{"public"}}},
		})
		if err := s.ListenUDP("udp4", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- s.ServeForever() }()
		s.Shutdown()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("run %d: ServeForever after Shutdown returned %v, want nil", n, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("run %d: ServeForever did not return after Shutdown", n)
		}
	}
}

func TestShutdownWaitsForInFlightReplies(t *testing.T) {
	const timeout = 5 * time.Second
	const oid = "1.2.3.4"
	entered := make(chan struct{}, 3)
	release := make(chan struct{}, 2)
	server := NewSNMPServer(MasterAgent{
		SubAgents: []*SubAgent{{
			CommunityIDs: []string{"public"},
			OIDs: []*PDUValueControlItem{{
				OID: oid, Type: gosnmp.Integer,
				OnGet: func() (interface{}, error) {
					entered <- struct{}{}
					<-release
					return 42, nil
				},
			}},
		}},
	})
	require.NoError(t, server.ListenUDP("udp4", "127.0.0.1:0"))
	defer func() {
		close(release)
		server.Shutdown()
	}()
	client, err := net.DialUDP("udp4", nil, server.Address().(*net.UDPAddr))
	require.NoError(t, err)
	defer client.Close()
	request := gosnmp.SnmpPacket{
		Version: gosnmp.Version2c, Community: "public", PDUType: gosnmp.GetRequest,
		Variables: []gosnmp.SnmpPDU{{Name: oid, Type: gosnmp.Null}},
	}
	sendGet := func(id uint32) {
		t.Helper()
		request.RequestID = id
		packet, err := request.MarshalMsg()
		require.NoError(t, err)
		_, err = client.Write(packet)
		require.NoError(t, err)
	}
	served := make(chan error, 3)
	for id := uint32(1); id <= 2; id++ {
		go func() { served <- server.ServeForever() }()
		sendGet(id)
		select {
		case <-entered:
		case <-time.After(timeout):
			t.Fatal("GET handler did not start")
		}
	}

	stopped := make(chan struct{}, 2)
	for i := 0; i < 2; i++ {
		go func() { server.Shutdown(); stopped <- struct{}{} }()
	}
	require.Eventually(t, func() bool {
		return atomic.LoadInt32(&server.requestState) < 0
	}, timeout, time.Millisecond)

	// A reader can still receive a datagram while earlier requests hold the
	// socket open. The serving loop must exit without invoking its handler.
	go func() { served <- server.ServeForever() }()
	sendGet(3)
	select {
	case err := <-served:
		require.NoError(t, err)
	case <-entered:
		t.Fatal("admitted a GET during shutdown")
	case <-time.After(timeout):
		t.Fatal("reader did not stop during shutdown")
	}

	var ids []uint32
	for i := 0; i < 2; i++ {
		select {
		case <-stopped:
			t.Fatal("Shutdown returned while a GET handler was still active")
		default:
		}
		release <- struct{}{}
		require.NoError(t, client.SetReadDeadline(time.Now().Add(timeout)))
		var buf [1024]byte
		n, err := client.Read(buf[:])
		require.NoError(t, err)
		reply, err := new(gosnmp.GoSNMP).SnmpDecodePacket(buf[:n])
		require.NoError(t, err)
		require.Equal(t, gosnmp.GetResponse, reply.PDUType)
		require.Len(t, reply.Variables, 1)
		require.Equal(t, 42, reply.Variables[0].Value)
		ids = append(ids, reply.RequestID)
	}
	require.ElementsMatch(t, []uint32{1, 2}, ids)
	for i := 0; i < 2; i++ {
		select {
		case <-stopped:
		case <-time.After(timeout):
			t.Fatal("Shutdown did not return after both replies")
		}
		select {
		case err := <-served:
			require.NoError(t, err)
		case <-time.After(timeout):
			t.Fatal("serving loop did not exit")
		}
	}
}
