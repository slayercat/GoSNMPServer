package GoSNMPServer

import (
	"errors"
	"net"
	"testing"
	"time"
)

type failingListener struct {
	err error
}

func (f *failingListener) SetupLogger(ILogger)                 {}
func (f *failingListener) Listen(string, string) error         { return nil }
func (f *failingListener) NextSnmp() ([]byte, IReplyer, error) { return nil, nil, f.err }
func (f *failingListener) Address() net.Addr                   { return nil }
func (f *failingListener) Shutdown()                           {}

func TestServeForeverReportsUnexpectedListenerErrors(t *testing.T) {
	master := MasterAgent{
		Logger: NewDiscardLogger(),
		SubAgents: []*SubAgent{
			{CommunityIDs: []string{"public"}},
		},
	}

	t.Run("returns nil on explicit Shutdown", func(t *testing.T) {
		srv := NewSNMPServer(master)
		if err := srv.ListenUDP("udp4", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- srv.ServeForever() }()
		time.Sleep(20 * time.Millisecond)
		srv.Shutdown()
		if err := <-done; err != nil {
			t.Fatalf("ServeForever returned %v after Shutdown, want nil", err)
		}
	})

	t.Run("returns unexpected net.OpError", func(t *testing.T) {
		opErr := &net.OpError{Op: "read", Net: "udp", Err: errors.New("socket failure")}
		srv := NewSNMPServer(master)
		srv.wconnStream = &failingListener{err: opErr}
		if err := srv.ServeForever(); !errors.Is(err, opErr) {
			t.Fatalf("ServeForever returned %v, want %v", err, opErr)
		}
	})

	t.Run("returns net.ErrClosed when not shutting down", func(t *testing.T) {
		closedErr := &net.OpError{Op: "read", Net: "udp", Err: net.ErrClosed}
		srv := NewSNMPServer(master)
		srv.wconnStream = &failingListener{err: closedErr}
		if err := srv.ServeForever(); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("ServeForever returned %v, want net.ErrClosed", err)
		}
	})
}
