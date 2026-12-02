package GoSNMPServer

import (
	"testing"
	"time"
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
