package GoSNMPServer

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
	"github.com/stretchr/testify/require"
)

func TestGeneratedOIDsRefreshBeforeLookup(t *testing.T) {
	// Each input represents the next state of the same connection table.
	var ids []int
	var failed bool
	calls := 0
	sub := &SubAgent{Logger: NewDiscardLogger(), OIDsSyncOnWalkStart: true}
	sub.OIDsGenerator = func() ([]*PDUValueControlItem, error) {
		calls++
		if failed {
			return nil, errors.New("source unavailable")
		}
		var items []*PDUValueControlItem
		for _, id := range ids {
			items = append(items, integerItem(fmt.Sprintf(".1.2.%d", id), id))
		}
		return items, nil
	}
	require.NoError(t, sub.SyncConfig())
	check := func(op gosnmp.PDUType, name string, want int) {
		t.Helper()
		before := calls
		reply, err := sub.Serve(readPacket(op, name, name))
		require.NoError(t, err)
		require.Equal(t, before+1, calls)
		require.Equal(t, gosnmp.NoError, reply.Error)
		require.Len(t, reply.Variables, 2)
		require.Equal(t, want, reply.Variables[0].Value)
		require.Equal(t, want, reply.Variables[1].Value)
	}
	ids = []int{10}
	check(gosnmp.GetNextRequest, "1.2", 10)
	ids = []int{10, 2}
	check(gosnmp.GetNextRequest, "1.2", 2)
	ids = []int{10}
	check(gosnmp.GetNextRequest, "1.2", 10)
	ids = []int{10, 3}
	check(gosnmp.GetBulkRequest, "1.2", 3)
	ids = []int{10, 4}
	check(gosnmp.GetRequest, "1.2.4", 4)
	ids = []int{1, 1}
	require.Error(t, sub.SyncConfig())
	check(gosnmp.GetNextRequest, "1.2", 4)
	failed = true
	require.Error(t, sub.SyncConfig())
	check(gosnmp.GetNextRequest, "1.2", 4)
	before := calls
	for _, p := range []*gosnmp.SnmpPacket{readPacket(gosnmp.GetRequest), readPacket(gosnmp.SetRequest, "1.2.3")} {
		_, err := sub.Serve(p)
		require.NoError(t, err)
	}
	require.Equal(t, before, calls)
}

func TestGeneratedOIDsExplicitRefresh(t *testing.T) {
	var sub SubAgent
	first := integerItem("1.2.1", 1)
	last := integerItem("1.2.10", 10)
	items := []*PDUValueControlItem{last, first}
	sub.OIDsGenerator = func() ([]*PDUValueControlItem, error) { return items, nil }
	first.OnGet = func() (interface{}, error) {
		items = []*PDUValueControlItem{integerItem("1.2.2", 2)}
		return 1, sub.SyncConfig()
	}
	require.NoError(t, sub.SyncConfig())
	require.Same(t, last, items[0])
	require.Nil(t, first.nextPDU)
	published := sub.OIDs[0]
	require.Equal(t, last.OID, sub.NextPDU(published, 0).OID)
	req := readPacket(gosnmp.GetBulkRequest, "1.2")
	req.MaxRepetitions = 2
	reply, err := sub.Serve(req)
	require.NoError(t, err)
	require.Equal(t, []gosnmp.SnmpPDU{
		{Name: "1.2.1", Type: gosnmp.Integer, Value: 1},
		{Name: "1.2.10", Type: gosnmp.Integer, Value: 10},
	}, reply.Variables)
	require.Len(t, sub.OIDs, 1)
	require.Nil(t, sub.NextPDU(sub.OIDs[0], 0))
	require.Equal(t, last.OID, sub.NextPDU(published, 0).OID)
	next, err := sub.Serve(req)
	require.NoError(t, err)
	require.Equal(t, 2, next.Variables[0].Value)
	require.Equal(t, gosnmp.EndOfMibView, next.Variables[1].Type)
}

func TestGeneratedOIDsFailedRefresh(t *testing.T) {
	version := 0
	sub := &SubAgent{OIDsSyncOnWalkStart: true, OIDsGenerator: func() ([]*PDUValueControlItem, error) {
		switch version {
		case 0:
			return nil, errors.New("unavailable")
		case 2:
			panic("interrupted")
		case 4:
			return nil, nil
		}
		return []*PDUValueControlItem{integerItem("1.2.1", version)}, nil
	}}
	req := readPacket(gosnmp.GetRequest, "1.2.1")
	// A failed first read has no last good table to fall back on.
	first, err := sub.Serve(req)
	require.NoError(t, err)
	require.Equal(t, gosnmp.GenErr, first.Error)
	require.Equal(t, uint8(1), first.ErrorIndex)
	for version = 1; version <= 3; version++ {
		want := version
		if version == 2 {
			require.ErrorContains(t, sub.SyncConfig(), "interrupted")
			want = 1
		}
		reply, err := sub.Serve(req)
		require.NoError(t, err)
		require.Equal(t, gosnmp.NoError, reply.Error)
		require.Equal(t, want, reply.Variables[0].Value)
	}
	// A successfully published empty table is also a valid fallback.
	version = 4
	require.NoError(t, sub.SyncConfig())
	version = 0
	empty, err := sub.Serve(req)
	require.NoError(t, err)
	require.Equal(t, gosnmp.NoError, empty.Error)
	require.Equal(t, gosnmp.NoSuchObject, empty.Variables[0].Type)
}

func TestGeneratedOIDsConcurrentReaders(t *testing.T) {
	for _, auto := range []bool{false, true} {
		t.Run(fmt.Sprintf("auto=%t", auto), func(t *testing.T) {
			version := 0
			sub := &SubAgent{OIDsSyncOnWalkStart: auto, OIDsGenerator: func() ([]*PDUValueControlItem, error) {
				version++
				return []*PDUValueControlItem{integerItem("1.2.1", version), integerItem("1.2.2", version)}, nil
			}}
			checkConcurrentSnapshots(t, sub, sub.SyncConfig)
		})
	}
}

func TestGeneratedReadDoesNotPublishHandlers(t *testing.T) {
	const oid = "1.2.1"
	var version, written, notified int
	sub := &SubAgent{Logger: NewDiscardLogger(), OIDsSyncOnWalkStart: true}
	sub.OIDsGenerator = func() ([]*PDUValueControlItem, error) {
		v := version
		if v == 0 {
			return nil, errors.New("temporarily unavailable")
		}
		item := integerItem(oid, v)
		item.OnSet = func(interface{}) error { written = v; return nil }
		item.OnTrap = func(bool, gosnmp.SnmpPDU) (interface{}, error) {
			notified = v
			return v, nil
		}
		return []*PDUValueControlItem{item, integerItem(fmt.Sprintf("1.3.%d", v), v)}, nil
	}
	version = 1
	require.NoError(t, sub.SyncConfig())
	first := sub.OIDs[0]
	checkRead := func(want int) {
		t.Helper()
		reply, err := sub.Serve(readPacket(gosnmp.GetRequest, oid))
		require.NoError(t, err)
		require.Equal(t, gosnmp.NoError, reply.Error)
		require.Equal(t, want, reply.Variables[0].Value)
	}
	checkHandlers := func(want int) {
		t.Helper()
		for _, op := range []gosnmp.PDUType{gosnmp.SetRequest, gosnmp.SNMPv2Trap, gosnmp.InformRequest} {
			written, notified = 0, 0
			_, err := sub.Serve(readPacket(op, oid))
			require.NoError(t, err)
			if op == gosnmp.SetRequest {
				require.Equal(t, want, written)
			} else {
				require.Equal(t, want, notified)
			}
		}
	}
	version = 2
	checkRead(2)
	checkHandlers(1)
	require.Same(t, first, sub.OIDs[0])
	require.Equal(t, "1.3.1", sub.NextPDU(first, 0).OID)

	// Reads fall back to the most recent successful read. Failed explicit
	// publication must leave both the read fallback and the registry alone.
	version = 0
	require.Error(t, sub.SyncConfig())
	checkRead(2)
	checkHandlers(1)

	version = 3
	require.NoError(t, sub.SyncConfig())
	version = 0
	checkRead(3)
	checkHandlers(3)
	require.Equal(t, "1.3.3", sub.NextPDU(sub.OIDs[0], 0).OID)
}

type generatorWarnings struct {
	DiscardLogger
	messages []string
}

func (log *generatorWarnings) Warnf(format string, args ...interface{}) {
	log.messages = append(log.messages, fmt.Sprintf(format, args...))
}

func TestOpenReadViewWithGenerator(t *testing.T) {
	const oid = "1.2.1"
	for _, auto := range []bool{false, true} {
		t.Run(fmt.Sprintf("auto=%t", auto), func(t *testing.T) {
			log := &generatorWarnings{}
			var generated, opened, closed, written int
			sub := &SubAgent{CommunityIDs: []string{"public"}, OIDsSyncOnWalkStart: auto}
			sub.OIDsGenerator = func() ([]*PDUValueControlItem, error) {
				generated++
				v := generated
				item := integerItem(oid, v)
				item.OnGet = func() (interface{}, error) {
					t.Fatal("unexpected fallback to generated handler")
					return nil, nil
				}
				item.OnSet = func(interface{}) error { written = v; return nil }
				return []*PDUValueControlItem{item}, nil
			}
			sub.OpenReadView = func(*gosnmp.SnmpPacket) ReadView {
				opened++
				return ReadView{
					Get: func(string) (gosnmp.SnmpPDU, gosnmp.SNMPError) {
						return gosnmp.SnmpPDU{Type: gosnmp.NoSuchObject}, gosnmp.NoError
					},
					Next: func(string) (gosnmp.SnmpPDU, gosnmp.SNMPError) {
						return gosnmp.SnmpPDU{}, gosnmp.GenErr
					},
					Close: func() { closed++ },
				}
			}
			master := &MasterAgent{Logger: log, SubAgents: []*SubAgent{sub}}
			require.NoError(t, master.ReadyForWork())
			require.Equal(t, 1, generated)
			for _, op := range []gosnmp.PDUType{gosnmp.GetRequest, gosnmp.GetNextRequest, gosnmp.GetBulkRequest} {
				reply, err := master.ResponseForPkt(readPacket(op, oid))
				require.NoError(t, err)
				if op == gosnmp.GetRequest {
					require.Equal(t, gosnmp.NoSuchObject, reply.Variables[0].Type)
				} else {
					require.Equal(t, gosnmp.GenErr, reply.Error)
				}
			}
			require.Equal(t, 1, generated)
			require.NoError(t, sub.SyncConfig())
			require.Equal(t, 2, generated)
			_, err := master.ResponseForPkt(readPacket(gosnmp.SetRequest, oid))
			require.NoError(t, err)
			require.Equal(t, 2, written)
			require.Equal(t, 3, opened)
			require.Equal(t, opened, closed)
			if auto {
				require.Len(t, log.messages, 1)
				require.Contains(t, log.messages[0], "OpenReadView")
				require.Contains(t, log.messages[0], "OIDsSyncOnWalkStart")
			} else {
				require.Empty(t, log.messages)
			}
		})
	}
}

func TestRegistryReadsDuringGeneration(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	version := 0
	sub := &SubAgent{OIDsGenerator: func() ([]*PDUValueControlItem, error) {
		version++
		if version == 2 {
			close(started)
			<-release
		}
		return []*PDUValueControlItem{integerItem("1.2.1", version)}, nil
	}}
	require.NoError(t, sub.SyncConfig())
	synced := make(chan error, 1)
	go func() { synced <- sub.SyncConfig() }()
	select {
	case <-started:
	case err := <-synced:
		t.Fatalf("SyncConfig returned before generation started: %v", err)
	}
	read := func() int {
		reply, err := sub.Serve(readPacket(gosnmp.GetRequest, "1.2.1"))
		if err != nil || reply.Error != gosnmp.NoError {
			return -1
		}
		v, _ := reply.Variables[0].Value.(int)
		return v
	}
	previous := make(chan int, 1)
	go func() { previous <- read() }()
	select {
	case v := <-previous:
		close(release)
		require.Equal(t, 1, v)
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("read was blocked by registry generation")
	}
	require.NoError(t, <-synced)
	require.Equal(t, 2, read())
}
