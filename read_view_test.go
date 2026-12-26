package GoSNMPServer

import (
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gosnmp/gosnmp"
)

func TestOpenReadViewGetNextBulkAndLifecycle(t *testing.T) {
	var opened, closed int32
	entries := []gosnmp.SnmpPDU{
		{Name: ".1.3.6.1.2.1.1.1.0", Type: gosnmp.OctetString, Value: "dynamic-agent"},
		{Name: ".1.3.6.1.2.1.1.3.0", Type: gosnmp.TimeTicks, Value: uint32(1234)},
	}
	sub := &SubAgent{
		CommunityIDs: []string{"public"},
		OpenReadView: func(*gosnmp.SnmpPacket) ReadView {
			atomic.AddInt32(&opened, 1)
			return ReadView{
				Get: func(oid string) (gosnmp.SnmpPDU, gosnmp.SNMPError) {
					for _, e := range entries {
						if e.Name == oid {
							return e, gosnmp.NoError
						}
					}
					if oid == ".1.3.6.1.2.1.1.1.99" {
						return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.NoSuchInstance}, gosnmp.NoError
					}
					if oid == ".1.3.6.1.2.1.99.0" {
						return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Null}, gosnmp.GenErr
					}
					return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.NoSuchObject}, gosnmp.NoError
				},
				Next: func(oid string) (gosnmp.SnmpPDU, gosnmp.SNMPError) {
					want := oidToByteString(strings.TrimPrefix(oid, "."))
					for _, e := range entries {
						if compareByteString(want, oidToByteString(strings.TrimPrefix(e.Name, "."))) == ByteStringCompareResultLessThen {
							return e, gosnmp.NoError
						}
					}
					return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.EndOfMibView}, gosnmp.NoError
				},
				Close: func() {
					atomic.AddInt32(&closed, 1)
				},
			}
		},
	}
	master := MasterAgent{
		Logger:    NewDiscardLogger(),
		SubAgents: []*SubAgent{sub},
	}
	if err := master.ReadyForWork(); err != nil {
		t.Fatal(err)
	}

	// 1. GET with mixed exact value, NoSuchInstance, and NoSuchObject.
	getReply, err := master.ResponseForPkt(&gosnmp.SnmpPacket{
		Version:   gosnmp.Version2c,
		Community: "public",
		PDUType:   gosnmp.GetRequest,
		Variables: []gosnmp.SnmpPDU{
			{Name: ".1.3.6.1.2.1.1.1.0"},
			{Name: ".1.3.6.1.2.1.1.1.99"},
			{Name: ".1.3.6.1.2.1.2.0"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if getReply.Error != gosnmp.NoError || len(getReply.Variables) != 3 ||
		getReply.Variables[0].Value != "dynamic-agent" ||
		getReply.Variables[1].Type != gosnmp.NoSuchInstance ||
		getReply.Variables[2].Type != gosnmp.NoSuchObject {
		t.Fatalf("unexpected GET reply: %+v", getReply)
	}

	// 2. GETNEXT walking through entries to EndOfMibView.
	nextReply, err := master.ResponseForPkt(&gosnmp.SnmpPacket{
		Version:   gosnmp.Version2c,
		Community: "public",
		PDUType:   gosnmp.GetNextRequest,
		Variables: []gosnmp.SnmpPDU{{Name: ".1.3.6.1.2.1.1"}, {Name: ".1.3.6.1.2.1.1.3.0"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if nextReply.Error != gosnmp.NoError || len(nextReply.Variables) != 2 ||
		nextReply.Variables[0].Name != ".1.3.6.1.2.1.1.1.0" ||
		nextReply.Variables[1].Type != gosnmp.EndOfMibView {
		t.Fatalf("unexpected GETNEXT reply: %+v", nextReply)
	}

	// 3. GETBULK returning both entries plus EndOfMibView.
	bulkReply, err := master.ResponseForPkt(&gosnmp.SnmpPacket{
		Version:        gosnmp.Version2c,
		Community:      "public",
		PDUType:        gosnmp.GetBulkRequest,
		NonRepeaters:   0,
		MaxRepetitions: 3,
		Variables:      []gosnmp.SnmpPDU{{Name: ".1.3.6.1.2.1.1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if bulkReply.Error != gosnmp.NoError || len(bulkReply.Variables) != 3 ||
		bulkReply.Variables[0].Name != ".1.3.6.1.2.1.1.1.0" ||
		bulkReply.Variables[1].Name != ".1.3.6.1.2.1.1.3.0" ||
		bulkReply.Variables[2].Type != gosnmp.EndOfMibView {
		t.Fatalf("unexpected GETBULK reply: %+v", bulkReply)
	}

	// 4. Error in second varbind sets 1-based ErrorIndex=2, echoes original bindings, and still invokes Close.
	errReply, err := master.ResponseForPkt(&gosnmp.SnmpPacket{
		Version:   gosnmp.Version2c,
		Community: "public",
		PDUType:   gosnmp.GetRequest,
		Variables: []gosnmp.SnmpPDU{
			{Name: ".1.3.6.1.2.1.1.1.0"},
			{Name: ".1.3.6.1.2.1.99.0"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if errReply.Error != gosnmp.GenErr || errReply.ErrorIndex != 2 || len(errReply.Variables) != 2 {
		t.Fatalf("unexpected GenErr reply: %+v", errReply)
	}

	// 5. Requests exceeding 255 bindings return TooBig without opening a view.
	beforeTooBig := atomic.LoadInt32(&opened)
	tooMany := make([]gosnmp.SnmpPDU, maxReadRequestBindings+1)
	for i := range tooMany {
		tooMany[i] = gosnmp.SnmpPDU{Name: ".1.3.6.1.2.1.1.1.0"}
	}
	bigReply, err := master.ResponseForPkt(&gosnmp.SnmpPacket{
		Version:   gosnmp.Version2c,
		Community: "public",
		PDUType:   gosnmp.GetRequest,
		Variables: tooMany,
	})
	if err != nil {
		t.Fatal(err)
	}
	if bigReply.Error != gosnmp.TooBig || bigReply.ErrorIndex != 0 || len(bigReply.Variables) != 0 {
		t.Fatalf("unexpected TooBig reply: %+v", bigReply)
	}
	if atomic.LoadInt32(&opened) != beforeTooBig {
		t.Fatalf("OpenReadView should not be called when request exceeds %d bindings", maxReadRequestBindings)
	}
	if atomic.LoadInt32(&opened) != 4 || atomic.LoadInt32(&closed) != 4 {
		t.Fatalf("view lifecycle mismatch: opened=%d closed=%d, want 4/4", opened, closed)
	}
}
