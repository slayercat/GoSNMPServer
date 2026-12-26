package GoSNMPServer

import (
	"strings"
	"sync/atomic"

	"github.com/gosnmp/gosnmp"
)

const maxUDPResponseBytes = 65507

func (t *MasterAgent) readResponseLimit(request *gosnmp.SnmpPacket) int {
	limit := maxUDPResponseBytes
	if request.PDUType == gosnmp.GetBulkRequest && t != nil && t.MaxBulkResponseBytes > 0 {
		limit = t.MaxBulkResponseBytes
	}
	if request.Version == gosnmp.Version3 && request.MsgMaxSize > 0 && request.MsgMaxSize < uint32(limit) {
		return int(request.MsgMaxSize)
	}
	return limit
}

// RFC 1157 §4.1.2–3 echoes the request on tooBig. RFC 3416 §4.2.1–2
// specifies an empty binding list for the alternate response.
func setTooBig(reply, request *gosnmp.SnmpPacket) {
	reply.Error, reply.ErrorIndex = gosnmp.TooBig, 0
	if request.Version == gosnmp.Version1 {
		reply.Variables = request.Variables
	} else {
		reply.Variables = nil
	}
}

// GET and GETNEXT must return every binding or a complete error response.
// Check the encoded size so that the limit includes the SNMPv3 envelope.
func (t *MasterAgent) marshalReadResponse(request, reply *gosnmp.SnmpPacket, limit int) ([]byte, error) {
	wire, err := reply.MarshalMsg()
	if err != nil || len(wire) <= limit {
		return wire, err
	}
	alternate := *reply
	setTooBig(&alternate, request)
	wire, err = alternate.MarshalMsg()
	if err == nil && len(wire) > limit {
		atomic.AddUint32(&t.priv.silentDrops, 1)
		return nil, nil
	}
	return wire, err
}

// A lower bound lets generation stop before fetching the rest of the table.
// Each varbind has three BER tag/length pairs, plus its OID and value.
func minBindingBytes(v gosnmp.SnmpPDU) int {
	size := 6 + strings.Count(strings.TrimPrefix(v.Name, "."), ".")
	switch v.Type {
	case gosnmp.OctetString, gosnmp.BitString, gosnmp.Opaque:
		switch value := v.Value.(type) {
		case string:
			size += len(value)
		case []byte:
			size += len(value)
		}
	case gosnmp.ObjectIdentifier:
		if oid, ok := v.Value.(string); ok {
			size += strings.Count(strings.TrimPrefix(oid, "."), ".")
		}
	}
	return size
}

// Marshal the common case once. On overflow, find the longest prefix that
// fits the complete wire message, including BER lengths and USM padding.
func (t *MasterAgent) marshalBulkResponse(pkt *gosnmp.SnmpPacket, limit int) ([]byte, error) {
	wire, err := pkt.MarshalMsg()
	if err != nil || len(wire) <= limit {
		return wire, err
	}
	if pkt.Error == gosnmp.NoError {
		probe := *pkt
		lo, hi := 0, len(pkt.Variables)-1
		var best []byte
		for lo <= hi {
			mid := lo + (hi-lo)/2
			probe.Variables = pkt.Variables[:mid]
			candidate, err := probe.MarshalMsg()
			if err != nil {
				return nil, err
			}
			if len(candidate) <= limit {
				best = candidate
				lo = mid + 1
			} else {
				hi = mid - 1
			}
		}
		if best != nil {
			return best, nil
		}
	}
	atomic.AddUint32(&t.priv.silentDrops, 1)
	return nil, nil
}
