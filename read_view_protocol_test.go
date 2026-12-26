package GoSNMPServer

import (
	"fmt"
	"strings"
	"testing"

	"github.com/gosnmp/gosnmp"
	"github.com/stretchr/testify/require"
)

func TestReadViewRequestScope(t *testing.T) {
	const oid = ".1.3.6.1.2.1.1.1.0"
	opens, closes, sets := 0, 0, 0
	sub := &SubAgent{
		CommunityIDs: []string{"public"},
		OIDs: []*PDUValueControlItem{{
			OID: oid, Type: gosnmp.Integer,
			OnGet: func() (interface{}, error) { return 42, nil },
			OnSet: func(interface{}) error {
				sets++
				return nil
			},
		}},
		OpenReadView: func(*gosnmp.SnmpPacket) ReadView {
			opens++
			snapshot := opens
			return ReadView{
				Get: func(string) (gosnmp.SnmpPDU, gosnmp.SNMPError) {
					return gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: snapshot}, gosnmp.NoError
				},
				Close: func() { closes++ },
			}
		},
	}
	m := MasterAgent{SubAgents: []*SubAgent{sub}}
	require.NoError(t, m.ReadyForWork())
	get := gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Null}
	req := &gosnmp.SnmpPacket{Version: gosnmp.Version2c, PDUType: gosnmp.GetRequest, Community: "public"}
	reply, err := m.ResponseForPkt(req)
	require.NoError(t, err)
	require.Empty(t, reply.Variables)
	req.Variables = []gosnmp.SnmpPDU{get, get}
	req.Community = "unrouted"
	_, err = m.ResponseForPkt(req)
	require.ErrorIs(t, err, ErrNoSNMPInstance)
	require.Zero(t, opens)

	req.Community = "public"
	for i := 1; i <= 2; i++ {
		reply, err = m.ResponseForPkt(req)
		require.NoError(t, err)
		want := gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Integer, Value: i}
		require.Equal(t, []gosnmp.SnmpPDU{want, want}, reply.Variables)
		require.Equal(t, i, opens)
		require.Equal(t, i, closes)
	}
	req.PDUType = gosnmp.SetRequest
	req.Variables = []gosnmp.SnmpPDU{{Name: oid, Type: gosnmp.Integer, Value: 3}}
	reply, err = m.ResponseForPkt(req)
	require.NoError(t, err)
	require.Equal(t, gosnmp.NoError, reply.Error)
	require.Equal(t, 1, sets)
	require.Equal(t, 2, opens)
}

func TestReadViewExceptionsByVersion(t *testing.T) {
	for _, tc := range []struct {
		op        gosnmp.PDUType
		exception gosnmp.Asn1BER
	}{
		{gosnmp.GetRequest, gosnmp.NoSuchObject},
		{gosnmp.GetRequest, gosnmp.NoSuchInstance},
		{gosnmp.GetNextRequest, gosnmp.EndOfMibView},
	} {
		for _, version := range []gosnmp.SnmpVersion{gosnmp.Version1, gosnmp.Version2c, gosnmp.Version3} {
			t.Run(fmt.Sprintf("%s/%s/%s", version, tc.op, tc.exception), func(t *testing.T) {
				calls, closed := 0, 0
				lookup := func(oid string) (gosnmp.SnmpPDU, gosnmp.SNMPError) {
					calls++
					if calls == 2 {
						return gosnmp.SnmpPDU{Type: tc.exception}, gosnmp.NoError
					}
					if tc.op == gosnmp.GetNextRequest {
						oid += ".1"
					}
					return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Integer, Value: calls}, gosnmp.NoError
				}
				sub := SubAgent{OpenReadView: func(*gosnmp.SnmpPacket) ReadView {
					return ReadView{Get: lookup, Next: lookup, Close: func() { closed++ }}
				}}
				req := &gosnmp.SnmpPacket{
					Version: version, PDUType: tc.op, RequestID: 123,
					Variables: []gosnmp.SnmpPDU{
						{Name: ".1.2.1", Type: gosnmp.Null},
						{Name: ".1.2.2", Type: gosnmp.Null},
						{Name: ".1.2.3", Type: gosnmp.Null},
					},
				}
				original := append([]gosnmp.SnmpPDU(nil), req.Variables...)
				reply, err := sub.Serve(req)
				require.NoError(t, err)
				require.Equal(t, 1, closed)
				require.Equal(t, req.RequestID, reply.RequestID)
				require.Equal(t, gosnmp.GetResponse, reply.PDUType)
				require.Equal(t, original, req.Variables)
				if version == gosnmp.Version1 {
					require.Equal(t, 2, calls)
					require.Equal(t, gosnmp.NoSuchName, reply.Error)
					require.Equal(t, uint8(2), reply.ErrorIndex)
					require.Equal(t, original, reply.Variables)
					return
				}
				require.Equal(t, 3, calls)
				require.Equal(t, gosnmp.NoError, reply.Error)
				require.Zero(t, reply.ErrorIndex)
				require.Len(t, reply.Variables, 3)
				require.Equal(t, gosnmp.SnmpPDU{Name: ".1.2.2", Type: tc.exception}, reply.Variables[1])
				require.Equal(t, 3, reply.Variables[2].Value)
			})
		}
	}
}

func TestReadViewCallbackErrors(t *testing.T) {
	for _, tc := range []struct {
		op        gosnmp.PDUType
		exception gosnmp.Asn1BER
		status    gosnmp.SNMPError
	}{
		{gosnmp.GetRequest, gosnmp.EndOfMibView, gosnmp.NoError},
		{gosnmp.GetNextRequest, gosnmp.NoSuchObject, gosnmp.NoError},
		{gosnmp.GetBulkRequest, gosnmp.NoSuchInstance, gosnmp.NoError},
		{gosnmp.GetRequest, 0, gosnmp.TooBig},
	} {
		t.Run(fmt.Sprintf("%s/%s/%s", tc.op, tc.exception, tc.status), func(t *testing.T) {
			req := &gosnmp.SnmpPacket{
				Version: gosnmp.Version2c, PDUType: tc.op, MaxRepetitions: 1,
				Variables: []gosnmp.SnmpPDU{{Name: ".1.2.3", Type: gosnmp.Null}},
			}
			closed := 0
			view := ReadView{Close: func() { closed++ }}
			sub := SubAgent{OpenReadView: func(*gosnmp.SnmpPacket) ReadView { return view }}
			reply, err := sub.Serve(req)
			require.NoError(t, err)
			require.Equal(t, gosnmp.GenErr, reply.Error)
			require.Equal(t, uint8(1), reply.ErrorIndex)
			require.Equal(t, 1, closed)

			lookup := func(string) (gosnmp.SnmpPDU, gosnmp.SNMPError) {
				return gosnmp.SnmpPDU{Type: tc.exception}, tc.status
			}
			view.Get, view.Next = lookup, lookup
			reply, err = sub.Serve(req)
			require.NoError(t, err)
			require.Equal(t, 2, closed)
			if tc.status == gosnmp.TooBig {
				require.Equal(t, gosnmp.TooBig, reply.Error)
				require.Zero(t, reply.ErrorIndex)
				require.Empty(t, reply.Variables)
			} else {
				require.Equal(t, gosnmp.GenErr, reply.Error)
				require.Equal(t, uint8(1), reply.ErrorIndex)
				require.Equal(t, req.Variables, reply.Variables)
			}
		})
	}
}

func TestReadViewProcessingError(t *testing.T) {
	for _, op := range []gosnmp.PDUType{gosnmp.GetRequest, gosnmp.GetNextRequest, gosnmp.GetBulkRequest} {
		t.Run(op.String(), func(t *testing.T) {
			failAt := 2
			if op == gosnmp.GetBulkRequest {
				// One non-repeater, two repeaters. The fourth lookup is the
				// first repeater in the second row, i.e. original binding 2.
				failAt = 4
			}
			calls, closed := 0, 0
			lookup := func(oid string) (gosnmp.SnmpPDU, gosnmp.SNMPError) {
				calls++
				if calls == failAt {
					return gosnmp.SnmpPDU{}, gosnmp.ResourceUnavailable
				}
				if op != gosnmp.GetRequest {
					oid += ".1"
				}
				return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Integer, Value: 1}, gosnmp.NoError
			}
			sub := SubAgent{OpenReadView: func(*gosnmp.SnmpPacket) ReadView {
				return ReadView{Get: lookup, Next: lookup, Close: func() { closed++ }}
			}}
			req := &gosnmp.SnmpPacket{
				Version: gosnmp.Version2c, PDUType: op, RequestID: 42,
				NonRepeaters: 1, MaxRepetitions: 3,
				Variables: []gosnmp.SnmpPDU{
					{Name: ".1.2.1", Type: gosnmp.Null},
					{Name: ".1.2.2", Type: gosnmp.Null},
					{Name: ".1.2.3", Type: gosnmp.Null},
				},
			}
			reply, err := sub.Serve(req)
			require.NoError(t, err)
			require.Equal(t, failAt, calls)
			require.Equal(t, 1, closed)
			require.Equal(t, gosnmp.GenErr, reply.Error)
			require.Equal(t, uint8(2), reply.ErrorIndex)
			require.Equal(t, req.Variables, reply.Variables)
		})
	}
}

// Exercise both the old static lookup and the view path through the codec.
// Each input and each successful reply fits in the listener's 4096 bytes.
func TestReadRequestBindingCount(t *testing.T) {
	const oid = ".1.3.6.1.2.1.1.1.0"
	for _, dynamic := range []bool{false, true} {
		for _, op := range []gosnmp.PDUType{gosnmp.GetRequest, gosnmp.GetNextRequest, gosnmp.GetBulkRequest} {
			t.Run(fmt.Sprintf("dynamic=%t/%s", dynamic, op), func(t *testing.T) {
				var calls, failAt, opened, closed int
				get := func() (interface{}, error) {
					calls++
					if calls == failAt {
						return nil, fmt.Errorf("read failed")
					}
					return 1, nil
				}
				sub := &SubAgent{CommunityIDs: []string{"public"}, UserErrorMarkPacket: true}
				if dynamic {
					sub.OpenReadView = func(*gosnmp.SnmpPacket) ReadView {
						opened++
						lookup := func(string) (gosnmp.SnmpPDU, gosnmp.SNMPError) {
							value, err := get()
							if err != nil {
								return gosnmp.SnmpPDU{}, gosnmp.GenErr
							}
							return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Integer, Value: value}, gosnmp.NoError
						}
						return ReadView{Get: lookup, Next: lookup, Close: func() { closed++ }}
					}
				} else {
					sub.OIDs = []*PDUValueControlItem{{OID: oid, Type: gosnmp.Integer, OnGet: get}}
				}
				m := MasterAgent{SubAgents: []*SubAgent{sub}}
				require.NoError(t, m.ReadyForWork())
				name := oid
				if op != gosnmp.GetRequest {
					name = strings.TrimSuffix(name, ".0")
				}
				req := &gosnmp.SnmpPacket{
					Version: gosnmp.Version2c, Community: "public", PDUType: op,
					MaxRepetitions: 1, RequestID: 123, Variables: make([]gosnmp.SnmpPDU, 257),
				}
				for j := range req.Variables {
					req.Variables[j] = gosnmp.SnmpPDU{Name: name, Type: gosnmp.Null}
				}
				wire, err := req.MarshalMsg()
				require.NoError(t, err)
				require.Less(t, len(wire), udpReceiveBytes)
				for _, pos := range []int{0, 1, 255, 256, 257} {
					calls, failAt, opened, closed = 0, pos, 0, 0
					data, err := m.ResponseForBuffer(wire)
					require.NoError(t, err)
					require.Less(t, len(data), udpReceiveBytes)
					resp, err := new(gosnmp.GoSNMP).SnmpDecodePacket(data)
					require.NoError(t, err)
					require.Equal(t, req.RequestID, resp.RequestID)
					if dynamic {
						require.Equal(t, 1, opened)
						require.Equal(t, 1, closed)
					}
					switch {
					case pos == 0:
						require.Equal(t, len(req.Variables), calls)
						require.Equal(t, gosnmp.NoError, resp.Error)
						require.Zero(t, resp.ErrorIndex)
						require.Len(t, resp.Variables, len(req.Variables))
						require.Equal(t, 1, resp.Variables[256].Value)
					case pos <= 255:
						require.Equal(t, pos, calls)
						require.Equal(t, gosnmp.GenErr, resp.Error)
						require.Equal(t, pos, int(resp.ErrorIndex))
						require.Equal(t, req.Variables, resp.Variables)
					default:
						require.Equal(t, pos, calls)
						require.Equal(t, gosnmp.TooBig, resp.Error)
						require.Zero(t, resp.ErrorIndex)
						require.Empty(t, resp.Variables)
					}
				}
			})
		}
	}
}
