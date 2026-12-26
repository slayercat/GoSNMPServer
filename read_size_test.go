package GoSNMPServer

import (
	"fmt"
	"strings"
	"testing"

	"github.com/gosnmp/gosnmp"
	"github.com/stretchr/testify/require"
)

func TestReadViewResponseSizeV3(t *testing.T) {
	const base = ".1.3.6.1.4.1.9999"
	for _, tc := range []struct {
		op       gosnmp.PDUType
		peer     uint32
		want     gosnmp.SNMPError
		bindings int
	}{
		{gosnmp.GetRequest, 484, gosnmp.TooBig, 0},
		{gosnmp.GetNextRequest, 484, gosnmp.TooBig, 0},
		{gosnmp.GetRequest, 1500, gosnmp.NoError, 1},
		{gosnmp.GetNextRequest, 1500, gosnmp.NoError, 1},
		{gosnmp.GetBulkRequest, 484, gosnmp.NoError, 3},
	} {
		t.Run(fmt.Sprintf("%s/%d", tc.op, tc.peer), func(t *testing.T) {
			opens, closes, reads := 0, 0, 0
			sub := &SubAgent{OpenReadView: func(*gosnmp.SnmpPacket) ReadView {
				opens++
				lookup := func(name string) (gosnmp.SnmpPDU, gosnmp.SNMPError) {
					reads++
					size := 400 // Fits in 484 bytes only without the SNMPv3 envelope.
					if tc.op == gosnmp.GetBulkRequest {
						size = 80
					}
					if tc.op != gosnmp.GetRequest {
						name = fmt.Sprintf("%s.%d", base, reads)
					}
					return gosnmp.SnmpPDU{Name: name, Type: gosnmp.OctetString, Value: strings.Repeat("x", size)}, gosnmp.NoError
				}
				return ReadView{Get: lookup, Next: lookup, Close: func() { closes++ }}
			}}
			m := MasterAgent{
				MaxBulkResponseBytes: 484, SubAgents: []*SubAgent{sub},
				SecurityConfig: SecurityConfig{
					AuthoritativeEngineID:        SNMPEngineID{EngineIDData: "read-test"},
					OnGetAuthoritativeEngineTime: func() uint32 { return 123 },
					Users: []gosnmp.UsmSecurityParameters{{
						UserName: "reader", AuthenticationProtocol: gosnmp.SHA256, AuthenticationPassphrase: "test-auth",
						PrivacyProtocol: gosnmp.AES, PrivacyPassphrase: "test-privacy",
					}},
				},
			}
			require.NoError(t, m.ReadyForWork())
			user := m.SecurityConfig.Users[0].Copy().(*gosnmp.UsmSecurityParameters)
			user.AuthoritativeEngineID = string(m.SecurityConfig.AuthoritativeEngineID.Marshal())
			GenKeys(user)
			GenSalt(user)
			req := gosnmp.SnmpPacket{
				Version: gosnmp.Version3, MsgFlags: gosnmp.AuthPriv | gosnmp.Reportable, SecurityModel: gosnmp.UserSecurityModel,
				SecurityParameters: user, ContextEngineID: user.AuthoritativeEngineID, MsgID: 2, MsgMaxSize: tc.peer,
				RequestID: 11, PDUType: tc.op, MaxRepetitions: 12,
				Variables: []gosnmp.SnmpPDU{{Name: base, Type: gosnmp.Null}},
			}
			wire, err := req.MarshalMsg()
			require.NoError(t, err)
			wire, err = m.ResponseForBuffer(wire)
			require.NoError(t, err)
			require.LessOrEqual(t, len(wire), int(tc.peer))
			decoder := gosnmp.GoSNMP{SecurityParameters: user.Copy()}
			reply, err := decoder.SnmpDecodePacket(wire)
			require.NoError(t, err)
			require.Equal(t, gosnmp.AuthPriv, reply.MsgFlags)
			require.Equal(t, uint32(udpReceiveBytes), reply.MsgMaxSize)
			require.Equal(t, req.RequestID, reply.RequestID)
			require.Equal(t, tc.want, reply.Error)
			require.Zero(t, reply.ErrorIndex)
			require.Len(t, reply.Variables, tc.bindings)
			require.Equal(t, 1, opens)
			require.Equal(t, 1, closes)
			if tc.op == gosnmp.GetBulkRequest {
				for i, v := range reply.Variables {
					require.Equal(t, fmt.Sprintf("%s.%d", base, i+1), v.Name)
				}
				require.Less(t, reads, int(req.MaxRepetitions))
			} else {
				require.Equal(t, 1, reads)
			}
		})
	}
}

func TestReadResponseSizeBoundaries(t *testing.T) {
	for _, version := range []gosnmp.SnmpVersion{gosnmp.Version1, gosnmp.Version2c} {
		t.Run(version.String(), func(t *testing.T) {
			m := &MasterAgent{}
			req := gosnmp.SnmpPacket{
				Version: version, Community: "public", PDUType: gosnmp.GetRequest, RequestID: 123,
				Variables: []gosnmp.SnmpPDU{{Name: ".1.2.3", Type: gosnmp.Null}},
			}
			reply := req
			reply.PDUType = gosnmp.GetResponse
			reply.Variables = []gosnmp.SnmpPDU{{Name: ".1.2.3", Type: gosnmp.OctetString, Value: strings.Repeat("v", 512)}}
			full, err := reply.MarshalMsg()
			require.NoError(t, err)
			wire, err := m.marshalReadResponse(&req, &reply, len(full))
			require.NoError(t, err)
			require.Equal(t, full, wire)

			wire, err = m.marshalReadResponse(&req, &reply, len(full)-1)
			require.NoError(t, err)
			alt, err := new(gosnmp.GoSNMP).SnmpDecodePacket(wire)
			require.NoError(t, err)
			require.Equal(t, gosnmp.TooBig, alt.Error)
			require.Zero(t, alt.ErrorIndex)
			require.Equal(t, req.RequestID, alt.RequestID)
			if version == gosnmp.Version1 {
				require.Equal(t, req.Variables, alt.Variables)
			} else {
				require.Empty(t, alt.Variables)
			}

			// The UDP ceiling applies even without a peer-advertised limit.
			reply.Variables[0].Value = strings.Repeat("x", maxUDPResponseBytes)
			oversized, err := m.marshalPkt(&req, &reply, nil)
			require.NoError(t, err)
			require.Equal(t, wire, oversized)
			require.Zero(t, m.priv.silentDrops)

			wire, err = m.marshalReadResponse(&req, &reply, len(wire)-1)
			require.NoError(t, err)
			require.Nil(t, wire)
			require.Equal(t, uint32(1), m.priv.silentDrops)
		})
	}
}
