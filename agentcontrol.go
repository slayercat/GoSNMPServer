package GoSNMPServer

import (
	"reflect"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"
	"github.com/pkg/errors"
	"github.com/shirou/gopsutil/v3/host"
)

type FuncGetAuthoritativeEngineTime func() uint32

// MasterAgent identifys software which runs on managed devices
//
//	One server (port) could ONLY have one MasterAgent
type MasterAgent struct {
	// MaxBulkResponseBytes limits the complete encoded GETBULK reply. Zero uses
	// the IPv4 UDP payload ceiling. SNMPv3 peers can advertise a smaller limit.
	MaxBulkResponseBytes int

	SecurityConfig SecurityConfig

	SubAgents []*SubAgent

	Logger ILogger

	priv struct {
		communityToSubAgent map[string]*SubAgent
		defaultSubAgent     *SubAgent
		bulkSilentDrops     uint32
		strictEngineID      string
		strictUsers         map[string]strictUSMUser
		usmUnknownEngineIDs uint32
		usmNotInTimeWindows uint32
	}
}

type SecurityConfig struct {
	// NoSecurity is used for mark no security check
	NoSecurity bool
	// SnmpV3Only is used for mark only snmpv3 is supported
	SnmpV3Only bool

	// StrictReadOnly accepts only authorized v2c and v3 GET, GETNEXT and
	// GETBULK requests. v3 uses the empty context and authenticated USM.
	// With no USM users there is no v3 engine. SnmpV3Only disables v2c.
	StrictReadOnly bool

	// AuthoritativeEngineID is SNMPV3 AuthoritativeEngineID
	AuthoritativeEngineID SNMPEngineID
	// AuthoritativeEngineIDBytes is the complete RFC 3411 engine ID on the
	// wire. In StrictReadOnly mode it overrides AuthoritativeEngineID if
	// non-nil; the bytes are copied at startup.
	AuthoritativeEngineIDBytes []byte
	// AuthoritativeEngineBoots is SNMPV3 AuthoritativeEngineBoots
	// Strict SNMPv3 callers must persist and increment boots before serving
	// again with the same engine ID.
	AuthoritativeEngineBoots uint32
	// OnGetAuthoritativeEngineTime will be called to get SNMPV3 AuthoritativeEngineTime
	// If nil, strict mode uses elapsed time since startup; legacy mode uses
	// system uptime.
	OnGetAuthoritativeEngineTime FuncGetAuthoritativeEngineTime

	Users []gosnmp.UsmSecurityParameters
}

func (v *SecurityConfig) FindForUser(name string) *gosnmp.UsmSecurityParameters {
	if v.Users == nil {
		return nil
	}
	for item := range v.Users {
		if v.Users[item].UserName == name {
			return &v.Users[item]
		}
	}
	return nil
}

type SNMPEngineID struct {
	// See https://tools.ietf.org/html/rfc3411#section-5
	// 			SnmpEngineID ::= TEXTUAL-CONVENTION
	//      SYNTAX       OCTET STRING (SIZE(5..32))
	EngineIDData string
}

func (t *SNMPEngineID) Marshal() []byte {

	// msgAuthoritativeEngineID: 80004fb8054445534b544f502d4a3732533245343ab63bc8
	// 1... .... = Engine ID Conformance: RFC3411 (SNMPv3)
	// Engine Enterprise ID: pysnmp (20408)
	// Engine ID Format: Octets, administratively assigned (5)
	// Engine ID Data: 4445534b544f502d4a3732533245343ab63bc8

	var tm = []byte{
		0x80, 0x00, 0x4f, 0xb8, 0x05,
	}
	toAppend := []byte(t.EngineIDData)
	maxDefineallowed := 32 - 5
	if len(toAppend) > maxDefineallowed { //Max 32 bytes
		toAppend = toAppend[:maxDefineallowed]
	}
	tm = append(tm, toAppend...)
	return tm
}

func (t *MasterAgent) syncAndCheck() error {
	if t.MaxBulkResponseBytes != 0 && (t.MaxBulkResponseBytes < 484 || t.MaxBulkResponseBytes > maxUDPResponseBytes) {
		return errors.Errorf("MaxBulkResponseBytes must be zero or in [484, %d]", maxUDPResponseBytes)
	}
	if len(t.SubAgents) == 0 {
		return errors.WithStack(errors.Errorf("MasterAgent shell have at least one SubAgents"))
	}
	if t.SecurityConfig.NoSecurity && len(t.SubAgents) != 1 {
		return errors.WithStack(errors.Errorf("NoSecurity MasterAgent shell have one one SubAgent"))
	}

	if t.Logger == nil {
		//Set New NIL Logger
		t.Logger = NewDiscardLogger()
	}
	if t.SecurityConfig.StrictReadOnly {
		return t.prepareStrictReadOnly()
	}
	if t.SecurityConfig.OnGetAuthoritativeEngineTime == nil {
		t.SecurityConfig.OnGetAuthoritativeEngineTime = DefaultGetAuthoritativeEngineTime
	}

	if t.SecurityConfig.AuthoritativeEngineID.EngineIDData == "" {
		t.SecurityConfig.AuthoritativeEngineID = DefaultAuthoritativeEngineID()
	}
	return nil
}

func (t *MasterAgent) ReadyForWork() error {
	if err := t.syncAndCheck(); err != nil {
		return err
	}
	return t.SyncConfig()
}

func (t *MasterAgent) getUserNameFromRequest(request *gosnmp.SnmpPacket) string {
	var username string
	if val, ok := request.SecurityParameters.(*gosnmp.UsmSecurityParameters); !ok {
		panic(errors.WithMessagef(ErrUnsupportedPacketData, "GoSNMP .Unknown Type:%v", reflect.TypeOf(request.SecurityParameters)))
	} else {
		username = val.UserName
	}
	return username
}

func (t *MasterAgent) ResponseForBuffer(i []byte) ([]byte, error) {
	if t.SecurityConfig.StrictReadOnly {
		return t.respondStrictReadOnly(i)
	}
	// Decode
	vhandle := gosnmp.GoSNMP{}
	vhandle.Logger = gosnmp.NewLogger(&SnmpLoggerAdapter{t.Logger})
	mb, _ := t.getUsmSecurityParametersFromUser("")
	vhandle.SecurityParameters = mb
	request, decodeError := vhandle.SnmpDecodePacket(i)

	switch request.Version {
	case gosnmp.Version1, gosnmp.Version2c:
		if t.SecurityConfig.SnmpV3Only {
			return nil, errors.WithMessagef(ErrUnsupportedProtoVersion, "Server sets snmpV3 Only")
		}

		response, err := t.ResponseForPkt(request)
		return t.marshalPkt(request, response, err)
		//
	case gosnmp.Version3:
		// check for initial - discover response / non Privacy Items
		if decodeError == nil && len(request.Variables) == 0 {
			val, err := t.ResponseForPkt(request)

			if val == nil {
				return t.marshalPkt(request, request, err)
			} else {
				return t.marshalPkt(request, val, err)
			}
		}
		//v3 might want for Privacy
		if request.SecurityParameters == nil {
			return nil, errors.WithMessagef(ErrUnsupportedPacketData, "GoSNMP Returns %v", decodeError)
		}
		username := t.getUserNameFromRequest(request)
		// An empty USM user is used for engine discovery, handled above.
		if username == "" && !t.SecurityConfig.NoSecurity {
			return nil, errors.WithStack(ErrNoPermission)
		}
		usm, err := t.getUsmSecurityParametersFromUser(username)
		if err != nil {
			return nil, err
		}

		if !t.SecurityConfig.NoSecurity {
			// https://pkg.go.dev/github.com/gosnmp/gosnmp#SnmpV3MsgFlags
			userAuthMode := gosnmp.NoAuthNoPriv

			if usm.AuthenticationProtocol > gosnmp.NoAuth {
				userAuthMode = gosnmp.AuthNoPriv
			}

			if usm.PrivacyProtocol > gosnmp.NoPriv {
				userAuthMode = gosnmp.AuthPriv
			}

			requestAuthMode := request.MsgFlags & gosnmp.AuthPriv /*3*/

			if requestAuthMode != gosnmp.SnmpV3MsgFlags(userAuthMode) {
				return nil,
					errors.WithMessagef(ErrNoPermission,
						"user %v required %v, got %v", username, userAuthMode.String(), request.MsgFlags.String())
			}
		}

		if decodeError != nil {
			t.Logger.Debugf("v3 decode [will fail with non password] meet %v", err)
			vhandle.SecurityParameters = &gosnmp.UsmSecurityParameters{
				UserName:                 usm.UserName,
				AuthenticationProtocol:   usm.AuthenticationProtocol,
				PrivacyProtocol:          usm.PrivacyProtocol,
				AuthenticationPassphrase: usm.AuthenticationPassphrase,
				PrivacyPassphrase:        usm.PrivacyPassphrase,
				Logger:                   vhandle.Logger,
			}
			request, err = vhandle.SnmpDecodePacket(i)
			if err != nil {
				return nil, errors.WithMessagef(ErrUnsupportedPacketData, "GoSNMP Returns %v", err)
			}
		}

		val, err := t.ResponseForPkt(request)
		if val == nil {
			request.SecurityParameters = vhandle.SecurityParameters
			return t.marshalPkt(request, request, err)
		} else {
			securityParamters := usm
			GenKeys(securityParamters)
			GenSalt(securityParamters)
			val.SecurityParameters = securityParamters

			return t.marshalPkt(request, val, err)
		}
	}
	return nil, errors.WithStack(ErrUnsupportedProtoVersion)
}

func (t *MasterAgent) marshalPkt(request, pkt *gosnmp.SnmpPacket, err error) ([]byte, error) {
	isBulk := request.PDUType == gosnmp.GetBulkRequest
	// when err. marshal error pkt
	if pkt == nil {
		pkt = &gosnmp.SnmpPacket{}
	}
	if err != nil {
		t.Logger.Debugf("Will marshal: %v", err)

		errFill := t.fillErrorPkt(err, pkt)
		if errFill != nil {
			return nil, err
		}
	}
	if isBulk {
		limit := t.bulkResponseLimit(request)
		if pkt.Version == gosnmp.Version3 {
			pkt.MsgMaxSize = udpReceiveBytes
			pkt.MsgFlags &^= gosnmp.Reportable
		}
		return t.marshalBulkResponse(pkt, limit)
	}
	return pkt.MarshalMsg()
}

func (t *MasterAgent) getUsmSecurityParametersFromUser(username string) (*gosnmp.UsmSecurityParameters, error) {
	if username == "" {
		return &gosnmp.UsmSecurityParameters{
			Logger:                   gosnmp.NewLogger(&SnmpLoggerAdapter{t.Logger}),
			AuthoritativeEngineID:    string(t.SecurityConfig.AuthoritativeEngineID.Marshal()),
			AuthoritativeEngineBoots: t.SecurityConfig.AuthoritativeEngineBoots,
			AuthoritativeEngineTime:  t.SecurityConfig.OnGetAuthoritativeEngineTime(),
		}, nil

	}
	if val := t.SecurityConfig.FindForUser(username); val != nil {
		fval := val.Copy().(*gosnmp.UsmSecurityParameters)
		fval.Logger = gosnmp.NewLogger(&SnmpLoggerAdapter{t.Logger})
		fval.AuthoritativeEngineID = string(t.SecurityConfig.AuthoritativeEngineID.Marshal())
		fval.AuthoritativeEngineBoots = t.SecurityConfig.AuthoritativeEngineBoots
		fval.AuthoritativeEngineTime = t.SecurityConfig.OnGetAuthoritativeEngineTime()
		return fval, nil
	} else {
		return nil, errors.WithStack(ErrNoPermission)
	}

}

func (t *MasterAgent) fillErrorPkt(err error, io *gosnmp.SnmpPacket) error {
	io.PDUType = gosnmp.GetResponse
	if errors.Is(err, ErrNoSNMPInstance) {
		io.Error = gosnmp.NoAccess
	} else if errors.Is(err, ErrUnsupportedOperation) {
		io.Error = gosnmp.ResourceUnavailable
	} else if errors.Is(err, ErrNoPermission) {
		io.Error = gosnmp.AuthorizationError
	} else if errors.Is(err, ErrUnsupportedPacketData) {
		io.Error = gosnmp.BadValue
	} else {
		io.Error = gosnmp.GenErr
	}
	io.ErrorIndex = 0
	return nil
}

// ResponseForPkt serves a packet whose wire security processing has already
// been performed by the caller. Use ResponseForBuffer for network data.
func (t *MasterAgent) ResponseForPkt(i *gosnmp.SnmpPacket) (*gosnmp.SnmpPacket, error) {
	if t.SecurityConfig.StrictReadOnly {
		if err := t.checkStrictRequest(i); err != nil {
			return nil, err
		}
	}
	subAgent := t.findForSubAgent(i)
	if subAgent == nil {
		if t.SecurityConfig.StrictReadOnly {
			return nil, ErrNoSNMPInstance
		}
		return i, errors.WithStack(ErrNoSNMPInstance)
	}
	return subAgent.Serve(i)
}

func (t *MasterAgent) SyncConfig() error {
	t.priv.defaultSubAgent = nil
	t.priv.communityToSubAgent = make(map[string]*SubAgent)

	for id, current := range t.SubAgents {
		t.SubAgents[id].Logger = t.Logger
		t.SubAgents[id].master = t
		if err := t.SubAgents[id].SyncConfig(); err != nil {
			return err
		}

		if len(current.CommunityIDs) == 0 || t.SecurityConfig.NoSecurity {
			if t.priv.defaultSubAgent != nil {
				return errors.Errorf("SyncConfig: Config Error: duplicate default agent")
			}
			t.priv.defaultSubAgent = current
			continue
		}
		for _, val := range current.CommunityIDs {
			if _, exists := t.priv.communityToSubAgent[val]; exists {
				return errors.Errorf("SyncConfig: Config Error: duplicate value:%s", val)
			}
			t.Logger.Debugf("communityToSubAgent: val=%v, current=%p", val, current)
			t.priv.communityToSubAgent[val] = current
		}

	}
	return nil
}

func (t *MasterAgent) findForSubAgent(packet *gosnmp.SnmpPacket) *SubAgent {
	if t.SecurityConfig.StrictReadOnly && packet.Version == gosnmp.Version2c && packet.Community == "" {
		return nil
	}
	if subAgent, ok := t.priv.communityToSubAgent[getPktContextOrCommunity(packet)]; ok {
		return subAgent
	}
	if t.SecurityConfig.NoSecurity || (packet.Version == gosnmp.Version3 && packet.ContextName == "") {
		return t.priv.defaultSubAgent
	}
	return nil
}

func DefaultAuthoritativeEngineID() SNMPEngineID {
	// XXX:TODO: return random
	val, _ := host.Info()
	data := strings.Replace(val.HostID, "-", "", -1)
	return SNMPEngineID{
		EngineIDData: data,
	}
}

func DefaultGetAuthoritativeEngineTime() uint32 {
	val, err := host.Uptime()
	if err != nil {
		return uint32(time.Now().Unix())
	}
	return uint32(val)
}
