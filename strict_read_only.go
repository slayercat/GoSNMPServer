package GoSNMPServer

import (
	"fmt"
	"sync/atomic"
	"time"

	"github.com/gosnmp/gosnmp"
)

const (
	maxEngineClock         = 1<<31 - 1
	engineTimeWindow       = 150
	maxReadRequestBindings = 255 // SnmpPacket.ErrorIndex is one octet.
)

type strictUSMUser struct {
	parameters *gosnmp.UsmSecurityParameters
	saltSource *gosnmp.UsmSecurityParameters
	level      gosnmp.SnmpV3MsgFlags
	authBytes  int
}

func (t *MasterAgent) prepareStrictReadOnly() error {
	config := &t.SecurityConfig
	if config.NoSecurity {
		return fmt.Errorf("StrictReadOnly requires security")
	}
	if len(config.Users) == 0 {
		t.priv.strictEngineID = ""
		t.priv.strictUsers = nil
		return nil
	}
	if config.OnGetAuthoritativeEngineTime == nil {
		started := time.Now()
		config.OnGetAuthoritativeEngineTime = func() uint32 { return uint32(time.Since(started) / time.Second) }
	}
	rawID := config.AuthoritativeEngineIDBytes
	if rawID == nil {
		if config.AuthoritativeEngineID.EngineIDData == "" {
			config.AuthoritativeEngineID = DefaultAuthoritativeEngineID()
		}
		rawID = config.AuthoritativeEngineID.Marshal()
	}
	if len(rawID) < 5 || len(rawID) > 32 || allEngineIDBytes(rawID, 0) || allEngineIDBytes(rawID, 0xff) {
		return fmt.Errorf("invalid authoritative engine ID: expected an RFC 3411 engine ID")
	}
	t.priv.strictEngineID = string(rawID)
	if config.AuthoritativeEngineBoots >= maxEngineClock {
		return fmt.Errorf("authoritative engine boots is exhausted")
	}

	users := make(map[string]strictUSMUser, len(config.Users))
	// All response senders for this engine share the respective USM salt
	// counter. GoSNMP initializes and allocates salts for each privacy family.
	saltSources := make(map[gosnmp.SnmpV3PrivProtocol]*gosnmp.UsmSecurityParameters)
	for i := range config.Users {
		sp := config.Users[i].Copy().(*gosnmp.UsmSecurityParameters)
		name := sp.UserName
		if _, duplicate := users[name]; duplicate || len(name) == 0 || len(name) > 32 {
			return fmt.Errorf("invalid or duplicate strict USM username %q", name)
		}
		authBytes := usmAuthParameterSize(sp.AuthenticationProtocol)
		if authBytes == 0 {
			return fmt.Errorf("strict USM user %q requires a supported authentication protocol", name)
		}
		if sp.AuthoritativeEngineID != "" && sp.AuthoritativeEngineID != t.priv.strictEngineID {
			return fmt.Errorf("strict USM user %q has a different localized engine ID", name)
		}
		sp.AuthoritativeEngineID = t.priv.strictEngineID
		sp.Logger = gosnmp.Logger{}
		if err := sp.InitSecurityKeys(); err != nil {
			return fmt.Errorf("initialize strict USM user %q: %w", name, err)
		}
		user := strictUSMUser{parameters: sp, level: gosnmp.AuthNoPriv, authBytes: authBytes}
		switch sp.PrivacyProtocol {
		case 0, gosnmp.NoPriv:
		case gosnmp.DES, gosnmp.AES, gosnmp.AES192, gosnmp.AES256, gosnmp.AES192C, gosnmp.AES256C:
			user.level = gosnmp.AuthPriv
			privacyFamily := gosnmp.AES
			if sp.PrivacyProtocol == gosnmp.DES {
				privacyFamily = gosnmp.DES
			}
			if saltSources[privacyFamily] == nil {
				seed := sp.Copy().(*gosnmp.UsmSecurityParameters)
				codec := gosnmp.GoSNMP{
					Version: gosnmp.Version3, SecurityModel: gosnmp.UserSecurityModel,
					MsgFlags: gosnmp.AuthPriv, SecurityParameters: seed,
				}
				// The encoder is GoSNMP's public entry point for initializing
				// a USM sender without opening a network connection.
				if _, err := codec.SnmpEncodePacket(gosnmp.GetResponse, nil, 0, 0); err != nil {
					return fmt.Errorf("initialize strict USM privacy for %q: %w", name, err)
				}
				saltSources[privacyFamily] = seed
			}
			user.saltSource = saltSources[privacyFamily]
		default:
			return fmt.Errorf("unsupported strict USM privacy protocol for %q", name)
		}
		users[name] = user
	}
	t.priv.strictUsers = users
	return nil
}

func allEngineIDBytes(id []byte, value byte) bool {
	for _, b := range id {
		if b != value {
			return false
		}
	}
	return true
}

// RFC 3414 and RFC 7860 define the complete msgAuthenticationParameters
// lengths. Require the configured length before calling the GoSNMP verifier.
func usmAuthParameterSize(protocol gosnmp.SnmpV3AuthProtocol) int {
	switch protocol {
	case gosnmp.MD5, gosnmp.SHA:
		return 12
	case gosnmp.SHA224:
		return 16
	case gosnmp.SHA256:
		return 24
	case gosnmp.SHA384:
		return 32
	case gosnmp.SHA512:
		return 48
	default:
		return 0
	}
}

func isReadRequest(pduType gosnmp.PDUType) bool {
	return pduType == gosnmp.GetRequest || pduType == gosnmp.GetNextRequest || pduType == gosnmp.GetBulkRequest
}

func (t *MasterAgent) checkStrictRequest(request *gosnmp.SnmpPacket) error {
	switch request.Version {
	case gosnmp.Version2c:
		if t.SecurityConfig.SnmpV3Only {
			return ErrUnsupportedProtoVersion
		}
	case gosnmp.Version3:
		if len(t.priv.strictUsers) == 0 {
			return ErrUnsupportedProtoVersion
		}
		if request.ContextName != "" || request.ContextEngineID != t.priv.strictEngineID {
			return ErrNoSNMPInstance
		}
	default:
		return ErrUnsupportedProtoVersion
	}
	if !isReadRequest(request.PDUType) {
		return ErrUnsupportedOperation
	}
	if len(request.Variables) > maxReadRequestBindings {
		return ErrUnsupportedPacketData
	}
	return nil
}

func (t *MasterAgent) respondStrictReadOnly(wire []byte) ([]byte, error) {
	if len(wire) == 0 || len(wire) > udpReceiveBytes {
		return nil, ErrUnsupportedPacketData
	}
	codec := gosnmp.GoSNMP{}
	request, decodeErr := decodeStrictPacket(&codec, wire, false)
	if request == nil {
		return nil, decodeErr
	}
	switch request.Version {
	case gosnmp.Version2c:
		if decodeErr != nil {
			return nil, decodeErr
		}
		reply, err := t.ResponseForPkt(request)
		if err != nil {
			return nil, err
		}
		return t.marshalStrictRead(request, reply)
	case gosnmp.Version3:
		return t.respondStrictV3(wire, request, decodeErr)
	default:
		return nil, ErrUnsupportedProtoVersion
	}
}

func (t *MasterAgent) respondStrictV3(wire []byte, header *gosnmp.SnmpPacket, decodeErr error) ([]byte, error) {
	if len(t.priv.strictUsers) == 0 || header.SecurityModel != gosnmp.UserSecurityModel ||
		header.MsgMaxSize < 484 || header.MsgMaxSize > maxEngineClock || header.MsgID > maxEngineClock {
		return nil, ErrNoPermission
	}
	usm, ok := header.SecurityParameters.(*gosnmp.UsmSecurityParameters)
	if !ok {
		return nil, ErrUnsupportedPacketData
	}

	level := header.MsgFlags & gosnmp.AuthPriv
	scopeTag := byte(gosnmp.Sequence)
	if level == gosnmp.AuthPriv {
		scopeTag = byte(gosnmp.OctetString)
	}
	if !hasV3ScopedPDU(wire, scopeTag) {
		return nil, ErrUnsupportedPacketData
	}
	if decodeErr == nil && level == gosnmp.NoAuthNoPriv && usm.UserName == "" &&
		usm.AuthoritativeEngineID == "" && usm.AuthoritativeEngineBoots == 0 && usm.AuthoritativeEngineTime == 0 &&
		usm.AuthenticationParameters == "" && len(usm.PrivacyParameters) == 0 &&
		header.PDUType == gosnmp.GetRequest && len(header.Variables) == 0 && header.ContextName == "" {
		sp, err := t.strictResponseUSM(nil)
		if err != nil {
			return nil, err
		}
		if header.MsgFlags&gosnmp.Reportable == 0 {
			return nil, ErrNoPermission
		}
		count := atomic.AddUint32(&t.priv.usmUnknownEngineIDs, 1)
		return strictUSMReport(header, sp, gosnmp.NoAuthNoPriv, ".1.3.6.1.6.3.15.1.1.4.0", count)
	}

	user, ok := t.priv.strictUsers[usm.UserName]
	if !ok || level != user.level || usm.AuthoritativeEngineID != t.priv.strictEngineID ||
		len(usm.AuthenticationParameters) != user.authBytes {
		return nil, ErrNoPermission
	}
	codec := gosnmp.GoSNMP{Version: gosnmp.Version3, SecurityModel: gosnmp.UserSecurityModel,
		MsgFlags: user.level, SecurityParameters: user.parameters}
	// GoSNMP's authenticated decoder verifies USM before decoding the scoped
	// PDU. It may overwrite authentication bytes on input while verifying.
	request, err := decodeStrictPacket(&codec, append([]byte(nil), wire...), true)
	if err != nil {
		return nil, err
	}
	if err := t.checkStrictRequest(request); err != nil {
		return nil, err
	}
	incoming := request.SecurityParameters.(*gosnmp.UsmSecurityParameters)
	if incoming.AuthoritativeEngineID != t.priv.strictEngineID ||
		(user.level == gosnmp.AuthPriv && len(incoming.PrivacyParameters) != 8) ||
		(user.level == gosnmp.AuthNoPriv && len(incoming.PrivacyParameters) != 0) {
		return nil, ErrNoPermission
	}
	sub := t.findForSubAgent(request)
	if sub == nil {
		return nil, ErrNoSNMPInstance
	}
	sp, err := t.strictResponseUSM(&user)
	if err != nil {
		return nil, err
	}
	delta := int64(incoming.AuthoritativeEngineTime) - int64(sp.AuthoritativeEngineTime)
	if incoming.AuthoritativeEngineBoots != sp.AuthoritativeEngineBoots ||
		incoming.AuthoritativeEngineTime > maxEngineClock || delta < -engineTimeWindow || delta > engineTimeWindow {
		count := atomic.AddUint32(&t.priv.usmNotInTimeWindows, 1)
		if request.MsgFlags&gosnmp.Reportable == 0 {
			return nil, ErrNoPermission
		}
		return strictUSMReport(request, sp, gosnmp.AuthNoPriv, ".1.3.6.1.6.3.15.1.1.2.0", count)
	}

	reply, err := sub.Serve(request)
	if err != nil {
		return nil, err
	}
	reply.SecurityParameters = sp
	reply.MsgFlags = user.level
	if user.saltSource != nil {
		if err := user.saltSource.InitPacket(reply); err != nil {
			return nil, err
		}
	}
	return t.marshalStrictRead(request, reply)
}

func decodeStrictPacket(codec *gosnmp.GoSNMP, wire []byte, authenticate bool) (packet *gosnmp.SnmpPacket, err error) {
	defer func() {
		if recover() != nil {
			packet, err = nil, ErrUnsupportedPacketData
		}
	}()
	if authenticate {
		return codec.UnmarshalTrap(wire, false)
	}
	return codec.SnmpDecodePacket(wire)
}

// GoSNMP owns decoding and USM. Check only the outer BER shape here so the
// scoped PDU's plaintext/encrypted form agrees with its stated USM level.
func hasV3ScopedPDU(wire []byte, scopedTag byte) bool {
	message, trailing, ok := takeBERField(wire, byte(gosnmp.Sequence))
	if !ok || len(trailing) != 0 {
		return false
	}
	for _, tag := range []byte{byte(gosnmp.Integer), byte(gosnmp.Sequence), byte(gosnmp.OctetString)} {
		_, message, ok = takeBERField(message, tag)
		if !ok {
			return false
		}
	}
	_, trailing, ok = takeBERField(message, scopedTag)
	return ok && len(trailing) == 0
}

func takeBERField(wire []byte, tag byte) (value, trailing []byte, ok bool) {
	if len(wire) < 2 || wire[0] != tag {
		return nil, nil, false
	}
	size := uint32(wire[1])
	wire = wire[2:]
	if size >= 128 {
		octets := int(size & 127)
		if octets == 0 || octets > 4 || octets > len(wire) {
			return nil, nil, false
		}
		size = 0
		for _, b := range wire[:octets] {
			size = size<<8 | uint32(b)
		}
		wire = wire[octets:]
	}
	if size > uint32(len(wire)) {
		return nil, nil, false
	}
	return wire[:size], wire[size:], true
}

func (t *MasterAgent) strictResponseUSM(user *strictUSMUser) (*gosnmp.UsmSecurityParameters, error) {
	sp := &gosnmp.UsmSecurityParameters{AuthoritativeEngineID: t.priv.strictEngineID}
	if user != nil {
		sp = user.parameters.Copy().(*gosnmp.UsmSecurityParameters)
	}
	sp.AuthoritativeEngineBoots = t.SecurityConfig.AuthoritativeEngineBoots
	sp.AuthoritativeEngineTime = t.SecurityConfig.OnGetAuthoritativeEngineTime()
	if sp.AuthoritativeEngineBoots >= maxEngineClock || sp.AuthoritativeEngineTime >= maxEngineClock {
		return nil, ErrNoPermission
	}
	return sp, nil
}

func strictUSMReport(request *gosnmp.SnmpPacket, sp *gosnmp.UsmSecurityParameters, level gosnmp.SnmpV3MsgFlags, oid string, count uint32) ([]byte, error) {
	reply := &gosnmp.SnmpPacket{
		Version: gosnmp.Version3, SecurityModel: gosnmp.UserSecurityModel, MsgFlags: level,
		MsgID: request.MsgID, RequestID: request.RequestID, MsgMaxSize: udpReceiveBytes,
		ContextEngineID: sp.AuthoritativeEngineID, SecurityParameters: sp, PDUType: gosnmp.Report,
		Variables: []gosnmp.SnmpPDU{{Name: oid, Type: gosnmp.Counter32, Value: count}},
	}
	return reply.MarshalMsg()
}

func (t *MasterAgent) marshalStrictRead(request, reply *gosnmp.SnmpPacket) ([]byte, error) {
	if reply.Version == gosnmp.Version3 {
		reply.MsgMaxSize = udpReceiveBytes
	}
	if request.PDUType == gosnmp.GetBulkRequest {
		return t.marshalBulkResponse(reply, t.bulkResponseLimit(request))
	}
	limit := maxUDPResponseBytes
	if request.Version == gosnmp.Version3 && request.MsgMaxSize < uint32(limit) {
		limit = int(request.MsgMaxSize)
	}
	wire, err := reply.MarshalMsg()
	if err != nil || len(wire) <= limit {
		return wire, err
	}
	reply.Error, reply.ErrorIndex, reply.Variables = gosnmp.TooBig, 0, nil
	wire, err = reply.MarshalMsg()
	if len(wire) > limit {
		return nil, nil
	}
	return wire, err
}
