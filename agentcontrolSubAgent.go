package GoSNMPServer

import (
	"fmt"
	"math"
	"sync"

	"github.com/gosnmp/gosnmp"
	"github.com/pkg/errors"
)

type SubAgent struct {
	// CommunityIDs lists the SNMPv3 contexts or SNMPv1/v2c communities served
	// by this sub-agent. An empty list designates the default sub-agent for
	// the empty SNMPv3 context. With NoSecurity, all requests use the default.
	CommunityIDs []string

	// OIDs contains handlers for reads, SET, Trap and Inform. Configure the
	// list before serving. To update it at runtime, use OIDsGenerator and
	// call SyncConfig instead of editing the published slice.
	OIDs []*PDUValueControlItem

	// OIDsGenerator supplies the entire registry at startup and on each
	// explicit SyncConfig. With OpenReadView, generated handlers still
	// serve SET, Trap and Inform. A failed update keeps the previous registry.
	OIDsGenerator func() ([]*PDUValueControlItem, error)

	// OIDsSyncOnWalkStart calls OIDsGenerator once per nonempty GET,
	// GETNEXT or GETBULK for a read-only snapshot. OpenReadView takes
	// precedence. A read never publishes SET, Trap or Inform handlers.
	//
	// Deprecated: SNMP has no walk-start signal. Call SyncConfig when
	// registrations change or use DynamicTable.Replace for read-only data.
	OIDsSyncOnWalkStart bool

	// OpenReadView owns every nonempty GET, GETNEXT and GETBULK after
	// routing. It takes precedence over OIDs and OIDsGenerator, even on
	// a miss or error. Treat the request as read-only. Each request in
	// a walk opens its own view. SET, Trap and Inform use the registry.
	OpenReadView func(*gosnmp.SnmpPacket) ReadView

	oidLock  sync.RWMutex
	registry *oidIndex

	refreshLock        sync.Mutex // serializes generator calls and protects lastRead
	lastRead           *oidIndex  // fallback for deprecated per-request generation
	warnIgnoredRefresh sync.Once

	// UserErrorMarkPacket reports handler errors as genErr. By default,
	// registered GET and GETNEXT handlers return an "ERROR: ..." string.
	// GETBULK and read-only subtree rows always report failed getters as genErr.
	UserErrorMarkPacket bool

	Logger ILogger

	master *MasterAgent
}

// ReadView resolves the bindings of one request against a single snapshot.
// Get returns the exact value or a NoSuchObject or NoSuchInstance exception.
// Next returns the first accessible lexicographic successor or EndOfMibView.
// Return NoError for both values and exceptions. SNMPv1 translates exceptions
// to NoSuchName. Return GenErr on failure. Other errors become GenErr except
// for TooBig and SNMPv1 NoSuchName. A missing required callback yields GenErr.
// Close, if set, runs once even on early exit. Returned values must remain
// valid for encoding after Close.
type ReadView struct {
	Get   func(string) (gosnmp.SnmpPDU, gosnmp.SNMPError)
	Next  func(string) (gosnmp.SnmpPDU, gosnmp.SNMPError)
	Close func()
}

func (t *SubAgent) Serve(i *gosnmp.SnmpPacket) (*gosnmp.SnmpPacket, error) {
	switch i.PDUType {
	case gosnmp.GetRequest, gosnmp.GetNextRequest, gosnmp.GetBulkRequest:
		if len(i.Variables) != 0 {
			return t.serveRead(i)
		}
		ret := copySnmpPacket(i)
		ret.PDUType, ret.Error, ret.ErrorIndex = gosnmp.GetResponse, gosnmp.NoError, 0
		if i.PDUType == gosnmp.GetRequest && i.Version == gosnmp.Version3 {
			ret.SecurityParameters, _ = t.master.getUsmSecurityParametersFromUser("")
			ret.PDUType = gosnmp.Report
			ret.Variables = []gosnmp.SnmpPDU{t.getPDUHelloVariable()}
		}
		return &ret, nil
	case gosnmp.SetRequest:
		return t.serveSetRequest(i)
	case gosnmp.Trap, gosnmp.SNMPv2Trap, gosnmp.InformRequest:
		return t.serveTrap(i)
	default:
		return nil, errors.WithStack(ErrUnsupportedOperation)
	}
}

func isReadRequest(pduType gosnmp.PDUType) bool {
	return pduType == gosnmp.GetRequest || pduType == gosnmp.GetNextRequest || pduType == gosnmp.GetBulkRequest
}

type readBinding func(string) (gosnmp.SnmpPDU, gosnmp.SNMPError)

// serveRead opens one view and binds one operation per request. The built-in
// reader applies the policy of the matching handler or row. External views
// own all bindings and have a narrower status contract.
func (t *SubAgent) serveRead(request *gosnmp.SnmpPacket) (*gosnmp.SnmpPacket, error) {
	var view ReadView
	external := t.OpenReadView != nil
	if external {
		view = t.OpenReadView(request)
	} else if idx := t.readIndex(); idx != nil {
		reader := idx.reader(request, t)
		view = reader.view()
	}
	if view.Close != nil {
		defer view.Close()
	}

	lookup := view.Next
	if request.PDUType == gosnmp.GetRequest {
		lookup = view.Get
	}
	if lookup == nil {
		// No callback or no successful load yet. Fail at the first lookup.
		lookup = func(string) (gosnmp.SnmpPDU, gosnmp.SNMPError) {
			return gosnmp.SnmpPDU{}, gosnmp.GenErr
		}
	} else if external {
		resolve := lookup
		lookup = func(name string) (gosnmp.SnmpPDU, gosnmp.SNMPError) {
			value, status := resolve(name)
			return viewResult(request, name, value, status)
		}
	}
	return t.readBindings(request, lookup)
}

// viewResult translates read-only view results into the exceptions and
// statuses allowed by RFC 1157 §4.1.2–3 and RFC 3416 §4.2.1–3.
func viewResult(request *gosnmp.SnmpPacket, name string,
	value gosnmp.SnmpPDU, status gosnmp.SNMPError) (gosnmp.SnmpPDU, gosnmp.SNMPError) {
	exact := request.PDUType == gosnmp.GetRequest
	if status != gosnmp.NoError {
		if status == gosnmp.TooBig || (request.Version == gosnmp.Version1 && status == gosnmp.NoSuchName) {
			return gosnmp.SnmpPDU{}, status
		}
		return gosnmp.SnmpPDU{}, gosnmp.GenErr
	}

	switch value.Type {
	case gosnmp.NoSuchObject, gosnmp.NoSuchInstance:
		if !exact {
			return gosnmp.SnmpPDU{}, gosnmp.GenErr
		}
	case gosnmp.EndOfMibView:
		if exact {
			return gosnmp.SnmpPDU{}, gosnmp.GenErr
		}
	default:
		if exact {
			value.Name = name
		}
		return value, gosnmp.NoError
	}
	if request.Version == gosnmp.Version1 {
		return gosnmp.SnmpPDU{}, gosnmp.NoSuchName
	}
	return gosnmp.SnmpPDU{Name: name, Type: value.Type}, gosnmp.NoError
}

func (t *SubAgent) readBindings(request *gosnmp.SnmpPacket, lookup readBinding) (*gosnmp.SnmpPacket, error) {
	if request.PDUType == gosnmp.GetBulkRequest {
		return t.serveGetBulkRequest(request, lookup)
	}
	reply := copySnmpPacket(request)
	reply.PDUType = gosnmp.GetResponse
	reply.Error, reply.ErrorIndex = gosnmp.NoError, 0
	reply.Variables = make([]gosnmp.SnmpPDU, 0, len(request.Variables))
	for index, binding := range request.Variables {
		value, status := lookup(binding.Name)
		if status != gosnmp.NoError {
			t.setReadError(&reply, request, status, index)
			break
		}
		reply.Variables = append(reply.Variables, value)
	}
	return &reply, nil
}

// index is the zero-based position in the original request, even for bulk
// repetitions. Only a failed read needs a one-based error index.
func (t *SubAgent) setReadError(reply, request *gosnmp.SnmpPacket, status gosnmp.SNMPError, index int) {
	// GoSNMP's uint8 ErrorIndex cannot represent a later failure.
	// Ask the manager to split the request instead of wrapping to zero.
	if index >= math.MaxUint8 && status != gosnmp.TooBig {
		if t.Logger != nil {
			t.Logger.Warnf("Cannot encode %s at binding %d of request %d, returning tooBig", status, index+1, request.RequestID)
		}
		status = gosnmp.TooBig
	}
	if status == gosnmp.TooBig {
		setTooBig(reply, request)
		return
	}
	reply.Error, reply.ErrorIndex = status, uint8(index+1)
	reply.Variables = request.Variables
}

func checkPermission(whichPDU *PDUValueControlItem, request *gosnmp.SnmpPacket) PermissionAllowance {
	if whichPDU.OnCheckPermission == nil {
		return PermissionAllowanceAllowed
	}
	return whichPDU.OnCheckPermission(request.Version, request.PDUType, getPktContextOrCommunity(request))
}

func (t *SubAgent) getPDU(Name string, Type gosnmp.Asn1BER, Value interface{}) gosnmp.SnmpPDU {
	return gosnmp.SnmpPDU{
		Name:  Name,
		Type:  Type,
		Value: Value,
	}
}
func (t *SubAgent) getPDUHelloVariable() gosnmp.SnmpPDU {
	// Return a variable. Usually for failture login try count.
	//   1.3.6.1.6.3.15.1.1.4.0 => http://oidref.com/1.3.6.1.6.3.15.1.1.4.0
	//   usmStatsUnknownEngineIDs
	return t.getPDU(
		"1.3.6.1.6.3.15.1.1.4.0",
		gosnmp.Counter32,
		uint32(0),
	)
}

func (t *SubAgent) getPDUNoSuchInstance(Name string) gosnmp.SnmpPDU {
	return t.getPDU(
		Name,
		gosnmp.NoSuchInstance,
		nil,
	)
}

func (t *SubAgent) getPDUNil(Name string) gosnmp.SnmpPDU {
	return t.getPDU(
		Name,
		gosnmp.Null,
		nil,
	)
}

func (t *SubAgent) getPDUOctetString(Name, str string) gosnmp.SnmpPDU {
	return t.getPDU(
		Name,
		gosnmp.OctetString,
		str,
	)
}

func (t *SubAgent) trapForPDUValueControlResult(item *PDUValueControlItem,
	i *gosnmp.SnmpPacket, varItem gosnmp.SnmpPDU) (pdu gosnmp.SnmpPDU, errret gosnmp.SNMPError) {
	if checkPermission(item, i) != PermissionAllowanceAllowed {
		return t.getPDUNil(item.OID), gosnmp.NoAccess
	}
	if item.OnTrap == nil {
		return t.getPDUNil(item.OID), gosnmp.ResourceUnavailable
	}
	defer func() {
		// panic in onset
		if err := recover(); err != nil {
			pdu = t.getPDUOctetString(item.OID, fmt.Sprintf("ERROR: %+v", err))
			if t.UserErrorMarkPacket {
				errret = gosnmp.GenErr
			}
			return
		}
	}()
	isInform := false
	if i.PDUType == gosnmp.InformRequest {
		isInform = true
	}
	valtoRet, err := item.OnTrap(isInform, varItem)
	if err != nil {
		if t.UserErrorMarkPacket {
			errret = gosnmp.GenErr
		} else {
			errret = gosnmp.NoError
		}
		return t.getPDUOctetString(item.OID, fmt.Sprintf("ERROR: %+v", err)), errret
	}
	return gosnmp.SnmpPDU{
		Name:  item.OID,
		Type:  item.Type,
		Value: valtoRet,
	}, gosnmp.NoError
}

func (t *SubAgent) serveTrap(i *gosnmp.SnmpPacket) (*gosnmp.SnmpPacket, error) {
	var ret gosnmp.SnmpPacket = copySnmpPacket(i)
	idx := t.registeredIndex()
	ret.PDUType = gosnmp.GetResponse
	ret.Variables = []gosnmp.SnmpPDU{}
	for id, varItem := range i.Variables {
		key, _ := oidKey(varItem.Name)
		item := idx.exact(key)
		if item == nil {
			if ret.Error == gosnmp.NoError {
				ret.Error = gosnmp.NoSuchName
				ret.ErrorIndex = uint8(id)
			}
			ret.Variables = append(ret.Variables, t.getPDUNoSuchInstance(varItem.Name))
			continue
		}

		ctl, snmperr := t.trapForPDUValueControlResult(item, i, varItem)
		if snmperr != gosnmp.NoError && ret.Error == gosnmp.NoError {
			ret.Error = snmperr
			ret.ErrorIndex = uint8(id)
		}
		ret.Variables = append(ret.Variables, ctl)
	}
	if i.PDUType == gosnmp.InformRequest {
		return &ret, nil
	} else {
		return nil, nil
	}

}

func (t *SubAgent) serveGetBulkRequest(i *gosnmp.SnmpPacket, next readBinding) (*gosnmp.SnmpPacket, error) {
	ret := copySnmpPacket(i)
	ret.PDUType = gosnmp.GetResponse
	ret.Error, ret.ErrorIndex = gosnmp.NoError, 0
	ret.Variables = []gosnmp.SnmpPDU{}
	remaining := t.master.readResponseLimit(i)
	appendNext := func(name string, index int) bool {
		v, status := next(name)
		if status != gosnmp.NoError {
			t.setReadError(&ret, i, status, index)
			return false
		}
		remaining -= minBindingBytes(v)
		if remaining < 0 {
			return false
		}
		ret.Variables = append(ret.Variables, v)
		return true
	}

	n := int(i.NonRepeaters)
	if n > len(i.Variables) {
		n = len(i.Variables)
	}
	for k, v := range i.Variables[:n] {
		if !appendNext(v.Name, k) {
			return &ret, nil
		}
	}
	repeaters := len(i.Variables) - n
	for row := uint32(0); repeaters > 0 && row < i.MaxRepetitions; row++ {
		allEnded := true
		for k := n; k < len(i.Variables); k++ {
			name := i.Variables[k].Name
			if row > 0 {
				name = ret.Variables[len(ret.Variables)-repeaters].Name
			}
			if !appendNext(name, k) {
				return &ret, nil
			}
			if ret.Variables[len(ret.Variables)-1].Type != gosnmp.EndOfMibView {
				allEnded = false
			}
		}
		if allEnded {
			break
		}
	}

	return &ret, nil
}

// serveSetRequest for SetReqeust.
//
//	will just Return  GetResponse for Fullily SUCCESS
func (t *SubAgent) serveSetRequest(i *gosnmp.SnmpPacket) (*gosnmp.SnmpPacket, error) {
	idx := t.registeredIndex()
	var ret gosnmp.SnmpPacket = copySnmpPacket(i)
	ret.PDUType = gosnmp.GetResponse
	ret.Variables = []gosnmp.SnmpPDU{}
	for id, varItem := range i.Variables {
		key, _ := oidKey(varItem.Name)
		item := idx.exact(key)
		if item == nil {
			if ret.Error == gosnmp.NoError {
				ret.Error = gosnmp.NoSuchName
				ret.ErrorIndex = uint8(id)
			}
			ret.Variables = append(ret.Variables, t.getPDUNoSuchInstance(varItem.Name))
			continue
		}
		if checkPermission(item, i) != PermissionAllowanceAllowed {
			if ret.Error == gosnmp.NoError {
				ret.Error = gosnmp.NoAccess
				ret.ErrorIndex = uint8(id)
			}
			ret.Variables = append(ret.Variables, t.getPDUNil(varItem.Name))
			continue
		}
		if item.OnSet == nil {
			if ret.Error == gosnmp.NoError {
				ret.Error = gosnmp.ReadOnly
				ret.ErrorIndex = uint8(id)
			}
			ret.Variables = append(ret.Variables, t.getPDUNil(varItem.Name))
			continue
		}
		func() {
			defer func() {
				// panic in onset
				if err := recover(); err != nil {
					if t.UserErrorMarkPacket && ret.Error == gosnmp.NoError {
						ret.Error = gosnmp.GenErr
						ret.ErrorIndex = uint8(id)
					}
					ret.Variables = append(ret.Variables,
						t.getPDUOctetString(varItem.Name, fmt.Sprintf("ERROR: %+v", err)))
				}
			}()
			if err := item.OnSet(varItem.Value); err != nil {
				if t.UserErrorMarkPacket && ret.Error == gosnmp.NoError {
					ret.Error = gosnmp.GenErr
					ret.ErrorIndex = uint8(id)
				}
				ret.Variables = append(ret.Variables,
					t.getPDUOctetString(varItem.Name, fmt.Sprintf("ERROR: %+v", err)))
				return
			} else {
				ret.Variables = append(ret.Variables, varItem)
			}
		}()

	}
	return &ret, nil
}
