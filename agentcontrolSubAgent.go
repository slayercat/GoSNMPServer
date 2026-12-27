package GoSNMPServer

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"

	"github.com/gosnmp/gosnmp"
	"github.com/pkg/errors"
)

type SubAgent struct {
	// CommunityIDs lists the SNMPv3 contexts or SNMPv1/v2c communities served
	// by this sub-agent. An empty list designates the default sub-agent for
	// the empty SNMPv3 context. With NoSecurity, all requests use the default.
	CommunityIDs []string

	// OIDs for Read/Write actions
	OIDs []*PDUValueControlItem

	// OIDsGenerator supplies the complete OID list when SyncConfig runs.
	// A failed refresh leaves the last valid list in service.
	OIDsGenerator func() ([]*PDUValueControlItem, error)

	// OIDsSyncOnWalkStart refreshes generated OIDs before a nonempty read.
	// Walks have no explicit start marker, so each GET, GETNEXT and
	// GETBULK refreshes once. Leave false for application-driven updates.
	OIDsSyncOnWalkStart bool

	// OpenReadView replaces all static OID lookups for a nonempty GET,
	// GETNEXT or GETBULK after routing. Treat the request as read-only.
	// The view decides which objects are visible. Each request in a walk
	// opens its own view. SET and trap handling still use OIDs.
	OpenReadView func(*gosnmp.SnmpPacket) ReadView

	refreshLock       sync.Mutex
	oidLock           sync.Mutex
	instancesByObject map[string][]*PDUValueControlItem

	// UserErrorMarkPacket decides if shll treat user returned error as generr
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

// SyncConfig validates a complete set of handlers before publishing it.
// Readers continue to use the previous set while a generator runs.
func (t *SubAgent) SyncConfig() error {
	t.refreshLock.Lock()
	defer t.refreshLock.Unlock()

	var oids []*PDUValueControlItem
	if t.OIDsGenerator != nil {
		generated, err := t.OIDsGenerator()
		if err != nil {
			return errors.Wrap(err, "generate OIDs")
		}
		// A generator may reuse its slice and descriptors between calls.
		oids = make([]*PDUValueControlItem, len(generated))
		for i, item := range generated {
			if item != nil {
				clone := *item
				oids[i] = &clone
			}
		}
	} else {
		oids = append([]*PDUValueControlItem(nil), t.OIDs...)
	}

	objects := make(map[string][]*PDUValueControlItem)
	for _, oid := range oids {
		if oid == nil {
			return fmt.Errorf("nil OID entry")
		}
		if err := VerifyOid(oid.OID); err != nil {
			return err
		}
		name := strings.TrimPrefix(oid.OID, ".")
		object := strings.TrimPrefix(oid.ObjectOID, ".")
		if oid.ObjectOID == "" {
			if last := strings.LastIndexByte(name, '.'); last > 0 {
				object = name[:last]
			}
		} else if object == "" || !strings.HasPrefix(name, object+".") {
			return fmt.Errorf("object OID %q must be a prefix of instance %q", oid.ObjectOID, oid.OID)
		}
		if object != "" && oid.OnGet != nil {
			objects[object] = append(objects[object], oid)
		}
	}

	sort.Sort(byOID(oids))
	for id := range oids {
		if id != 0 && oids[id].OID == oids[id-1].OID {
			return fmt.Errorf("community %v: meet duplicate oid %v", t.CommunityIDs, oids[id].OID)
		}
	}

	t.oidLock.Lock()
	defer t.oidLock.Unlock()
	for i, item := range oids {
		item.id = i
		item.nextPDU = nil
		if i+1 < len(oids) {
			item.nextPDU = oids[i+1]
		}
	}
	t.OIDs = oids
	t.instancesByObject = objects
	return nil
}

func (t *SubAgent) Serve(i *gosnmp.SnmpPacket) (*gosnmp.SnmpPacket, error) {
	if len(i.Variables) != 0 && isReadRequest(i.PDUType) {
		if t.OpenReadView != nil {
			return t.serveReadView(i, t.OpenReadView(i))
		}
		if t.OIDsGenerator != nil && t.OIDsSyncOnWalkStart {
			if err := t.SyncConfig(); err != nil && t.Logger != nil {
				t.Logger.Warnf("Keeping previous OIDs after refresh failed: %v", err)
			}
		}
	}
	switch i.PDUType {
	case gosnmp.GetRequest:
		return t.serveGetRequest(i)
	case gosnmp.GetNextRequest:
		return t.serveGetNextRequest(i)
	case gosnmp.GetBulkRequest:
		return t.serveGetBulkRequest(i, nil)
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

// lookup translates the view's result into the exceptions and error statuses
// allowed for this operation (RFC 1157 §4.1.2–3 and RFC 3416 §4.2.1–3).
func (view ReadView) lookup(request *gosnmp.SnmpPacket, name string) (gosnmp.SnmpPDU, gosnmp.SNMPError) {
	exact := request.PDUType == gosnmp.GetRequest
	resolve := view.Next
	if exact {
		resolve = view.Get
	}
	if resolve == nil {
		return gosnmp.SnmpPDU{}, gosnmp.GenErr
	}
	value, status := resolve(name)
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

func (t *SubAgent) serveReadView(request *gosnmp.SnmpPacket, view ReadView) (*gosnmp.SnmpPacket, error) {
	if view.Close != nil {
		defer view.Close()
	}
	if request.PDUType == gosnmp.GetBulkRequest {
		return t.serveGetBulkRequest(request, func(name string) (gosnmp.SnmpPDU, gosnmp.SNMPError) {
			return view.lookup(request, name)
		})
	}

	reply := copySnmpPacket(request)
	reply.PDUType = gosnmp.GetResponse
	reply.Error, reply.ErrorIndex = gosnmp.NoError, 0
	reply.Variables = make([]gosnmp.SnmpPDU, 0, len(request.Variables))
	for index, binding := range request.Variables {
		value, status := view.lookup(request, binding.Name)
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

func (t *SubAgent) checkPermission(whichPDU *PDUValueControlItem, request *gosnmp.SnmpPacket) PermissionAllowance {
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

func (t *SubAgent) getPDUEndOfMibView(Name string) gosnmp.SnmpPDU {
	return t.getPDU(
		Name,
		gosnmp.EndOfMibView,
		nil,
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

func (t *SubAgent) getForPDUValueControlResult(item *PDUValueControlItem,
	i *gosnmp.SnmpPacket) (pdu gosnmp.SnmpPDU, errret gosnmp.SNMPError) {
	if t.checkPermission(item, i) != PermissionAllowanceAllowed {
		return t.getPDUNil(item.OID), gosnmp.NoAccess
	}
	if item.OnGet == nil {
		return t.getPDUNil(item.OID), gosnmp.ResourceUnavailable
	}
	defer func() {
		// panic in onset
		if err := recover(); err != nil {
			pdu = t.getPDUOctetString(item.OID, fmt.Sprintf("ERROR: %+v", err))
			if t.UserErrorMarkPacket || i.PDUType == gosnmp.GetBulkRequest {
				errret = gosnmp.GenErr
			}
			return
		}
	}()
	valtoRet, err := item.OnGet()
	if err != nil {
		if t.UserErrorMarkPacket || i.PDUType == gosnmp.GetBulkRequest {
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

func (t *SubAgent) trapForPDUValueControlResult(item *PDUValueControlItem,
	i *gosnmp.SnmpPacket, varItem gosnmp.SnmpPDU) (pdu gosnmp.SnmpPDU, errret gosnmp.SNMPError) {
	if t.checkPermission(item, i) != PermissionAllowanceAllowed {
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

// RFC 3416 §4.2.1 distinguishes a missing instance from an unknown object
// using the objects visible to the request. Never invoke a getter on a miss.
func (t *SubAgent) getException(name string, request *gosnmp.SnmpPacket) gosnmp.SnmpPDU {
	// SyncConfig replaces the whole index. Run permission callbacks unlocked.
	t.oidLock.Lock()
	objects := t.instancesByObject
	t.oidLock.Unlock()

	prefix := strings.TrimPrefix(name, ".")
	for {
		for _, item := range objects[prefix] {
			if t.checkPermission(item, request) == PermissionAllowanceAllowed {
				return t.getPDUNoSuchInstance(name)
			}
		}
		last := strings.LastIndexByte(prefix, '.')
		if last < 0 {
			break
		}
		prefix = prefix[:last]
	}
	return t.getPDU(name, gosnmp.NoSuchObject, nil)
}

func (t *SubAgent) serveGetRequest(i *gosnmp.SnmpPacket) (*gosnmp.SnmpPacket, error) {
	var ret gosnmp.SnmpPacket = copySnmpPacket(i)
	ret.PDUType = gosnmp.GetResponse
	ret.Error, ret.ErrorIndex = gosnmp.NoError, 0
	ret.Variables = []gosnmp.SnmpPDU{}
	t.Logger.Debugf("i.Version == %v len(i.Variables) = %v.", i.Version, len(i.Variables))
	if i.Version == gosnmp.Version3 && len(i.Variables) == 0 {
		// SNMP V3 hello packet
		mb, _ := t.master.getUsmSecurityParametersFromUser("")
		ret.SecurityParameters = mb
		ret.PDUType = gosnmp.Report
		ret.Variables = append(ret.Variables, t.getPDUHelloVariable())
		return &ret, nil
	}
	for id, varItem := range i.Variables {
		item, before := t.getForPDUValueControl(varItem.Name)
		var value gosnmp.SnmpPDU
		if item == nil || before {
			if i.Version == gosnmp.Version1 {
				ret.Error = gosnmp.NoSuchName
			} else {
				value = t.getException(varItem.Name, i)
			}
		} else {
			value, ret.Error = t.getForPDUValueControlResult(item, i)
		}
		if ret.Error != gosnmp.NoError {
			t.setReadError(&ret, i, ret.Error, id)
			return &ret, nil
		}
		ret.Variables = append(ret.Variables, value)
	}

	return &ret, nil

}

func (t *SubAgent) serveTrap(i *gosnmp.SnmpPacket) (*gosnmp.SnmpPacket, error) {
	var ret gosnmp.SnmpPacket = copySnmpPacket(i)
	t.Logger.Debugf("before copy: %v...After copy:%v",
		i.SecurityParameters.(*gosnmp.UsmSecurityParameters),
		ret.SecurityParameters.(*gosnmp.UsmSecurityParameters))

	ret.PDUType = gosnmp.GetResponse
	ret.Variables = []gosnmp.SnmpPDU{}
	t.Logger.Debugf("i.Version == %v len(i.Variables) = %v.", i.Version, len(i.Variables))
	for id, varItem := range i.Variables {
		item, before := t.getForPDUValueControl(varItem.Name)
		if item == nil || before {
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

func (t *SubAgent) serveGetBulkRequest(i *gosnmp.SnmpPacket, next func(string) (gosnmp.SnmpPDU, gosnmp.SNMPError)) (*gosnmp.SnmpPacket, error) {
	ret := copySnmpPacket(i)
	ret.PDUType = gosnmp.GetResponse
	ret.Error, ret.ErrorIndex = gosnmp.NoError, 0
	ret.Variables = []gosnmp.SnmpPDU{}
	remaining := t.master.readResponseLimit(i)
	if next == nil {
		next = func(name string) (gosnmp.SnmpPDU, gosnmp.SNMPError) {
			for item := t.getNextWalkable(name); item != nil; item = t.getNextWalkable(item.OID) {
				value, status := t.getForPDUValueControlResult(item, i)
				switch status {
				case gosnmp.NoAccess:
					continue // Look for the next OID accessible to this request.
				case gosnmp.NoError:
					return value, gosnmp.NoError
				default:
					return gosnmp.SnmpPDU{}, gosnmp.GenErr
				}
			}
			return t.getPDUEndOfMibView(name), gosnmp.NoError
		}
	}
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

func (t *SubAgent) serveGetNextRequest(i *gosnmp.SnmpPacket) (*gosnmp.SnmpPacket, error) {
	var ret gosnmp.SnmpPacket = copySnmpPacket(i)

	ret.PDUType = gosnmp.GetResponse
	ret.Error, ret.ErrorIndex = gosnmp.NoError, 0
	ret.Variables = []gosnmp.SnmpPDU{}
	// RFC 3416 §4.2.2: every varbind is answered independently, with the
	// first walkable OID that follows its own name.
	for index, v := range i.Variables {
		queryForOid := v.Name
		item := t.getNextWalkable(queryForOid)
		t.Logger.Debugf("serveGetNextRequest of %v. item=%v ", queryForOid, item)
		if item == nil {
			ret.Variables = append(ret.Variables, t.getPDUEndOfMibView(queryForOid))
			continue
		}
		ctl, snmperr := t.getForPDUValueControlResult(item, i)
		if snmperr != gosnmp.NoError {
			t.setReadError(&ret, i, snmperr, index)
			return &ret, nil
		}
		t.Logger.Debugf("getnext: append oid=%v. result=%v err=%v", item.OID, ctl, snmperr)
		ret.Variables = append(ret.Variables, ctl)
	}

	return &ret, nil
}

// serveSetRequest for SetReqeust.
//
//	will just Return  GetResponse for Fullily SUCCESS
func (t *SubAgent) serveSetRequest(i *gosnmp.SnmpPacket) (*gosnmp.SnmpPacket, error) {
	var ret gosnmp.SnmpPacket = copySnmpPacket(i)
	ret.PDUType = gosnmp.GetResponse
	ret.Variables = []gosnmp.SnmpPDU{}
	for id, varItem := range i.Variables {
		item, before := t.getForPDUValueControl(varItem.Name)
		if item == nil || before {
			if ret.Error == gosnmp.NoError {
				ret.Error = gosnmp.NoSuchName
				ret.ErrorIndex = uint8(id)
			}
			ret.Variables = append(ret.Variables, t.getPDUNoSuchInstance(varItem.Name))
			continue
		}
		if t.checkPermission(item, i) != PermissionAllowanceAllowed {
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

// getForPDUValueControl this function used to lookup the handler for the oid, bool on the end is to indicate if the
// given oid came before the registered oids. For example if you did an snmpwalk and gave a '1' (IE: show me everything)
// this function would return the lowest oid value and true.
func (t *SubAgent) getForPDUValueControl(oid string) (*PDUValueControlItem, bool) {

	t.oidLock.Lock()
	defer t.oidLock.Unlock()

	toQuery := oidToByteString(oid)
	i := sort.Search(len(t.OIDs), func(i int) bool {
		thisOid := oidToByteString(t.OIDs[i].OID)
		compareResult := compareByteString(thisOid, toQuery)
		// thisOid >= toQuery
		return compareResult == ByteStringCompareResultGreaterThen || compareResult == ByteStringCompareResultEqual
	})

	if i < len(t.OIDs) {
		// t.OIDs[i].OID == toQuery
		compareResult := compareByteString(oidToByteString(t.OIDs[i].OID), toQuery)
		switch compareResult {
		case ByteStringCompareResultEqual:
			return t.OIDs[i], false
		case ByteStringCompareResultGreaterThen:
			return t.OIDs[i], true
		}
	}

	first := i == 0
	if first && len(t.OIDs) > 0 {
		return t.OIDs[0], true
	}
	return nil, false
}

// getNextWalkable returns the first walkable item whose OID follows oid, as a
// GETNEXT answers it, or nil when there is none (endOfMibView).
func (t *SubAgent) getNextWalkable(oid string) *PDUValueControlItem {
	item, before := t.getForPDUValueControl(oid)
	if item != nil && !before {
		item = t.NextPDU(item, 0)
	}
	for item != nil && (item.NonWalkable || item.OnGet == nil) {
		t.Logger.Debugf("getnext: oid=%v. skip for non walkable", item.OID)
		item = t.NextPDU(item, 0)
	}
	return item
}

func (t *SubAgent) NextPDU(item *PDUValueControlItem, skip int) *PDUValueControlItem {
	t.oidLock.Lock()
	defer t.oidLock.Unlock()

	return t.nextPDU(item, skip)
}

func (t *SubAgent) nextPDU(item *PDUValueControlItem, skip int) *PDUValueControlItem {
	if item == nil || item.nextPDU == nil {
		return nil
	}

	if skip == 0 {
		return item.nextPDU
	}

	skip--
	return t.nextPDU(item.nextPDU, skip)

}
