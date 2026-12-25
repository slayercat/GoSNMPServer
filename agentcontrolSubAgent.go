package GoSNMPServer

import (
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/gosnmp/gosnmp"
	"github.com/pkg/errors"
)

const maxReadRequestBindings = 255 // SnmpPacket.ErrorIndex is one octet.

type SubAgent struct {
	// CommunityIDs lists the SNMPv3 contexts or SNMPv1/v2c communities served
	// by this sub-agent. An empty list designates the default sub-agent for
	// the empty SNMPv3 context. With NoSecurity, all requests use the default.
	CommunityIDs []string

	// OIDs for Read/Write actions
	OIDs []*PDUValueControlItem

	// OpenReadView replaces OIDs for one nonempty GET, GETNEXT or GETBULK.
	// Treat the request as read-only. The view is opened after master-agent
	// routing and authorization, for at most 255 request bindings. The
	// callbacks decide what OIDs it exposes.
	OpenReadView func(*gosnmp.SnmpPacket) ReadView

	oidLock           sync.Mutex
	instancesByObject map[string][]*PDUValueControlItem

	// UserErrorMarkPacket decides if shll treat user returned error as generr
	UserErrorMarkPacket bool

	Logger ILogger

	master *MasterAgent
}

// ReadView resolves bindings against one request's view. Get resolves the
// given OID; Next returns its first accessible lexicographic successor.
// Use NoError with a varbind exception (NoSuchObject, NoSuchInstance or
// EndOfMibView). A missing required callback yields GenErr. Close is optional
// and runs once per view after processing, including on early exit. Returned
// values must remain valid for response encoding after Close.
type ReadView struct {
	Get   func(string) (gosnmp.SnmpPDU, gosnmp.SNMPError)
	Next  func(string) (gosnmp.SnmpPDU, gosnmp.SNMPError)
	Close func()
}

func (t *SubAgent) SyncConfig() error {

	t.oidLock.Lock()
	defer t.oidLock.Unlock()

	t.Logger.Debugf("Total OIDs of %v: %v", t.CommunityIDs, len(t.OIDs))

	objects := make(map[string][]*PDUValueControlItem)
	for _, oid := range t.OIDs {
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

	if len(t.OIDs) < 2 {
		t.instancesByObject = objects
		return nil
	}

	sort.Sort(byOID(t.OIDs))
	for id, each := range t.OIDs {
		t.Logger.Infof("OIDs of %v: %v", t.CommunityIDs, each.OID)
		if id != 0 && t.OIDs[id].OID == t.OIDs[id-1].OID {
			return fmt.Errorf("community %v: meet duplicate oid %v", t.CommunityIDs, each.OID)
		}
	}

	t.instancesByObject = objects
	t.OIDs[0].id = 0
	for i := 1; i < len(t.OIDs); i++ {
		t.OIDs[i-1].nextPDU = t.OIDs[i]
		t.OIDs[i].id = i
	}

	return nil

}

func (t *SubAgent) Serve(i *gosnmp.SnmpPacket) (*gosnmp.SnmpPacket, error) {
	if t.OpenReadView != nil && len(i.Variables) != 0 && isReadRequest(i.PDUType) {
		if len(i.Variables) > maxReadRequestBindings {
			reply := copySnmpPacket(i)
			reply.PDUType, reply.Error, reply.ErrorIndex = gosnmp.GetResponse, gosnmp.TooBig, 0
			reply.Variables = nil
			return &reply, nil
		}
		return t.serveReadView(i, t.OpenReadView(i))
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

func (t *SubAgent) serveReadView(request *gosnmp.SnmpPacket, view ReadView) (*gosnmp.SnmpPacket, error) {
	if view.Close != nil {
		defer view.Close()
	}
	lookup := view.Next
	if request.PDUType == gosnmp.GetRequest {
		lookup = view.Get
	}
	if lookup == nil {
		lookup = func(string) (gosnmp.SnmpPDU, gosnmp.SNMPError) {
			return gosnmp.SnmpPDU{}, gosnmp.GenErr
		}
	}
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
			setReadViewError(&reply, request, status, index)
			break
		}
		reply.Variables = append(reply.Variables, value)
	}
	return &reply, nil
}

func setReadViewError(reply, request *gosnmp.SnmpPacket, status gosnmp.SNMPError, index int) {
	reply.Error, reply.ErrorIndex = status, uint8(index+1)
	reply.Variables = request.Variables
	if status == gosnmp.TooBig {
		reply.ErrorIndex = 0
		reply.Variables = nil
	}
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
	t.Logger.Debugf("before copy: %v...After copy:%v",
		i.SecurityParameters.(*gosnmp.UsmSecurityParameters),
		ret.SecurityParameters.(*gosnmp.UsmSecurityParameters))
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
			// A failed GET echoes the request bindings and uses a one-based index.
			ret.ErrorIndex = uint8(id + 1)
			ret.Variables = i.Variables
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
	ret.Variables = []gosnmp.SnmpPDU{}
	remaining := t.master.bulkResponseLimit(i)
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
			setReadViewError(&ret, i, status, index)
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
		if snmperr != gosnmp.NoError && ret.Error == gosnmp.NoError {
			ret.Error = snmperr
			ret.ErrorIndex = uint8(index + 1)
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
