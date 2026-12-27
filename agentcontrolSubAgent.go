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

	refreshLock sync.Mutex
	oidLock     sync.RWMutex
	index       *oidIndex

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
	_, err := t.refresh()
	return err
}

func (t *SubAgent) generateOIDs() (items []*PDUValueControlItem, err error) {
	defer func() {
		if v := recover(); v != nil {
			err = errors.Errorf("generator panicked: %v", v)
		}
	}()
	return t.OIDsGenerator()
}

// All publishers hold refreshLock. On failure return the last successful
// index, which may itself be an empty table. Nil means none was published.
func (t *SubAgent) refresh() (*oidIndex, error) {
	t.refreshLock.Lock()
	defer t.refreshLock.Unlock()

	var items []*PDUValueControlItem
	if t.OIDsGenerator != nil {
		generated, err := t.generateOIDs()
		if err != nil {
			return t.index, errors.Wrap(err, "generate OIDs")
		}
		items = generated
	} else {
		items = t.OIDs
	}
	idx, err := buildOIDIndex(items, t.OIDsGenerator != nil)
	if err != nil {
		return t.index, err
	}
	oids := make([]*PDUValueControlItem, len(idx.entries))
	for i, entry := range idx.entries {
		oids[i] = entry.item
	}

	t.oidLock.Lock()
	defer t.oidLock.Unlock()
	linkSortedOIDs(oids)
	t.OIDs, t.index = oids, idx
	return idx, nil
}

func (t *SubAgent) currentIndex() *oidIndex {
	t.oidLock.RLock()
	defer t.oidLock.RUnlock()
	if t.index == nil {
		return &oidIndex{}
	}
	return t.index
}

func (t *SubAgent) Serve(i *gosnmp.SnmpPacket) (*gosnmp.SnmpPacket, error) {
	if len(i.Variables) != 0 && isReadRequest(i.PDUType) {
		if t.OpenReadView != nil {
			return t.serveReadView(i, t.OpenReadView(i))
		}
		var idx *oidIndex
		if t.OIDsGenerator != nil && t.OIDsSyncOnWalkStart {
			var err error
			idx, err = t.refresh()
			if err != nil && t.Logger != nil {
				t.Logger.Warnf("Cannot refresh OIDs: %v", err)
			}
			if idx == nil {
				// A view with no resolver reports genErr at the first lookup.
				return t.serveReadView(i, ReadView{})
			}
		} else {
			idx = t.currentIndex()
		}
		if t.OIDsGenerator != nil || idx.hasSubtrees {
			return t.serveReadView(i, idx.openReadView(i, t.Logger))
		}
		return t.serveRead(i, func(name string) (gosnmp.SnmpPDU, gosnmp.SNMPError) {
			return t.lookupStatic(idx, i, name)
		})
	}
	switch i.PDUType {
	case gosnmp.GetRequest, gosnmp.GetNextRequest, gosnmp.GetBulkRequest:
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
	return t.serveRead(request, func(name string) (gosnmp.SnmpPDU, gosnmp.SNMPError) {
		return view.lookup(request, name)
	})
}

func (t *SubAgent) serveRead(request *gosnmp.SnmpPacket, lookup func(string) (gosnmp.SnmpPDU, gosnmp.SNMPError)) (*gosnmp.SnmpPacket, error) {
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

// Keep the legacy error reporting options for static agents. Dynamic views
// and bulk requests always report a failed getter as an indexed genErr.
func readValue(item *PDUValueControlItem, markError bool) (pdu gosnmp.SnmpPDU, status gosnmp.SNMPError) {
	failure := func(err interface{}) (gosnmp.SnmpPDU, gosnmp.SNMPError) {
		if markError {
			return gosnmp.SnmpPDU{}, gosnmp.GenErr
		}
		return gosnmp.SnmpPDU{Name: item.OID, Type: gosnmp.OctetString, Value: fmt.Sprintf("ERROR: %+v", err)}, gosnmp.NoError
	}
	defer func() {
		if err := recover(); err != nil {
			pdu, status = failure(err)
		}
	}()
	value, err := item.OnGet()
	if err != nil {
		return failure(err)
	}
	return gosnmp.SnmpPDU{Name: item.OID, Type: item.Type, Value: value}, gosnmp.NoError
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

// Static-only agents retain their existing permission and error policies.
func (t *SubAgent) lookupStatic(idx *oidIndex, req *gosnmp.SnmpPacket, name string) (gosnmp.SnmpPDU, gosnmp.SNMPError) {
	key, err := oidKey(name)
	if err != nil {
		return gosnmp.SnmpPDU{}, gosnmp.GenErr
	}
	if req.PDUType == gosnmp.GetRequest {
		item := idx.exact(key)
		if item == nil {
			if req.Version == gosnmp.Version1 {
				return gosnmp.SnmpPDU{}, gosnmp.NoSuchName
			}
			return idx.miss(name, key, req, nil), gosnmp.NoError
		}
		if checkPermission(item, req) != PermissionAllowanceAllowed {
			return gosnmp.SnmpPDU{}, gosnmp.NoAccess
		}
		if item.OnGet == nil {
			return gosnmp.SnmpPDU{}, gosnmp.ResourceUnavailable
		}
		return readValue(item, t.UserErrorMarkPacket)
	}
	bulk := req.PDUType == gosnmp.GetBulkRequest
	for i := idx.firstAfter(key); i < len(idx.entries); i++ {
		item := idx.entries[i].item
		if item.NonWalkable || item.OnGet == nil {
			continue
		}
		if checkPermission(item, req) != PermissionAllowanceAllowed {
			if bulk {
				continue
			}
			return gosnmp.SnmpPDU{}, gosnmp.NoAccess
		}
		return readValue(item, bulk || t.UserErrorMarkPacket)
	}
	return gosnmp.SnmpPDU{Name: name, Type: gosnmp.EndOfMibView}, gosnmp.NoError
}

func (t *SubAgent) serveTrap(i *gosnmp.SnmpPacket) (*gosnmp.SnmpPacket, error) {
	var ret gosnmp.SnmpPacket = copySnmpPacket(i)
	idx := t.currentIndex()
	ret.PDUType = gosnmp.GetResponse
	ret.Variables = []gosnmp.SnmpPDU{}
	t.Logger.Debugf("i.Version == %v len(i.Variables) = %v.", i.Version, len(i.Variables))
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

func (t *SubAgent) serveGetBulkRequest(i *gosnmp.SnmpPacket, next func(string) (gosnmp.SnmpPDU, gosnmp.SNMPError)) (*gosnmp.SnmpPacket, error) {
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
	idx := t.currentIndex()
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

// NextPDU follows the links of the static or generated list that owns item.
func (t *SubAgent) NextPDU(item *PDUValueControlItem, skip int) *PDUValueControlItem {
	t.oidLock.RLock()
	defer t.oidLock.RUnlock()
	if skip < 0 {
		return nil
	}
	for ; item != nil && skip >= 0; skip-- {
		item = item.nextPDU
	}
	return item
}
