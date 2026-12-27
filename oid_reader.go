package GoSNMPServer

import (
	"fmt"

	"github.com/gosnmp/gosnmp"
)

// oidReader belongs to one request. Pin published tables up front. Defer
// user-supplied generators until a binding actually needs their subtree.
type oidReader struct {
	index    *oidIndex
	request  *gosnmp.SnmpPacket
	logger   ILogger
	subtrees map[*PDUValueControlItem]*oidIndex

	fromRegistry bool
	markErrors   bool
}

func (idx *oidIndex) reader(request *gosnmp.SnmpPacket, agent *SubAgent) oidReader {
	r := oidReader{index: idx, request: request}
	if agent != nil {
		r.fromRegistry = true
		r.markErrors = agent.UserErrorMarkPacket || request.PDUType == gosnmp.GetBulkRequest
		r.logger = agent.Logger
	}
	if idx.hasSubtrees {
		r.subtrees = make(map[*PDUValueControlItem]*oidIndex)
		for _, root := range idx.tables {
			r.subtrees[root] = root.DynamicTable.snapshot()
		}
	}
	return r
}

func (r *oidReader) view() ReadView {
	return ReadView{Get: r.get, Next: r.next}
}

// Only concrete entries in the top-level registry use the sub-agent's
// handler policy. A generated registry is equivalent to a hand-written one.
func (r *oidReader) isRegistered(idx *oidIndex) bool {
	return r.fromRegistry && idx == r.index
}

func (r *oidReader) value(idx *oidIndex, name string,
	item *PDUValueControlItem) (gosnmp.SnmpPDU, gosnmp.SNMPError) {
	if r.isRegistered(idx) {
		return readValue(item, r.markErrors)
	}
	value, status := readValue(item, true)
	if !r.fromRegistry {
		// A standalone DynamicTable is an external view. The caller adapts it.
		return value, status
	}
	return viewResult(r.request, name, value, status)
}

func (r *oidReader) get(name string) (gosnmp.SnmpPDU, gosnmp.SNMPError) {
	key, err := oidKey(name)
	if err != nil {
		return gosnmp.SnmpPDU{}, gosnmp.GenErr
	}
	idx := r.index
	entry := idx.match(key)
	if entry != nil && entry.item.isSubtree() {
		if checkPermission(entry.item, r.request) != PermissionAllowanceAllowed {
			return viewResult(r.request, name, gosnmp.SnmpPDU{Type: gosnmp.NoSuchObject}, gosnmp.NoError)
		}
		idx, err = r.subtree(*entry)
		if err != nil {
			return gosnmp.SnmpPDU{}, gosnmp.GenErr
		}
		entry = idx.match(key)
	}

	var item *PDUValueControlItem
	if entry != nil {
		item = entry.item
		if r.isRegistered(idx) {
			if checkPermission(item, r.request) != PermissionAllowanceAllowed {
				return gosnmp.SnmpPDU{}, gosnmp.NoAccess
			}
			if item.OnGet == nil {
				return gosnmp.SnmpPDU{}, gosnmp.ResourceUnavailable
			}
			return r.value(idx, name, item)
		}
		if item.OnGet != nil && checkPermission(item, r.request) == PermissionAllowanceAllowed {
			return r.value(idx, name, item)
		}
	}
	// Do not inspect object visibility when v1 has only one kind of miss.
	if r.fromRegistry && r.request.Version == gosnmp.Version1 {
		return gosnmp.SnmpPDU{}, gosnmp.NoSuchName
	}
	return idx.miss(name, key, r.request, item), gosnmp.NoError
}

func (r *oidReader) next(name string) (gosnmp.SnmpPDU, gosnmp.SNMPError) {
	key, err := oidKey(name)
	if err != nil {
		return gosnmp.SnmpPDU{}, gosnmp.GenErr
	}
	return r.successor(r.index, name, key)
}

func (r *oidReader) successor(idx *oidIndex, name, key string) (gosnmp.SnmpPDU, gosnmp.SNMPError) {
	pos := idx.firstAfter(key)
	inside := pos > 0 && idx.entries[pos-1].contains(key)
	if inside {
		pos--
	}
	for _, entry := range idx.entries[pos:] {
		item := entry.item
		subtree := item.isSubtree()
		if item.NonWalkable || (item.OnGet == nil && !subtree) {
			continue
		}
		if checkPermission(item, r.request) != PermissionAllowanceAllowed {
			if r.isRegistered(idx) && !subtree && r.request.PDUType != gosnmp.GetBulkRequest {
				return gosnmp.SnmpPDU{}, gosnmp.NoAccess
			}
			continue
		}
		if !subtree {
			return r.value(idx, name, item)
		}
		sub, err := r.subtree(entry)
		if err != nil {
			return gosnmp.SnmpPDU{}, gosnmp.GenErr
		}
		found, status := r.successor(sub, name, key)
		if status != gosnmp.NoError || found.Type != gosnmp.EndOfMibView {
			return found, status
		}
		// An exhausted or empty subtree is followed by the next sibling.
	}
	end := gosnmp.SnmpPDU{Name: name, Type: gosnmp.EndOfMibView}
	if inside {
		// Translate a subtree's final exception only after all siblings
		// have been considered. Registered walks keep their legacy boundary.
		return viewResult(r.request, name, end, gosnmp.NoError)
	}
	return end, gosnmp.NoError
}

// Registered GET and GETNEXT handlers can report a failed getter as a string.
// Subtree rows and bulk reads always report an indexed genErr.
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
