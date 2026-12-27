package GoSNMPServer

import (
	"strings"

	"github.com/gosnmp/gosnmp"
	"github.com/pkg/errors"
)

// oidReader belongs to one request. Pin published tables up front. Defer
// user-supplied generators until a binding actually needs their subtree.
type oidReader struct {
	index    *oidIndex
	request  *gosnmp.SnmpPacket
	logger   ILogger
	subtrees map[*PDUValueControlItem]*oidIndex
}

func (idx *oidIndex) openReadView(request *gosnmp.SnmpPacket, logger ILogger) ReadView {
	r := &oidReader{index: idx, request: request, logger: logger}
	if idx.hasSubtrees {
		r.subtrees = make(map[*PDUValueControlItem]*oidIndex)
		for _, root := range idx.tables {
			r.subtrees[root] = root.DynamicTable.snapshot()
		}
	}
	return ReadView{Get: r.get, Next: r.next}
}

// An accessible root is the last registered entry at or before any name
// within its range. The index rejects overlapping registrations.
func (idx *oidIndex) containing(key string, after int) bool {
	if !idx.hasSubtrees || after == 0 {
		return false
	}
	candidate := idx.entries[after-1]
	return candidate.item.isSubtree() && strings.HasPrefix(key, candidate.key)
}

func (r *oidReader) get(name string) (gosnmp.SnmpPDU, gosnmp.SNMPError) {
	key, err := oidKey(name)
	if err != nil {
		return gosnmp.SnmpPDU{}, gosnmp.GenErr
	}
	idx := r.index
	if after := idx.firstAfter(key); idx.containing(key, after) {
		root := idx.entries[after-1]
		if checkPermission(root.item, r.request) != PermissionAllowanceAllowed {
			return gosnmp.SnmpPDU{Name: name, Type: gosnmp.NoSuchObject}, gosnmp.NoError
		}
		idx, err = r.subtree(root)
		if err != nil {
			return gosnmp.SnmpPDU{}, gosnmp.GenErr
		}
	}
	item := idx.exact(key)
	if item == nil || item.OnGet == nil || checkPermission(item, r.request) != PermissionAllowanceAllowed {
		return idx.miss(name, key, r.request, item), gosnmp.NoError
	}
	return readValue(item, true)
}

func (r *oidReader) next(name string) (gosnmp.SnmpPDU, gosnmp.SNMPError) {
	key, err := oidKey(name)
	if err != nil {
		return gosnmp.SnmpPDU{}, gosnmp.GenErr
	}
	item, err := r.successor(r.index, key)
	if err != nil {
		return gosnmp.SnmpPDU{}, gosnmp.GenErr
	}
	if item == nil {
		return gosnmp.SnmpPDU{Name: name, Type: gosnmp.EndOfMibView}, gosnmp.NoError
	}
	return readValue(item, true)
}

func (r *oidReader) successor(idx *oidIndex, key string) (*PDUValueControlItem, error) {
	pos := idx.firstAfter(key)
	if idx.containing(key, pos) {
		pos--
	}
	for _, entry := range idx.entries[pos:] {
		item := entry.item
		if item.NonWalkable || (item.OnGet == nil && !item.isSubtree()) {
			continue
		}
		if checkPermission(item, r.request) != PermissionAllowanceAllowed {
			continue
		}
		if !item.isSubtree() {
			return item, nil
		}
		sub, err := r.subtree(entry)
		if err != nil {
			return nil, err
		}
		found, err := r.successor(sub, key)
		if err != nil || found != nil {
			return found, err
		}
		// An exhausted or empty subtree is followed by the next sibling.
	}
	return nil, nil
}

func (r *oidReader) subtree(root oidEntry) (*oidIndex, error) {
	sub, ok := r.subtrees[root.item]
	if !ok {
		var err error
		sub, err = generateSubtree(root.item.OnDynamicSubtree)
		if err != nil {
			if r.logger != nil {
				r.logger.Warnf("Cannot load subtree %s for request %d: %v", root.item.OID, r.request.RequestID, err)
			}
			return nil, err
		}
		r.subtrees[root.item] = sub
	}
	if err := sub.validateRange(root); err != nil {
		if r.logger != nil {
			r.logger.Warnf("Cannot read subtree for request %d: %v", r.request.RequestID, err)
		}
		return nil, err
	}
	return sub, nil
}

func (sub *oidIndex) validateRange(root oidEntry) error {
	// Descendants form one contiguous interval. Checking the two extremes
	// also works for a prebuilt table without scanning every row per request.
	if n := len(sub.entries); n > 0 {
		first, last := sub.entries[0].key, sub.entries[n-1].key
		if first == root.key || !strings.HasPrefix(first, root.key) || !strings.HasPrefix(last, root.key) {
			return errors.Errorf("instance outside subtree %q", root.item.OID)
		}
	}
	return nil
}

func generateSubtree(provider FuncPDUControlDynamicSubtree) (idx *oidIndex, err error) {
	defer func() {
		if v := recover(); v != nil {
			idx = nil
			err = errors.Errorf("subtree callback failed: %v", v)
		}
	}()
	items, err := provider()
	if errors.Is(err, ErrNoData) || (err == nil && items == nil) {
		return &oidIndex{}, nil
	}
	if err != nil {
		return nil, err
	}
	idx, err = buildOIDIndex(*items, true)
	if err != nil {
		return nil, err
	}
	if idx.hasSubtrees {
		return nil, errors.New("subtree provider must return concrete instances")
	}
	return idx, nil
}
