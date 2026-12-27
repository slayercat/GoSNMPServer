package GoSNMPServer

import (
	"sync"

	"github.com/gosnmp/gosnmp"
)

// DynamicTable publishes successive read-only OID snapshots. Its zero value is
// an empty table. A table must not be copied after first use.
type DynamicTable struct {
	mu    sync.RWMutex
	index *oidIndex
}

// NewDynamicTable returns an empty table. Assign table.OpenReadView to the
// SubAgent's OpenReadView field to serve the entire table.
func NewDynamicTable() *DynamicTable { return &DynamicTable{} }

// Replace validates and publishes a complete set of instances. It copies the
// descriptors, leaving the caller's order and links intact. A failed Replace
// leaves the previous snapshot in service. Pass nil to clear the table.
//
// Optional object OIDs declare columns visible even with no rows. Omit these
// for objects whose visibility depends on individual permission callbacks.
//
// OnGet runs on demand. Capture immutable values in its closure if all values
// must reflect the same instant. Do not mutate shared buffers after publication.
func (t *DynamicTable) Replace(items []*PDUValueControlItem, objects ...string) error {
	idx, err := buildOIDIndex(items, true)
	if err != nil {
		return err
	}
	for _, object := range objects {
		key, err := oidKey(object)
		if err != nil {
			return err
		}
		idx.objects[key] = nil
	}
	t.mu.Lock()
	t.index = idx
	t.mu.Unlock()
	return nil
}

// OpenReadView pins the current snapshot until the view is released. No table
// lock is held while invoking callbacks or encoding the response.
func (t *DynamicTable) OpenReadView(request *gosnmp.SnmpPacket) ReadView {
	t.mu.RLock()
	idx := t.index
	t.mu.RUnlock()
	if idx == nil {
		idx = &oidIndex{}
	}
	return idx.openReadView(request)
}

type oidReader struct {
	index   *oidIndex
	request *gosnmp.SnmpPacket
}

func (idx *oidIndex) openReadView(request *gosnmp.SnmpPacket) ReadView {
	r := &oidReader{index: idx, request: request}
	return ReadView{Get: r.get, Next: r.next}
}

func (r *oidReader) get(name string) (gosnmp.SnmpPDU, gosnmp.SNMPError) {
	key, err := oidKey(name)
	if err != nil {
		return gosnmp.SnmpPDU{}, gosnmp.GenErr
	}
	item := r.index.exact(key)
	if item == nil || item.OnGet == nil || checkPermission(item, r.request) != PermissionAllowanceAllowed {
		return r.index.miss(name, key, r.request), gosnmp.NoError
	}
	return readValue(item, true)
}

func (r *oidReader) next(name string) (gosnmp.SnmpPDU, gosnmp.SNMPError) {
	key, err := oidKey(name)
	if err != nil {
		return gosnmp.SnmpPDU{}, gosnmp.GenErr
	}
	for i := r.index.firstAfter(key); i < len(r.index.entries); i++ {
		item := r.index.entries[i].item
		if item.NonWalkable || item.OnGet == nil || checkPermission(item, r.request) != PermissionAllowanceAllowed {
			continue
		}
		return readValue(item, true)
	}
	return gosnmp.SnmpPDU{Name: name, Type: gosnmp.EndOfMibView}, gosnmp.NoError
}
