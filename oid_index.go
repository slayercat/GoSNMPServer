package GoSNMPServer

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/gosnmp/gosnmp"
)

// One big-endian uint32 per arc makes byte order equal to numeric OID order.
// Keep the original name for responses. Prefix checks always end on an arc.
func oidKey(name string) (string, error) {
	parts := strings.Split(strings.TrimPrefix(name, "."), ".")
	key := make([]byte, 4*len(parts))
	for i, part := range parts {
		arc, err := strconv.ParseUint(part, 10, 32)
		if err != nil {
			return "", fmt.Errorf("invalid OID %q: %w", name, err)
		}
		binary.BigEndian.PutUint32(key[4*i:], uint32(arc))
	}
	return string(key), nil
}

type oidEntry struct {
	key  string
	item *PDUValueControlItem
}

// An index is immutable after publication. A request keeps one pointer to it,
// so replacing the current index cannot change a later binding in the request.
type oidIndex struct {
	entries     []oidEntry
	objects     map[string][]*PDUValueControlItem
	hasSubtrees bool
	tables      []*PDUValueControlItem
}

func buildOIDIndex(items []*PDUValueControlItem, copyItems bool) (*oidIndex, error) {
	idx := &oidIndex{entries: make([]oidEntry, len(items)), objects: make(map[string][]*PDUValueControlItem)}
	for i, item := range items {
		if item == nil {
			return nil, fmt.Errorf("nil OID entry at position %d", i+1)
		}
		if copyItems {
			clone := *item
			clone.nextPDU = nil
			item = &clone
		}
		key, err := oidKey(item.OID)
		if err != nil {
			return nil, err
		}
		idx.entries[i] = oidEntry{key: key, item: item}
		if item.isSubtree() {
			if item.DynamicTable != nil && item.OnDynamicSubtree != nil {
				return nil, fmt.Errorf("subtree %q has two providers", item.OID)
			}
			if item.OnGet != nil || item.OnSet != nil || item.OnTrap != nil || item.ObjectOID != "" {
				return nil, fmt.Errorf("subtree root %q cannot also be an instance", item.OID)
			}
			idx.hasSubtrees = true
			if item.DynamicTable != nil {
				if err := item.DynamicTable.snapshot().validateRange(idx.entries[i]); err != nil {
					return nil, err
				}
				idx.tables = append(idx.tables, item)
			}
			continue
		}
		object := key[:len(key)-4]
		if item.ObjectOID != "" {
			object, err = oidKey(item.ObjectOID)
			if err != nil {
				return nil, err
			}
			if key == object || !strings.HasPrefix(key, object) {
				return nil, fmt.Errorf("object OID %q must be a prefix of instance %q", item.ObjectOID, item.OID)
			}
		}
		if object != "" && item.OnGet != nil {
			idx.objects[object] = append(idx.objects[object], item)
		}
	}
	sort.Slice(idx.entries, func(i, j int) bool { return idx.entries[i].key < idx.entries[j].key })
	for i := 1; i < len(idx.entries); i++ {
		prev, cur := idx.entries[i-1], idx.entries[i]
		if prev.key == cur.key {
			return nil, fmt.Errorf("duplicate OID %q", cur.item.OID)
		}
		if prev.item.isSubtree() && strings.HasPrefix(cur.key, prev.key) {
			return nil, fmt.Errorf("OID %q overlaps subtree %q", cur.item.OID, prev.item.OID)
		}
	}
	return idx, nil
}

func (idx *oidIndex) firstAfter(key string) int {
	return sort.Search(len(idx.entries), func(i int) bool { return idx.entries[i].key > key })
}

// The last entry at or before key is the only possible exact match or
// containing subtree. Overlapping registrations are rejected at publication.
func (idx *oidIndex) match(key string) *oidEntry {
	if i := idx.firstAfter(key); i > 0 {
		entry := &idx.entries[i-1]
		if entry.key == key || entry.contains(key) {
			return entry
		}
	}
	return nil
}

func (entry *oidEntry) contains(key string) bool {
	return entry.item.isSubtree() && strings.HasPrefix(key, entry.key)
}

// Only registered names are eligible for SET, Trap and Inform.
func (idx *oidIndex) exact(key string) *PDUValueControlItem {
	if entry := idx.match(key); entry != nil && entry.key == key {
		return entry.item
	}
	return nil
}

// A miss is a missing instance only if the object is visible to this request.
// An explicitly declared column stays visible even when its last row is gone.
func (idx *oidIndex) miss(name, key string, req *gosnmp.SnmpPacket, denied *PDUValueControlItem) gosnmp.SnmpPDU {
	for len(key) > 0 {
		if items, known := idx.objects[key]; known {
			if len(items) == 0 {
				return gosnmp.SnmpPDU{Name: name, Type: gosnmp.NoSuchInstance}
			}
			for _, item := range items {
				if item != denied && checkPermission(item, req) == PermissionAllowanceAllowed {
					return gosnmp.SnmpPDU{Name: name, Type: gosnmp.NoSuchInstance}
				}
			}
		}
		key = key[:len(key)-4]
	}
	return gosnmp.SnmpPDU{Name: name, Type: gosnmp.NoSuchObject}
}

// LinkOIDs sorts a caller-owned list and links it for NextPDU. It is optional
// for OnDynamicSubtree. Do not use it to modify a list currently in service.
func LinkOIDs(items []*PDUValueControlItem) {
	idx, err := buildOIDIndex(items, false)
	if err != nil {
		return
	}
	for i, entry := range idx.entries {
		items[i] = entry.item
	}
	linkSortedOIDs(items)
}

func linkSortedOIDs(items []*PDUValueControlItem) {
	for i, item := range items {
		item.id = i
		item.nextPDU = nil
		if i+1 < len(items) {
			item.nextPDU = items[i+1]
		}
	}
}
