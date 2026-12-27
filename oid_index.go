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
	entries []oidEntry
	objects map[string][]*PDUValueControlItem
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
		if idx.entries[i-1].key == idx.entries[i].key {
			return nil, fmt.Errorf("duplicate OID %q", idx.entries[i].item.OID)
		}
	}
	return idx, nil
}

func (idx *oidIndex) firstAfter(key string) int {
	return sort.Search(len(idx.entries), func(i int) bool { return idx.entries[i].key > key })
}

func (idx *oidIndex) exact(key string) *PDUValueControlItem {
	if i := idx.firstAfter(key) - 1; i >= 0 && idx.entries[i].key == key {
		return idx.entries[i].item
	}
	return nil
}

// A miss is a missing instance only if the object is visible to this request.
// An explicitly declared column stays visible even when its last row is gone.
func (idx *oidIndex) miss(name, key string, req *gosnmp.SnmpPacket) gosnmp.SnmpPDU {
	for len(key) > 0 {
		if items, known := idx.objects[key]; known {
			if len(items) == 0 {
				return gosnmp.SnmpPDU{Name: name, Type: gosnmp.NoSuchInstance}
			}
			for _, item := range items {
				if checkPermission(item, req) == PermissionAllowanceAllowed {
					return gosnmp.SnmpPDU{Name: name, Type: gosnmp.NoSuchInstance}
				}
			}
		}
		key = key[:len(key)-4]
	}
	return gosnmp.SnmpPDU{Name: name, Type: gosnmp.NoSuchObject}
}
