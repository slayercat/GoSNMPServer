package GoSNMPServer

import (
	"strings"

	"github.com/pkg/errors"
)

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
