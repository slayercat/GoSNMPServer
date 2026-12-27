package GoSNMPServer

import "github.com/pkg/errors"

// SyncConfig is the only operation that publishes handlers. The server
// calls it at startup. When OIDsGenerator is configured, call it again when
// the handler set changes. A failed update leaves the last valid set intact.
func (t *SubAgent) SyncConfig() error {
	if t.OpenReadView != nil && t.OIDsGenerator != nil && t.OIDsSyncOnWalkStart && t.Logger != nil {
		t.warnIgnoredRefresh.Do(func() {
			t.Logger.Warnf("OpenReadView overrides OIDsSyncOnWalkStart. OIDsGenerator runs only on SyncConfig.")
		})
	}

	t.refreshLock.Lock()
	defer t.refreshLock.Unlock()
	idx, err := t.buildRegistry()
	if err != nil {
		return err
	}
	oids := make([]*PDUValueControlItem, len(idx.entries))
	for i, entry := range idx.entries {
		oids[i] = entry.item
	}

	// Readers can use the previous registry throughout generation and
	// validation. Only the final link and publication require the write lock.
	t.oidLock.Lock()
	defer t.oidLock.Unlock()
	linkSortedOIDs(oids)
	t.OIDs, t.registry = oids, idx
	t.lastRead = idx
	return nil
}

// buildRegistry constructs a candidate without modifying the current handlers.
// The caller holds refreshLock, never oidLock, while the generator runs.
func (t *SubAgent) buildRegistry() (*oidIndex, error) {
	if t.OIDsGenerator == nil {
		return buildOIDIndex(t.OIDs, false)
	}
	items, err := t.generateOIDs()
	if err != nil {
		return nil, errors.Wrap(err, "generate OIDs")
	}
	return buildOIDIndex(items, true)
}

func (t *SubAgent) generateOIDs() (items []*PDUValueControlItem, err error) {
	defer func() {
		if v := recover(); v != nil {
			err = errors.Errorf("generator panicked: %v", v)
		}
	}()
	return t.OIDsGenerator()
}

func (t *SubAgent) registeredIndex() *oidIndex {
	t.oidLock.RLock()
	defer t.oidLock.RUnlock()
	if t.registry == nil {
		return &oidIndex{}
	}
	return t.registry
}

func (t *SubAgent) readIndex() *oidIndex {
	if t.OIDsGenerator == nil || !t.OIDsSyncOnWalkStart {
		return t.registeredIndex()
	}

	idx, err := t.legacyReadIndex()
	if err != nil && t.Logger != nil {
		t.Logger.Warnf("Cannot refresh OIDs: %v", err)
	}
	return idx
}

// legacyReadIndex preserves per-request generation without publishing
// handlers. Nil means no load ever succeeded. An empty index is valid.
func (t *SubAgent) legacyReadIndex() (*oidIndex, error) {
	t.refreshLock.Lock()
	defer t.refreshLock.Unlock()
	idx, err := t.buildRegistry()
	if err != nil {
		return t.lastRead, err
	}
	t.lastRead = idx
	return idx, nil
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
