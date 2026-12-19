// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

// CRLHighWater binds an accepted CRL number and exact DER hash to the
// authenticated public trust policy. Private v1 trust never writes this state.
type CRLHighWater struct {
	PolicyVersion uint64
	PolicyDigest  [32]byte
	Number        int64
	DERHash       [32]byte
}

// AdvancePublicCRL records only a CRL already verified by the public reader.
// The independent anchor is written first. After a crash, the exact anchored
// CRL or a verified higher number can finish the transition without accepting
// a number rollback or a different DER at the same number.
func (s *Store) AdvancePublicCRL(next CRLHighWater) error {
	if s == nil || next.PolicyVersion == 0 || next.Number < 0 {
		return ErrState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.config == nil || s.anchor == nil {
		return ErrState
	}
	config, configFound, err := readRecord(s.config, s.maxBytes, true)
	if err != nil || !configFound {
		return ErrState
	}
	anchor, anchorFound, err := readRecord(s.anchor, s.maxBytes, false)
	if err != nil || !anchorFound || config.Version != anchor.Version ||
		config.Digest != anchor.Digest || next.PolicyVersion != config.Version ||
		next.PolicyDigest != config.Digest {
		return ErrState
	}
	low, lowFound, err := readCRLHighWater(s.config)
	if err != nil {
		return err
	}
	high, highFound, err := readCRLHighWater(s.anchor)
	if err != nil || lowFound && !highFound ||
		lowFound && highFound && (low.Number > high.Number ||
			low.Number == high.Number && low.DERHash != high.DERHash) {
		return ErrState
	}
	if highFound && (next.Number < high.Number ||
		next.Number == high.Number && next.DERHash != high.DERHash) {
		return ErrRollback
	}
	if !highFound || high != next {
		if err := writeCRLHighWaterExpected(s.anchor, high, highFound,
			next); err != nil {
			return err
		}
	}
	if lowFound && low == next {
		return nil
	}
	return writeCRLHighWaterExpected(s.config, low, lowFound, next)
}

// PublicSnapshot returns one complete, synchronized public policy, CRL high
// water and checkpoint. A partial policy or CRL write fails closed.
func (s *Store) PublicSnapshot() (Snapshot, CRLHighWater, error) {
	if s == nil {
		return Snapshot{}, CRLHighWater{}, ErrState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.config == nil || s.anchor == nil {
		return Snapshot{}, CRLHighWater{}, ErrState
	}
	config, configFound, err := readRecord(s.config, s.maxBytes, true)
	if err != nil || !configFound {
		return Snapshot{}, CRLHighWater{}, ErrState
	}
	anchor, anchorFound, err := readRecord(s.anchor, s.maxBytes, false)
	if err != nil || !anchorFound || config.Version != anchor.Version ||
		config.Digest != anchor.Digest {
		return Snapshot{}, CRLHighWater{}, ErrState
	}
	low, lowFound, err := readCRLHighWater(s.config)
	if err != nil || !lowFound {
		return Snapshot{}, CRLHighWater{}, ErrState
	}
	high, highFound, err := readCRLHighWater(s.anchor)
	if err != nil || !highFound || low != high ||
		low.PolicyVersion != config.Version || low.PolicyDigest != config.Digest {
		return Snapshot{}, CRLHighWater{}, ErrState
	}
	if _, _, err := s.consistentCheckpoint(); err != nil {
		return Snapshot{}, CRLHighWater{}, err
	}
	return config, low, nil
}
