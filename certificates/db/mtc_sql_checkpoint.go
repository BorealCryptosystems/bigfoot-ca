// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/smallstep/nosql/database"
)

// Keep the durable key so an older v2 row is rejected, not silently skipped.
const MTCSQLConfirmedCheckpointKey = "mtc-sql-confirmed-checkpoint-v2"
const MaxMTCSQLCheckpointRowBytes = 4096

var ErrMTCSQLCheckpointConflict = errors.New("MTC SQL checkpoint conflicts with durable state")
var ErrMTCSQLCheckpointUncertain = errors.New("MTC SQL checkpoint commit is uncertain")

var mtcSQLAuthorityRoleKey = []byte("authority")

type mtcSQLCheckpointRole struct {
	AuthorityID                string `json:"authorityId,omitempty"`
	LocalSchema                string `json:"localSchema,omitempty"`
	LocalIssuerHash            []byte `json:"localIssuerSHA256,omitempty"`
	KEMSchema                  string `json:"kemSchema,omitempty"`
	Version                    int    `json:"version"`
	RAIdentity                 string `json:"raIdentity,omitempty"`
	ExclusiveSQLAdmin          bool   `json:"exclusiveSQLAdmin,omitempty"`
	Role                       string `json:"role"`
	CAID                       []byte `json:"caId,omitempty"`
	MirrorID                   []byte `json:"mirrorId,omitempty"`
	CAPublicHash               []byte `json:"caPublicHash,omitempty"`
	MirrorPublicHash           []byte `json:"mirrorPublicHash,omitempty"`
	LogNumber                  uint16 `json:"logNumber,omitempty"`
	LastLogNumber              uint16 `json:"lastLogNumber,omitempty"`
	Origin                     string `json:"origin,omitempty"`
	ProvisionerID              string `json:"provisionerId,omitempty"`
	JournalPath                string `json:"journalPath,omitempty"`
	ViewPath                   string `json:"viewPath,omitempty"`
	ViewDatabase               string `json:"viewDatabase,omitempty"`
	ViewDomainID               []byte `json:"viewDomainId,omitempty"`
	LifecycleStateDomainID     []byte `json:"lifecycleStateDomainId,omitempty"`
	LifecycleAnchorDomainID    []byte `json:"lifecycleAnchorDomainId,omitempty"`
	ViewTarget                 string `json:"viewTarget,omitempty"`
	ViewValueTarget            string `json:"viewValueTarget,omitempty"`
	LifecycleStateTarget       string `json:"lifecycleStateTarget,omitempty"`
	LifecycleStateValueTarget  string `json:"lifecycleStateValueTarget,omitempty"`
	LifecycleAnchorTarget      string `json:"lifecycleAnchorTarget,omitempty"`
	LifecycleAnchorValueTarget string `json:"lifecycleAnchorValueTarget,omitempty"`
}

func validMTCSQLCheckpointRole(wire []byte, origin string) bool {
	if len(wire) == 0 || len(wire) > 4096 || origin == "" {
		return false
	}
	var role mtcSQLCheckpointRole
	if json.Unmarshal(wire, &role) != nil || role.Version != 3 ||
		role.Role != "mtc" || len(role.CAID) == 0 ||
		len(role.MirrorID) == 0 || bytes.Equal(role.CAID, role.MirrorID) ||
		role.ViewDatabase == "" || len(role.ViewDomainID) != sha256.Size ||
		role.JournalPath != "" || role.ViewPath != "" ||
		role.LogNumber == 0 ||
		len(role.CAPublicHash) != sha256.Size ||
		len(role.MirrorPublicHash) != sha256.Size ||
		bytes.Equal(role.CAPublicHash, role.MirrorPublicHash) {
		return false
	}
	if len(role.LifecycleStateDomainID) != 0 ||
		len(role.LifecycleAnchorDomainID) != 0 {
		if len(role.LifecycleStateDomainID) != sha256.Size ||
			len(role.LifecycleAnchorDomainID) != sha256.Size ||
			bytes.Equal(role.ViewDomainID, role.LifecycleStateDomainID) ||
			bytes.Equal(role.ViewDomainID, role.LifecycleAnchorDomainID) ||
			bytes.Equal(role.LifecycleStateDomainID,
				role.LifecycleAnchorDomainID) {
			return false
		}
	}
	canonical, err := json.Marshal(role)
	if err != nil || !bytes.Equal(canonical, wire) {
		return false
	}
	configuredOrigin, err := certificate.LogOrigin(role.CAID, role.LogNumber)
	if err != nil || configuredOrigin != role.Origin {
		return false
	}
	if role.LastLogNumber == 0 {
		return origin == role.Origin
	}
	if role.LogNumber != 1 || role.LastLogNumber <= 1 {
		return false
	}
	prefix := strings.TrimSuffix(role.Origin, ".1") + "."
	numberText := strings.TrimPrefix(origin, prefix)
	number, err := strconv.ParseUint(numberText, 10, 16)
	return err == nil && number != 0 && number <= uint64(role.LastLogNumber) && prefix+strconv.FormatUint(number, 10) == origin
}

// MTCSQLConfirmedCheckpoint is a CAS-controlled fact about a cosigned tree.
// It is not a publication marker: a public snapshot needs its own claim and
// independent comparison with the journal, Guard and Mirror.
type MTCSQLConfirmedCheckpoint struct {
	Version               int         `json:"version"`
	Origin                string      `json:"origin"`
	CandidateID           [32]byte    `json:"candidateId"`
	Size                  uint64      `json:"size"`
	Root                  merkle.Hash `json:"root"`
	PreviousSize          uint64      `json:"previousSize"`
	PreviousRoot          merkle.Hash `json:"previousRoot"`
	CASignatureDigest     [32]byte    `json:"caSignatureDigest"`
	MirrorSignatureDigest [32]byte    `json:"mirrorSignatureDigest"`
	EffectIDs             [6][32]byte `json:"effectIds"`
}

func (record MTCSQLConfirmedCheckpoint) candidate() checkpoint.Candidate {
	return checkpoint.Candidate{
		State: checkpoint.State{
			Origin: record.Origin, Size: record.Size, Root: record.Root,
		},
		PreviousSize: record.PreviousSize,
		PreviousRoot: record.PreviousRoot,
	}
}

func (record MTCSQLConfirmedCheckpoint) valid() bool {
	if record.Version != 3 || record.CandidateID == [32]byte{} ||
		record.CASignatureDigest == [32]byte{} ||
		record.MirrorSignatureDigest == [32]byte{} {
		return false
	}
	candidate := record.candidate()
	id, err := candidate.ID()
	if err != nil || id != record.CandidateID {
		return false
	}
	seen := make(map[[32]byte]struct{}, len(record.EffectIDs))
	for _, effectID := range record.EffectIDs {
		if effectID == [32]byte{} {
			return false
		}
		if _, duplicate := seen[effectID]; duplicate {
			return false
		}
		seen[effectID] = struct{}{}
	}
	return true
}

func readMTCSQLConfirmedCheckpoint(db *DB, bucket []byte) (
	MTCSQLConfirmedCheckpoint, []byte, bool, error,
) {
	return readMTCSQLCheckpointAt(db, bucket, []byte(MTCSQLConfirmedCheckpointKey))
}

func readMTCSQLCheckpointAt(db *DB, bucket, key []byte) (MTCSQLConfirmedCheckpoint, []byte, bool, error) {
	wire, err := db.GetBounded(bucket, key, MaxMTCSQLCheckpointRowBytes)
	if database.IsErrNotFound(err) {
		return MTCSQLConfirmedCheckpoint{}, nil, false, nil
	}
	if err != nil {
		return MTCSQLConfirmedCheckpoint{}, nil, false, err
	}
	var record MTCSQLConfirmedCheckpoint
	if json.Unmarshal(wire, &record) != nil || !record.valid() {
		return MTCSQLConfirmedCheckpoint{}, nil, false,
			ErrMTCSQLCheckpointConflict
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(canonical, wire) {
		return MTCSQLConfirmedCheckpoint{}, nil, false,
			ErrMTCSQLCheckpointConflict
	}
	return record, wire, true, nil
}

// ReadMTCSQLConfirmedCheckpoint provides a bounded, validated snapshot for
// promotion checks. A caller must verify the exact signatures and immutable
// source snapshot again; this row alone does not authorize publication.
func (db *DB) ReadMTCSQLConfirmedCheckpoint(bucket []byte) (
	MTCSQLConfirmedCheckpoint, bool, error,
) {
	if db == nil || db.DB == nil || len(bucket) == 0 || len(bucket) > 255 {
		return MTCSQLConfirmedCheckpoint{}, false, effect.ErrInvalid
	}
	key, err := db.mtcCheckpointKey(bucket, "")
	if err != nil {
		return MTCSQLConfirmedCheckpoint{}, false, err
	}
	record, _, found, err := readMTCSQLCheckpointAt(db, bucket, key)
	return record, found, err
}

// ConfirmMTCSQLCheckpointCAS writes only a caller-verified checkpoint whose
// six exact completed effect rows and durable authority role still match in
// one fenced SQL transaction. It cannot grant a new effect or signature.
// A caller must verify the independent journal, Guard, CA view and Mirror
// before invoking it. An uncertain COMMIT is never converted to success by
// readback, even if the row appears to have been persisted.
func (db *DB) ConfirmMTCSQLCheckpointCAS(bucket, roleWire []byte,
	record MTCSQLConfirmedCheckpoint,
	claims [6]effect.Claim, results [6][]byte,
) error {
	if db == nil || db.DB == nil || !db.SQLSchemaValidationOnly() ||
		len(bucket) == 0 || len(bucket) > 255 ||
		len(roleWire) == 0 || len(roleWire) > 4096 ||
		!record.valid() {
		return effect.ErrInvalid
	}
	if !validMTCSQLCheckpointRole(roleWire, record.Origin) {
		return ErrMTCSQLCheckpointConflict
	}
	fence := db.authorityFence.Load()
	if fence == nil || !bytes.Equal(bucket, fence.bucket) {
		return ErrMTCSQLCheckpointConflict
	}
	var owner struct {
		Generation uint64 `json:"generation"`
	}
	if json.Unmarshal(fence.expected, &owner) != nil ||
		owner.Generation == 0 {
		return ErrMTCSQLCheckpointConflict
	}
	var effectWires [6][]byte
	kinds := [6]byte{
		ledger.PrepareEffectKind,
		guard.ReserveEffectKind,
		cosign.CheckpointSignEffectKind,
		mirror.ApplyEffectKind,
		guard.ConfirmEffectKind,
		ledger.PublishEffectKind,
	}
	for i, claim := range claims {
		if !claim.Valid() || claim.ID != record.EffectIDs[i] ||
			claim.Kind != kinds[i] ||
			claim.Generation > owner.Generation ||
			i > 0 && claim.Generation < claims[i-1].Generation ||
			len(results[i]) == 0 ||
			len(results[i]) > maxMTCSQLEffectResultBytes {
			return effect.ErrInvalid
		}
		wire, err := marshalMTCSQLEffect(mtcSQLEffectRecord{
			Version: 2, Claim: claim,
			Phase: "complete", Result: results[i],
		})
		if err != nil {
			return err
		}
		effectWires[i] = wire
	}
	key, err := checkpointKeyForRole(roleWire, record.Origin)
	if err != nil {
		return err
	}
	prior, priorWire, found, err := readMTCSQLCheckpointAt(db, bucket, key)
	if err != nil {
		return err
	}
	nextWire, err := json.Marshal(record)
	if err != nil || len(nextWire) > MaxMTCSQLCheckpointRowBytes {
		return ErrMTCSQLCheckpointConflict
	}
	if found {
		if !bytes.Equal(priorWire, nextWire) &&
			(prior.Origin != record.Origin ||
				prior.Size != record.PreviousSize ||
				prior.Root != record.PreviousRoot) {
			return ErrMTCSQLCheckpointConflict
		}
	} else if record.PreviousSize != 0 ||
		record.PreviousRoot != merkle.EmptyHash() {
		return ErrMTCSQLCheckpointConflict
	}
	tx := new(database.Tx)
	tx.Cmp(bucket, mtcSQLAuthorityRoleKey, roleWire)
	tx.Cmp(bucket, []byte(MTCSQLActiveEffectKey), nil)
	tx.Cmp(bucket, key, priorWire)
	for i, claim := range claims {
		tx.Cmp(bucket, mtcSQLEffectKey(claim.ID), effectWires[i])
	}
	tx.Set(bucket, key, nextWire)
	updateErr := db.Update(tx)
	current, readErr := db.GetBounded(bucket,
		key, MaxMTCSQLCheckpointRowBytes)
	if updateErr != nil || readErr != nil {
		return errors.Join(updateErr, readErr, ErrMTCSQLCheckpointUncertain)
	}
	if !bytes.Equal(current, nextWire) {
		return ErrMTCSQLCheckpointConflict
	}
	return nil
}

// A family confirmation belongs to one canonical origin. Legacy single-log
// authorities retain their exact key. There is no current-log fallback.
func checkpointKeyForRole(roleWire []byte, origin string) ([]byte, error) {
	var role mtcSQLCheckpointRole
	if json.Unmarshal(roleWire, &role) != nil {
		return nil, ErrMTCSQLCheckpointConflict
	}
	if origin == "" && role.LastLogNumber == 0 {
		origin = role.Origin
	}
	if !validMTCSQLCheckpointRole(roleWire, origin) {
		return nil, ErrMTCSQLCheckpointConflict
	}
	if role.LastLogNumber == 0 {
		return []byte(MTCSQLConfirmedCheckpointKey), nil
	}
	digest := sha256.Sum256([]byte(origin))
	return append([]byte("mtc-family-confirmed-v1:"), digest[:]...), nil
}

func (db *DB) mtcCheckpointKey(bucket []byte, origin string) ([]byte, error) {
	if db == nil || db.DB == nil || len(bucket) == 0 || len(bucket) > 255 {
		return nil, effect.ErrInvalid
	}
	role, err := db.GetBounded(bucket, mtcSQLAuthorityRoleKey, 4096)
	if err != nil {
		return nil, err
	}
	return checkpointKeyForRole(role, origin)
}

// ReadMTCSQLConfirmedCheckpointForOrigin reads a separately confirmed journal.
// It checks canonical authority membership; callers still verify durable family
// membership, signatures and local roots before admitting any result.
func (db *DB) ReadMTCSQLConfirmedCheckpointForOrigin(bucket []byte, origin string) (MTCSQLConfirmedCheckpoint, bool, error) {
	if origin == "" {
		return MTCSQLConfirmedCheckpoint{}, false, effect.ErrInvalid
	}
	key, err := db.mtcCheckpointKey(bucket, origin)
	if err != nil {
		return MTCSQLConfirmedCheckpoint{}, false, err
	}
	record, _, found, err := readMTCSQLCheckpointAt(db, bucket, key)
	if err == nil && found && record.Origin != origin {
		return MTCSQLConfirmedCheckpoint{}, false, ErrMTCSQLCheckpointConflict
	}
	return record, found, err
}
