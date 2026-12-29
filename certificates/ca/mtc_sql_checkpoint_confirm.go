// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/worker"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

var errMTCSQLCheckpointProof = errors.New("MTC SQL checkpoint proof is inconsistent")

type sqlGuardEffectResponse struct {
	Version     int
	Claim       effect.Claim
	Found       bool
	Reservation guard.Reservation
}

type sqlMirrorEffectResponse struct {
	Version   int
	Claim     effect.Claim
	State     checkpoint.State
	Signature cosign.Signature
	Found     bool
}

func canonicalMTCSQLReceipt(wire []byte, value any) bool {
	if len(wire) == 0 || len(wire) > 16<<10 ||
		json.Unmarshal(wire, value) != nil {
		return false
	}
	canonical, err := json.Marshal(value)
	return err == nil && bytes.Equal(canonical, wire)
}

func verifyMTCSQLGuardReceipt(ctx context.Context,
	client transport.GuardClient, prepared ledger.Prepared,
	claim effect.Claim, wire []byte, confirmed bool,
	current guard.Reservation,
) error {
	var receipt sqlGuardEffectResponse
	if !canonicalMTCSQLReceipt(wire, &receipt) ||
		receipt.Version != 2 || receipt.Claim != claim ||
		!receipt.Found || receipt.Reservation.ID != prepared.ID ||
		receipt.Reservation.Candidate != prepared.Candidate ||
		receipt.Reservation.Confirmed != confirmed ||
		current.ID != prepared.ID ||
		current.Candidate != prepared.Candidate || !current.Confirmed {
		return errMTCSQLCheckpointProof
	}
	domain, found, err := client.LookupFencedEffect(ctx, claim)
	if err != nil || !found || !domain.Complete ||
		domain.Claim != claim || !bytes.Equal(domain.Bytes, wire) {
		return errors.Join(err, errMTCSQLCheckpointProof)
	}
	return nil
}

func verifyMTCSQLMirrorReceipt(ctx context.Context,
	client transport.MirrorClient, prepared ledger.Prepared,
	claim effect.Claim, wire []byte,
	mirrorName string, mirrorPublic *mldsa.PublicKey,
	signature cosign.Signature,
) error {
	var receipt sqlMirrorEffectResponse
	if !canonicalMTCSQLReceipt(wire, &receipt) ||
		receipt.Version != 2 || receipt.Claim != claim ||
		!receipt.Found || receipt.State != prepared.Candidate.State ||
		receipt.Signature.Name != mirrorName ||
		receipt.Signature.Timestamp != signature.Timestamp ||
		!bytes.Equal(receipt.Signature.Bytes, signature.Bytes) ||
		cosign.Verify(mirrorPublic, receipt.Signature,
			prepared.Candidate.Origin, 0,
			prepared.Candidate.Size, prepared.Candidate.Root) != nil {
		return errMTCSQLCheckpointProof
	}
	domain, found, err := client.LookupFencedEffect(ctx, claim)
	if err != nil || !found || !domain.Complete ||
		domain.Claim != claim || !bytes.Equal(domain.Bytes, wire) {
		return errors.Join(err, errMTCSQLCheckpointProof)
	}
	return nil
}

func mtcSQLCheckpointTrust(ctx context.Context, store *db.DB, cfg *config.Config,
	view worker.SigningView, mirrorClient transport.MirrorClient,
	expectedRoleWire []byte,
) (authorityRoleRecord, []byte, *mldsa.PublicKey,
	*mldsa.PublicKey, string, string, error) {
	if store == nil || cfg == nil || cfg.MTC == nil ||
		!isSQLAuthorityStore(cfg.DB) || isNilService(view) ||
		mirrorClient.RPC == nil || len(expectedRoleWire) == 0 ||
		len(expectedRoleWire) > 4096 {
		return authorityRoleRecord{}, nil, nil, nil, "", "",
			errMTCSQLCheckpointProof
	}
	role, err := configuredAuthorityRole(cfg, &options{})
	if err != nil || role.Role != string(mtcAuthorityRole) {
		return authorityRoleRecord{}, nil, nil, nil, "", "",
			errMTCSQLCheckpointProof
	}
	origin, err := certificate.LogOrigin(role.CAID, role.LogNumber)
	if err != nil || origin != role.Origin {
		return authorityRoleRecord{}, nil, nil, nil, "", "",
			errMTCSQLCheckpointProof
	}
	domains, err := decodeMTCSQLDomainIDs(expectedRoleWire,
		cfg.MTC.Lifecycle != nil)
	if err != nil {
		return authorityRoleRecord{}, nil, nil, nil, "", "",
			errMTCSQLCheckpointProof
	}
	role.Version = 3
	role.ViewDomainID = append([]byte(nil), domains.View[:]...)
	if cfg.MTC.Lifecycle != nil {
		role.LifecycleStateDomainID = append([]byte(nil), domains.State[:]...)
		role.LifecycleAnchorDomainID = append([]byte(nil), domains.Anchor[:]...)
	}
	roleWire, err := json.Marshal(role)
	if err != nil {
		return authorityRoleRecord{}, nil, nil, nil, "", "", err
	}
	storedRole, err := store.GetBounded(authorityRoleTable,
		authorityRoleKey, maxMTCSQLOwnerRowBytes)
	if err != nil || !bytes.Equal(roleWire, expectedRoleWire) ||
		!bytes.Equal(expectedRoleWire, storedRole) {
		return authorityRoleRecord{}, nil, nil, nil, "", "",
			errMTCSQLCheckpointProof
	}
	caPublic, err := mldsa.NewPublicKey(mldsa.MLDSA44(),
		cfg.MTC.CAPublic)
	viewPublic := view.FencedPublicKeyBytes()
	caHash := sha256.Sum256(viewPublic)
	if err != nil || !bytes.Equal(viewPublic, cfg.MTC.CAPublic) ||
		!bytes.Equal(caHash[:], role.CAPublicHash) {
		return authorityRoleRecord{}, nil, nil, nil, "", "",
			errMTCSQLCheckpointProof
	}
	selectedMirror := cfg.MTC.MirrorPublic
	if role.LastLogNumber != 0 {
		family, familyErr := openConfiguredMTCFamily(ctx, store, cfg.MTC)
		if familyErr != nil {
			return authorityRoleRecord{}, nil, nil, nil, "", "", familyErr
		}
		number, familyErr := family.ResolveOrigin(ctx, mirrorClient.Origin)
		if familyErr != nil || mirrorClient.LogNumber != number {
			return authorityRoleRecord{}, nil, nil, nil, "", "", errMTCSQLCheckpointProof
		}
		_, current, familyErr := family.Current(ctx)
		if familyErr != nil {
			return authorityRoleRecord{}, nil, nil, nil, "", "", familyErr
		}
		role.LogNumber, role.Origin = number, mirrorClient.Origin
		if number < current {
			closed, familyErr := family.Closed(ctx, number, caPublic)
			if familyErr != nil {
				return authorityRoleRecord{}, nil, nil, nil, "", "", familyErr
			}
			selectedMirror = closed.MirrorPublic
			role.MirrorID = closed.MirrorID
			hash := sha256.Sum256(selectedMirror)
			role.MirrorPublicHash = hash[:]
		}
	}
	mirrorPublic, err := mldsa.NewPublicKey(mldsa.MLDSA44(), selectedMirror)
	mirrorHash := sha256.Sum256(selectedMirror)
	if err != nil || mirrorClient.PublicKey == nil ||
		mirrorClient.Origin != role.Origin ||
		!bytes.Equal(mirrorClient.PublicKey.Bytes(), selectedMirror) ||
		!bytes.Equal(mirrorHash[:], role.MirrorPublicHash) {
		return authorityRoleRecord{}, nil, nil, nil, "", "",
			errMTCSQLCheckpointProof
	}
	caName, err := certificate.Name(role.CAID)
	if err != nil {
		return authorityRoleRecord{}, nil, nil, nil, "", "", err
	}
	mirrorName, err := certificate.Name(role.MirrorID)
	if err != nil || caName == mirrorName {
		return authorityRoleRecord{}, nil, nil, nil, "", "",
			errMTCSQLCheckpointProof
	}
	return role, roleWire, caPublic, mirrorPublic,
		caName, mirrorName, nil
}

// confirmMTCSQLCheckpoint persists a historical, fully reconciled checkpoint.
// It creates no new claim, signature, Guard reservation or Mirror append.
// SQL rechecks the six exact completed rows, role and absent active effect
// atomically on the physical lease before a public promoter may see the row.
// The caller owns the Worker step serialization through this method and must
// not prepare the next checkpoint until confirmation returns definitively.
func confirmMTCSQLCheckpoint(ctx context.Context, store *db.DB,
	cfg *config.Config, journal worker.Log, view worker.SigningView,
	guardClient transport.GuardClient, mirrorClient transport.MirrorClient,
	expectedRoleWire []byte, prepared ledger.Prepared,
) (db.MTCSQLConfirmedCheckpoint, error) {
	if ctx == nil || ctx.Err() != nil || store == nil ||
		isNilService(journal) || !journal.FencedCheckpointsReady() ||
		cfg == nil || cfg.MTC == nil || cfg.MTC.MaxBatch <= 0 ||
		guardClient.RPC == nil {
		return db.MTCSQLConfirmedCheckpoint{}, errMTCSQLCheckpointProof
	}
	role, roleWire, caPublic, mirrorPublic,
		caName, mirrorName, err := mtcSQLCheckpointTrust(ctx, store, cfg,
		view, mirrorClient, expectedRoleWire)
	if err != nil {
		return db.MTCSQLConfirmedCheckpoint{}, err
	}
	if role.LastLogNumber != 0 && guardClient.LogNumber != role.LogNumber {
		return db.MTCSQLConfirmedCheckpoint{}, errMTCSQLCheckpointProof
	}
	candidate := prepared.Candidate
	id, err := candidate.ID()
	if err != nil || prepared.ID != id || candidate.Origin != role.Origin {
		return db.MTCSQLConfirmedCheckpoint{}, errMTCSQLCheckpointProof
	}
	published, err := journal.Published()
	if err != nil || published != candidate.State {
		return db.MTCSQLConfirmedCheckpoint{}, errMTCSQLCheckpointProof
	}
	root, err := journal.RootAt(candidate.Size)
	if err != nil || root != candidate.Root {
		return db.MTCSQLConfirmedCheckpoint{}, errMTCSQLCheckpointProof
	}
	_, pending, err := journal.Pending()
	if err != nil || pending {
		return db.MTCSQLConfirmedCheckpoint{}, errMTCSQLCheckpointProof
	}
	proof, err := journal.ConsistencyProof(candidate.PreviousSize,
		candidate.Size)
	if err != nil {
		return db.MTCSQLConfirmedCheckpoint{}, err
	}
	interval := candidate.Size - candidate.PreviousSize
	if interval == 0 || interval > uint64(^uint(0)>>1) ||
		cfg.MTC.TransportMaxRequestBytes <= 0 {
		return db.MTCSQLConfirmedCheckpoint{}, errMTCSQLCheckpointProof
	}
	records, err := journal.MirrorRecordsBounded(
		candidate.PreviousSize, candidate.Size, int(interval),
		cfg.MTC.TransportMaxRequestBytes)
	if err != nil || len(records) == 0 {
		return db.MTCSQLConfirmedCheckpoint{}, errMTCSQLCheckpointProof
	}
	caSignature, err := view.FencedSignature(prepared.ID, candidate)
	if err != nil || caSignature.Name != caName ||
		cosign.Verify(caPublic, caSignature, role.Origin,
			0, candidate.Size, candidate.Root) != nil {
		return db.MTCSQLConfirmedCheckpoint{}, errMTCSQLCheckpointProof
	}
	reservation, found, err := guardClient.LookupFenced(ctx, prepared.ID)
	if err != nil || !found || !reservation.Confirmed ||
		reservation.ID != prepared.ID ||
		reservation.Candidate != candidate {
		return db.MTCSQLConfirmedCheckpoint{}, errMTCSQLCheckpointProof
	}
	mirrorState, err := mirrorClient.StateFenced(ctx)
	if err != nil || mirrorState != candidate.State {
		return db.MTCSQLConfirmedCheckpoint{}, errMTCSQLCheckpointProof
	}
	mirrorState, mirrorSignature, found, err :=
		mirrorClient.LatestSignatureFenced(ctx)
	if err != nil || !found || mirrorState != candidate.State ||
		mirrorSignature.Name != mirrorName ||
		cosign.Verify(mirrorPublic, mirrorSignature,
			role.Origin, 0, candidate.Size, candidate.Root) != nil {
		return db.MTCSQLConfirmedCheckpoint{}, errMTCSQLCheckpointProof
	}
	reserveDigest, err := guard.ReserveDigest(prepared.ID,
		candidate, proof)
	if err != nil {
		return db.MTCSQLConfirmedCheckpoint{}, err
	}
	applyDigest, err := mirror.ApplyDigest(candidate, records,
		proof, caSignature)
	if err != nil {
		return db.MTCSQLConfirmedCheckpoint{}, err
	}
	confirmDigest, err := guard.ConfirmDigest(prepared.ID)
	if err != nil {
		return db.MTCSQLConfirmedCheckpoint{}, err
	}
	prototypes := [6]effect.Claim{}
	prototypes[0], err = ledger.PrepareClaim(1, prepared)
	if err != nil {
		return db.MTCSQLConfirmedCheckpoint{}, err
	}
	prototypes[1], err = worker.CheckpointEffectClaimForGeneration(
		1, candidate, guard.ReserveEffectKind, reserveDigest)
	if err != nil {
		return db.MTCSQLConfirmedCheckpoint{}, err
	}
	prototypes[2], err = view.CheckpointSignClaim(1, prepared.ID,
		candidate, proof, caSignature.Timestamp)
	if err != nil {
		return db.MTCSQLConfirmedCheckpoint{}, err
	}
	prototypes[3], err = worker.CheckpointEffectClaimForGeneration(
		1, candidate, mirror.ApplyEffectKind, applyDigest)
	if err != nil {
		return db.MTCSQLConfirmedCheckpoint{}, err
	}
	prototypes[4], err = worker.CheckpointEffectClaimForGeneration(
		1, candidate, guard.ConfirmEffectKind, confirmDigest)
	if err != nil {
		return db.MTCSQLConfirmedCheckpoint{}, err
	}
	// Rebuild the original publication claim from its original mirror receipt,
	// even when an authorized offline replacement changed the current note.
	_, mirrorReceipt, err := store.ReadMTCSQLCompletedEffect(authorityRoleTable, prototypes[3].ID)
	if err != nil {
		return db.MTCSQLConfirmedCheckpoint{}, err
	}
	receiptName, receiptPublic, receiptSignature, err := mtcOriginalMirrorReceipt(ctx, journal, candidate.State, mirrorReceipt, mirrorName, mirrorPublic, mirrorSignature)
	if err != nil {
		return db.MTCSQLConfirmedCheckpoint{}, err
	}
	prototypes[5], err = ledger.PublishClaim(1, prepared,
		reservation, caSignature, receiptSignature,
		caPublic, receiptPublic)
	if err != nil {
		return db.MTCSQLConfirmedCheckpoint{}, err
	}
	var claims [6]effect.Claim
	var results [6][]byte
	for i, prototype := range prototypes {
		claim, result, err := store.ReadMTCSQLCompletedEffect(
			authorityRoleTable, prototype.ID)
		if err != nil || claim.ID != prototype.ID ||
			claim.Kind != prototype.Kind ||
			claim.Digest != prototype.Digest {
			return db.MTCSQLConfirmedCheckpoint{},
				errors.Join(err, errMTCSQLCheckpointProof)
		}
		claims[i], results[i] = claim, result
	}
	prepareResult, err := ledger.CheckpointEffectResultBytes(
		prepared, ledger.PrepareEffectKind)
	if err != nil || !bytes.Equal(results[0], prepareResult) {
		return db.MTCSQLConfirmedCheckpoint{}, errMTCSQLCheckpointProof
	}
	caResult, err := json.Marshal(caSignature)
	if err != nil || !bytes.Equal(results[2], caResult) {
		return db.MTCSQLConfirmedCheckpoint{}, errMTCSQLCheckpointProof
	}
	publishResult, err := ledger.CheckpointEffectResultBytes(
		prepared, ledger.PublishEffectKind)
	if err != nil || !bytes.Equal(results[5], publishResult) {
		return db.MTCSQLConfirmedCheckpoint{}, errMTCSQLCheckpointProof
	}
	if err := verifyMTCSQLGuardReceipt(ctx, guardClient,
		prepared, claims[1], results[1], false, reservation); err != nil {
		return db.MTCSQLConfirmedCheckpoint{}, err
	}
	if err := verifyMTCSQLMirrorReceipt(ctx, mirrorClient,
		prepared, claims[3], results[3], receiptName,
		receiptPublic, receiptSignature); err != nil {
		return db.MTCSQLConfirmedCheckpoint{}, err
	}
	if err := verifyMTCSQLGuardReceipt(ctx, guardClient,
		prepared, claims[4], results[4], true, reservation); err != nil {
		return db.MTCSQLConfirmedCheckpoint{}, err
	}
	caDigest, err := cosign.SignatureDigest(caSignature)
	if err != nil {
		return db.MTCSQLConfirmedCheckpoint{}, err
	}
	mirrorDigest, err := cosign.SignatureDigest(mirrorSignature)
	if err != nil {
		return db.MTCSQLConfirmedCheckpoint{}, err
	}
	record := db.MTCSQLConfirmedCheckpoint{
		Version: 3, Origin: role.Origin, CandidateID: prepared.ID,
		Size: candidate.Size, Root: candidate.Root,
		PreviousSize:          candidate.PreviousSize,
		PreviousRoot:          candidate.PreviousRoot,
		CASignatureDigest:     caDigest,
		MirrorSignatureDigest: mirrorDigest,
		EffectIDs: [6][32]byte{
			claims[0].ID, claims[1].ID, claims[2].ID,
			claims[3].ID, claims[4].ID, claims[5].ID,
		},
	}
	if err := store.ConfirmMTCSQLCheckpointCAS(authorityRoleTable,
		roleWire, record, claims, results); err != nil {
		return db.MTCSQLConfirmedCheckpoint{}, err
	}
	return record, nil
}
