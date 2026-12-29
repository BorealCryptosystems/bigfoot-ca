// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// PrepareMTCMirrorChange replaces a stopped mirror's signer using the exact
// service configuration bytes and its existing encrypted-key/KMS loader. The
// caller authenticates both configurations and controls their paths. Relative
// paths retain the private service's existing working-directory semantics.
// The password is borrowed for this call only; no key is generated or copied.
//
// No listener or outbound network client is started. All mirror and CA writers
// must be stopped. Existing replica files must be present and synchronized.
// The returned public checkpoint can be supplied to ChangeMTCMirror; an empty
// log returns an empty note. A later CA change or client trust update is not
// implied. A failure after signing or committing does not authorize replay.
// ReadPreparedMTCMirrorCheckpoint can observe the stored note after lost output.
func PrepareMTCMirrorChange(ctx context.Context, previous *config.Config, serviceJSON, password []byte) (note []byte, err error) {
	if ctx == nil || previous == nil || previous.DB == nil || previous.MTC == nil || len(password) == 0 {
		return nil, errors.New("MTC mirror preparation requires authenticated configuration and a key password")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if previous.Validate() != nil {
		return nil, errors.New("previous MTC authority configuration is invalid")
	}
	service, err := parseMTCLabConfig(serviceJSON)
	if err != nil {
		return nil, errors.New("MTC replacement mirror configuration cannot be parsed")
	}
	valid, err := service.validate()
	if service.LastLogNumber != previous.MTC.LastLogNumber {
		return nil, errors.New("MTC replacement mirror must retain the log family range")
	}
	if service.MaxEntries != previous.MTC.MaxEntries || service.FencedProtocol != isSQLAuthorityStore(previous.DB) {
		return nil, errors.New("MTC replacement mirror must retain the journal capacity and protocol mode")
	}
	if err != nil || service.Role != "mirror" || !bytes.Equal(service.CAID, previous.MTC.CAID) ||
		service.LogNumber != previous.MTC.LogNumber || !bytes.Equal(service.CAPublic, previous.MTC.CAPublic) ||
		bytes.Equal(service.MirrorID, previous.MTC.MirrorID) {
		return nil, errors.New("MTC replacement mirror must retain the CA and log with a distinct cosigner ID")
	}
	oldName, err := certificate.Name(previous.MTC.MirrorID)
	if err != nil {
		return nil, err
	}
	oldPublic, err := mldsa.NewPublicKey(mldsa.MLDSA44(), previous.MTC.MirrorPublic)
	if err != nil {
		return nil, errors.New("previous MTC mirror key is invalid")
	}
	var familyNumber uint16
	var familyHead checkpoint.State
	if previous.MTC.LastLogNumber != 0 {
		owner, number, head, preflightErr := openMTCMirrorFamilyPreflight(ctx, previous)
		if preflightErr != nil {
			return nil, preflightErr
		}
		defer func() { err = errors.Join(err, owner.Shutdown()) }()
		familyNumber, familyHead = number, head
		oldNote, readErr := mirror.ReadFamilyCheckpoint(ctx, service.MirrorLogPath, service.MirrorStatePath,
			valid.origin, valid.caName, oldName, valid.caPublic, oldPublic,
			service.LastLogNumber, service.MaxEntries, service.MaxBatch, number)
		if readErr != nil {
			return nil, errors.Join(errors.New("MTC previous mirror checkpoint is unavailable"), readErr)
		}
		if err := verifyMTCMirrorChangeNote(previous.MTC, head, oldNote); err != nil {
			return nil, err
		}
	}
	signer, closeSigner, err := mtcLabMirrorSigner(service.MirrorSigningKey, password,
		valid.mirrorName, valid.mirrorPublic)
	if err != nil {
		return nil, err
	}
	if closeSigner != nil {
		defer func() { err = errors.Join(err, closeSigner()) }()
	}
	if familyNumber != 0 {
		head, _, replaceErr := mirror.ReplaceFamilySigner(ctx, service.MirrorLogPath, service.MirrorStatePath,
			valid.origin, valid.caName, valid.caPublic, signer, service.LastLogNumber,
			service.MaxEntries, service.MaxBatch, familyNumber, oldName, oldPublic)
		if replaceErr != nil {
			return nil, errors.Join(errors.New("MTC mirror preparation was not confirmed; inspect its stored checkpoint"), replaceErr)
		}
		if head != familyHead {
			return nil, errors.New("MTC mirror signer changed but its head differs from the authority; inspect both stores")
		}
		return mirror.ReadPreparedFamilyCheckpoint(ctx, service.MirrorLogPath, service.MirrorStatePath,
			valid.origin, valid.caName, valid.mirrorName, valid.caPublic, valid.mirrorPublic,
			service.LastLogNumber, service.MaxEntries, service.MaxBatch, familyNumber)
	}
	head, _, err := mirror.ReplaceSigner(ctx, service.MirrorLogPath, service.MirrorStatePath,
		valid.origin, valid.caName, valid.caPublic, signer, service.MaxEntries, service.MaxBatch, oldName, oldPublic)
	if err != nil {
		return nil, err
	}
	if head.Size == 0 {
		return nil, nil
	}
	replica, err := mirror.Open(service.MirrorLogPath, service.MirrorStatePath, valid.origin,
		valid.caName, valid.caPublic, signer, service.MaxEntries, service.MaxBatch)
	if err != nil {
		return nil, errors.New("MTC mirror signer changed but its checkpoint could not be reopened")
	}
	defer func() { err = errors.Join(err, replica.Close()) }()
	note, err = replica.CheckpointNote()
	if err != nil {
		return nil, errors.New("MTC mirror signer changed but its checkpoint could not be read")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return note, nil
}

// ReadPreparedMTCMirrorCheckpoint reads a completed preparation's stored public
// note using authenticated service configuration. Stop all mirror writers first.
// It needs no password, private key or network access and performs no mutation.
func ReadPreparedMTCMirrorCheckpoint(ctx context.Context, serviceJSON []byte) ([]byte, error) {
	service, err := parseMTCLabConfig(serviceJSON)
	if err != nil {
		return nil, errors.New("MTC mirror observation configuration cannot be parsed")
	}
	valid, err := service.validate()
	if err != nil || service.Role != "mirror" {
		return nil, errors.New("MTC mirror observation configuration is invalid")
	}
	if service.LastLogNumber != 0 {
		return mirror.ReadCurrentPreparedFamilyCheckpoint(ctx, service.MirrorLogPath, service.MirrorStatePath,
			valid.origin, valid.caName, valid.mirrorName, valid.caPublic, valid.mirrorPublic,
			service.LastLogNumber, service.MaxEntries, service.MaxBatch)
	}
	return mirror.ReadPreparedCheckpoint(ctx, service.MirrorStatePath, valid.origin,
		valid.caName, valid.mirrorName, valid.caPublic, valid.mirrorPublic)
}
