// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mirror

import (
	"bytes"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func (r *Replica) Identity() (string, string, *mldsa.PublicKey) {
	if r == nil {
		return "", "", nil
	}
	return r.origin, r.caName, r.caPublic
}

// HasEntry checks one exact durable log entry without exposing it to a caller.
// The public distribution uses it to validate a checkpoint prefix before
// promoting that prefix to anonymous readers.
func (r *Replica) HasEntry(index uint64) bool {
	if r == nil || r.log == nil {
		return false
	}
	entry, err := r.log.Entry(index)
	return err == nil && len(entry) != 0
}

func (r *Replica) MirrorIdentity() (string, *mldsa.PublicKey) {
	if r == nil || r.mirrorPublic() == nil {
		return "", nil
	}
	return r.mirrorName(), r.mirrorPublic()
}

func (r *Replica) NoteLine(signature cosign.Signature) ([]byte, error) {
	if r == nil || r.mirrorPublic() == nil {
		return nil, ErrReplica
	}
	if signature.Name != r.mirrorName() {
		return nil, ErrReplica
	}
	return cosign.NoteLine(r.mirrorName(), r.mirrorPublic().Bytes(), signature.Timestamp, signature.Bytes)
}

// CheckpointNote returns only the fully mirrored checkpoint. A pending
// checkpoint and its entries are never presented as a signed mirror view.
func (r *Replica) CheckpointNote() ([]byte, error) {
	return r.checkpointNote(nil)
}

// PublicCheckpointNote includes a local reattestation, when available.
// Private monitoring and issuance continue to use the original receipt.
func (r *Replica) PublicCheckpointNote() ([]byte, bool, error) {
	var refreshed bool
	note, err := r.checkpointNote(&refreshed)
	return note, refreshed, err
}

func (r *Replica) checkpointNote(refreshed *bool) ([]byte, error) {
	if r == nil || r.state == nil || r.log == nil || r.mirrorPublic() == nil {
		return nil, ErrReplica
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var caSignature, mirrorSignature cosign.Signature
	state, err := r.State()
	if err != nil || state.Size == 0 {
		return nil, ErrReplica
	}
	err = r.read(func(tx database.ReadTransaction) error {
		meta := metaBucket
		var decodeErr error
		storedCASignature, storedCASignatureErr := mirrorRecord(tx, meta, caSignatureKey)
		if storedCASignatureErr != nil {
			return storedCASignatureErr
		}
		caSignature, decodeErr = decodeSignature(r.caName, storedCASignature)
		if decodeErr != nil {
			return decodeErr
		}
		storedMirrorSignature, storedMirrorSignatureErr := mirrorRecord(tx, meta, mirrorSignatureKey)
		if storedMirrorSignatureErr != nil {
			return storedMirrorSignatureErr
		}
		mirrorSignature, decodeErr = decodeSignature(r.mirrorName(),
			storedMirrorSignature)
		return decodeErr
	})
	if err != nil || cosign.Verify(r.caPublic, caSignature, r.origin,
		0, state.Size, state.Root) != nil ||
		cosign.Verify(r.mirrorPublic(), mirrorSignature, r.origin,
			0, state.Size, state.Root) != nil {
		return nil, ErrReplica
	}
	root, err := r.log.RootAt(state.Size)
	if err != nil || root != state.Root {
		return nil, ErrReplica
	}
	if refreshed != nil && r.refresh != nil && r.refresh.state == state {
		*refreshed = true
		caSignature = r.refresh.ca
		mirrorSignature = r.refresh.mirror
	}
	note, err := cosign.NoteText(r.origin, state.Size, state.Root)
	if err != nil {
		return nil, err
	}
	caLine, err := cosign.NoteLine(r.caName, r.caPublic.Bytes(),
		caSignature.Timestamp, caSignature.Bytes)
	if err != nil {
		return nil, err
	}
	mirrorLine, err := r.NoteLine(mirrorSignature)
	if err != nil {
		return nil, err
	}
	var output bytes.Buffer
	output.Grow(len(note) + 1 + len(caLine) + len(mirrorLine))
	output.Write(note)
	output.WriteByte('\n')
	output.Write(caLine)
	output.Write(mirrorLine)
	return output.Bytes(), nil
}

// A borrowed historical reader retains only the public cosigner identity.
// Legacy replicas continue to obtain that identity from their active signer.
func (r *Replica) mirrorName() string {
	if r == nil {
		return ""
	}
	if r.publicKey != nil {
		return r.publicName
	}
	return r.signer.PublicName()
}

func (r *Replica) mirrorPublic() *mldsa.PublicKey {
	if r == nil {
		return nil
	}
	if r.publicKey != nil {
		return r.publicKey
	}
	return r.signer.Public()
}
