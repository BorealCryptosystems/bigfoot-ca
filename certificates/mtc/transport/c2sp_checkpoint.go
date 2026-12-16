// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func canonicalUint(text string) (uint64, bool) {
	if text == "" || (len(text) > 1 && text[0] == '0') {
		return 0, false
	}
	value, err := strconv.ParseUint(text, 10, 64)
	return value, err == nil && strconv.FormatUint(value, 10) == text
}

func readCheckpointRequest(data []byte, replica *mirror.Replica) (
	checkpoint.Candidate, []merkle.Hash, cosign.Signature, uint64, error,
) {
	separator := bytes.Index(data, []byte("\n\n"))
	if separator < 0 {
		return checkpoint.Candidate{}, nil, cosign.Signature{}, 0, errInput
	}
	proofLines := strings.Split(string(data[:separator]), "\n")
	if len(proofLines) == 0 || len(proofLines) > 64 ||
		!strings.HasPrefix(proofLines[0], "old ") {
		return checkpoint.Candidate{}, nil, cosign.Signature{}, 0, errInput
	}
	oldSize, ok := canonicalUint(strings.TrimPrefix(proofLines[0], "old "))
	if !ok {
		return checkpoint.Candidate{}, nil, cosign.Signature{}, 0, errInput
	}
	proof := make([]merkle.Hash, 0, len(proofLines)-1)
	for _, line := range proofLines[1:] {
		raw, err := base64.StdEncoding.Strict().DecodeString(line)
		if err != nil || len(raw) != 32 || base64.StdEncoding.EncodeToString(raw) != line {
			return checkpoint.Candidate{}, nil, cosign.Signature{}, 0, errInput
		}
		var hash merkle.Hash
		copy(hash[:], raw)
		proof = append(proof, hash)
	}
	origin, caName, caPublic := replica.Identity()
	state, signature, err := cosign.ParseCheckpointNote(data[separator+2:],
		origin, caName, caPublic)
	if err != nil {
		return checkpoint.Candidate{}, nil, cosign.Signature{}, 0, err
	}
	previous, err := replica.State()
	if err != nil {
		return checkpoint.Candidate{}, nil, cosign.Signature{}, 0, err
	}
	candidate := checkpoint.Candidate{
		State: state, PreviousSize: previous.Size, PreviousRoot: previous.Root,
	}
	return candidate, proof, signature, oldSize, nil
}

func handleAddCheckpoint(w http.ResponseWriter, r *http.Request,
	replica *mirror.Replica, admission *admission,
) {
	if !admission.enter(w, r) {
		return
	}
	defer admission.leave()
	if r.Header.Get("Content-Encoding") != "" {
		http.Error(w, "invalid content type", http.StatusBadRequest)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, admission.limits.MaxBodyBytes)
	defer r.Body.Close()
	data, err := io.ReadAll(r.Body)
	if err != nil {
		writeDecodeError(w, err)
		return
	}
	if separator := bytes.Index(data, []byte("\n\n")); separator >= 0 {
		note := data[separator+2:]
		if end := bytes.IndexByte(note, '\n'); end >= 0 {
			origin, _, _ := replica.Identity()
			if string(note[:end]) != origin {
				http.NotFound(w, r)
				return
			}
		}
	}
	candidate, proof, signature, oldSize, err := readCheckpointRequest(data, replica)
	if err != nil {
		if errors.Is(err, errInput) {
			http.Error(w, "invalid checkpoint request", http.StatusBadRequest)
		} else {
			http.Error(w, "invalid checkpoint signature", http.StatusForbidden)
		}
		return
	}
	if oldSize > candidate.Size {
		http.Error(w, "invalid old size", http.StatusBadRequest)
		return
	}
	if oldSize != candidate.PreviousSize {
		w.Header().Set("Content-Type", "text/x.tlog.size")
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, strconv.FormatUint(candidate.PreviousSize, 10)+"\n")
		return
	}
	if candidate.Size == oldSize {
		if len(proof) != 0 || candidate.Root != candidate.PreviousRoot {
			http.Error(w, "inconsistent checkpoint", http.StatusUnprocessableEntity)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		return
	}
	if candidate.Validate() != nil {
		http.Error(w, "invalid checkpoint", http.StatusUnprocessableEntity)
		return
	}
	if err := replica.StageCheckpoint(candidate, proof, signature); err != nil {
		if errors.Is(err, mirror.ErrReplica) {
			http.Error(w, "inconsistent checkpoint", http.StatusUnprocessableEntity)
			return
		}
		http.Error(w, "mirror unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
}
