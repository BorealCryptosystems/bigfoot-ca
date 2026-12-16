// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/http"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func handleSignSubtree(w http.ResponseWriter, r *http.Request,
	replica *mirror.Replica, admission *admission,
) {
	if !admission.enter(w, r) {
		return
	}
	defer admission.leave()
	if r.Header.Get("Content-Encoding") != "" {
		http.Error(w, "invalid encoding", http.StatusBadRequest)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, admission.limits.MaxBodyBytes)
	defer r.Body.Close()
	data, err := io.ReadAll(r.Body)
	if err != nil {
		writeDecodeError(w, err)
		return
	}
	separator := bytes.Index(data, []byte("\n\n"))
	if separator < 0 {
		http.Error(w, "invalid subtree", http.StatusBadRequest)
		return
	}
	lines := strings.Split(string(data[:separator]), "\n")
	if len(lines) < 2 || len(lines) > 65 {
		http.Error(w, "invalid subtree", http.StatusBadRequest)
		return
	}
	rangeParts := strings.Split(lines[0], " ")
	if len(rangeParts) != 3 || rangeParts[0] != "subtree" {
		http.Error(w, "invalid range", http.StatusBadRequest)
		return
	}
	start, okStart := canonicalUint(rangeParts[1])
	end, okEnd := canonicalUint(rangeParts[2])
	if !okStart || !okEnd || !merkle.ValidSubtree(start, end) || start == end {
		http.Error(w, "invalid range", http.StatusBadRequest)
		return
	}
	decodeHash := func(line string) (merkle.Hash, bool) {
		var hash merkle.Hash
		raw, err := base64.StdEncoding.Strict().DecodeString(line)
		if err != nil || len(raw) != 32 || base64.StdEncoding.EncodeToString(raw) != line {
			return hash, false
		}
		copy(hash[:], raw)
		return hash, true
	}
	subtree, ok := decodeHash(lines[1])
	if !ok {
		http.Error(w, "invalid subtree hash", http.StatusBadRequest)
		return
	}
	proof := make([]merkle.Hash, 0, len(lines)-2)
	for _, line := range lines[2:] {
		hash, valid := decodeHash(line)
		if !valid {
			http.Error(w, "invalid proof", http.StatusBadRequest)
			return
		}
		proof = append(proof, hash)
	}
	note := data[separator+2:]
	noteSeparator := bytes.Index(note, []byte("\n\n"))
	if noteSeparator < 0 ||
		strings.Count(string(bytes.TrimSuffix(note[noteSeparator+2:], []byte{'\n'})), "\n") != 0 {
		http.Error(w, "invalid reference checkpoint", http.StatusBadRequest)
		return
	}
	origin, _, _ := replica.Identity()
	mirrorName, mirrorPublic := replica.MirrorIdentity()
	reference, referenceSignature, err := cosign.ParseCheckpointNote(note,
		origin, mirrorName, mirrorPublic)
	if err != nil {
		http.Error(w, "invalid reference signature", http.StatusForbidden)
		return
	}
	signature, err := replica.SignSubtree(reference, referenceSignature,
		start, end, subtree, proof)
	if err != nil {
		http.Error(w, "invalid subtree proof", http.StatusUnprocessableEntity)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, base64.StdEncoding.EncodeToString(signature.Bytes)+"\n")
}
