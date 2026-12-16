// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bufio"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func readUint8(reader io.Reader) (uint8, error) {
	var data [1]byte
	_, err := io.ReadFull(reader, data[:])
	return data[0], err
}

func readUint16(reader io.Reader) (uint16, error) {
	var data [2]byte
	_, err := io.ReadFull(reader, data[:])
	return binary.BigEndian.Uint16(data[:]), err
}

func readUint64(reader io.Reader) (uint64, error) {
	var data [8]byte
	_, err := io.ReadFull(reader, data[:])
	return binary.BigEndian.Uint64(data[:]), err
}

func mirrorInfo(w http.ResponseWriter, status int, end, next uint64) {
	w.Header().Set("Content-Type", "text/x.tlog.mirror-info")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, strconv.FormatUint(end, 10)+"\n"+
		strconv.FormatUint(next, 10)+"\n\n")
}

func readPackage(reader io.Reader, count uint64) ([][]byte, []merkle.Hash, error) {
	if count == 0 || count > 256 {
		return nil, nil, errInput
	}
	entries := make([][]byte, 0, count)
	for i := uint64(0); i < count; i++ {
		length, err := readUint16(reader)
		if err != nil {
			return nil, nil, err
		}
		if length == 0 {
			return nil, nil, errInput
		}
		entry := make([]byte, length)
		if _, err := io.ReadFull(reader, entry); err != nil {
			return nil, nil, err
		}
		entries = append(entries, entry)
	}
	numHashes, err := readUint8(reader)
	if err != nil {
		return nil, nil, err
	}
	if numHashes > 63 {
		return nil, nil, errInput
	}
	proof := make([]merkle.Hash, numHashes)
	for i := range proof {
		if _, err := io.ReadFull(reader, proof[i][:]); err != nil {
			return nil, nil, err
		}
	}
	return entries, proof, nil
}

func writeMirrorSignature(w http.ResponseWriter, replica *mirror.Replica,
	signature cosign.Signature,
) {
	line, err := replica.NoteLine(signature)
	if err != nil {
		http.Error(w, "mirror unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(line)
}

func handleAddEntries(w http.ResponseWriter, r *http.Request,
	replica *mirror.Replica, admission *admission,
) {
	if !admission.enter(w, r) {
		return
	}
	defer admission.leave()
	if r.Header.Get("Content-Type") != "application/octet-stream" ||
		(r.Header.Get("Content-Encoding") != "" &&
			r.Header.Get("Content-Encoding") != "gzip") {
		http.Error(w, "invalid encoding", http.StatusBadRequest)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, admission.limits.MaxBodyBytes)
	defer r.Body.Close()
	var source io.Reader = r.Body
	if r.Header.Get("Content-Encoding") == "gzip" {
		decoder, err := gzip.NewReader(source)
		if err != nil {
			http.Error(w, "invalid gzip", http.StatusBadRequest)
			return
		}
		defer decoder.Close()
		source = decoder
	}
	limited := &io.LimitedReader{R: source, N: admission.limits.MaxBodyBytes + 1}
	reader := bufio.NewReader(limited)
	originLength, err := readUint16(reader)
	if err != nil || originLength == 0 || originLength > 255 {
		http.Error(w, "invalid origin", http.StatusBadRequest)
		return
	}
	originBytes := make([]byte, originLength)
	if _, err := io.ReadFull(reader, originBytes); err != nil {
		http.Error(w, "invalid origin", http.StatusBadRequest)
		return
	}
	origin, _, _ := replica.Identity()
	if string(originBytes) != origin {
		http.NotFound(w, r)
		return
	}
	start, err := readUint64(reader)
	if err != nil {
		http.Error(w, "invalid start", http.StatusBadRequest)
		return
	}
	end, err := readUint64(reader)
	if err != nil || start > end {
		http.Error(w, "invalid end", http.StatusBadRequest)
		return
	}
	ticketLength, err := readUint16(reader)
	if err != nil {
		http.Error(w, "invalid ticket", http.StatusBadRequest)
		return
	}
	if _, err := io.CopyN(io.Discard, reader, int64(ticketLength)); err != nil {
		http.Error(w, "invalid ticket", http.StatusBadRequest)
		return
	}
	pending, next, found, err := replica.Pending()
	if err != nil {
		http.Error(w, "mirror unavailable", http.StatusInternalServerError)
		return
	}
	if !found {
		current, signature, signed, stateErr := replica.LatestSignature()
		if stateErr != nil {
			http.Error(w, "mirror unavailable", http.StatusInternalServerError)
			return
		}
		if signed && current.Size == end && start <= end {
			if _, err := io.Copy(io.Discard, reader); err != nil {
				writeDecodeError(w, err)
				return
			}
			if limited.N == 0 {
				http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
				return
			}
			writeMirrorSignature(w, replica, signature)
			return
		}
		if current.Size != 0 {
			mirrorInfo(w, http.StatusConflict, current.Size, current.Size)
			return
		}
		http.Error(w, "no pending checkpoint", http.StatusUnprocessableEntity)
		return
	}
	if end != pending.Size || start > next || end < next || next-start > 8192 {
		mirrorInfo(w, http.StatusConflict, pending.Size, next)
		return
	}
	completedPackages := 0
	position := start
	for position < end {
		packageEnd := (position/256 + 1) * 256
		if packageEnd > end {
			packageEnd = end
		}
		entries, proof, readErr := readPackage(reader, packageEnd-position)
		if readErr != nil {
			var bodyLimit *http.MaxBytesError
			if limited.N == 0 || errors.As(readErr, &bodyLimit) {
				http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
			} else if completedPackages > 0 &&
				(readErr == io.EOF || readErr == io.ErrUnexpectedEOF) {
				mirrorInfo(w, http.StatusAccepted, end, next)
			} else {
				http.Error(w, "incomplete package", http.StatusBadRequest)
			}
			return
		}
		if packageEnd == end {
			if _, err := reader.ReadByte(); err != io.EOF {
				var bodyLimit *http.MaxBytesError
				if limited.N == 0 || errors.As(err, &bodyLimit) {
					http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
				} else {
					http.Error(w, "trailing data", http.StatusBadRequest)
				}
				return
			}
		}
		signature, advanced, complete, applyErr := replica.AddPackage(end,
			position, entries, proof)
		if applyErr != nil {
			http.Error(w, "invalid package", http.StatusUnprocessableEntity)
			return
		}
		next = advanced
		completedPackages++
		if complete {
			writeMirrorSignature(w, replica, signature)
			return
		}
		position = packageEnd
		if position < end {
			if _, err := reader.Peek(1); err == io.EOF {
				mirrorInfo(w, http.StatusAccepted, end, next)
				return
			}
		}
	}
	if completedPackages == 0 {
		if _, err := reader.ReadByte(); err != io.EOF {
			http.Error(w, "trailing data", http.StatusBadRequest)
			return
		}
		signature, advanced, complete, applyErr := replica.AddPackage(end, start, nil, nil)
		if applyErr != nil {
			http.Error(w, "mirror unavailable", http.StatusInternalServerError)
			return
		}
		if complete {
			writeMirrorSignature(w, replica, signature)
			return
		}
		next = advanced
	}
	mirrorInfo(w, http.StatusAccepted, end, next)
}
