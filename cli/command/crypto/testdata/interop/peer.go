// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Command peer exchanges synthetic keys and KEM results with the independent
// Java driver over private pipes. Never redirect this protocol to a log.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"os"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/compositekem"
)

func send(data []byte) {
	if len(data) == 0 || len(data) > 16384 {
		panic("invalid frame size")
	}
	if err := binary.Write(os.Stdout, binary.BigEndian, uint32(len(data))); err != nil {
		panic("output error")
	}
	if _, err := os.Stdout.Write(data); err != nil {
		panic("output error")
	}
}

func receive() []byte {
	var size uint32
	if binary.Read(os.Stdin, binary.BigEndian, &size) != nil || size == 0 || size > 16384 {
		panic("invalid frame")
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(os.Stdin, data); err != nil {
		panic("input error")
	}
	return data
}

func equalSecret(secret, reference []byte) bool {
	digest := sha256.Sum256(secret)
	return len(secret) == 32 && bytes.Equal(digest[:], reference)
}

func exchange(profile compositekem.Profile) error {
	oid, err := profile.OID()
	if err != nil {
		return err
	}
	send([]byte(oid.String()))
	key, err := compositekem.Generate(profile)
	if err != nil {
		return err
	}
	defer key.Destroy()
	public, err := key.PublicKey()
	if err != nil {
		return err
	}
	spki, err := compositekem.MarshalSPKI(public)
	if err != nil {
		return err
	}
	send(spki)
	private, err := compositekem.MarshalPKCS8(key)
	if err != nil {
		return err
	}
	defer clear(private)
	send(private)
	otherSPKI := receive()
	otherPublic, err := compositekem.ParseSPKI(otherSPKI)
	if err != nil || otherPublic.Profile() != profile {
		return compositekem.ErrKey
	}
	otherPrivate := receive()
	defer clear(otherPrivate)
	ciphertext := receive()
	digest := receive()
	secret, err := compositekem.Decapsulate(key, ciphertext)
	defer clear(secret)
	if err != nil || !equalSecret(secret, digest) {
		return compositekem.ErrCiphertext
	}
	out, ss, err := compositekem.Encapsulate(otherPublic)
	defer clear(ss)
	if err != nil {
		return err
	}
	expected := sha256.Sum256(ss)
	send(out)
	send(expected[:])
	// Test private encoding independently of the SPKI and wire exchanges.
	imported, err := compositekem.ParsePKCS8(otherPrivate)
	if err != nil {
		send([]byte("unsupported"))
		return nil
	}
	defer imported.Destroy()
	original, err := imported.PublicKey()
	if err != nil {
		return err
	}
	encoded, err := compositekem.MarshalSPKI(original)
	if err != nil || !bytes.Equal(encoded, otherSPKI) {
		return compositekem.ErrKey
	}
	recovered, err := compositekem.Decapsulate(imported, out)
	defer clear(recovered)
	if err != nil || !equalSecret(recovered, expected[:]) {
		return compositekem.ErrCiphertext
	}
	send([]byte("ok"))
	return nil
}

func main() {
	for _, profile := range compositekem.Profiles() {
		if err := exchange(profile); err != nil {
			fmt.Fprintln(os.Stderr, profile, "exchange failed", err)
			os.Exit(1)
		}
	}
}
