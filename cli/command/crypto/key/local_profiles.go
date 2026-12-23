// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package key

import (
	"bytes"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"unicode"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

// This bound covers an encrypted, two-component PKCS#8 or public SPKI
// (including PEM armor), and limits work on untrusted key input.
const maxProfileFile = 16 * 1024

func readRegular(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("expected a bounded regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) || !current.Mode().IsRegular() {
		return nil, errors.Join(errors.New("file changed while opening"), f.Close())
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	err = errors.Join(err, f.Close())
	if err != nil || int64(len(data)) > limit {
		clear(data)
		return nil, errors.Join(errors.New("invalid input file"), err)
	}
	return data, nil
}

func profilePassword(ctx *cli.Context) ([]byte, error) {
	path := ctx.String("password-file")
	if path == "" {
		return ui.PromptPassword("Enter the private key password", ui.WithValidateNotEmpty())
	}
	b, err := readRegular(path, maxProfileFile)
	if err != nil {
		return nil, err
	}
	password := bytes.TrimRightFunc(b, unicode.IsSpace)
	clear(b[len(password):])
	if len(password) == 0 {
		return nil, errors.New("empty private key password")
	}
	return password, nil
}

func checkNewPaths(paths ...string) error {
	seen := make(map[string]bool)
	for _, name := range paths {
		if name == "" || name == "-" {
			return errors.New("a new output file is required")
		}
		path, err := filepath.Abs(name)
		if err != nil {
			return err
		}
		if seen[path] {
			return errors.New("output files must be distinct")
		}
		seen[path] = true
		if _, err = os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return errors.New("output must be a new file")
		}
	}
	return nil
}

// Never truncate, follow a destination symlink, or remove an existing object.
// On a late I/O error, leave the new file for the operator to inspect.
func writeExclusive(name string, b []byte) error {
	if name == "" || name == "-" {
		return errors.New("a new output file is required")
	}
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	n, err := f.Write(b)
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return fmt.Errorf("new output may be incomplete: %w", err)
	}
	return nil
}

// CreateProfilePair handles exact ML-KEM, composite KEM and RFC 10073 profile
// names. A recognized but unavailable algorithm never reaches generic keygen.
func CreateProfilePair(ctx *cli.Context, pubPath, privPath string) (bool, error) {
	name := ctx.String("kty")
	kem := mlkem.Profile(name)
	sig, sigErr := composite.ProfileFromName(name)
	if _, err := kem.OID(); err != nil && sigErr != nil {
		return false, nil
	}
	if sigErr == nil && !sig.Available() || sigErr != nil && !kem.Available() {
		return true, errors.New("requested profile is unavailable in this build")
	}
	for _, flag := range []string{"no-password", "insecure", "force", "from-jwk", "curve", "size"} {
		if ctx.IsSet(flag) {
			return true, fmt.Errorf("--%s is incompatible with this profile", flag)
		}
	}
	if err := checkNewPaths(pubPath, privPath); err != nil {
		return true, err
	}
	password, err := profilePassword(ctx)
	if err != nil {
		return true, err
	}
	defer clear(password)
	var spki []byte
	if sigErr == nil {
		spki, err = localkey.CreateEncrypted(privPath, sig, password)
	} else {
		spki, err = createKEM(privPath, kem, password)
	}
	if err != nil {
		return true, err
	}
	encoded := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})
	if err = writeExclusive(pubPath, encoded); err != nil {
		return true, fmt.Errorf("encrypted private key saved, public output failed: %w", err)
	}
	return true, nil
}

func createKEM(path string, profile mlkem.Profile, password []byte) ([]byte, error) {
	if len(password) == 0 {
		return nil, errors.New("empty private key password")
	}
	k, err := mlkem.Generate(profile)
	if err != nil {
		return nil, err
	}
	defer k.Destroy()
	pub, err := k.PublicKey()
	if err != nil {
		return nil, err
	}
	spki, err := mlkem.MarshalSPKI(pub)
	if err != nil {
		return nil, err
	}
	block, err := pemutil.Serialize(k, pemutil.WithPassword(password))
	if err != nil {
		return nil, err
	}
	if block.Type != "ENCRYPTED PRIVATE KEY" {
		clear(block.Bytes)
		return nil, errors.New("KEM private key encryption required")
	}
	if err = writeExclusive(path, pem.EncodeToMemory(block)); err != nil {
		return nil, err
	}
	return spki, nil
}

// PEM parsing for the local holder. A composite signing key remains behind
// its restricted localkey handle. Only CA code binds an issuer identity.
func parseLocalPEM(ctx *cli.Context, name string, b []byte, first bool) (any, error) {
	opts := []pemutil.Options{pemutil.WithFilename(name)}
	if first {
		opts = append(opts, pemutil.WithFirstBlock())
	}
	if bytes.HasPrefix(b, []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----")) {
		password, err := profilePassword(ctx)
		if err != nil {
			return nil, err
		}
		defer clear(password)
		if signer, err := localkey.ParseEncrypted(b, password); err == nil {
			return signer, nil
		}
		opts = append(opts, pemutil.WithPassword(password))
	} else if file := ctx.String("password-file"); file != "" {
		opts = append(opts, pemutil.WithPasswordFile(file))
	}
	k, err := pemutil.Parse(b, opts...)
	if err != nil {
		return nil, err
	}
	switch k := k.(type) {
	case *mlkem.PrivateKey:
		block, rest := pem.Decode(b)
		if block == nil || block.Type != "ENCRYPTED PRIVATE KEY" || !pemutil.IsProtectedKEMEnvelope(block.Bytes) || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
			k.Destroy()
			return nil, errors.New("a single encrypted PKCS#8 KEM key is required")
		}
	case *mlkem.PublicKey, *composite.PublicKey:
		block, rest := pem.Decode(b)
		if block == nil || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
			return nil, errors.New("a single SPKI is required")
		}
	}
	if first {
		return keyutil.ExtractKey(k)
	}
	return k, nil
}

func destroyLocal(k any) {
	if private, ok := k.(*mlkem.PrivateKey); ok {
		private.Destroy()
	}
}

func publicFromLocal(k any) (any, error) {
	if signer, ok := k.(*localkey.Signer); ok {
		return signer.PublicKey(), nil
	}
	return keyutil.PublicKey(k)
}

func profileSPKI(k any) ([]byte, bool, error) {
	switch pub := k.(type) {
	case *mlkem.PublicKey:
		der, err := mlkem.MarshalSPKI(pub)
		return der, true, err
	case *composite.PublicKey:
		der, err := composite.MarshalSubjectPublicKeyInfo(pub, composite.DERLimits{
			MaxBytes: 4096, MaxDepth: 8, MaxElements: 32,
		})
		return der, true, err
	default:
		return nil, false, nil
	}
}

func inspectProfile(k any) (bool, error) {
	var name, role string
	switch key := k.(type) {
	case *mlkem.PrivateKey:
		name, role = string(key.Profile()), "private decapsulation"
	case *mlkem.PublicKey:
		name, role = string(key.Profile()), "public encapsulation"
	case *localkey.Signer:
		name, _ = key.Profile().Name()
		role = "private composite signing"
	case *composite.PublicKey:
		name, _ = key.Profile().Name()
		role = "public composite verification"
	default:
		return false, nil
	}
	pub, err := publicFromLocal(k)
	if err != nil {
		return true, err
	}
	fp, err := keyutil.Fingerprint(pub)
	if err != nil {
		return true, err
	}
	_, err = fmt.Printf("Profile: %s\nRole: %s\nFingerprint: %s\n", name, role, fp)
	return true, err
}
