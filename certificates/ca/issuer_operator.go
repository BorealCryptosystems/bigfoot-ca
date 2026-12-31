// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/racut"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

// IssuerLocalDeclaration is accepted only over the operator's private socket.
// Credentials are resolved by the running service. Never send credentials.
type IssuerLocalDeclaration struct {
	Alias         string            `json:"alias"`
	AnchorFile    string            `json:"anchorFile,omitempty"`
	Fingerprint   string            `json:"fingerprint,omitempty"`
	PublicKeyFile string            `json:"publicKeyFile,omitempty"`
	Source        *IssuerSourceFile `json:"source,omitempty"`
	Generate      string            `json:"generate,omitempty"`
}
type localAnchor struct {
	file   string
	digest registry.Digest
}
type localSigner struct {
	entry   IssuerSourceFile
	spki    []byte
	profile decision.Algorithm
}
type planService struct {
	owner    *LocalIssuerService
	plan     *config.IssuerPlan
	listener net.Listener
	lock     sync.Mutex
	roots    map[string]localAnchor
	keys     map[string]localSigner
}

func safePlanName(name string) bool {
	if len(name) == 0 || len(name) > registry.MaxProvisionerBytes || name == "." || name == ".." {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}

func publicHex(d registry.Digest) string { return hex.EncodeToString(d[:]) }

func localEndpoint(path string) error {
	if !issuerFilePath(path) {
		return ErrIssuerServiceFile
	}
	dir := filepath.Dir(path)
	real, err := filepath.EvalSymlinks(dir)
	if err != nil || real != dir {
		return ErrIssuerServiceFile
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || !operatorOwns(info) {
		return ErrIssuerServiceFile
	}
	return nil
}

func (s *LocalIssuerService) startOperator(plan *config.IssuerPlan) error {
	path := s.document.OperatorSocket
	if s.administration == nil || localEndpoint(path) != nil {
		return ErrIssuerServiceFile
	}
	if s.witness == nil {
		return ErrIssuerServiceFile
	}
	roots, keys, err := s.witness.doc.Checkpoint.inventory()
	if err != nil {
		return err
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return ErrIssuerServiceFile
	}
	if os.Chmod(path, 0600) != nil {
		listener.Close()
		return ErrIssuerServiceFile
	}
	p := &planService{owner: s, plan: plan, listener: listener, roots: roots, keys: keys}
	if err = s.administration.AttachIssuerPlans(p.execute); err != nil {
		listener.Close()
		return err
	}
	s.operator = p
	go p.serve()
	return nil
}

func (p *planService) serve() {
	for {
		conn, err := p.listener.Accept()
		if err != nil {
			return
		}
		p.exchange(conn)
	}
}

func (p *planService) exchange(conn net.Conn) {
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(p.owner.document.AdmissionWaitSeconds)*time.Second)
	defer cancel()
	due, _ := ctx.Deadline()
	if conn.SetDeadline(due) != nil {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(conn, config.MaxConfigurationFileSize+1))
	if err != nil || len(raw) > config.MaxConfigurationFileSize {
		return
	}
	defer clear(raw)
	var in IssuerLocalDeclaration
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if checkIssuerJSON(raw) != nil || dec.Decode(&in) != nil {
		return
	}
	ref, err := p.declare(ctx, in)
	if err != nil {
		return
	}
	_, _ = io.WriteString(conn, publicHex(ref))
}

// DeclareIssuerLocal joins an existing owner. No database is opened here.
func DeclareIssuerLocal(ctx context.Context, path string, in IssuerLocalDeclaration) (string, error) {
	if ctx == nil || localEndpoint(path) != nil {
		return "", ErrIssuerServiceFile
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0600 || !operatorOwns(info) {
		return "", ErrIssuerServiceFile
	}
	conn, err := new(net.Dialer).DialContext(ctx, "unix", path)
	if err != nil {
		return "", ErrIssuerServiceFile
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if json.NewEncoder(conn).Encode(in) != nil || conn.(*net.UnixConn).CloseWrite() != nil {
		return "", ErrIssuerServiceFile
	}
	raw, err := io.ReadAll(io.LimitReader(conn, 65))
	if err != nil || !issuerAdminDigest(string(raw)) {
		return "", ErrIssuerServiceFile
	}
	return string(raw), nil
}

func localAnchorDigest(path string) ([]byte, registry.Digest, error) {
	raw, err := readIssuerFile(path, composite.MaxTransportPEMObjectBytes)
	if err != nil {
		return nil, registry.Digest{}, err
	}
	raw = bytes.TrimSpace(raw)
	b, rest := pem.Decode(raw)
	if b == nil || b.Type != "CERTIFICATE" || len(b.Headers) != 0 || len(rest) != 0 || !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----")) || bytes.Count(raw, []byte("-----BEGIN ")) != 1 {
		return nil, registry.Digest{}, ErrIssuerServiceFile
	}
	return b.Bytes, sha256.Sum256(b.Bytes), nil
}

func (p *planService) declare(ctx context.Context, in IssuerLocalDeclaration) (ref registry.Digest, err error) {
	release, err := p.owner.borrow(ctx)
	if err != nil {
		return ref, err
	}
	defer release()
	p.lock.Lock()
	defer p.lock.Unlock()
	if !safePlanName(in.Alias) {
		return ref, registry.ErrInvalid
	}
	if in.AnchorFile != "" {
		if in.Source != nil || in.PublicKeyFile != "" || in.Generate != "" {
			return ref, registry.ErrInvalid
		}
		der, d, err := localAnchorDigest(in.AnchorFile)
		if err != nil || publicHex(d) != in.Fingerprint {
			return ref, registry.ErrInvalid
		}
		if prior, ok := p.roots[in.Alias]; ok {
			if prior.digest != d || prior.file != in.AnchorFile {
				return ref, registry.ErrConflict
			}
			return d, nil
		}
		if len(p.roots) >= registry.MaxPlanIssuers {
			return ref, registry.ErrInvalid
		}
		if err = p.owner.store.PinAnchor(der, d, time.Now().UTC()); err != nil {
			return ref, err
		}
		if err = p.owner.witness.declare(in.Alias, &issuerRootPin{in.AnchorFile, d}, nil); err != nil {
			return ref, err
		}
		p.roots[in.Alias] = localAnchor{in.AnchorFile, d}
		return d, nil
	}
	if in.Source == nil || in.Fingerprint != "" || (in.PublicKeyFile == "") == (in.Generate == "") || len(p.keys) >= registry.MaxPlanIssuers {
		return ref, registry.ErrInvalid
	}
	if _, ok := p.keys[in.Alias]; ok {
		return ref, registry.ErrConflict
	}
	entry := *in.Source
	var spki []byte
	if in.Generate != "" {
		if p.owner.document.RegistryDatabase != nil || entry.Token != nil || entry.Local != nil || entry.Software == nil {
			return ref, registry.ErrInvalid
		}
		spki, err = generatePlanKey(in.Generate, *entry.Software)
	} else {
		spki, err = initialIssuerSPKI(in.PublicKeyFile)
	}
	if err != nil {
		return ref, err
	}
	_, profile, err := decision.ParseSigningKey(spki)
	if err != nil || initialIssuerRoles(spki, p.owner.document.OtherRoles) != nil {
		return ref, registry.ErrConflict
	}
	resources := &LocalIssuerService{pool: p.owner.providerPool()}
	defer func() { err = errors.Join(err, resources.Close()) }()
	reader, err := newIssuerSourceReader(resources, p.owner.document.TokenManagers)
	if err != nil {
		return ref, err
	}
	defer reader.clearSecrets()
	local := entry
	local.LocalKeyRef = ""
	src, err := reader.source(ctx, local, profile, spki, 0)
	if err != nil {
		return ref, err
	}
	pin := publicHex(src.Reference())
	if entry.LocalKeyRef != "" && entry.LocalKeyRef != pin {
		return ref, registry.ErrConflict
	}
	src, err = src.BindIssuer(src.Reference(), spki)
	if err != nil {
		return ref, err
	}
	if entry.KeyRef != "" && entry.KeyRef != publicHex(src.Reference()) {
		return ref, registry.ErrConflict
	}
	entry.LocalKeyRef, entry.KeyRef = pin, publicHex(src.Reference())
	// Common identities deliberately omit local paths. A second local
	// resolution must not shadow an active or previously declared binding.
	for _, prior := range p.owner.document.Sources {
		if prior.KeyRef == entry.KeyRef {
			return ref, registry.ErrConflict
		}
	}
	for _, prior := range p.keys {
		if prior.entry.KeyRef == entry.KeyRef {
			return ref, registry.ErrConflict
		}
	}
	if err = src.CheckPublicIdentity(spki); err != nil {
		return ref, err
	}
	if err = p.owner.witness.declare(in.Alias, nil, &issuerKeyPin{entry, spki}); err != nil {
		return ref, err
	}
	p.keys[in.Alias] = localSigner{entry, spki, profile}
	return src.Reference(), nil
}

func generatePlanKey(name string, key IssuerFileKey) ([]byte, error) {
	if !issuerFilePath(key.Reference) {
		return nil, registry.ErrInvalid
	}
	reader := issuerSourceReader{}
	defer reader.clearSecrets()
	pass, err := reader.password(key.PasswordFile)
	if err != nil {
		return nil, err
	}
	kind, curve, size := "AKP", name, 0
	switch name {
	case "P-256", "P-384", "P-521":
		kind = "EC"
	case "Ed25519":
		kind = "OKP"
	case "RSA-2048", "RSA-3072", "RSA-4096":
		kind, curve, size = "RSA", "", map[string]int{"RSA-2048": 2048, "RSA-3072": 3072, "RSA-4096": 4096}[name]
	default:
		if !(decision.Algorithm{Name: name}).ValidSigner() {
			return nil, registry.ErrInvalid
		}
	}
	racut.Mark("key-before-generation")
	signer, err := keyutil.GenerateSigner(kind, curve, size)
	if err != nil {
		return nil, registry.ErrInvalid
	}
	racut.Mark("key-generated")
	pub, err := pemutil.Serialize(signer.Public())
	if err != nil || pub.Type != "PUBLIC KEY" {
		return nil, registry.ErrInvalid
	}
	if _, _, err = decision.ParseSigningKey(pub.Bytes); err != nil {
		return nil, err
	}
	enc, err := pemutil.Serialize(signer, pemutil.WithPKCS8(true), pemutil.WithPassword(pass))
	if err != nil || enc.Type != "ENCRYPTED PRIVATE KEY" {
		return nil, ErrIssuerServiceFile
	}
	defer clear(enc.Bytes)
	f, err := os.OpenFile(key.Reference, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, ErrIssuerServiceFile
	}
	racut.Mark("key-file-created")
	err = pem.Encode(f, enc)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return nil, ErrIssuerServiceFile
	}
	racut.Mark("key-file-synced")
	return pub.Bytes, nil
}
