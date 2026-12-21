//go:build go1.27 && cgo && !nopkcs11

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package pkcs11

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/miekg/pkcs11"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// boundaryToken implements only the Cryptoki calls used by this adapter.
// It verifies adapter control flow, not interoperability with a real module.
type boundaryToken struct {
	objects              map[pkcs11.ObjectHandle]map[uint][]byte
	private              crypto.Signer
	profile              pqProfile
	query                []*pkcs11.Attribute
	selected             pkcs11.ObjectHandle
	next                 pkcs11.ObjectHandle
	state                uint
	loginCount           int
	closeCount           int
	destroyCount         int
	moduleDestroyed      bool
	version              pkcs11.Version
	label                string
	serial               string
	mechanismMissing     bool
	openSessionFails     bool
	generateFails        bool
	generatedExtractable bool
	loginFails           bool
	closeFails           bool
	destroyFails         bool
	wrongMechanismFlags  bool
	signFails            bool
	corruptSignature     bool
	signBlock            <-chan struct{}
	signEntered          chan struct{}
}

type closeRecordingP11 struct {
	P11
	called       bool
	closeEntered chan struct{}
	closeBlock   <-chan struct{}
}

func (p *closeRecordingP11) Close() error {
	if p.closeEntered != nil {
		close(p.closeEntered)
	}
	if p.closeBlock != nil {
		<-p.closeBlock
	}
	p.called = true
	return nil
}

func newBoundaryToken() *boundaryToken {
	profile, _ := parsePQProfile("ML-DSA-44")
	return &boundaryToken{
		objects: make(map[pkcs11.ObjectHandle]map[uint][]byte),
		next:    1, state: pkcs11.CKS_RO_PUBLIC_SESSION,
		version: pkcs11.Version{Major: 3, Minor: 2},
		label:   "lab", serial: "serial-1",
		profile: profile,
	}
}

func (f *boundaryToken) GetInfo() (pkcs11.Info, error) {
	return pkcs11.Info{CryptokiVersion: f.version}, nil
}
func (f *boundaryToken) Destroy()                       { f.moduleDestroyed = true }
func (*boundaryToken) GetSlotList(bool) ([]uint, error) { return []uint{7}, nil }
func (f *boundaryToken) GetTokenInfo(uint) (pkcs11.TokenInfo, error) {
	return pkcs11.TokenInfo{Label: f.label, SerialNumber: f.serial}, nil
}
func (f *boundaryToken) GetMechanismList(uint) ([]*pkcs11.Mechanism, error) {
	if f.mechanismMissing {
		return nil, nil
	}
	sign, _ := f.profile.signMechanism()
	return []*pkcs11.Mechanism{
		pkcs11.NewMechanism(f.profile.keyGenerationMechanism(), nil), sign,
	}, nil
}
func (f *boundaryToken) GetMechanismInfo(_ uint, mechanisms []*pkcs11.Mechanism) (pkcs11.MechanismInfo, error) {
	if f.wrongMechanismFlags {
		return pkcs11.MechanismInfo{}, nil
	}
	sign, _ := f.profile.signMechanism()
	switch mechanisms[0].Mechanism {
	case f.profile.keyGenerationMechanism():
		return pkcs11.MechanismInfo{Flags: pkcs11.CKF_GENERATE_KEY_PAIR}, nil
	case sign.Mechanism:
		return pkcs11.MechanismInfo{Flags: pkcs11.CKF_SIGN}, nil
	default:
		return pkcs11.MechanismInfo{}, errors.New("unsupported")
	}
}
func (f *boundaryToken) OpenSession(uint, uint) (pkcs11.SessionHandle, error) {
	if f.openSessionFails {
		return 0, errors.New("removed token")
	}
	return 1, nil
}
func (f *boundaryToken) CloseSession(pkcs11.SessionHandle) error {
	f.closeCount++
	if f.closeFails {
		return errors.New("close failed")
	}
	return nil
}
func (f *boundaryToken) GetSessionInfo(pkcs11.SessionHandle) (pkcs11.SessionInfo, error) {
	return pkcs11.SessionInfo{State: f.state}, nil
}
func (f *boundaryToken) Login(_ pkcs11.SessionHandle, _ uint, pin string) error {
	if f.loginFails {
		return errors.New("login failed with " + pin)
	}
	if pin != "test-pin" {
		return errors.New("wrong PIN")
	}
	f.loginCount++
	f.state = pkcs11.CKS_RW_USER_FUNCTIONS
	return nil
}
func (f *boundaryToken) FindObjectsInit(_ pkcs11.SessionHandle, query []*pkcs11.Attribute) error {
	f.query = query
	return nil
}
func (f *boundaryToken) FindObjects(_ pkcs11.SessionHandle, max int) ([]pkcs11.ObjectHandle, bool, error) {
	var matches []pkcs11.ObjectHandle
	for handle, values := range f.objects {
		matched := true
		for _, attribute := range f.query {
			if !bytes.Equal(values[attribute.Type], attribute.Value) {
				matched = false
				break
			}
		}
		if matched {
			matches = append(matches, handle)
		}
	}
	sort.Slice(matches, func(i, j int) bool { return matches[i] < matches[j] })
	more := len(matches) > max
	if more {
		matches = matches[:max]
	}
	return matches, more, nil
}
func (f *boundaryToken) FindObjectsFinal(pkcs11.SessionHandle) error {
	f.query = nil
	return nil
}
func (f *boundaryToken) GetAttributeValue(_ pkcs11.SessionHandle,
	object pkcs11.ObjectHandle, query []*pkcs11.Attribute,
) ([]*pkcs11.Attribute, error) {
	values, ok := f.objects[object]
	if !ok {
		return nil, errors.New("missing object")
	}
	result := make([]*pkcs11.Attribute, 0, len(query))
	for _, attribute := range query {
		value, ok := values[attribute.Type]
		if !ok {
			return nil, errors.New("missing attribute")
		}
		result = append(result, &pkcs11.Attribute{
			Type: attribute.Type, Value: append([]byte(nil), value...),
		})
	}
	return result, nil
}
func (f *boundaryToken) GenerateKeyPair(_ pkcs11.SessionHandle,
	mechanisms []*pkcs11.Mechanism, public, private []*pkcs11.Attribute,
) (pkcs11.ObjectHandle, pkcs11.ObjectHandle, error) {
	if f.generateFails {
		return 0, 0, errors.New("generation failed")
	}
	if len(mechanisms) != 1 || mechanisms[0].Mechanism != f.profile.keyGenerationMechanism() ||
		len(mechanisms[0].Parameter) != 0 ||
		!bytes.Equal(boundaryAttributes(public)[pqParameterAttribute(f.profile)],
			boundaryParameterValue(f.profile)) {
		return 0, 0, errors.New("wrong key generation mechanism or parameter set")
	}
	var publicBytes []byte
	if f.profile.kind == pqMLDSA {
		var parameters mldsa.Parameters
		switch f.profile.parameterSet {
		case parameterSetMLDSA44:
			parameters = mldsa.MLDSA44()
		case parameterSetMLDSA65:
			parameters = mldsa.MLDSA65()
		case parameterSetMLDSA87:
			parameters = mldsa.MLDSA87()
		}
		key, err := mldsa.GenerateKey(parameters)
		if err != nil {
			return 0, 0, err
		}
		f.private = key
		publicBytes = key.PublicKey().Bytes()
	} else if f.profile.kind == pqSLHDSA {
		key, err := slhdsa.GenerateKey(rand.Reader, f.profile.slh)
		if err != nil {
			return 0, 0, err
		}
		f.private = key
		publicBytes = key.PublicKey().Bytes()
	} else {
		publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return 0, 0, err
		}
		f.private = privateKey
		publicBytes = publicKey
	}
	publicObject := f.next
	privateObject := f.next + 1
	f.next += 2
	f.objects[publicObject] = boundaryAttributes(public)
	f.objects[privateObject] = boundaryAttributes(private)
	f.objects[publicObject][pkcs11.CKA_CLASS] = pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY).Value
	f.objects[privateObject][pkcs11.CKA_CLASS] = pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY).Value
	for _, handle := range []pkcs11.ObjectHandle{publicObject, privateObject} {
		f.objects[handle][pkcs11.CKA_KEY_TYPE] = pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, f.profile.keyType()).Value
	}
	f.objects[publicObject][pqPublicAttribute(f.profile)] = publicBytes
	f.objects[privateObject][pqParameterAttribute(f.profile)] = boundaryParameterValue(f.profile)
	for _, attribute := range []uint{pkcs11.CKA_LOCAL, pkcs11.CKA_ALWAYS_SENSITIVE, pkcs11.CKA_NEVER_EXTRACTABLE} {
		f.objects[privateObject][attribute] = []byte{1}
	}
	if f.generatedExtractable {
		f.objects[privateObject][pkcs11.CKA_EXTRACTABLE] = []byte{1}
	}
	return publicObject, privateObject, nil
}
func boundaryParameterValue(profile pqProfile) []byte {
	if profile.kind == pqEd25519 {
		return ed25519OIDDER
	}
	return pkcs11.NewAttribute(attributeParameterSet, profile.parameterSet).Value
}
func boundaryAttributes(attributes []*pkcs11.Attribute) map[uint][]byte {
	values := make(map[uint][]byte, len(attributes))
	for _, attribute := range attributes {
		values[attribute.Type] = append([]byte(nil), attribute.Value...)
	}
	return values
}
func (f *boundaryToken) DestroyObject(_ pkcs11.SessionHandle, object pkcs11.ObjectHandle) error {
	f.destroyCount++
	if f.destroyFails {
		return errors.New("rollback failed")
	}
	delete(f.objects, object)
	return nil
}
func (f *boundaryToken) SignInit(_ pkcs11.SessionHandle, mechanisms []*pkcs11.Mechanism,
	object pkcs11.ObjectHandle,
) error {
	want, _ := f.profile.signMechanism()
	if len(mechanisms) != 1 || mechanisms[0].Mechanism != want.Mechanism ||
		len(mechanisms[0].Parameter) != 0 {
		return errors.New("wrong signing mechanism or parameter")
	}
	if _, ok := f.objects[object]; !ok {
		return errors.New("missing signing key")
	}
	f.selected = object
	return nil
}
func (f *boundaryToken) Sign(_ pkcs11.SessionHandle, message []byte) ([]byte, error) {
	if f.signBlock != nil {
		if f.signEntered != nil {
			close(f.signEntered)
		}
		<-f.signBlock
	}
	if f.signFails || f.selected == 0 {
		return nil, errors.New("signature failed")
	}
	var options crypto.SignerOpts = &mldsa.Options{}
	if f.profile.kind == pqSLHDSA {
		options = slhdsa.SigningOptions{Profile: f.profile.slh}
	} else if f.profile.kind == pqEd25519 {
		options = crypto.Hash(0)
	}
	signature, err := f.private.Sign(rand.Reader, message, options)
	if f.corruptSignature && len(signature) > 0 {
		signature[0] ^= 0xff
	}
	return signature, err
}

func TestPQCryptokiBoundaryLifecycle(t *testing.T) {
	token := newBoundaryToken()
	backend := &pqBackend{
		tokenLabel: "lab", pin: "test-pin", loginNeeded: true,
		operationTimeout: time.Minute,
		openModule:       func(string) pqCryptoki { return token },
	}
	manager := &PKCS11{p11: &closeRecordingP11{}, pq: backend}
	request := &apiv1.CreateKeyRequest{
		Name: "pkcs11:id=01;object=issuer", SignatureAlgorithm: apiv1.MLDSA44,
	}
	response, err := manager.CreateKey(request)
	if err != nil || response.PublicKey == nil || response.CreateSignerRequest.SignatureProfile != "ML-DSA-44" {
		t.Fatalf("key generation = %v, %v", response, err)
	}
	signer, err := manager.CreateSigner(&response.CreateSignerRequest)
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("MTC cosignature")
	signature, err := signer.Sign(rand.Reader, message, &mldsa.Options{})
	if err != nil || mldsa.Verify(signer.Public().(*mldsa.PublicKey), message, signature, nil) != nil {
		t.Fatalf("empty-context ML-DSA signing failed: %v", err)
	}
	issuer := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "PKCS11 boundary issuer"},
		NotBefore: time.Unix(1_700_000_000, 0), NotAfter: time.Unix(1_800_000_000, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          []byte{1, 2, 3, 4},
		BasicConstraintsValid: true, IsCA: true,
		SignatureAlgorithm: x509.MLDSA44,
	}
	der, err := x509.CreateCertificate(rand.Reader, issuer, issuer, signer.Public(), signer)
	if err != nil {
		t.Fatalf("X.509 issuance through PKCS #11 boundary failed: %v", err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil || certificate.CheckSignatureFrom(certificate) != nil {
		t.Fatalf("X.509 signature through PKCS #11 boundary is invalid: %v", err)
	}
	crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: time.Unix(1_700_000_100, 0),
		NextUpdate: time.Unix(1_700_003_700, 0),
	}, certificate, signer)
	if err != nil {
		t.Fatalf("CRL signing through PKCS #11 boundary failed: %v", err)
	}
	if _, err := x509.ParseRevocationList(crl); err != nil {
		t.Fatalf("signed CRL could not be parsed: %v", err)
	}
	public, err := manager.GetPublicKey(&apiv1.GetPublicKeyRequest{
		Name: request.Name, SignatureProfile: "ML-DSA-44",
	})
	if err != nil || !public.(*mldsa.PublicKey).Equal(response.PublicKey) {
		t.Fatalf("public key reopening failed: %v", err)
	}
	if token.loginCount != 1 || token.closeCount < 3 {
		t.Fatalf("session lifecycle: logins=%d closes=%d", token.loginCount, token.closeCount)
	}
	backend.close()
	if !token.moduleDestroyed {
		t.Fatal("Cryptoki handle was not destroyed")
	}
	if _, err := signer.Sign(rand.Reader, message, crypto.Hash(0)); err == nil {
		t.Fatal("closed backend accepted a signature")
	}
}

func TestEd25519CryptokiBoundary(t *testing.T) {
	token := newBoundaryToken()
	token.profile, _ = parsePQProfile("Ed25519")
	backend := &pqBackend{
		tokenLabel: "lab", operationTimeout: time.Minute,
		openModule: func(string) pqCryptoki { return token },
	}
	manager := &PKCS11{p11: &closeRecordingP11{}, pq: backend}
	request := &apiv1.CreateKeyRequest{
		Name: "pkcs11:id=03;object=ed25519", SignatureAlgorithm: apiv1.PureEd25519,
	}
	created, err := manager.CreateKey(request)
	if err != nil || created == nil || created.CreateSignerRequest.SignatureProfile != "Ed25519" {
		t.Fatalf("Ed25519 key generation failed: %v", err)
	}
	signer, err := manager.CreateSigner(&created.CreateSignerRequest)
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("Ed25519 token boundary")
	signature, err := signer.Sign(rand.Reader, message, crypto.Hash(0))
	if err != nil || !ed25519.Verify(created.PublicKey.(ed25519.PublicKey), message, signature) {
		t.Fatalf("Ed25519 signature failed: %v", err)
	}
	if _, err := signer.Sign(rand.Reader, message, crypto.SHA256); err == nil {
		t.Fatal("Ed25519 accepted a digest")
	}
	token.mechanismMissing = true
	if _, err := manager.CreateSigner(&created.CreateSignerRequest); err == nil {
		t.Fatal("Ed25519 reopened without mechanism")
	}
}

func TestPQCryptokiBoundaryProfiles(t *testing.T) {
	for _, name := range []string{
		"ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
		"SLH-DSA-SHA2-128s", "HashSLH-DSA-SHA2-128s",
	} {
		t.Run(name, func(t *testing.T) {
			profile, err := parsePQProfile(name)
			if err != nil {
				t.Fatal(err)
			}
			token := newBoundaryToken()
			token.profile = profile
			backend := &pqBackend{
				tokenLabel: "lab", pin: "test-pin", loginNeeded: true,
				operationTimeout: time.Minute,
				openModule:       func(string) pqCryptoki { return token },
			}
			manager := &PKCS11{p11: &closeRecordingP11{}, pq: backend}
			keyName := "pkcs11:id=03;object=profile-key"
			response, err := manager.CreateKey(&apiv1.CreateKeyRequest{
				Name: keyName, SignatureProfile: name,
			})
			if err != nil {
				t.Fatal(err)
			}
			signer, err := manager.CreateSigner(&response.CreateSignerRequest)
			if err != nil {
				t.Fatal(err)
			}
			var opts crypto.SignerOpts = &mldsa.Options{}
			if profile.kind == pqSLHDSA {
				opts = &slhdsa.SigningOptions{Profile: profile.slh}
			}
			if _, err := signer.Sign(rand.Reader, []byte("profile boundary"), opts); err != nil {
				t.Fatal(err)
			}
			backend.close()
		})
	}
}

func TestPQCryptokiBoundaryCloseFailureLeavesKeyVisible(t *testing.T) {
	token := newBoundaryToken()
	token.closeFails = true
	backend := &pqBackend{
		tokenLabel: "lab", operationTimeout: time.Minute,
		openModule: func(string) pqCryptoki { return token },
	}
	manager := &PKCS11{p11: &closeRecordingP11{}, pq: backend}
	response, err := manager.CreateKey(&apiv1.CreateKeyRequest{
		Name: "pkcs11:id=04;object=issuer", SignatureProfile: "ML-DSA-44",
	})
	if response != nil || err == nil ||
		!strings.Contains(err.Error(), "key may remain on token") || len(token.objects) != 2 {
		t.Fatalf("ambiguous session closure was not reported: %v", err)
	}
	backend.close()
}

func TestPQCryptokiBoundaryClassicalKeyCannotReusePQIdentity(t *testing.T) {
	module := filepath.Join(t.TempDir(), "pinned-module.bin")
	data := []byte("test module, never loaded")
	if err := os.WriteFile(module, data, 0600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	for _, attribute := range []uint{pkcs11.CKA_ID, pkcs11.CKA_LABEL} {
		token := newBoundaryToken()
		value := []byte{1}
		if attribute == pkcs11.CKA_LABEL {
			value = []byte("issuer")
		}
		token.objects[20] = map[uint][]byte{
			pkcs11.CKA_CLASS: pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY).Value,
			attribute:        value,
		}
		backend := &pqBackend{
			path: module, moduleDigest: digest[:], tokenLabel: "lab",
			operationTimeout: time.Minute,
			openModule:       func(string) pqCryptoki { return token },
		}
		manager := &PKCS11{p11: &closeRecordingP11{}, pq: backend}
		response, err := manager.CreateKey(&apiv1.CreateKeyRequest{
			Name: "pkcs11:id=01;object=issuer", SignatureAlgorithm: apiv1.ECDSAWithSHA256,
		})
		if err == nil || response != nil || !strings.Contains(err.Error(), "already exists") {
			t.Fatalf("classical key reused PQ identity attribute %d: %v", attribute, err)
		}
		backend.close()
	}
}

func TestPQCryptokiBoundaryTimeoutQuarantinesAndBoundsCalls(t *testing.T) {
	module := filepath.Join(t.TempDir(), "module.bin")
	data := []byte("pinned timeout boundary")
	if err := os.WriteFile(module, data, 0600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	token := newBoundaryToken()
	backend := &pqBackend{
		path: module, moduleDigest: digest[:],
		tokenLabel: "lab", operationTimeout: time.Minute,
		openModule: func(string) pqCryptoki { return token },
	}
	manager := &PKCS11{p11: &closeRecordingP11{}, pq: backend}
	response, err := manager.CreateKey(&apiv1.CreateKeyRequest{
		Name: "pkcs11:id=05;object=issuer", SignatureProfile: "ML-DSA-44",
	})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := manager.CreateSigner(&response.CreateSignerRequest)
	if err != nil {
		t.Fatal(err)
	}
	backend.operationTimeout = 200 * time.Millisecond
	block := make(chan struct{})
	token.signBlock = block
	token.signEntered = make(chan struct{})
	baseline := len(pqNativeCallSlots)
	result := make(chan error, 1)
	go func() {
		_, signErr := signer.Sign(rand.Reader, []byte("blocked"), crypto.Hash(0))
		result <- signErr
	}()
	select {
	case <-token.signEntered:
	case <-time.After(time.Second):
		close(block)
		t.Fatal("native signature was not entered")
	}
	earlyP11 := &closeRecordingP11{}
	earlyToken := newBoundaryToken()
	earlySister := &PKCS11{
		p11: earlyP11,
		pq: &pqBackend{
			path: module, moduleDigest: digest[:], ctx: earlyToken,
		},
	}
	earlyClose := make(chan error, 1)
	go func() { earlyClose <- earlySister.Close() }()
	if _, err := signer.Sign(rand.Reader, []byte("queued"), crypto.Hash(0)); err == nil ||
		!strings.Contains(err.Error(), "busy") {
		close(block)
		t.Fatalf("second call entered a local queue: %v", err)
	}
	if len(pqNativeCallSlots) != baseline+1 {
		close(block)
		t.Fatal("queued call consumed another global native slot")
	}
	closeResult := make(chan error, 1)
	go func() { closeResult <- backend.close() }()
	select {
	case signErr := <-result:
		if signErr == nil || !strings.Contains(signErr.Error(), "quarantined") {
			t.Fatalf("blocked native call was not quarantined: %v", signErr)
		}
	case <-time.After(time.Second):
		close(block)
		t.Fatal("signing did not return after supervision deadline")
	}
	if !backend.quarantined.Load() || len(pqNativeCallSlots) != baseline+1 {
		close(block)
		t.Fatal("blocked native call did not retain its global capacity slot")
	}
	select {
	case err := <-earlyClose:
		if err == nil || earlyP11.called || earlyToken.moduleDestroyed {
			close(block)
			t.Fatalf("sister finalized module during active native call: %v", err)
		}
	case <-time.After(time.Second):
		close(block)
		t.Fatal("sister close did not observe quarantine")
	}
	if _, err := signer.Sign(rand.Reader, []byte("retry"), crypto.Hash(0)); err == nil {
		close(block)
		t.Fatal("quarantined backend accepted another signature")
	}
	secondCalled := false
	second := &pqBackend{
		path: module, moduleDigest: digest[:],
		tokenLabel: "lab", operationTimeout: time.Second,
		ctx: newBoundaryToken(),
		openModule: func(string) pqCryptoki {
			secondCalled = true
			return newBoundaryToken()
		},
	}
	if err := second.withSession(false, func(pqCryptoki, pkcs11.SessionHandle) error {
		secondCalled = true
		return nil
	}); err == nil || secondCalled {
		close(block)
		t.Fatalf("new backend reused quarantined module: %v", err)
	}
	sisterP11 := &closeRecordingP11{}
	sister := &PKCS11{p11: sisterP11, pq: second}
	if err := sister.Close(); err == nil || sisterP11.called ||
		second.ctx.(*boundaryToken).moduleDestroyed {
		close(block)
		t.Fatalf("sister instance finalized quarantined module: %v", err)
	}
	select {
	case closeErr := <-closeResult:
		if closeErr == nil || !strings.Contains(closeErr.Error(), "restart the process") {
			close(block)
			t.Fatalf("close finalized uncertain module: %v", closeErr)
		}
	case <-time.After(time.Second):
		close(block)
		t.Fatal("close blocked behind timed out native call")
	}
	close(block)
	deadline := time.After(time.Second)
	for backend.active.Load() != 0 {
		select {
		case <-deadline:
			t.Fatal("native call did not return after release")
		case <-time.After(time.Millisecond):
		}
	}
	for len(pqNativeCallSlots) != baseline {
		select {
		case <-deadline:
			t.Fatal("native capacity slot was not released")
		case <-time.After(time.Millisecond):
		}
	}
}

func TestPQCryptokiBoundarySisterCloseWaitsForNativeReturn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "module.bin")
	entered := make(chan struct{})
	block := make(chan struct{})
	backend := &pqBackend{
		path:             path,
		tokenLabel:       "lab",
		operationTimeout: time.Second,
		openModule:       func(string) pqCryptoki { return newBoundaryToken() },
	}
	operationResult := make(chan error, 1)
	go func() {
		operationResult <- backend.withSession(false, func(pqCryptoki, pkcs11.SessionHandle) error {
			close(entered)
			<-block
			return nil
		})
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		close(block)
		t.Fatal("native operation did not start")
	}
	p11 := &closeRecordingP11{}
	sisterToken := newBoundaryToken()
	sister := &PKCS11{
		p11: p11,
		pq:  &pqBackend{path: path, ctx: sisterToken},
	}
	closeResult := make(chan error, 1)
	go func() { closeResult <- sister.Close() }()
	deadline := time.After(time.Second)
	for {
		pqModuleUse.Lock()
		_, waiting := pqModuleUse.waiting[sister.pq]
		pqModuleUse.Unlock()
		if waiting {
			break
		}
		select {
		case err := <-closeResult:
			close(block)
			t.Fatalf("sister closed under native operation: %v", err)
		case <-deadline:
			close(block)
			t.Fatal("sister did not enter closure wait")
		case <-time.After(time.Millisecond):
		}
	}
	called := false
	other := &pqBackend{
		path:             path,
		tokenLabel:       "lab",
		operationTimeout: time.Second,
		openModule:       func(string) pqCryptoki { return newBoundaryToken() },
	}
	operation := func(pqCryptoki, pkcs11.SessionHandle) error {
		called = true
		return nil
	}
	if err := other.withSession(false, operation); err == nil || called {
		close(block)
		t.Fatalf("new call bypassed waiting closure: %v", err)
	}
	close(block)
	select {
	case err := <-operationResult:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("native operation did not return")
	}
	select {
	case err := <-closeResult:
		if err != nil || !p11.called || !sisterToken.moduleDestroyed {
			t.Fatalf("sister context was retained after normal return: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("sister close did not resume after native return")
	}
	if err := other.withSession(false, operation); err != nil || !called {
		t.Fatalf("new call did not resume after closure: %v", err)
	}
	if err := other.close(); err != nil {
		t.Fatal(err)
	}
}

func TestPQCryptokiBoundaryCloseRejectsNewSameModuleCall(t *testing.T) {
	path := filepath.Join(t.TempDir(), "module.bin")
	block := make(chan struct{})
	p11 := &closeRecordingP11{
		closeEntered: make(chan struct{}),
		closeBlock:   block,
	}
	manager := &PKCS11{
		p11: p11,
		pq: &pqBackend{
			path: path,
			ctx:  newBoundaryToken(),
		},
	}
	result := make(chan error, 1)
	go func() { result <- manager.Close() }()
	select {
	case <-p11.closeEntered:
	case <-time.After(time.Second):
		close(block)
		t.Fatal("context closure did not start")
	}
	called := false
	sister := &pqBackend{
		path:             path,
		operationTimeout: time.Second,
		openModule: func(string) pqCryptoki {
			called = true
			return newBoundaryToken()
		},
	}
	if err := sister.withSession(false, func(pqCryptoki, pkcs11.SessionHandle) error {
		called = true
		return nil
	}); err == nil || called {
		close(block)
		t.Fatalf("PQ call entered while same module was closing: %v", err)
	}
	secondP11 := &closeRecordingP11{}
	secondToken := newBoundaryToken()
	secondManager := &PKCS11{
		p11: secondP11,
		pq:  &pqBackend{path: path, ctx: secondToken},
	}
	secondResult := make(chan error, 1)
	go func() { secondResult <- secondManager.Close() }()
	select {
	case err := <-secondResult:
		close(block)
		t.Fatalf("second manager closed during first closure: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	close(block)
	select {
	case err := <-result:
		if err != nil || !p11.called {
			t.Fatalf("module closure did not complete: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("module closure blocked after release")
	}
	select {
	case err := <-secondResult:
		if err != nil || !secondP11.called || !secondToken.moduleDestroyed {
			t.Fatalf("second manager retained context after first closure: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("second manager close did not resume")
	}
}

func TestPQCryptokiBoundaryRequiresExplicitTimeout(t *testing.T) {
	called := false
	backend := &pqBackend{
		openModule: func(string) pqCryptoki {
			called = true
			return newBoundaryToken()
		},
	}
	if err := backend.withSession(false, func(pqCryptoki, pkcs11.SessionHandle) error {
		return nil
	}); err == nil || called {
		t.Fatalf("PQ call without timeout reached module: %v", err)
	}
}

func TestPQCryptokiBoundaryGlobalNativeCallLimit(t *testing.T) {
	baseline := len(pqNativeCallSlots)
	for len(pqNativeCallSlots) < cap(pqNativeCallSlots) {
		pqNativeCallSlots <- struct{}{}
	}
	t.Cleanup(func() {
		for len(pqNativeCallSlots) > baseline {
			<-pqNativeCallSlots
		}
	})
	called := false
	backend := &pqBackend{
		operationTimeout: time.Second,
		openModule: func(string) pqCryptoki {
			called = true
			return newBoundaryToken()
		},
	}
	if err := backend.withSession(false, func(pqCryptoki, pkcs11.SessionHandle) error {
		called = true
		return nil
	}); err == nil || called || !strings.Contains(err.Error(), "capacity") {
		t.Fatalf("full native-call budget did not fail closed: %v", err)
	}
}

func TestPQCryptokiBoundaryGenerationRefusals(t *testing.T) {
	for _, testcase := range []struct {
		name     string
		prepare  func(*boundaryToken, *pqBackend)
		rollback bool
	}{
		{"wrong token", func(_ *boundaryToken, b *pqBackend) { b.tokenLabel = "other" }, false},
		{"wrong slot", func(_ *boundaryToken, b *pqBackend) { slot := 8; b.slotNumber = &slot }, false},
		{"old Cryptoki version", func(f *boundaryToken, _ *pqBackend) {
			f.version = pkcs11.Version{Major: 3, Minor: 1}
		}, false},
		{"missing mechanism", func(f *boundaryToken, _ *pqBackend) { f.mechanismMissing = true }, false},
		{"mechanism lacks flags", func(f *boundaryToken, _ *pqBackend) { f.wrongMechanismFlags = true }, false},
		{"login failure", func(f *boundaryToken, _ *pqBackend) { f.loginFails = true }, false},
		{"generation error", func(f *boundaryToken, _ *pqBackend) { f.generateFails = true }, false},
		{"extractable key", func(f *boundaryToken, _ *pqBackend) { f.generatedExtractable = true }, true},
		{"rollback failure", func(f *boundaryToken, _ *pqBackend) {
			f.generatedExtractable, f.destroyFails = true, true
		}, false},
		{"same ID different label", func(f *boundaryToken, _ *pqBackend) {
			f.objects[20] = map[uint][]byte{
				pkcs11.CKA_CLASS: pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY).Value,
				pkcs11.CKA_ID:    {1}, pkcs11.CKA_LABEL: []byte("other"),
			}
		}, false},
		{"same label different ID", func(f *boundaryToken, _ *pqBackend) {
			f.objects[20] = map[uint][]byte{
				pkcs11.CKA_CLASS: pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY).Value,
				pkcs11.CKA_ID:    {2}, pkcs11.CKA_LABEL: []byte("issuer"),
			}
		}, false},
	} {
		t.Run(testcase.name, func(t *testing.T) {
			token := newBoundaryToken()
			backend := &pqBackend{
				tokenLabel: "lab", pin: "test-pin", loginNeeded: true,
				operationTimeout: time.Minute,
				openModule:       func(string) pqCryptoki { return token },
			}
			testcase.prepare(token, backend)
			manager := &PKCS11{p11: &closeRecordingP11{}, pq: backend}
			response, err := manager.CreateKey(&apiv1.CreateKeyRequest{
				Name: "pkcs11:id=01;object=issuer", SignatureAlgorithm: apiv1.MLDSA44,
			})
			if err == nil || response != nil {
				t.Fatal("failed Cryptoki precondition returned a key")
			}
			if testcase.rollback && (token.destroyCount != 2 || len(token.objects) != 0) {
				t.Fatalf("failed generation was not rolled back: %d objects", len(token.objects))
			}
			if testcase.name == "rollback failure" &&
				(!strings.Contains(err.Error(), "rollback failed") ||
					!strings.Contains(err.Error(), "may remain on token")) {
				t.Fatalf("failed rollback state was not reported: %v", err)
			}
			if strings.Contains(err.Error(), "test-pin") {
				t.Fatal("secret leaked in error")
			}
			backend.close()
		})
	}
}

func TestPQCryptokiBoundaryReopenAndSignRefusals(t *testing.T) {
	for _, testcase := range []struct {
		name    string
		prepare func(*boundaryToken)
	}{
		{"token removed", func(f *boundaryToken) { f.openSessionFails = true }},
		{"token identity changed", func(f *boundaryToken) { f.serial = "different" }},
		{"user session lost", func(f *boundaryToken) { f.state = pkcs11.CKS_RW_SO_FUNCTIONS }},
		{"imported private key", func(f *boundaryToken) { f.objects[2][pkcs11.CKA_LOCAL] = []byte{0} }},
		{"signature error", func(f *boundaryToken) { f.signFails = true }},
		{"corrupt signature", func(f *boundaryToken) { f.corruptSignature = true }},
		{"private profile changed", func(f *boundaryToken) {
			f.objects[2][attributeParameterSet] = pkcs11.NewAttribute(attributeParameterSet, parameterSetMLDSA65).Value
		}},
		{"public key changed", func(f *boundaryToken) {
			other, _ := mldsa.GenerateKey(mldsa.MLDSA44())
			f.objects[1][pkcs11.CKA_VALUE] = other.PublicKey().Bytes()
		}},
		{"duplicate public identity", func(f *boundaryToken) {
			f.objects[20] = make(map[uint][]byte, len(f.objects[1]))
			for typ, value := range f.objects[1] {
				f.objects[20][typ] = append([]byte(nil), value...)
			}
		}},
	} {
		t.Run(testcase.name, func(t *testing.T) {
			token := newBoundaryToken()
			backend := &pqBackend{
				tokenLabel: "lab", pin: "test-pin", loginNeeded: true,
				operationTimeout: time.Minute,
				openModule:       func(string) pqCryptoki { return token },
			}
			manager := &PKCS11{p11: &closeRecordingP11{}, pq: backend}
			response, err := manager.CreateKey(&apiv1.CreateKeyRequest{
				Name: "pkcs11:id=01;object=issuer", SignatureAlgorithm: apiv1.MLDSA44,
			})
			if err != nil {
				t.Fatal(err)
			}
			testcase.prepare(token)
			signer, err := manager.CreateSigner(&response.CreateSignerRequest)
			if err == nil || signer != nil {
				t.Fatal("invalid token state returned a signer")
			}
			backend.close()
		})
	}
}
