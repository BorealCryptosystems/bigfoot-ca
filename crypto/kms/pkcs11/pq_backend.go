//go:build cgo && !nopkcs11

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package pkcs11

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/pkcs11"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

const maxPQMessageSize = 1 << 20

// A stuck native call keeps its slot until it actually returns. This bounds
// stranded goroutines across all PKCS #11 managers in this process.
var pqNativeCallSlots = make(chan struct{}, 4)
var errPQOperationTimeout = errors.New("PKCS#11 native operation timed out; backend quarantined")

// A native call with an unknown outcome poisons this module for the lifetime
// of the process. A fresh KMS instance after reload must not clear it.
var pqQuarantinedModules sync.Map
var pqQuarantinedModuleDigests sync.Map

// Module use is tracked across managers so closing one manager cannot unload
// the module while another manager has an outstanding native PQ operation.
var pqModuleUse = struct {
	sync.Mutex
	active  map[*pqBackend]struct{}
	waiting map[*pqBackend]struct{}
	closing map[*pqBackend]struct{}
	changed chan struct{}
}{
	active:  make(map[*pqBackend]struct{}),
	waiting: make(map[*pqBackend]struct{}),
	closing: make(map[*pqBackend]struct{}),
	changed: make(chan struct{}),
}

func signalModuleUseChangeLocked() {
	close(pqModuleUse.changed)
	pqModuleUse.changed = make(chan struct{})
}

func samePQModule(a, b *pqBackend) bool {
	return a == b || a.path != "" && a.path == b.path ||
		len(a.moduleDigest) == sha256.Size && bytes.Equal(a.moduleDigest, b.moduleDigest)
}

func moduleInUseLocked(b *pqBackend) bool {
	for other := range pqModuleUse.active {
		if samePQModule(b, other) {
			return true
		}
	}
	for other := range pqModuleUse.closing {
		if samePQModule(b, other) {
			return true
		}
	}
	return false
}

func moduleClosingLocked(b *pqBackend) bool {
	for other := range pqModuleUse.waiting {
		if samePQModule(b, other) {
			return true
		}
	}
	for other := range pqModuleUse.closing {
		if samePQModule(b, other) {
			return true
		}
	}
	return false
}

func pqModuleQuarantined(path string, digest []byte) bool {
	if len(digest) == sha256.Size {
		if _, quarantined := pqQuarantinedModuleDigests.Load(string(digest)); quarantined {
			return true
		}
	}
	if path == "" {
		return false
	}
	_, quarantined := pqQuarantinedModules.Load(path)
	return quarantined
}

func quarantinePQModule(path string, digest []byte) {
	pqModuleUse.Lock()
	if path != "" {
		pqQuarantinedModules.Store(path, struct{}{})
	}
	if len(digest) == sha256.Size {
		pqQuarantinedModuleDigests.Store(string(digest), struct{}{})
	}
	signalModuleUseChangeLocked()
	pqModuleUse.Unlock()
}

// pqCryptoki confines the low-level calls needed for PQ keys. Unit tests
// exercise this boundary; a fake implementation is not a token qualification.
type pqCryptoki interface {
	Destroy()
	GetInfo() (pkcs11.Info, error)
	GetSlotList(bool) ([]uint, error)
	GetTokenInfo(uint) (pkcs11.TokenInfo, error)
	GetMechanismList(uint) ([]*pkcs11.Mechanism, error)
	GetMechanismInfo(uint, []*pkcs11.Mechanism) (pkcs11.MechanismInfo, error)
	OpenSession(uint, uint) (pkcs11.SessionHandle, error)
	CloseSession(pkcs11.SessionHandle) error
	GetSessionInfo(pkcs11.SessionHandle) (pkcs11.SessionInfo, error)
	Login(pkcs11.SessionHandle, uint, string) error
	FindObjectsInit(pkcs11.SessionHandle, []*pkcs11.Attribute) error
	FindObjects(pkcs11.SessionHandle, int) ([]pkcs11.ObjectHandle, bool, error)
	FindObjectsFinal(pkcs11.SessionHandle) error
	GetAttributeValue(pkcs11.SessionHandle, pkcs11.ObjectHandle, []*pkcs11.Attribute) ([]*pkcs11.Attribute, error)
	GenerateKeyPair(pkcs11.SessionHandle, []*pkcs11.Mechanism, []*pkcs11.Attribute, []*pkcs11.Attribute) (pkcs11.ObjectHandle, pkcs11.ObjectHandle, error)
	DestroyObject(pkcs11.SessionHandle, pkcs11.ObjectHandle) error
	SignInit(pkcs11.SessionHandle, []*pkcs11.Mechanism, pkcs11.ObjectHandle) error
	Sign(pkcs11.SessionHandle, []byte) ([]byte, error)
}

// pqBackend uses the already initialized module held by crypto11. It opens
// its own Cryptoki handle and sessions, but never initializes or finalizes
// the module. Close must destroy this handle before the crypto11 context.
type pqBackend struct {
	mu               sync.Mutex
	path             string
	moduleDigest     []byte
	tokenLabel       string
	tokenSerial      string
	selectedLabel    string
	selectedSerial   string
	slotNumber       *int
	loginNeeded      bool
	pin              string
	operationTimeout time.Duration
	ctx              pqCryptoki
	openModule       func(string) pqCryptoki
	slot             uint
	closed           bool
	closing          atomic.Bool
	quarantined      atomic.Bool
	active           atomic.Int32
	busy             atomic.Bool
}

func (b *pqBackend) close() error {
	return b.closeWithContext(nil)
}

func (b *pqBackend) closeWithContext(closeContext func() error) error {
	b.closing.Store(true)
	pqModuleUse.Lock()
	pqModuleUse.waiting[b] = struct{}{}
	pqModuleUse.Unlock()
	defer func() {
		pqModuleUse.Lock()
		delete(pqModuleUse.waiting, b)
		signalModuleUseChangeLocked()
		pqModuleUse.Unlock()
	}()
	for {
		pqModuleUse.Lock()
		if b.quarantined.Load() || pqModuleQuarantined(b.path, b.moduleDigest) {
			pqModuleUse.Unlock()
			return errors.New("PKCS#11 module operation outcome is uncertain; restart the process")
		}
		if !moduleInUseLocked(b) {
			pqModuleUse.closing[b] = struct{}{}
			pqModuleUse.Unlock()
			break
		}
		changed := pqModuleUse.changed
		pqModuleUse.Unlock()
		<-changed
	}
	defer func() {
		pqModuleUse.Lock()
		delete(pqModuleUse.closing, b)
		signalModuleUseChangeLocked()
		pqModuleUse.Unlock()
	}()
	b.mu.Lock()
	b.closed = true
	if b.ctx != nil {
		b.ctx.Destroy()
		b.ctx = nil
	}
	b.pin = "" // The Go runtime does not guarantee erasure of string storage.
	b.mu.Unlock()
	if closeContext != nil {
		return closeContext()
	}
	return nil
}

func (b *pqBackend) openLocked(requireV32 bool) error {
	if b.closed || b.closing.Load() || b.quarantined.Load() ||
		pqModuleQuarantined(b.path, b.moduleDigest) {
		return errors.New("PKCS#11 key manager is closed")
	}
	if b.ctx != nil {
		if requireV32 {
			info, err := b.ctx.GetInfo()
			if err != nil || info.CryptokiVersion.Major < 3 ||
				info.CryptokiVersion.Major == 3 && info.CryptokiVersion.Minor < 2 {
				return errors.New("PKCS#11 v3.2 module is required")
			}
		}
		info, err := b.ctx.GetTokenInfo(b.slot)
		if err != nil || strings.TrimSpace(info.Label) != b.selectedLabel ||
			strings.TrimSpace(info.SerialNumber) != b.selectedSerial {
			return errors.New("PKCS#11 token identity changed")
		}
		return nil
	}
	var ctx pqCryptoki
	if b.openModule != nil {
		ctx = b.openModule(b.path)
	} else if module := pkcs11.New(b.path); module != nil {
		ctx = module
	}
	if ctx == nil {
		return errors.New("cannot open PKCS#11 module for PQ operations")
	}
	info, err := ctx.GetInfo()
	if err != nil || requireV32 && (info.CryptokiVersion.Major < 3 ||
		info.CryptokiVersion.Major == 3 && info.CryptokiVersion.Minor < 2) {
		ctx.Destroy()
		return errors.New("PKCS#11 v3.2 module is required")
	}
	slots, err := ctx.GetSlotList(true)
	if err != nil {
		ctx.Destroy()
		return errors.New("cannot list PKCS#11 tokens")
	}
	var selected uint
	var selectedLabel, selectedSerial string
	selectedCount := 0
	for _, slot := range slots {
		if b.slotNumber != nil && uint(*b.slotNumber) != slot {
			continue
		}
		info, err := ctx.GetTokenInfo(slot)
		if err != nil {
			ctx.Destroy()
			return errors.New("cannot inspect PKCS#11 token")
		}
		if b.tokenLabel != "" && strings.TrimSpace(info.Label) != b.tokenLabel {
			continue
		}
		if b.tokenSerial != "" && strings.TrimSpace(info.SerialNumber) != b.tokenSerial {
			continue
		}
		selected = slot
		selectedLabel = strings.TrimSpace(info.Label)
		selectedSerial = strings.TrimSpace(info.SerialNumber)
		selectedCount++
	}
	if selectedCount != 1 {
		ctx.Destroy()
		return errors.New("PKCS#11 token selection is missing or ambiguous")
	}
	b.ctx = ctx
	b.slot = selected
	b.selectedLabel = selectedLabel
	b.selectedSerial = selectedSerial
	return nil
}

func (b *pqBackend) withSession(write bool,
	operation func(pqCryptoki, pkcs11.SessionHandle) error,
) error {
	return b.withSessionVersion(write, true, operation)
}

// Classical object and EC checks use the same pinned module and token
// controls but do not require a post-quantum Cryptoki version.
func (b *pqBackend) withClassicalSession(write bool,
	operation func(pqCryptoki, pkcs11.SessionHandle) error,
) error {
	return b.withSessionVersion(write, false, operation)
}

func (b *pqBackend) withSessionVersion(write, requireV32 bool,
	operation func(pqCryptoki, pkcs11.SessionHandle) error,
) error {
	if b.operationTimeout <= 0 {
		return errors.New("PKCS#11 PQ operation requires a positive sign-timeout")
	}
	if b.closing.Load() || b.quarantined.Load() || pqModuleQuarantined(b.path, b.moduleDigest) {
		return errors.New("PKCS#11 PQ backend is closed or quarantined")
	}
	if !b.busy.CompareAndSwap(false, true) {
		return errors.New("PKCS#11 PQ backend is busy")
	}
	if b.openModule == nil || len(b.moduleDigest) != 0 {
		if _, err := verifyPQModule(b.path, b.moduleDigest); err != nil {
			b.busy.Store(false)
			return err
		}
	}
	if b.closing.Load() || b.quarantined.Load() || pqModuleQuarantined(b.path, b.moduleDigest) {
		b.busy.Store(false)
		return errors.New("PKCS#11 PQ backend is closed or quarantined")
	}
	select {
	case pqNativeCallSlots <- struct{}{}:
	default:
		b.busy.Store(false)
		return errors.New("PKCS#11 native call capacity is exhausted")
	}
	pqModuleUse.Lock()
	selfUnavailable := b.closing.Load() || b.quarantined.Load() ||
		pqModuleQuarantined(b.path, b.moduleDigest)
	peerClosing := moduleClosingLocked(b)
	if selfUnavailable || peerClosing {
		pqModuleUse.Unlock()
		<-pqNativeCallSlots
		b.busy.Store(false)
		if !selfUnavailable {
			return errors.New("PKCS#11 PQ module closure is in progress")
		}
		return errors.New("PKCS#11 PQ backend is closed or quarantined")
	}
	pqModuleUse.active[b] = struct{}{}
	b.active.Add(1)
	pqModuleUse.Unlock()
	result := make(chan error, 1)
	go func() {
		err := b.withSessionBlocking(write, requireV32, operation)
		pqModuleUse.Lock()
		delete(pqModuleUse.active, b)
		b.active.Add(-1)
		signalModuleUseChangeLocked()
		pqModuleUse.Unlock()
		<-pqNativeCallSlots
		b.busy.Store(false)
		result <- err
	}()
	timer := time.NewTimer(b.operationTimeout)
	defer timer.Stop()
	select {
	case err := <-result:
		return err
	case <-timer.C:
		b.quarantined.Store(true)
		quarantinePQModule(b.path, b.moduleDigest)
		return errPQOperationTimeout
	}
}

func (b *pqBackend) withSessionBlocking(write, requireV32 bool,
	operation func(pqCryptoki, pkcs11.SessionHandle) error,
) (operationErr error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.openLocked(requireV32); err != nil {
		return err
	}
	flags := uint(pkcs11.CKF_SERIAL_SESSION)
	if write {
		flags |= pkcs11.CKF_RW_SESSION
	}
	session, err := b.ctx.OpenSession(b.slot, flags)
	if err != nil {
		return errors.New("cannot open PKCS#11 session")
	}
	defer func() {
		if err := b.ctx.CloseSession(session); err != nil && operationErr == nil {
			operationErr = errors.New("cannot close PKCS#11 session")
		}
	}()
	if b.loginNeeded {
		info, err := b.ctx.GetSessionInfo(session)
		if err != nil {
			return errors.New("cannot inspect PKCS#11 session")
		}
		switch info.State {
		case pkcs11.CKS_RO_PUBLIC_SESSION, pkcs11.CKS_RW_PUBLIC_SESSION:
			err = b.ctx.Login(session, pkcs11.CKU_USER, b.pin)
			if err != nil && err != pkcs11.Error(pkcs11.CKR_USER_ALREADY_LOGGED_IN) {
				return errors.New("PKCS#11 login failed")
			}
		case pkcs11.CKS_RO_USER_FUNCTIONS, pkcs11.CKS_RW_USER_FUNCTIONS:
		default:
			return errors.New("PKCS#11 user session is unavailable")
		}
	}
	return operation(b.ctx, session)
}

func pqFindObject(ctx pqCryptoki, session pkcs11.SessionHandle,
	class uint, id, label []byte, profile pqProfile,
) (pkcs11.ObjectHandle, error) {
	attributes := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, class),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, profile.keyType()),
		pkcs11.NewAttribute(pkcs11.CKA_ID, id),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
	}
	if err := ctx.FindObjectsInit(session, attributes); err != nil {
		return 0, errors.New("PKCS#11 object lookup failed")
	}
	objects, _, findErr := ctx.FindObjects(session, 2)
	finalErr := ctx.FindObjectsFinal(session)
	if findErr != nil || finalErr != nil {
		return 0, errors.New("PKCS#11 object lookup failed")
	}
	if len(objects) > 1 {
		return 0, errors.New("ambiguous PKCS#11 object identity")
	}
	if len(objects) == 0 {
		return 0, apiv1.NotFoundError{Message: "PKCS#11 object not found"}
	}
	return objects[0], nil
}

func pqEnsureUnusedKeyIdentity(ctx pqCryptoki, session pkcs11.SessionHandle,
	id, label []byte,
) error {
	for _, class := range []uint{pkcs11.CKO_PUBLIC_KEY, pkcs11.CKO_PRIVATE_KEY} {
		for _, selector := range []struct {
			attribute uint
			value     []byte
		}{
			{pkcs11.CKA_ID, id},
			{pkcs11.CKA_LABEL, label},
		} {
			attributes := []*pkcs11.Attribute{
				pkcs11.NewAttribute(pkcs11.CKA_CLASS, class),
				pkcs11.NewAttribute(selector.attribute, selector.value),
			}
			if err := ctx.FindObjectsInit(session, attributes); err != nil {
				return errors.New("PKCS#11 key identity lookup failed")
			}
			objects, _, findErr := ctx.FindObjects(session, 1)
			finalErr := ctx.FindObjectsFinal(session)
			if findErr != nil || finalErr != nil {
				return errors.New("PKCS#11 key identity lookup failed")
			}
			if len(objects) != 0 {
				return apiv1.AlreadyExistsError{Message: "PKCS#11 key already exists"}
			}
		}
	}
	return nil
}

func parsePQObject(name string) ([]byte, []byte, error) {
	id, label, err := parseObject(name)
	if err != nil {
		return nil, nil, err
	}
	if len(id) == 0 || len(label) == 0 {
		return nil, nil, errors.New("PKCS#11 PQ key ID and label are required")
	}
	return id, label, nil
}

func pqReadAttributes(ctx pqCryptoki, session pkcs11.SessionHandle,
	object pkcs11.ObjectHandle, types ...uint,
) (map[uint][]byte, error) {
	requested := make([]*pkcs11.Attribute, len(types))
	for i, typ := range types {
		requested[i] = pkcs11.NewAttribute(typ, nil)
	}
	attributes, err := ctx.GetAttributeValue(session, object, requested)
	if err != nil || len(attributes) != len(requested) {
		return nil, errors.New("cannot inspect PKCS#11 key attributes")
	}
	values := make(map[uint][]byte, len(attributes))
	for _, attribute := range attributes {
		if attribute == nil {
			return nil, errors.New("invalid PKCS#11 key attributes")
		}
		values[attribute.Type] = attribute.Value
	}
	if len(values) != len(types) {
		return nil, errors.New("incomplete PKCS#11 key attributes")
	}
	return values, nil
}

func pqMatchParameterSet(values map[uint][]byte, profile pqProfile) bool {
	if profile.kind == pqEd25519 {
		return bytes.Equal(values[pkcs11.CKA_EC_PARAMS], ed25519OIDDER)
	}
	want := pkcs11.NewAttribute(attributeParameterSet, profile.parameterSet).Value
	return bytes.Equal(values[attributeParameterSet], want)
}

// PKCS #11 v3.2 represents the RFC 8410 Ed25519 curve by its DER OID.
var ed25519OIDDER = []byte{0x06, 0x03, 0x2b, 0x65, 0x70}

func pqParameterAttribute(profile pqProfile) uint {
	if profile.kind == pqEd25519 {
		return pkcs11.CKA_EC_PARAMS
	}
	return attributeParameterSet
}

func pqPublicAttribute(profile pqProfile) uint {
	if profile.kind == pqEd25519 {
		return pkcs11.CKA_EC_POINT
	}
	return pkcs11.CKA_VALUE
}

func pqPrivateAttributesValid(values map[uint][]byte, profile pqProfile) bool {
	return pqMatchParameterSet(values, profile) &&
		bytes.Equal(values[pkcs11.CKA_KEY_TYPE],
			pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, profile.keyType()).Value) &&
		bytes.Equal(values[pkcs11.CKA_SENSITIVE], []byte{1}) &&
		bytes.Equal(values[pkcs11.CKA_EXTRACTABLE], []byte{0}) &&
		bytes.Equal(values[pkcs11.CKA_PRIVATE], []byte{1}) &&
		bytes.Equal(values[pkcs11.CKA_TOKEN], []byte{1}) &&
		bytes.Equal(values[pkcs11.CKA_SIGN], []byte{1}) &&
		bytes.Equal(values[pkcs11.CKA_LOCAL], []byte{1}) &&
		bytes.Equal(values[pkcs11.CKA_ALWAYS_SENSITIVE], []byte{1}) &&
		bytes.Equal(values[pkcs11.CKA_NEVER_EXTRACTABLE], []byte{1})
}

type pqSubjectPublicKeyInfo struct {
	Algorithm struct {
		OID asn1.ObjectIdentifier
	}
	PublicKey asn1.BitString
}

func pqPublicKey(profile pqProfile, encoded []byte) (crypto.PublicKey, error) {
	if profile.kind == pqEd25519 {
		if len(encoded) != ed25519.PublicKeySize {
			return nil, errors.New("invalid Ed25519 public key size")
		}
		return ed25519.PublicKey(append([]byte(nil), encoded...)), nil
	}
	if profile.kind == pqMLDSA {
		var params mldsa.Parameters
		switch profile.parameterSet {
		case parameterSetMLDSA44:
			params = mldsa.MLDSA44()
		case parameterSetMLDSA65:
			params = mldsa.MLDSA65()
		case parameterSetMLDSA87:
			params = mldsa.MLDSA87()
		default:
			return nil, errors.New("invalid ML-DSA parameter set")
		}
		return mldsa.NewPublicKey(params, encoded)
	}
	if profile.kind == pqSLHDSA && len(encoded) == profile.slh.PublicKeySize() {
		oid, err := profile.slh.OID()
		if err != nil {
			return nil, err
		}
		spki := pqSubjectPublicKeyInfo{}
		spki.Algorithm.OID = oid
		spki.PublicKey = asn1.BitString{
			Bytes:     encoded,
			BitLength: len(encoded) * 8,
		}
		der, err := asn1.Marshal(spki)
		if err != nil {
			return nil, errors.New("cannot encode SLH-DSA public key")
		}
		return slhdsa.ParseSPKI(der)
	}
	return nil, errors.New("invalid PKCS#11 public key")
}

func pqReadPublicKey(ctx pqCryptoki, session pkcs11.SessionHandle,
	object pkcs11.ObjectHandle, profile pqProfile,
) (crypto.PublicKey, error) {
	values, err := pqReadAttributes(ctx, session, object,
		pkcs11.CKA_KEY_TYPE, pqParameterAttribute(profile), pqPublicAttribute(profile),
		pkcs11.CKA_TOKEN)
	if err != nil || !pqMatchParameterSet(values, profile) ||
		!bytes.Equal(values[pkcs11.CKA_TOKEN], []byte{1}) ||
		!bytes.Equal(values[pkcs11.CKA_KEY_TYPE],
			pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, profile.keyType()).Value) {
		return nil, errors.New("PKCS#11 public key profile mismatch")
	}
	public, err := pqPublicKey(profile, values[pqPublicAttribute(profile)])
	if err != nil {
		return nil, errors.New("invalid PKCS#11 public key")
	}
	return public, nil
}

func pqMechanismAvailable(ctx pqCryptoki, slot uint, mechanism uint, flag uint) error {
	mechanisms, err := ctx.GetMechanismList(slot)
	if err != nil {
		return errors.New("cannot inspect PKCS#11 mechanisms")
	}
	for _, candidate := range mechanisms {
		if candidate == nil || candidate.Mechanism != mechanism {
			continue
		}
		info, err := ctx.GetMechanismInfo(slot, []*pkcs11.Mechanism{candidate})
		if err != nil || info.Flags&flag == 0 {
			return errors.New("PKCS#11 mechanism does not support requested operation")
		}
		return nil
	}
	return errors.New("PKCS#11 mechanism is unavailable")
}

func (b *pqBackend) publicKey(name string, profile pqProfile) (crypto.PublicKey, error) {
	id, label, err := parsePQObject(name)
	if err != nil {
		return nil, err
	}
	var public crypto.PublicKey
	err = b.withSession(false, func(ctx pqCryptoki, session pkcs11.SessionHandle) error {
		object, err := pqFindObject(ctx, session, pkcs11.CKO_PUBLIC_KEY, id, label, profile)
		if err != nil {
			return err
		}
		public, err = pqReadPublicKey(ctx, session, object, profile)
		return err
	})
	if err != nil {
		return nil, err
	}
	return public, nil
}

func (b *pqBackend) createKey(name string, profile pqProfile) (crypto.PublicKey, error) {
	id, label, err := parsePQObject(name)
	if err != nil {
		return nil, err
	}
	var public crypto.PublicKey
	err = b.withSession(true, func(ctx pqCryptoki, session pkcs11.SessionHandle) (operationErr error) {
		if err := pqMechanismAvailable(ctx, b.slot, profile.keyGenerationMechanism(), pkcs11.CKF_GENERATE_KEY_PAIR); err != nil {
			return err
		}
		signMechanism, err := profile.signMechanism()
		if err != nil {
			return err
		}
		if err := pqMechanismAvailable(ctx, b.slot, signMechanism.Mechanism, pkcs11.CKF_SIGN); err != nil {
			return err
		}
		if err := pqEnsureUnusedKeyIdentity(ctx, session, id, label); err != nil {
			return err
		}
		base := []*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
			pkcs11.NewAttribute(pkcs11.CKA_ID, id),
			pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
		}
		publicTemplate := append(append([]*pkcs11.Attribute{}, base...),
			pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true))
		if profile.kind == pqEd25519 {
			publicTemplate = append(publicTemplate,
				pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, ed25519OIDDER))
		} else {
			publicTemplate = append(publicTemplate,
				pkcs11.NewAttribute(attributeParameterSet, profile.parameterSet))
		}
		privateTemplate := append(append([]*pkcs11.Attribute{}, base...),
			pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, true),
			pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, true),
			pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, false),
			pkcs11.NewAttribute(pkcs11.CKA_SIGN, true))
		publicObject, privateObject, err := ctx.GenerateKeyPair(session,
			[]*pkcs11.Mechanism{pkcs11.NewMechanism(profile.keyGenerationMechanism(), nil)},
			publicTemplate, privateTemplate)
		if err != nil {
			return errors.New("PKCS#11 key generation failed")
		}
		completed := false
		defer func() {
			if !completed {
				privateErr := ctx.DestroyObject(session, privateObject)
				publicErr := ctx.DestroyObject(session, publicObject)
				if privateErr != nil || publicErr != nil {
					operationErr = errors.New("PKCS#11 key rollback failed; key may remain on token")
				}
			}
		}()
		values, err := pqReadAttributes(ctx, session, privateObject,
			pkcs11.CKA_KEY_TYPE, pqParameterAttribute(profile), pkcs11.CKA_SENSITIVE,
			pkcs11.CKA_EXTRACTABLE, pkcs11.CKA_SIGN, pkcs11.CKA_TOKEN,
			pkcs11.CKA_PRIVATE, pkcs11.CKA_ID, pkcs11.CKA_LABEL,
			pkcs11.CKA_LOCAL, pkcs11.CKA_ALWAYS_SENSITIVE,
			pkcs11.CKA_NEVER_EXTRACTABLE)
		if err != nil || !pqPrivateAttributesValid(values, profile) ||
			!bytes.Equal(values[pkcs11.CKA_ID], id) ||
			!bytes.Equal(values[pkcs11.CKA_LABEL], label) {
			return errors.New("PKCS#11 private key attributes mismatch")
		}
		publicValues, err := pqReadAttributes(ctx, session, publicObject,
			pkcs11.CKA_ID, pkcs11.CKA_LABEL, pkcs11.CKA_VERIFY)
		if err != nil || !bytes.Equal(publicValues[pkcs11.CKA_ID], id) ||
			!bytes.Equal(publicValues[pkcs11.CKA_LABEL], label) ||
			!bytes.Equal(publicValues[pkcs11.CKA_VERIFY], []byte{1}) {
			return errors.New("PKCS#11 public key attributes mismatch")
		}
		public, err = pqReadPublicKey(ctx, session, publicObject, profile)
		if err != nil {
			return err
		}
		var challenge [32]byte
		if _, err := rand.Read(challenge[:]); err != nil {
			return errors.New("cannot verify PKCS#11 key pair")
		}
		if err := ctx.SignInit(session, []*pkcs11.Mechanism{signMechanism}, privateObject); err != nil {
			return errors.New("cannot verify PKCS#11 key pair")
		}
		signature, err := ctx.Sign(session, challenge[:])
		if err != nil || pqVerifySignature(public, profile, challenge[:], signature, "") != nil {
			return errors.New("cannot verify PKCS#11 key pair")
		}
		completed = true
		return nil
	})
	if errors.Is(err, errPQOperationTimeout) {
		return nil, errors.New("PKCS#11 key generation outcome is uncertain; backend quarantined")
	}
	if err != nil && public != nil {
		return nil, errors.Join(err,
			errors.New("PKCS#11 key may remain on token"))
	}
	return public, err
}

type pqSigner struct {
	backend *pqBackend
	name    string
	profile pqProfile
	public  crypto.PublicKey
}

func pqVerifySignature(public crypto.PublicKey, profile pqProfile, message, signature []byte, context string) error {
	if profile.kind == pqEd25519 {
		key, ok := public.(ed25519.PublicKey)
		if ok && ed25519.Verify(key, message, signature) {
			return nil
		}
	} else if profile.kind == pqMLDSA {
		key, ok := public.(*mldsa.PublicKey)
		if ok && key != nil && mldsa.Verify(key, message, signature,
			&mldsa.Options{Context: context}) == nil {
			return nil
		}
	} else if profile.kind == pqSLHDSA {
		key, ok := public.(*slhdsa.PublicKey)
		if ok && key != nil && slhdsa.Verify(key, profile.slh, message, signature) == nil {
			return nil
		}
	}
	return errors.New("PKCS#11 signature verification failed")
}

func (s *pqSigner) Public() crypto.PublicKey { return s.public }

func pqValidateSignerOptions(profile pqProfile, opts crypto.SignerOpts) error {
	if profile.kind == pqMLDSA {
		switch option := opts.(type) {
		case crypto.Hash:
			if option != 0 {
				return errors.New("ML-DSA requires a complete message")
			}
		case *mldsa.Options:
			if option == nil || len(option.Context) > 255 {
				return errors.New("ML-DSA signing context is invalid")
			}
		default:
			return errors.New("ML-DSA requires a complete message")
		}
	} else if profile.kind == pqSLHDSA {
		var requested slhdsa.Profile
		switch option := opts.(type) {
		case slhdsa.SigningOptions:
			requested = option.Profile
		case *slhdsa.SigningOptions:
			if option != nil {
				requested = option.Profile
			}
		}
		if requested != profile.slh {
			return slhdsa.ErrOptions
		}
	} else if profile.kind == pqEd25519 {
		switch option := opts.(type) {
		case crypto.Hash:
			if option != 0 {
				return errors.New("Ed25519 requires a complete message")
			}
		case *ed25519.Options:
			if option == nil || option.Hash != 0 || option.Context != "" {
				return errors.New("Ed25519 token key supports only pure mode")
			}
		default:
			return errors.New("Ed25519 token key supports only pure mode")
		}
	} else {
		return errors.New("unsupported PKCS#11 signature profile")
	}
	return nil
}

func (s *pqSigner) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if len(message) > maxPQMessageSize {
		return nil, errors.New("PKCS#11 message exceeds size limit")
	}
	if err := pqValidateSignerOptions(s.profile, opts); err != nil {
		return nil, err
	}
	id, label, err := parsePQObject(s.name)
	if err != nil {
		return nil, err
	}
	mechanism, err := s.profile.signMechanism()
	if err != nil {
		return nil, err
	}
	var signingContext string
	if s.profile.kind == pqMLDSA {
		if options, ok := opts.(*mldsa.Options); ok {
			signingContext = options.Context
		}
	}
	var signature []byte
	err = s.backend.withSession(false, func(ctx pqCryptoki, session pkcs11.SessionHandle) error {
		if err := pqMechanismAvailable(ctx, s.backend.slot, mechanism.Mechanism, pkcs11.CKF_SIGN); err != nil {
			return err
		}
		object, err := pqFindObject(ctx, session, pkcs11.CKO_PRIVATE_KEY, id, label, s.profile)
		if err != nil {
			return err
		}
		values, err := pqReadAttributes(ctx, session, object,
			pkcs11.CKA_KEY_TYPE, pqParameterAttribute(s.profile), pkcs11.CKA_SENSITIVE,
			pkcs11.CKA_EXTRACTABLE, pkcs11.CKA_SIGN, pkcs11.CKA_TOKEN,
			pkcs11.CKA_PRIVATE, pkcs11.CKA_LOCAL,
			pkcs11.CKA_ALWAYS_SENSITIVE, pkcs11.CKA_NEVER_EXTRACTABLE)
		if err != nil || !pqPrivateAttributesValid(values, s.profile) {
			return errors.New("PKCS#11 private key attributes mismatch")
		}
		if signingContext != "" {
			contextMechanism, release, err := mlDSAContextMechanism(signingContext)
			if err != nil {
				return err
			}
			defer release()
			mechanism = contextMechanism
		}
		if err := ctx.SignInit(session, []*pkcs11.Mechanism{mechanism}, object); err != nil {
			return errors.New("PKCS#11 signature initialization failed")
		}
		signature, err = ctx.Sign(session, message)
		if err != nil {
			return errors.New("PKCS#11 signature failed")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := pqVerifySignature(s.public, s.profile, message, signature, signingContext); err != nil {
		return nil, err
	}
	return signature, nil
}

func (b *pqBackend) signer(name string, profile pqProfile) (crypto.Signer, error) {
	public, err := b.publicKey(name, profile)
	if err != nil {
		return nil, err
	}
	signer := &pqSigner{backend: b, name: name, profile: profile, public: public}
	var challenge [32]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		return nil, errors.New("cannot verify PKCS#11 signing key")
	}
	var opts crypto.SignerOpts = crypto.Hash(0)
	if profile.kind == pqSLHDSA {
		opts = slhdsa.SigningOptions{Profile: profile.slh}
	}
	if _, err := signer.Sign(rand.Reader, challenge[:], opts); err != nil {
		return nil, errors.New("cannot verify PKCS#11 signing key")
	}
	return signer, nil
}
