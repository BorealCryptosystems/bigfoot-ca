// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func generationDocumentFixture(t *testing.T) (TrustGenerationV1, time.Time) {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	public := key.Public().(*mldsa.PublicKey).Bytes()
	now := time.Unix(1800000000, 0).UTC()
	return TrustGenerationV1{
		FormatVersion: 1,
		Instance: TrustInstancePin{
			FormatVersion: 1, AuthorityID: "ca.example.test", CAID: []byte{1},
			CAAlgorithm: "ML-DSA-44", CAPublic: public, MerkleAlgorithm: generationMerkleAlgorithm,
		},
		PolicyVersion: 3, ExpiresAt: now.Add(time.Hour).Unix(), Distribution: "files",
		Validation: GenerationValidation{Mode: "local"}, LogRange: GenerationLogRange{First: 1, Last: 2},
		Cosigners:    []GenerationCosigner{{ID: []byte{1}, Role: "issuer", Algorithm: "ML-DSA-44", Public: bytes.Clone(public), Required: true}},
		MinimumValid: 1, Revocation: "not-required", MaxRevokedRanges: 4,
		Mode: certificate.TrustDirectKey, Purpose: x509.ExtKeyUsageServerAuth, Limits: certificate.DefaultLimits(),
	}, now
}

func cloneGenerationDocument(t *testing.T, original TrustGenerationV1) TrustGenerationV1 {
	t.Helper()
	data, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	var clone TrustGenerationV1
	if err := json.Unmarshal(data, &clone); err != nil {
		t.Fatal(err)
	}
	return clone
}

func TestGenerationDocumentCanonicalAndIdentity(t *testing.T) {
	document, now := generationDocumentFixture(t)
	data, err := EncodeTrustGenerationV1(document, now, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeTrustGenerationV1(data, now, len(data))
	if err != nil || !reflect.DeepEqual(decoded, document) {
		t.Fatal("canonical round trip", err)
	}
	identity, err := document.Instance.Identity()
	if err != nil {
		t.Fatal(err)
	}
	pinBytes, err := EncodeTrustInstancePin(document.Instance)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := DecodeTrustInstancePin(pinBytes, len(pinBytes))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := pin.Identity(); err != nil || got != identity {
		t.Fatal("pin changed identity", err)
	}
	decoded.PolicyVersion++
	decoded.LogRange.Last++
	decoded.Cosigners[0].Role = "CA"
	if got, err := decoded.Instance.Identity(); err != nil || got != identity {
		t.Fatal("policy fields changed stable identity", err)
	}
	decoded.Instance.AuthorityID = "other.example.test"
	if got, err := decoded.Instance.Identity(); err != nil || got == identity {
		t.Fatal("authority identity was not bound", err)
	}
	for name, input := range map[string][]byte{
		"space":     append(bytes.Clone(data), ' '),
		"unknown":   bytes.Replace(data, []byte(`"FormatVersion":1`), []byte(`"Unknown":1,"FormatVersion":1`), 1),
		"duplicate": bytes.Replace(data, []byte(`"FormatVersion":1`), []byte(`"FormatVersion":1,"FormatVersion":1`), 1),
		"trailing":  append(bytes.Clone(data), []byte(`{}`)...),
		"depth":     []byte(strings.Repeat("[", 9) + "0" + strings.Repeat("]", 9)),
		"truncated": data[:len(data)-1],
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeTrustGenerationV1(input, now, 1<<20); err == nil {
				t.Fatal("noncanonical input accepted")
			}
		})
	}
	if _, err := DecodeTrustGenerationV1(data, now, len(data)-1); err == nil {
		t.Fatal("document byte budget bypassed")
	}
	for _, change := range []func(*TrustInstancePin){
		func(p *TrustInstancePin) { p.CAAlgorithm = "ML-DSA-87" },
		func(p *TrustInstancePin) { p.MerkleAlgorithm = "other" },
		func(p *TrustInstancePin) { p.CAPublic = p.CAPublic[:1] },
		func(p *TrustInstancePin) { p.AuthorityID = "bad\nidentity" },
	} {
		p := document.Instance
		change(&p)
		if _, err := p.Identity(); err == nil {
			t.Fatal("invalid pin accepted")
		}
	}
}

func TestGenerationDocumentModesAndRevocation(t *testing.T) {
	document, now := generationDocumentFixture(t)
	for _, mode := range []string{"files", "none", "c2sp-private", "trusted-update", "ldp-amendment-v3"} {
		t.Run(mode, func(t *testing.T) {
			d := cloneGenerationDocument(t, document)
			d.Distribution = mode
			if mode == "trusted-update" {
				d.Validation = GenerationValidation{Mode: "delegated", Origin: "https://update.example.test", Role: "subtree-validation-authority"}
			}
			if mode == "ldp-amendment-v3" {
				d.Continuity = &ContinuityPolicy{Sources: []string{mode}, AllowBootstrap: true, MaxAgeSeconds: 3600}
				d.LDP = &ldp.RetrievalPolicy{
					ExperimentalOID: "1.3.6.1.4.1.64829.2.99", AllowedBaseURIs: []string{"https://ldp.example.test/log/"},
					AllowedCIDRs: []string{"192.0.2.0/24"}, MaxURIBytes: 2048, MaxResponseBytes: 1 << 20,
					MaxLandmarkBytes: 1 << 16, MaxActiveLandmarks: 256, MaxProofs: 4, MaxHashesPerProof: 96,
					MaxSignatures: 2, TimeoutSeconds: 300, MaxCheckpointAgeSeconds: 3600,
				}
			}
			if _, err := EncodeTrustGenerationV1(d, now, 1<<20); err != nil {
				t.Fatal(err)
			}
		})
	}
	urgent := cloneGenerationDocument(t, document)
	urgent.Revocation = "crl"
	urgent.MaxCRLBytes = 1 << 20
	urgent.MaxCRLEntries = 100
	urgent.RevokedRanges = []GenerationSerialRange{{Start: ^uint64(0), End: "18446744073709551616"}}
	if _, err := EncodeTrustGenerationV1(urgent, now, 1<<20); err != nil {
		t.Fatal("urgent empty generation requires CRL bytes", err)
	}
	policy, err := urgent.policyForLog(1, now)
	if err != nil || policy.Validate() == nil {
		t.Fatal("structural decoding authorized usage without status", err)
	}
	for name, change := range map[string]func(*TrustGenerationV1){
		"unknown mode":    func(d *TrustGenerationV1) { d.Distribution = "automatic" },
		"files delegated": func(d *TrustGenerationV1) { d.Validation.Mode = "delegated" },
		"noncanonical delegated origin": func(d *TrustGenerationV1) {
			d.Distribution = "trusted-update"
			d.Validation = GenerationValidation{Mode: "delegated", Origin: "https://UPDATE.example.test", Role: "subtree-validation-authority"}
		},
		"public missing constraints": func(d *TrustGenerationV1) { d.Distribution = "c2sp-public" },
		"extra LDP": func(d *TrustGenerationV1) {
			d.LDP = new(ldp.RetrievalPolicy)
		},
		"extra public": func(d *TrustGenerationV1) { d.Public = new(GenerationPublicTransport) },
		"range overflow": func(d *TrustGenerationV1) {
			d.RevokedRanges = []GenerationSerialRange{{Start: 0, End: "18446744073709551617"}}
		},
		"noncanonical range": func(d *TrustGenerationV1) { d.RevokedRanges = []GenerationSerialRange{{Start: 0, End: "01"}} },
		"adjacent ranges": func(d *TrustGenerationV1) {
			d.RevokedRanges = []GenerationSerialRange{{Start: 0, End: "1"}, {Start: 1, End: "2"}}
		},
		"local service":     func(d *TrustGenerationV1) { d.Validation.Origin = "https://update.example.test" },
		"unknown algorithm": func(d *TrustGenerationV1) { d.Cosigners[0].Algorithm = "SLH-DSA" },
	} {
		t.Run(name, func(t *testing.T) {
			d := cloneGenerationDocument(t, document)
			change(&d)
			if _, err := EncodeTrustGenerationV1(d, now, 1<<20); err == nil {
				t.Fatal("invalid configuration accepted")
			}
		})
	}
}

func TestGenerationDocumentLandmarkPrefix(t *testing.T) {
	document, now := generationDocumentFixture(t)
	hash := merkle.LeafHash([]byte("public entry"))
	document.Logs = []GenerationLog{{
		Number: 1, ValidatedAt: now.Unix(),
		Active: []GenerationLandmark{{Number: 1, Size: 1, ExpiresAt: now.Unix() + 60}, {Number: 2, PreviousSize: 1, Size: 2, ExpiresAt: now.Unix() + 120}},
		Retained: []certificate.GenericLandmark{{Number: 1, Size: 1, ExpiresAt: now.Unix() + 60,
			Subtrees: []certificate.GenericTrustedSubtree{{Start: 0, End: 1, Hash: hash[:]}}}},
	}}
	if _, err := EncodeTrustGenerationV1(document, now, 1<<20); err != nil {
		t.Fatal("partial prefix refused", err)
	}
	for name, change := range map[string]func(*TrustGenerationV1){
		"gap":                func(d *TrustGenerationV1) { d.Logs[0].Active[1].Number = 3 },
		"size gap":           func(d *TrustGenerationV1) { d.Logs[0].Active[1].PreviousSize = 0 },
		"expiry":             func(d *TrustGenerationV1) { d.Logs[0].Active[1].ExpiresAt = now.Unix() + 30 },
		"not prefix":         func(d *TrustGenerationV1) { d.Logs[0].Retained[0].Number = 2 },
		"short hash":         func(d *TrustGenerationV1) { d.Logs[0].Retained[0].Subtrees[0].Hash = []byte{1} },
		"wrong cover":        func(d *TrustGenerationV1) { d.Logs[0].Retained[0].Subtrees[0].End = 2 },
		"outside log":        func(d *TrustGenerationV1) { d.Logs[0].Number = 3 },
		"future validation":  func(d *TrustGenerationV1) { d.Logs[0].ValidatedAt++ },
		"live durable roots": func(d *TrustGenerationV1) { d.Distribution = "c2sp-private" },
		"aggregate":          func(d *TrustGenerationV1) { d.Logs[0].Active = make([]GenerationLandmark, 257) },
	} {
		t.Run(name, func(t *testing.T) {
			d := cloneGenerationDocument(t, document)
			change(&d)
			if _, err := EncodeTrustGenerationV1(d, now, 1<<20); err == nil {
				t.Fatal("invalid prefix accepted")
			}
		})
	}
}

func TestGenerationPublicTransportStructure(t *testing.T) {
	document, now := generationDocumentFixture(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	document.Mode = certificate.TrustPKIX
	document.Revocation = "crl"
	document.MaxChainCertificates = 4
	document.MaxChainBytes = 1 << 20
	public := GenerationPublicTransport{CAPrefixURL: "https://ca.example.test/mtc", MirrorPrefixURL: "https://mirror.example.test/mtc", CRLURL: "https://ca.example.test/crl", TransportRootsDER: [][]byte{der}}
	if err := public.validate(document); err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{"http://ca.example.test/mtc", "https://CA.example.test/mtc", "https://ca.example.test/mtc?", "https://ca.example.test/mtc#", "https://ca.example.test:443/mtc", "https://ca.example.test/a/../mtc", "https://user@ca.example.test/mtc", "https://ca.example.test/mtc/"} {
		if generationHTTPSURL(input, true) {
			t.Fatalf("noncanonical endpoint accepted: %s", input)
		}
	}
	public.TransportRootsDER = [][]byte{{1}}
	if public.validate(document) == nil {
		t.Fatal("malformed transport root accepted")
	}
}
