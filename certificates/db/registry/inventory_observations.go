// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"encoding/hex"
	"io"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/rajson"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/google/uuid"
)

// InventoryObservations is supplied by the local operator, not collected by
// Bigfoot. EvidenceSHA256 identifies the operator's retained trace; decoding
// this file does not authenticate that trace or independently repeat a TLS
// handshake. Clients is the declared observation scope, never a fleet census.
type InventoryObservations struct {
	Schema    int              `json:"schema"`
	Authority string           `json:"authority"`
	Clients   []ObservedClient `json:"clients"`
}

type ObservedClient struct {
	ID           string            `json:"id"`
	Observations []PathObservation `json:"observations"`
}

// PathObservation names one use and one verification direction. TLS server
// means the client accepted the server chain; TLS client means the server
// accepted the client chain. Separate records are required for mutual TLS.
// Certificate and CRL are mutually exclusive according to Purpose.
type PathObservation struct {
	Use            string                  `json:"use"`
	Purpose        string                  `json:"purpose"`
	ObservedAt     string                  `json:"observedAt"`
	EvidenceSHA256 string                  `json:"evidenceSHA256"`
	Certificate    *CertificateObservation `json:"certificate,omitempty"`
	CRL            *CRLObservation         `json:"crl,omitempty"`
	TLS            *TLSObservation         `json:"tls,omitempty"`
}

// CertificateObservation is the exact leaf-to-anchor path selected in the
// trace. AnchorKeySHA256 uses the canonical public material identity shown
// in the inventory, not merely the fingerprint of an available root file.
type CertificateObservation struct {
	Issuance        string   `json:"issuance"`
	ChainSHA256     []string `json:"chainSHA256"`
	AnchorKeySHA256 string   `json:"anchorKeySHA256"`
}

type CRLObservation struct {
	ScopeSHA256     string   `json:"scopeSHA256"`
	DERSHA256       string   `json:"derSHA256"`
	ChainSHA256     []string `json:"chainSHA256"`
	AnchorKeySHA256 string   `json:"anchorKeySHA256"`
}

// TLSObservation retains wire identifiers without inferring a profile from
// a library name. Zero signature fields mean not observed, not classical or
// post-quantum authentication. Certificate signatures remain separate.
type TLSObservation struct {
	Version        uint16 `json:"version"`
	CipherSuite    uint16 `json:"cipherSuite"`
	Group          uint16 `json:"group"`
	PeerSignature  uint16 `json:"peerSignature"`
	LocalSignature uint16 `json:"localSignature"`
}

// ReadInventoryObservations applies a byte bound before JSON decoding and
// rejects unknown, duplicate, differently cased, null and trailing fields.
// Errors never echo file contents, labels, certificates or paths.
func ReadInventoryObservations(src io.Reader, maxBytes int64) (InventoryObservations, error) {
	if src == nil || maxBytes < 1 || maxBytes > 64<<20 {
		return InventoryObservations{}, ErrInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(src, maxBytes+1))
	if err != nil {
		return InventoryObservations{}, err
	}
	if int64(len(raw)) > maxBytes {
		return InventoryObservations{}, ErrInventoryLimit
	}
	var out InventoryObservations
	if rajson.Decode(raw, &out) != nil {
		return InventoryObservations{}, inventoryObservationError("invalid-json", 0, 0, ErrInvalid)
	}
	if err := out.validate(); err != nil {
		return InventoryObservations{}, err
	}
	return out, nil
}

func inventoryLabel(s string) bool {
	if len(s) < 1 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._:-", c) {
			continue
		}
		return false
	}
	return true
}

func inventoryDigest(raw string) (Digest, error) {
	var out Digest
	if len(raw) != 64 || strings.ToLower(raw) != raw {
		return out, ErrInvalid
	}
	b, err := hex.DecodeString(raw)
	if err != nil {
		return out, ErrInvalid
	}
	copy(out[:], b)
	if !present(out) {
		return Digest{}, ErrInvalid
	}
	return out, nil
}

func (f InventoryObservations) validate() error {
	if f.Schema != 1 {
		return inventoryObservationError("schema", 0, 0, ErrInvalid)
	}
	id, err := uuid.Parse(f.Authority)
	if err != nil || id == uuid.Nil || id.String() != f.Authority {
		return inventoryObservationError("authority-syntax", 0, 0, ErrInvalid)
	}
	if len(f.Clients) > 4096 {
		return inventoryObservationError("client-limit", 0, 0, ErrInvalid)
	}
	clients := make(map[string]bool, len(f.Clients))
	count := 0
	for ci, c := range f.Clients {
		if !inventoryLabel(c.ID) || clients[c.ID] {
			return inventoryObservationError("invalid-client", ci+1, 0, ErrInvalid)
		}
		clients[c.ID] = true
		for oi, o := range c.Observations {
			count++
			if count > 16384 {
				return inventoryObservationError("observation-limit", ci+1, oi+1, ErrInvalid)
			}
			if code := o.validationCode(); code != "" {
				return inventoryObservationError(code, ci+1, oi+1, ErrInvalid)
			}
		}
	}
	return nil
}

// Fixed field codes identify malformed data without disclosing its contents.
func (o PathObservation) validationCode() string {
	at, err := time.Parse(time.RFC3339Nano, o.ObservedAt)
	if err != nil || at.IsZero() {
		return "time"
	}
	if !inventoryLabel(o.Use) {
		return "use"
	}
	if _, err := inventoryDigest(o.EvidenceSHA256); err != nil {
		return "digest"
	}
	switch o.Purpose {
	case "enrollment", "tls-server", "tls-client":
		if o.Certificate == nil || o.CRL != nil {
			return "chain"
		}
		if (o.TLS != nil) != (o.Purpose != "enrollment") {
			return "tls"
		}
		c := o.Certificate
		id, err := uuid.Parse(c.Issuance)
		if err != nil || id == uuid.Nil || id.String() != c.Issuance {
			return "issuance"
		}
		if code := inventoryObservationChain(c.ChainSHA256, c.AnchorKeySHA256, 2, composite.MaxTransportCertificates); code != "" {
			return code
		}
		if o.TLS != nil && (o.TLS.Version != 0x0303 && o.TLS.Version != 0x0304 || o.TLS.CipherSuite == 0) {
			return "tls"
		}
	case "crl":
		if o.CRL == nil || o.Certificate != nil {
			return "chain"
		}
		if o.TLS != nil {
			return "tls"
		}
		if _, err := inventoryDigest(o.CRL.ScopeSHA256); err != nil {
			return "digest"
		}
		if _, err := inventoryDigest(o.CRL.DERSHA256); err != nil {
			return "digest"
		}
		return inventoryObservationChain(o.CRL.ChainSHA256, o.CRL.AnchorKeySHA256, 1, composite.MaxTransportCertificates-1)
	default:
		return "purpose"
	}
	return ""
}

func inventoryObservationChain(chain []string, anchor string, minimum, maximum int) string {
	if len(chain) < minimum || len(chain) > maximum {
		return "chain"
	}
	if _, err := inventoryDigest(anchor); err != nil {
		return "digest"
	}
	seen := make(map[string]bool, len(chain))
	for _, hash := range chain {
		if _, err := inventoryDigest(hash); err != nil {
			return "digest"
		}
		if seen[hash] {
			return "chain"
		}
		seen[hash] = true
	}
	return ""
}

const maxInventoryRetirementKeys = 256

func inventoryRetirementLimit(count int) error {
	if count > maxInventoryRetirementKeys {
		return inventoryObservationError("retirement-key-limit", 0, 0, ErrInvalid)
	}
	return nil
}

func validateInventoryRetirementKeys(keys []Digest) error {
	if err := inventoryRetirementLimit(len(keys)); err != nil {
		return err
	}
	seen := make(map[Digest]bool, len(keys))
	for _, key := range keys {
		if !present(key) || seen[key] {
			return inventoryObservationError("retirement-key-invalid", 0, 0, ErrInvalid)
		}
		seen[key] = true
	}
	return nil
}

// ParseInventoryRetirementKeys parses at most 256 distinct canonical material
// digests. It returns no partial selection on failure; report creation
// separately verifies store membership.
func ParseInventoryRetirementKeys(values []string) ([]Digest, error) {
	if err := inventoryRetirementLimit(len(values)); err != nil {
		return nil, err
	}
	var keys []Digest
	for _, raw := range values {
		key, err := inventoryDigest(raw)
		if err != nil {
			return nil, inventoryObservationError("retirement-key-invalid", 0, 0, ErrInvalid)
		}
		keys = append(keys, key)
	}
	if err := validateInventoryRetirementKeys(keys); err != nil {
		return nil, err
	}
	return keys, nil
}
