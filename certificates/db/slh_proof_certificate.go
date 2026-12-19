// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"

	badgerV2 "github.com/smallstep/nosql/badger/v2"
	"github.com/smallstep/nosql/bolt"
	"github.com/smallstep/nosql/database"
)

var (
	slhProofCertificateTable     = []byte("slh_proof_certificate_v1")
	slhProofCertificatePathTable = []byte("slh_proof_certificate_path_v1")
)

const maxSLHProofStoredValueBytes = 1 << 20

// A canonical issuer-path JSON object has at least the issuerDER and origin
// fields. The shortest admitted encoding is 33 bytes; 32 is a conservative
// lower bound for deriving a row limit from the aggregate byte budget.
const minSLHProofPathJSONBytes = 32

type slhProofCertificateDirectory struct {
	LeafDER []byte   `json:"leafDER"`
	PathIDs []string `json:"pathIDs"`
}

// SLHProofIssuerChain preserves one public issuer path and its provisioner.
type SLHProofIssuerChain struct {
	IssuerDER     [][]byte                  `json:"issuerDER"`
	ProvisionerID string                    `json:"provisionerID,omitempty"`
	Origin        SLHProofCertificateOrigin `json:"origin"`
}

// SLHProofCertificateOrigin separates local issuances from an external leaf
// accepted by a specific provisioner. Authorization is always re-evaluated.
type SLHProofCertificateOrigin string

const (
	SLHProofLocalCertificate    SLHProofCertificateOrigin = "local"
	SLHProofExternalCertificate SLHProofCertificateOrigin = "external"
)

// SLHProofCertificateRecord is indexed by the exact leaf DER fingerprint.
// Its paths require validation against current anchors and authorization.
type SLHProofCertificateRecord struct {
	LeafDER []byte                `json:"leafDER"`
	Chains  []SLHProofIssuerChain `json:"chains"`
}

// slhProofSQLIndex keeps multi-instance certificate path queries behind the
// selected SQL driver. Local stores use the directory below.
type slhProofSQLIndex interface {
	appendCertificatePath(*database.Tx, []byte, SLHProofIssuerChain) error
	getCertificate(context.Context, [sha256.Size]byte, int64) (*SLHProofCertificateRecord, error)
	Close() error
}

func (db *DB) activeSLHProofSQLIndex() slhProofSQLIndex {
	if db == nil {
		return nil
	}
	if db.slhProofPostgreSQL != nil {
		return db.slhProofPostgreSQL
	}
	return db.slhProofMySQL
}

// EnableSLHProofCertificateIndex enables indexing for subsequent writes on a
// qualified local database. Call it before serving proof-v1 requests.
func (db *DB) EnableSLHProofCertificateIndex() error {
	if db == nil || db.DB == nil {
		return errors.New("SLH proof certificate store is unavailable")
	}
	db.slhProofCertificateMu.Lock()
	defer db.slhProofCertificateMu.Unlock()
	if db.slhProofCertificateIndex.Load() ||
		db.activeSLHProofSQLIndex() != nil {
		return errors.New("SLH proof certificate index is already enabled")
	}
	switch db.DB.(type) {
	case *bolt.DB, *badgerV2.DB:
	default:
		return errors.New("SLH proof certificate backend is not qualified")
	}
	if err := db.CreateTable(slhProofCertificateTable); err != nil {
		return errors.New("SLH proof certificate table is unavailable")
	}
	if err := db.CreateTable(slhProofCertificatePathTable); err != nil {
		return errors.New("SLH proof certificate path table is unavailable")
	}
	db.slhProofCertificateIndex.Store(true)
	return nil
}

func (db *DB) appendSLHProofCertificateRecord(tx *database.Tx,
	data *CertificateData, chain []*x509.Certificate,
) error {
	if len(chain) == 0 || chain[0] == nil || len(chain[0].Raw) == 0 {
		return errors.New("SLH proof certificate chain has no leaf DER")
	}
	path := SLHProofIssuerChain{Origin: SLHProofLocalCertificate}
	if data != nil && data.Provisioner != nil {
		path.ProvisionerID = data.Provisioner.ID
	}
	for _, issuer := range chain[1:] {
		if issuer == nil || len(issuer.Raw) == 0 {
			return errors.New("SLH proof certificate chain has no issuer DER")
		}
		path.IssuerDER = append(path.IssuerDER, issuer.Raw)
	}
	return db.appendSLHProofCertificatePath(tx, chain[0].Raw, path)
}

func (db *DB) appendSLHProofCertificatePath(tx *database.Tx, leafDER []byte,
	path SLHProofIssuerChain,
) error {
	if sqlIndex := db.activeSLHProofSQLIndex(); sqlIndex != nil {
		return sqlIndex.appendCertificatePath(tx, leafDER, path)
	}
	thumbprint := sha256.Sum256(leafDER)
	directory := slhProofCertificateDirectory{LeafDER: leafDER}
	previous, err := db.GetBounded(slhProofCertificateTable,
		thumbprint[:], maxSLHProofStoredValueBytes)
	if err == nil {
		if err := decodeSLHProofCertificateDirectory(previous, &directory); err != nil ||
			!bytes.Equal(directory.LeafDER, leafDER) || len(directory.PathIDs) == 0 {
			return errors.New("SLH proof certificate index is inconsistent")
		}
	} else if !database.IsErrNotFound(err) {
		return errors.New("SLH proof certificate index is unavailable")
	}
	if database.IsErrNotFound(err) {
		previous = nil
	}
	tx.Cmp(slhProofCertificateTable, thumbprint[:], previous)
	pathBytes, err := json.Marshal(path)
	if err != nil || len(pathBytes) > maxSLHProofStoredValueBytes {
		return errors.New("SLH proof certificate path encoding failed")
	}
	pathDigest := sha256.Sum256(pathBytes)
	pathID := base64.RawURLEncoding.EncodeToString(pathDigest[:])
	storedPath, err := db.GetBounded(slhProofCertificatePathTable,
		pathDigest[:], maxSLHProofStoredValueBytes)
	if err == nil {
		if !bytes.Equal(storedPath, pathBytes) {
			return errors.New("SLH proof certificate path hash is inconsistent")
		}
	} else if database.IsErrNotFound(err) {
		tx.Cmp(slhProofCertificatePathTable, pathDigest[:], nil)
		tx.Set(slhProofCertificatePathTable, pathDigest[:], pathBytes)
	} else {
		return errors.New("SLH proof certificate path store is unavailable")
	}
	for _, existing := range directory.PathIDs {
		if existing == pathID {
			if len(storedPath) == 0 {
				return errors.New("SLH proof certificate path is missing")
			}
			return nil
		}
	}
	directory.PathIDs = append(directory.PathIDs, pathID)
	encoded, err := json.Marshal(directory)
	if err != nil || len(encoded) > maxSLHProofStoredValueBytes {
		return errors.New("SLH proof certificate directory encoding failed")
	}
	tx.Set(slhProofCertificateTable, thumbprint[:], encoded)
	return nil
}

// StorePresentedSLHProofCertificate records a public leaf and issuer path
// after the caller has verified a v1 proof, validated the chain, and resolved
// the authorizing external provisioner. It grants no future authorization.
// Each byte limit is supplied by the active proof-v1 policy; no secret is stored.
func (db *DB) StorePresentedSLHProofCertificate(provisionerID string,
	leafDER []byte, issuerDER [][]byte, maxCertificateBytes, maxChainBytes int64,
	maxCertificates int,
) error {
	return db.storePresentedSLHProofCertificate(SLHProofExternalCertificate,
		provisionerID, leafDER, issuerDER, maxCertificateBytes,
		maxChainBytes, maxCertificates)
}

// StorePresentedLocalSLHProofCertificate records an already issued local
// certificate that predates the fingerprint index. The caller must first
// verify its path and authorize the operation under this provisioner.
func (db *DB) StorePresentedLocalSLHProofCertificate(provisionerID string,
	leafDER []byte, issuerDER [][]byte, maxCertificateBytes, maxChainBytes int64,
	maxCertificates int,
) error {
	return db.storePresentedSLHProofCertificate(SLHProofLocalCertificate,
		provisionerID, leafDER, issuerDER, maxCertificateBytes,
		maxChainBytes, maxCertificates)
}

func (db *DB) storePresentedSLHProofCertificate(origin SLHProofCertificateOrigin,
	provisionerID string, leafDER []byte, issuerDER [][]byte,
	maxCertificateBytes, maxChainBytes int64, maxCertificates int,
) error {
	if db == nil || db.DB == nil || !db.slhProofCertificateIndex.Load() ||
		(origin != SLHProofLocalCertificate &&
			origin != SLHProofExternalCertificate) ||
		provisionerID == "" || len(leafDER) == 0 || maxCertificateBytes <= 0 ||
		maxChainBytes <= 0 || maxCertificates <= 0 || len(issuerDER)+1 > maxCertificates {
		return errors.New("SLH proof presented certificate input is invalid")
	}
	if int64(len(leafDER)) > maxCertificateBytes || int64(len(leafDER)) > maxChainBytes {
		return errors.New("SLH proof presented certificate exceeds the limit")
	}
	path := SLHProofIssuerChain{
		Origin:        origin,
		ProvisionerID: provisionerID,
	}
	total := int64(len(leafDER))
	for _, issuer := range issuerDER {
		if len(issuer) == 0 || int64(len(issuer)) > maxCertificateBytes ||
			int64(len(issuer)) > maxChainBytes-total {
			return errors.New("SLH proof presented issuer exceeds the limit")
		}
		total += int64(len(issuer))
		path.IssuerDER = append(path.IssuerDER, issuer)
	}
	db.slhProofCertificateMu.Lock()
	defer db.slhProofCertificateMu.Unlock()
	tx := new(database.Tx)
	if err := db.appendSLHProofCertificatePath(tx, leafDER, path); err != nil {
		return err
	}
	if len(tx.Operations) == 0 {
		return nil
	}
	if err := db.Update(tx); err != nil {
		return errors.New("SLH proof presented certificate store is unavailable")
	}
	return nil
}

// GetSLHProofCertificate returns the leaf and all recorded paths. The caller
// owns the slices, validates each path, and refuses ambiguous rights.
// maxRecordBytes bounds the directory and cumulative public path records.
// SQL limits each value before transfer; local stores use bounded point
// reads. The resolution policy supplies this limit separately from ingestion.
func (db *DB) GetSLHProofCertificate(thumbprint [sha256.Size]byte,
	maxRecordBytes int64,
) (*SLHProofCertificateRecord, error) {
	return db.GetSLHProofCertificateContext(context.Background(), thumbprint,
		maxRecordBytes)
}

// GetSLHProofCertificateContext resolves a bounded public certificate
// record. SQL queries observe ctx cancellation; local stores check it between
// records. A caller still validates every path against current trust.
func (db *DB) GetSLHProofCertificateContext(ctx context.Context,
	thumbprint [sha256.Size]byte, maxRecordBytes int64,
) (*SLHProofCertificateRecord, error) {
	if ctx == nil {
		return nil, errors.New("SLH proof resolution context is absent")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if db == nil || db.DB == nil || !db.slhProofCertificateIndex.Load() {
		return nil, errors.New("SLH proof certificate store is unavailable")
	}
	if sqlIndex := db.activeSLHProofSQLIndex(); sqlIndex != nil {
		return sqlIndex.getCertificate(ctx, thumbprint,
			maxRecordBytes)
	}
	if maxRecordBytes <= 0 {
		return nil, errors.New("SLH proof certificate record limit is invalid")
	}
	encoded, err := db.GetBounded(slhProofCertificateTable,
		thumbprint[:], maxSLHProofStoredValueBytes)
	if err != nil {
		return nil, err
	}
	if int64(len(encoded)) > maxRecordBytes {
		return nil, errors.New("SLH proof certificate record exceeds the limit")
	}
	var directory slhProofCertificateDirectory
	if err := decodeSLHProofCertificateDirectory(encoded, &directory); err != nil ||
		len(directory.LeafDER) == 0 || len(directory.PathIDs) == 0 {
		return nil, errors.New("SLH proof certificate directory is invalid")
	}
	actual := sha256.Sum256(directory.LeafDER)
	if !bytes.Equal(actual[:], thumbprint[:]) {
		return nil, errors.New("SLH proof certificate fingerprint does not match")
	}
	record := &SLHProofCertificateRecord{LeafDER: directory.LeafDER}
	seen := make(map[string]bool, len(directory.PathIDs))
	remaining := maxRecordBytes - int64(len(encoded))
	for _, pathID := range directory.PathIDs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if pathID == "" || seen[pathID] {
			return nil, errors.New("SLH proof certificate path index is invalid")
		}
		seen[pathID] = true
		pathDigest, err := base64.RawURLEncoding.Strict().DecodeString(pathID)
		if err != nil || len(pathDigest) != sha256.Size {
			return nil, errors.New("SLH proof certificate path ID is invalid")
		}
		if remaining <= 0 {
			return nil, errors.New("SLH proof certificate record exceeds the limit")
		}
		readLimit := maxSLHProofStoredValueBytes
		if remaining < int64(readLimit) {
			readLimit = int(remaining)
		}
		pathBytes, err := db.GetBounded(slhProofCertificatePathTable,
			pathDigest, readLimit)
		if err != nil || int64(len(pathBytes)) > remaining {
			return nil, errors.New("SLH proof certificate path is missing or oversized")
		}
		remaining -= int64(len(pathBytes))
		actualPath := sha256.Sum256(pathBytes)
		if !bytes.Equal(actualPath[:], pathDigest) {
			return nil, errors.New("SLH proof certificate path hash does not match")
		}
		var path SLHProofIssuerChain
		if err := decodeSLHProofIssuerChain(pathBytes, &path); err != nil {
			return nil, errors.New("SLH proof certificate path is malformed")
		}
		if path.Origin != SLHProofLocalCertificate && path.Origin != SLHProofExternalCertificate {
			return nil, errors.New("SLH proof certificate origin is invalid")
		}
		if path.Origin == SLHProofExternalCertificate && path.ProvisionerID == "" {
			return nil, errors.New("SLH proof external provisioner is absent")
		}
		for _, issuer := range path.IssuerDER {
			if len(issuer) == 0 {
				return nil, errors.New("SLH proof certificate issuer is invalid")
			}
		}
		record.Chains = append(record.Chains, path)
	}
	return record, nil
}

func decodeSLHProofCertificateDirectory(encoded []byte,
	directory *slhProofCertificateDirectory,
) error {
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') {
		return errors.New("SLH proof certificate directory is not an object")
	}
	seen := make(map[string]bool, 2)
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		name, ok := token.(string)
		if !ok || seen[name] {
			return errors.New("SLH proof certificate directory has duplicate field")
		}
		seen[name] = true
		switch name {
		case "leafDER":
			if err := decoder.Decode(&directory.LeafDER); err != nil {
				return err
			}
		case "pathIDs":
			if err := decoder.Decode(&directory.PathIDs); err != nil {
				return err
			}
		default:
			return errors.New("SLH proof certificate directory has unknown field")
		}
	}
	if _, err := decoder.Token(); err != nil {
		return err
	}
	if !seen["leafDER"] || !seen["pathIDs"] {
		return errors.New("SLH proof certificate directory is incomplete")
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("SLH proof certificate directory has trailing data")
	}
	return nil
}

func decodeSLHProofIssuerChain(encoded []byte, chain *SLHProofIssuerChain) error {
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') {
		return errors.New("SLH proof issuer chain is not an object")
	}
	seen := make(map[string]bool, 2)
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		name, ok := token.(string)
		if !ok || seen[name] {
			return errors.New("SLH proof issuer chain has duplicate field")
		}
		seen[name] = true
		switch name {
		case "issuerDER":
			if err := decoder.Decode(&chain.IssuerDER); err != nil {
				return err
			}
		case "provisionerID":
			if err := decoder.Decode(&chain.ProvisionerID); err != nil {
				return err
			}
		case "origin":
			if err := decoder.Decode(&chain.Origin); err != nil {
				return err
			}
		default:
			return errors.New("SLH proof issuer chain has unknown field")
		}
	}
	if _, err := decoder.Token(); err != nil {
		return err
	}
	if !seen["issuerDER"] || !seen["origin"] {
		return errors.New("SLH proof issuer chain is incomplete")
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("SLH proof issuer chain has trailing data")
	}
	return nil
}
