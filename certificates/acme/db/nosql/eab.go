package nosql

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"reflect"
	"sync"
	"time"

	"github.com/pkg/errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	nosqlDB "github.com/smallstep/nosql"
)

// externalAccountKeyMutex for read/write locking of EAK operations.
var externalAccountKeyMutex sync.RWMutex

type dbExternalAccountKey struct {
	ID            string       `json:"id"`
	ProvisionerID string       `json:"provisionerID"`
	Reference     string       `json:"reference"`
	AccountID     string       `json:"accountID,omitempty"`
	HmacKey       []byte       `json:"key"`
	CreatedAt     time.Time    `json:"createdAt"`
	BoundAt       time.Time    `json:"boundAt"`
	Policy        *acme.Policy `json:"policy,omitempty"`
}

type dbExternalAccountKeyReference struct {
	Reference            string `json:"reference"`
	ExternalAccountKeyID string `json:"externalAccountKeyID"`
}

// getDBExternalAccountKey retrieves and unmarshals dbExternalAccountKey.
func (db *DB) getDBExternalAccountKey(ctx context.Context, id string) (*dbExternalAccountKey, error) {
	data, err := db.getBoundedContext(ctx, externalAccountKeyTable, []byte(id),
		maxEABRecordBytes)
	if err != nil {
		if nosqlDB.IsErrNotFound(err) {
			return nil, acme.ErrNotFound
		}
		return nil, errors.Wrapf(err, "error loading external account key %s", id)
	}

	dbeak := new(dbExternalAccountKey)
	if err = json.Unmarshal(data, dbeak); err != nil {
		return nil, errors.Wrapf(err, "error unmarshaling external account key %s into dbExternalAccountKey", id)
	}
	if dbeak.ID != id {
		return nil, errors.New("external account key identity is invalid")
	}

	return dbeak, nil
}

// CreateExternalAccountKey creates a new External Account Binding key with a name
func (db *DB) CreateExternalAccountKey(ctx context.Context, provisionerID, reference string) (*acme.ExternalAccountKey, error) {
	externalAccountKeyMutex.Lock()
	defer externalAccountKeyMutex.Unlock()

	keyID, err := randID()
	if err != nil {
		return nil, err
	}

	random := make([]byte, 32)
	_, err = rand.Read(random)
	if err != nil {
		return nil, err
	}

	dbeak := &dbExternalAccountKey{
		ID:            keyID,
		ProvisionerID: provisionerID,
		Reference:     reference,
		HmacKey:       random,
		CreatedAt:     clock.Now(),
	}
	if err := db.createSQLExternalAccountKey(ctx, dbeak); err != nil {
		return nil, err
	}

	return &acme.ExternalAccountKey{
		ID:            dbeak.ID,
		ProvisionerID: dbeak.ProvisionerID,
		Reference:     dbeak.Reference,
		AccountID:     dbeak.AccountID,
		HmacKey:       dbeak.HmacKey,
		CreatedAt:     dbeak.CreatedAt,
		BoundAt:       dbeak.BoundAt,
		Policy:        dbeak.Policy,
	}, nil
}

// GetExternalAccountKey retrieves an External Account Binding key by KeyID
func (db *DB) GetExternalAccountKey(ctx context.Context, provisionerID, keyID string) (*acme.ExternalAccountKey, error) {
	externalAccountKeyMutex.RLock()
	defer externalAccountKeyMutex.RUnlock()

	dbeak, err := db.getDBExternalAccountKey(ctx, keyID)
	if err != nil {
		return nil, err
	}

	if dbeak.ProvisionerID != provisionerID {
		return nil, acme.NewError(acme.ErrorUnauthorizedType, "provisioner does not match provisioner for which the EAB key was created")
	}

	return &acme.ExternalAccountKey{
		ID:            dbeak.ID,
		ProvisionerID: dbeak.ProvisionerID,
		Reference:     dbeak.Reference,
		AccountID:     dbeak.AccountID,
		HmacKey:       dbeak.HmacKey,
		CreatedAt:     dbeak.CreatedAt,
		BoundAt:       dbeak.BoundAt,
		Policy:        dbeak.Policy,
	}, nil
}

func (db *DB) DeleteExternalAccountKey(ctx context.Context, provisionerID, keyID string) error {
	externalAccountKeyMutex.Lock()
	defer externalAccountKeyMutex.Unlock()

	dbeak, err := db.getDBExternalAccountKey(ctx, keyID)
	if err != nil {
		return errors.Wrapf(err, "error loading ACME EAB Key with Key ID %s", keyID)
	}

	if dbeak.ProvisionerID != provisionerID {
		return errors.New("provisioner does not match provisioner for which the EAB key was created")
	}
	return db.deleteSQLExternalAccountKey(ctx, dbeak)
}

// GetExternalAccountKeys retrieves a bounded page of keys for a provisioner.
func (db *DB) GetExternalAccountKeys(ctx context.Context, provisionerID, cursor string, limit int) ([]*acme.ExternalAccountKey, string, error) {
	if limit <= 0 {
		return nil, "", errors.New("EAB list limit must be positive")
	}
	if !db.sqlShared {
		externalAccountKeyMutex.RLock()
		defer externalAccountKeyMutex.RUnlock()
	}
	return db.getPagedExternalAccountKeys(ctx, provisionerID, cursor, limit)
}

// GetExternalAccountKeyByReference retrieves an External Account Binding key with unique reference
func (db *DB) GetExternalAccountKeyByReference(ctx context.Context, provisionerID, reference string) (*acme.ExternalAccountKey, error) {
	externalAccountKeyMutex.RLock()
	defer externalAccountKeyMutex.RUnlock()

	if reference == "" {
		//nolint:nilnil // legacy
		return nil, nil
	}
	_, _, row, err := db.readEABReferenceIndex(ctx, provisionerID, reference)
	if err != nil {
		return nil, err
	}
	return &acme.ExternalAccountKey{
		ID: row.ID, ProvisionerID: row.ProvisionerID,
		Reference: row.Reference, AccountID: row.AccountID,
		HmacKey: row.HmacKey, CreatedAt: row.CreatedAt,
		BoundAt: row.BoundAt, Policy: row.Policy,
	}, nil
}

func (db *DB) GetExternalAccountKeyByAccountID(ctx context.Context, provisionerID, accountID string) (*acme.ExternalAccountKey, error) {
	if ctx == nil || provisionerID == "" || accountID == "" {
		return nil, errors.New("invalid external account key lookup")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	keyID, err := db.getBoundedContext(ctx, externalAccountKeyByAccountIDTable,
		[]byte(accountID), maxEABIndexIDBytes)
	if nosqlDB.IsErrNotFound(err) {
		return nil, acme.ErrNotFound
	}
	if err != nil {
		return nil, errors.Wrap(err, "external account key index is unavailable")
	}
	if len(keyID) == 0 {
		return nil, errors.New("external account key index is unavailable")
	}
	key, err := db.GetExternalAccountKey(ctx, provisionerID, string(keyID))
	if err != nil {
		return nil, errors.Wrap(err, "external account key binding is unavailable")
	}
	if key == nil || key.AccountID != accountID ||
		key.BoundAt.IsZero() || len(key.HmacKey) != 0 {
		return nil, errors.New("external account key binding is invalid")
	}
	return key, nil
}

func (db *DB) UpdateExternalAccountKey(ctx context.Context, provisionerID string, eak *acme.ExternalAccountKey) error {
	return db.updateExternalAccountKey(ctx, provisionerID, eak, nil)
}

// CompareAndSwapExternalAccountPolicy rejects a stale policy read, including
// a simultaneous create. Account binding and key material remain immutable.
func (db *DB) CompareAndSwapExternalAccountPolicy(ctx context.Context, provisionerID string,
	eak *acme.ExternalAccountKey, expected *acme.Policy,
) error {
	return db.updateExternalAccountKey(ctx, provisionerID, eak, &expected)
}

func (db *DB) updateExternalAccountKey(ctx context.Context, provisionerID string,
	eak *acme.ExternalAccountKey, expected **acme.Policy,
) error {
	if eak == nil {
		return errors.New("external account key is missing")
	}
	externalAccountKeyMutex.Lock()
	defer externalAccountKeyMutex.Unlock()

	old, err := db.getDBExternalAccountKey(ctx, eak.ID)
	if err != nil {
		return err
	}

	if old.ProvisionerID != provisionerID {
		return errors.New("provisioner does not match provisioner for which the EAB key was created")
	}

	if expected != nil && !reflect.DeepEqual(old.Policy, *expected) {
		return acme.ErrEABPolicyConflict
	}

	if old.ProvisionerID != eak.ProvisionerID {
		return errors.New("cannot change provisioner for an existing ACME EAB Key")
	}

	if old.Reference != eak.Reference {
		return errors.New("cannot change reference for an existing ACME EAB Key")
	}
	if old.AccountID != eak.AccountID ||
		!old.BoundAt.Equal(eak.BoundAt) ||
		!old.CreatedAt.Equal(eak.CreatedAt) ||
		!bytes.Equal(old.HmacKey, eak.HmacKey) {
		return errors.New("EAB binding and key material can change only with account creation")
	}

	nu := dbExternalAccountKey{
		ID:            eak.ID,
		ProvisionerID: eak.ProvisionerID,
		Reference:     eak.Reference,
		AccountID:     eak.AccountID,
		HmacKey:       eak.HmacKey,
		CreatedAt:     eak.CreatedAt,
		BoundAt:       eak.BoundAt,
		Policy:        eak.Policy,
	}

	encoded, err := json.Marshal(&nu)
	if err != nil || len(encoded) > maxEABRecordBytes {
		return errors.New("EAB record capacity exceeded")
	}
	return db.save(ctx, nu.ID, nu, old, "external_account_key", externalAccountKeyTable)
}

// referenceKey uses a version marker and a length-prefixed provisioner ID
// to keep provisioner and reference boundaries unambiguous.
func referenceKey(provisionerID, reference string) string {
	return "\x00" + string([]byte{byte(len(provisionerID))}) + provisionerID + reference
}

// sliceIndex finds the index of item in slice
func sliceIndex(slice []string, item string) int {
	for i := range slice {
		if slice[i] == item {
			return i
		}
	}
	return -1
}

// removeElement deletes the item if it exists in the
// slice. It returns a new slice, keeping the old one intact.
func removeElement(slice []string, item string) []string {
	newSlice := make([]string, 0)
	index := sliceIndex(slice, item)
	if index < 0 {
		newSlice = append(newSlice, slice...)
		return newSlice
	}

	newSlice = append(newSlice, slice[:index]...)

	return append(newSlice, slice[index+1:]...)
}
