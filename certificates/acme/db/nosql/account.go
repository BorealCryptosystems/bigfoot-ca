package nosql

import (
	"context"
	"encoding/json"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/pkg/errors"
	nosqlDB "github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// dbAccount represents an ACME account.
type dbAccount struct {
	ID              string           `json:"id"`
	Key             *jose.JSONWebKey `json:"key"`
	Contact         []string         `json:"contact,omitempty"`
	Status          acme.Status      `json:"status"`
	LocationPrefix  string           `json:"locationPrefix"`
	ProvisionerID   string           `json:"provisionerID,omitempty"`
	ProvisionerName string           `json:"provisionerName"`
	CreatedAt       time.Time        `json:"createdAt"`
	DeactivatedAt   time.Time        `json:"deactivatedAt"`
}

func (dba *dbAccount) clone() *dbAccount {
	nu := *dba
	return &nu
}

func (db *DB) getAccountIDByKeyID(_ context.Context, kid string) (string, error) {
	id, err := db.db.Get(accountByKeyIDTable, []byte(kid))
	if err != nil {
		if nosqlDB.IsErrNotFound(err) {
			return "", acme.ErrNotFound
		}
		return "", errors.Wrapf(err, "error loading key-account index for key %s", kid)
	}
	if len(id) == 0 {
		return "", acme.ErrNotFound
	}
	return string(id), nil
}

// getDBAccount retrieves and unmarshals dbAccount.
func (db *DB) getDBAccount(_ context.Context, id string) (*dbAccount, error) {
	data, err := db.db.Get(accountTable, []byte(id))
	if err != nil {
		if nosqlDB.IsErrNotFound(err) {
			return nil, acme.ErrNotFound
		}
		return nil, errors.Wrapf(err, "error loading account %s", id)
	}

	dbacc := new(dbAccount)
	if err = json.Unmarshal(data, dbacc); err != nil {
		return nil, errors.Wrapf(err, "error unmarshaling account %s into dbAccount", id)
	}
	return dbacc, nil
}

// GetAccount retrieves an ACME account by ID.
func (db *DB) GetAccount(ctx context.Context, id string) (*acme.Account, error) {
	dbacc, err := db.getDBAccount(ctx, id)
	if err != nil {
		return nil, err
	}

	return &acme.Account{
		Status:          dbacc.Status,
		Contact:         dbacc.Contact,
		Key:             dbacc.Key,
		ID:              dbacc.ID,
		LocationPrefix:  dbacc.LocationPrefix,
		ProvisionerID:   dbacc.ProvisionerID,
		ProvisionerName: dbacc.ProvisionerName,
	}, nil
}

// GetAccountByKeyID retrieves an ACME account by KeyID (thumbprint of the Account Key -- JWK).
func (db *DB) GetAccountByKeyID(ctx context.Context, kid string) (*acme.Account, error) {
	id, err := db.getAccountIDByKeyID(ctx, kid)
	if err != nil {
		return nil, err
	}
	acc, err := db.GetAccount(ctx, id)
	if err != nil {
		return nil, err
	}
	if acc.Key == nil {
		return nil, errors.New("account has no key")
	}
	currentID, err := acme.KeyToID(acc.Key)
	if err != nil {
		return nil, err
	}
	if currentID != kid {
		return nil, acme.ErrNotFound
	}
	return acc, nil
}

// UpdateAccountKey changes the account and both key indexes in one database
// transaction. An error from commit can leave the active key uncertain to the
// caller; it must retain both keys and determine which one opens the account.
func (db *DB) UpdateAccountKey(ctx context.Context, accountID string, oldKey, newKey *jose.JSONWebKey) error {
	if !db.accountKeyRollover {
		return acme.ErrAccountKeyRolloverUnsupported
	}
	db.accountMu.Lock()
	defer db.accountMu.Unlock()

	if oldKey == nil || newKey == nil || !oldKey.Valid() || !newKey.Valid() || !newKey.IsPublic() {
		return errors.New("invalid account rollover key")
	}
	oldID, err := acme.KeyToID(oldKey)
	if err != nil {
		return err
	}
	newID, err := acme.KeyToID(newKey)
	if err != nil {
		return err
	}
	if oldID == newID {
		return errors.New("account rollover key is unchanged")
	}
	old, err := db.getDBAccount(ctx, accountID)
	if err != nil {
		return err
	}
	if old.Key == nil || old.Status != acme.StatusValid {
		return acme.ErrAccountKeyInactive
	}
	currentID, err := acme.KeyToID(old.Key)
	if err != nil {
		return err
	}
	if currentID != oldID {
		return acme.ErrAccountKeyChanged
	}
	indexedAccountID, err := db.getAccountIDByKeyID(ctx, oldID)
	if err != nil || indexedAccountID != accountID {
		return errors.New("old account key index does not match account")
	}
	// A present but empty index is occupied, not a free key. Older stores can
	// contain this state, and overwriting it would hide a migration defect.
	_, err = db.db.Get(accountByKeyIDTable, []byte(newID))
	switch {
	case err == nil:
		existing, lookupErr := db.GetAccountByKeyID(ctx, newID)
		if lookupErr == nil {
			return &acme.AccountKeyConflictError{
				AccountID: existing.ID,
				Location:  existing.GetLocation(),
			}
		}
		return errors.New("new account key index is occupied")
	case !nosqlDB.IsErrNotFound(err):
		return errors.Wrap(err, "error checking new account key")
	}

	if db.sqlShared {
		return db.rotateSQLAccount(ctx, accountID, newKey, oldID, newID)
	}
	nu := old.clone()
	nu.Key = newKey
	encoded, err := json.Marshal(nu)
	if err != nil {
		return errors.Wrap(err, "error marshaling account for key change")
	}
	tx := &database.Tx{}
	tx.Set(accountTable, []byte(accountID), encoded)
	tx.Set(accountByKeyIDTable, []byte(newID), []byte(accountID))
	tx.Del(accountByKeyIDTable, []byte(oldID))
	if err := db.db.Update(tx); err != nil {
		return errors.Wrap(err, "account key change transaction failed; active key may be uncertain")
	}
	return nil
}

// CreateAccount implements the AcmeDB.CreateAccount interface.
func (db *DB) CreateAccount(ctx context.Context, acc *acme.Account) error {
	db.accountMu.Lock()
	defer db.accountMu.Unlock()

	var err error
	acc.ID, err = randID()
	if err != nil {
		return err
	}

	dba := &dbAccount{
		ID:              acc.ID,
		Key:             acc.Key,
		Contact:         acc.Contact,
		Status:          acc.Status,
		CreatedAt:       clock.Now(),
		LocationPrefix:  acc.LocationPrefix,
		ProvisionerID:   acc.ProvisionerID,
		ProvisionerName: acc.ProvisionerName,
	}

	kid, err := acme.KeyToID(dba.Key)
	if err != nil {
		return err
	}
	kidB := []byte(kid)
	if db.sqlShared {
		return db.createSQLAccount(ctx, acc, dba, kidB)
	}
	// A legacy index with an empty value is occupied. CmpAndSwap compares
	// empty and nil as equal on the supported stores, so check presence first.
	_, err = db.db.Get(accountByKeyIDTable, kidB)
	switch {
	case err == nil:
		return errors.New("key-id to account-id index already exists")
	case !nosqlDB.IsErrNotFound(err):
		return errors.Wrap(err, "error checking keyID to accountID index")
	}

	// Set the jwkID -> acme account ID index
	_, swapped, err := db.db.CmpAndSwap(accountByKeyIDTable, kidB, nil, []byte(acc.ID))
	switch {
	case err != nil:
		return errors.Wrap(err, "error storing keyID to accountID index")
	case !swapped:
		return errors.Errorf("key-id to account-id index already exists")
	default:
		if err = db.save(ctx, acc.ID, dba, nil, "account", accountTable); err != nil {
			db.db.Del(accountByKeyIDTable, kidB)
			return err
		}
		return nil
	}
}

// UpdateAccount implements the AcmeDB.UpdateAccount interface.
func (db *DB) UpdateAccount(ctx context.Context, acc *acme.Account) error {
	return retryPoPSQLConflictError(ctx, db, func() error {
		return db.updateAccountOnce(ctx, acc)
	})
}

func (db *DB) updateAccountOnce(ctx context.Context, acc *acme.Account) error {
	if acc == nil {
		return acme.NewErrorISE("invalid account")
	}
	var snapshot *popAccountSnapshot
	var snapshotErr error
	if acc.Status == acme.StatusDeactivated && db.popSupported {
		snapshot, snapshotErr = db.snapshotPoPAccount(ctx, acc.ID)
		if ctx == nil || ctx.Err() != nil {
			return errors.New("ACME account deactivation was cancelled")
		}
	}
	db.accountMu.Lock()
	defer db.accountMu.Unlock()

	old, err := db.getDBAccount(ctx, acc.ID)
	if err != nil {
		return err
	}

	nu := old.clone()
	nu.Contact = acc.Contact
	nu.Status = acc.Status

	// If the status has changed to 'deactivated', then set deactivatedAt timestamp.
	if acc.Status == acme.StatusDeactivated && old.Status != acme.StatusDeactivated {
		nu.DeactivatedAt = clock.Now()
		if !db.popSupported || snapshot == nil && snapshotErr == nil {
			return db.save(ctx, old.ID, nu, old, "account", accountTable)
		}
		return db.deactivatePoPAccount(ctx, old, nu,
			snapshot, snapshotErr)
	}

	return db.save(ctx, old.ID, nu, old, "account", accountTable)
}
