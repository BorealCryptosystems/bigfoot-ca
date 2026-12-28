package nosql

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/pkg/errors"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// dbAuthz is the base authz type that others build from.
type dbAuthz struct {
	ID           string          `json:"id"`
	AccountID    string          `json:"accountID"`
	Identifier   acme.Identifier `json:"identifier"`
	Status       acme.Status     `json:"status"`
	Token        string          `json:"token"`
	Fingerprint  string          `json:"fingerprint,omitempty"`
	ChallengeIDs []string        `json:"challengeIDs"`
	Wildcard     bool            `json:"wildcard"`
	CreatedAt    time.Time       `json:"createdAt"`
	ExpiresAt    time.Time       `json:"expiresAt"`
	Error        *acme.Error     `json:"error"`
	PoPOrderID   string          `json:"popOrderID,omitempty"`
}

func (ba *dbAuthz) clone() *dbAuthz {
	u := *ba
	return &u
}

// getDBAuthz retrieves and unmarshals a database representation of the
// ACME Authorization type.
func (db *DB) getDBAuthz(ctx context.Context, id string) (*dbAuthz, error) {
	data, err := db.getBoundedContext(ctx, authzTable, []byte(id),
		maxClassicSQLAuthorizationRecordBytes)
	if nosql.IsErrNotFound(err) {
		return nil, acme.NewError(acme.ErrorMalformedType, "authz %s not found", id)
	} else if err != nil {
		return nil, errors.Wrapf(err, "error loading authz %s", id)
	}
	if err := checkStoredChallengeIDCount(data); err != nil {
		return nil, err
	}

	var dbaz dbAuthz
	if err = json.Unmarshal(data, &dbaz); err != nil {
		return nil, errors.Wrapf(err, "error unmarshaling authz %s into dbAuthz", id)
	}
	if dbaz.ID != id || len(dbaz.ChallengeIDs) > acme.MaxPoPIdentifiers {
		return nil, acme.NewErrorISE("stored authorization identity or challenge capacity is invalid")
	}
	return &dbaz, nil
}

// Check the array before unmarshaling it into a slice. A one MiB record can
// otherwise allocate many tiny strings before the count is rejected.
func checkStoredChallengeIDCount(data []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return acme.NewErrorISE("stored authorization is invalid")
	}
	for name, raw := range fields {
		if !strings.EqualFold(name, "challengeIDs") {
			continue
		}
		if err := checkChallengeIDArray(raw); err != nil {
			return err
		}
	}
	return nil
}

func checkChallengeIDArray(raw json.RawMessage) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('[') {
		return acme.NewErrorISE("stored challenge IDs are invalid")
	}
	for count := 0; decoder.More(); count++ {
		if count >= acme.MaxPoPIdentifiers {
			return acme.NewErrorISE("stored authorization challenge capacity is invalid")
		}
		var id string
		if err := decoder.Decode(&id); err != nil {
			return acme.NewErrorISE("stored challenge IDs are invalid")
		}
	}
	if end, err := decoder.Token(); err != nil || end != json.Delim(']') {
		return acme.NewErrorISE("stored challenge IDs are invalid")
	}
	return nil
}

// GetAuthorization retrieves and unmarshals an ACME authz type from the database.
// Implements acme.DB GetAuthorization interface.
func (db *DB) GetAuthorization(ctx context.Context, id string) (*acme.Authorization, error) {
	dbaz, err := db.getDBAuthz(ctx, id)
	if err != nil {
		return nil, err
	}
	var chs = make([]*acme.Challenge, len(dbaz.ChallengeIDs))
	for i, chID := range dbaz.ChallengeIDs {
		chs[i], err = db.GetChallenge(ctx, chID, id)
		if err != nil {
			return nil, err
		}
		if chs[i].AccountID != dbaz.AccountID {
			return nil, acme.NewErrorISE("challenge account differs from authorization")
		}
	}
	return &acme.Authorization{
		ID:          dbaz.ID,
		AccountID:   dbaz.AccountID,
		Identifier:  dbaz.Identifier,
		Status:      dbaz.Status,
		Challenges:  chs,
		Wildcard:    dbaz.Wildcard,
		ExpiresAt:   dbaz.ExpiresAt,
		Token:       dbaz.Token,
		Fingerprint: dbaz.Fingerprint,
		Error:       dbaz.Error,
	}, nil
}

// CreateAuthorization creates an entry in the database for the Authorization.
// Implements the acme.DB.CreateAuthorization interface.
func (db *DB) CreateAuthorization(ctx context.Context, az *acme.Authorization) error {
	if ctx == nil {
		return acme.NewErrorISE("authorization context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if az == nil || len(az.Challenges) > acme.MaxPoPIdentifiers {
		return acme.NewErrorISE("authorization challenge capacity is invalid")
	}
	var err error
	az.ID, err = randID()
	if err != nil {
		return err
	}

	chIDs := make([]string, len(az.Challenges))
	for i, ch := range az.Challenges {
		if ch == nil {
			return acme.NewErrorISE("authorization challenge is invalid")
		}
		chIDs[i] = ch.ID
	}

	now := clock.Now()
	dbaz := &dbAuthz{
		ID:           az.ID,
		AccountID:    az.AccountID,
		Status:       az.Status,
		CreatedAt:    now,
		ExpiresAt:    az.ExpiresAt,
		Identifier:   az.Identifier,
		ChallengeIDs: chIDs,
		Token:        az.Token,
		Fingerprint:  az.Fingerprint,
		Wildcard:     az.Wildcard,
	}
	encoded, err := json.Marshal(dbaz)
	if err != nil {
		return errors.Wrap(err, "error marshaling authorization")
	}
	if len(encoded) > maxClassicSQLAuthorizationRecordBytes {
		return acme.NewErrorISE("authorization exceeds stored size limit")
	}

	if !db.popSupported || dbaz.Status != acme.StatusValid {
		return db.save(ctx, az.ID, dbaz, nil, "authz", authzTable)
	}
	return retryPoPSQLConflictError(ctx, db, func() error {
		db.authzIndexMu.Lock()
		defer db.authzIndexMu.Unlock()
		tx := new(database.Tx)
		if err := db.addPoPNameIndexWrite(tx, dbaz); err != nil {
			return err
		}
		tx.Cmp(authzTable, []byte(az.ID), nil)
		tx.Set(authzTable, []byte(az.ID), encoded)
		return db.updateContext(ctx, tx)
	})
}

// UpdateAuthorization saves an updated ACME Authorization to the database.
func (db *DB) UpdateAuthorization(ctx context.Context, az *acme.Authorization) error {
	return db.updateAuthorization(ctx, az, authorizationUpdateGeneral)
}

type authorizationUpdateKind uint8

const (
	authorizationUpdateGeneral authorizationUpdateKind = iota
	authorizationUpdateExpired
	authorizationUpdateValidated
)

// UpdateExpiredAuthorization rechecks expiry against the SQL server clock
// after locking the current authorization row.
func (db *DB) UpdateExpiredAuthorization(ctx context.Context,
	az *acme.Authorization,
) error {
	if az == nil || az.Status != acme.StatusInvalid {
		return acme.NewErrorISE("invalid expired authorization transition")
	}
	return db.updateAuthorization(ctx, az, authorizationUpdateExpired)
}

// UpdateValidatedAuthorization guards pending-to-valid against SQL expiry.
func (db *DB) UpdateValidatedAuthorization(ctx context.Context,
	az *acme.Authorization,
) error {
	if az == nil || az.Status != acme.StatusValid {
		return acme.NewErrorISE("invalid validated authorization transition")
	}
	return db.updateAuthorization(ctx, az, authorizationUpdateValidated)
}

func (db *DB) updateAuthorization(ctx context.Context,
	az *acme.Authorization, kind authorizationUpdateKind,
) error {
	if db.sqlShared {
		return retryPoPSQLConflictError(ctx, db, func() error {
			return db.updateAuthorizationOnce(ctx, az, kind)
		})
	}
	return db.updateAuthorizationOnce(ctx, az, kind)
}

func (db *DB) updateAuthorizationOnce(ctx context.Context,
	az *acme.Authorization, kind authorizationUpdateKind,
) error {
	if kind > authorizationUpdateValidated {
		return acme.NewErrorISE("invalid authorization update operation")
	}
	if az == nil {
		return acme.NewErrorISE("invalid authorization")
	}
	db.authzIndexMu.Lock()
	old, err := db.getDBAuthz(ctx, az.ID)
	if err != nil {
		db.authzIndexMu.Unlock()
		return err
	}
	if old.PoPOrderID != "" {
		db.authzIndexMu.Unlock()
		return db.terminatePoPAuthorization(ctx, az, kind)
	}
	defer db.authzIndexMu.Unlock()
	switch old.Status {
	case acme.StatusPending:
		if az.Status == acme.StatusValid && kind != authorizationUpdateValidated {
			return acme.NewErrorISE("authorization validation requires an expiry guard")
		}
	case acme.StatusValid:
		if az.Status == acme.StatusPending {
			return acme.NewErrorISE("authorization cannot return to pending")
		}
	case acme.StatusInvalid, acme.StatusDeactivated, acme.StatusRevoked:
		if az.Status != old.Status {
			return acme.NewErrorISE("terminal authorization cannot be reactivated")
		}
	default:
		return acme.NewErrorISE("stored authorization status is invalid")
	}
	switch az.Status {
	case acme.StatusPending, acme.StatusValid, acme.StatusInvalid,
		acme.StatusDeactivated, acme.StatusRevoked:
	default:
		return acme.NewErrorISE("authorization status is invalid")
	}
	if kind == authorizationUpdateExpired && old.Status != acme.StatusPending &&
		old.Status != acme.StatusValid {
		return acme.NewErrorISE("authorization is no longer expirable")
	}
	if kind == authorizationUpdateValidated && old.Status != acme.StatusPending {
		return acme.NewErrorISE("authorization is no longer pending")
	}

	nu := old.clone()
	nu.Status = az.Status
	nu.Fingerprint = az.Fingerprint
	nu.Error = az.Error
	encoded, err := json.Marshal(nu)
	if err != nil {
		return errors.Wrap(err, "error marshaling authorization update")
	}
	if len(encoded) > maxClassicSQLAuthorizationRecordBytes {
		return acme.NewErrorISE("authorization exceeds stored size limit")
	}
	becameValid := old.Status == acme.StatusPending &&
		nu.Status == acme.StatusValid
	indexTransition := db.popSupported &&
		(old.Status == acme.StatusValid || nu.Status == acme.StatusValid)
	if db.sqlShared && (kind == authorizationUpdateExpired || becameValid) ||
		indexTransition {
		prior, err := json.Marshal(old)
		if err != nil || len(prior) > maxClassicSQLAuthorizationRecordBytes {
			return acme.NewErrorISE("stored authorization exceeds size limit")
		}
		tx := new(database.Tx)
		if db.popSupported && old.Status == acme.StatusValid &&
			nu.Status != acme.StatusValid {
			if err := db.removePoPNameIndexWrite(tx, old); err != nil {
				return err
			}
		} else if db.popSupported && old.Status != acme.StatusValid &&
			nu.Status == acme.StatusValid {
			if err := db.addPoPNameIndexWrite(tx, nu); err != nil {
				return err
			}
		}
		tx.Cmp(authzTable, []byte(old.ID), prior)
		if db.sqlShared {
			if kind == authorizationUpdateExpired {
				tx.AssertAtOrAfterServerTime(old.ExpiresAt)
			} else if becameValid {
				tx.AssertBeforeServerTime(old.ExpiresAt)
			}
		}
		tx.Set(authzTable, []byte(old.ID), encoded)
		if db.sqlShared {
			if err := orderTimeGuardsAfterComparisons(tx); err != nil {
				return err
			}
		}
		if err := db.updateContext(ctx, tx); err != nil {
			return err
		}
		return nil
	}
	return db.save(ctx, old.ID, nu, old, "authz", authzTable)
}

// GetAuthorizationsByAccountID retrieves and unmarshals ACME authz types from the database.
func (db *DB) GetAuthorizationsByAccountID(ctx context.Context, accountID string) ([]*acme.Authorization, error) {
	entries, err := database.ReadListContext(ctx, db.db, authzTable)
	if err != nil {
		return nil, errors.Wrapf(err, "error listing authz")
	}
	authzs := []*acme.Authorization{}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		dbaz := new(dbAuthz)
		if err = json.Unmarshal(entry.Value, dbaz); err != nil {
			return nil, errors.Wrapf(err, "error unmarshaling dbAuthz key '%s' into dbAuthz struct", string(entry.Key))
		}
		// Filter out all dbAuthzs that don't belong to the accountID. This
		// could be made more efficient with additional data structures mapping the
		// Account ID to authorizations. Not trivial to do, though.
		if dbaz.AccountID != accountID {
			continue
		}
		authzs = append(authzs, &acme.Authorization{
			ID:          dbaz.ID,
			AccountID:   dbaz.AccountID,
			Identifier:  dbaz.Identifier,
			Status:      dbaz.Status,
			Challenges:  nil, // challenges not required for current use case
			Wildcard:    dbaz.Wildcard,
			ExpiresAt:   dbaz.ExpiresAt,
			Token:       dbaz.Token,
			Fingerprint: dbaz.Fingerprint,
			Error:       dbaz.Error,
		})
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return authzs, nil
}
