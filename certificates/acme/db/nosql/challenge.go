package nosql

import (
	"context"
	"encoding/json"
	"time"

	"github.com/pkg/errors"

	"github.com/smallstep/nosql"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql/database"
)

// PoP ciphertext can be much larger than a conventional ACME challenge.
const maxACMEChallengeRecordBytes = database.MaxBoundedGetValueBytes

type dbChallenge struct {
	ID            string             `json:"id"`
	AccountID     string             `json:"accountID"`
	Type          acme.ChallengeType `json:"type"`
	Status        acme.Status        `json:"status"`
	Token         string             `json:"token"`
	Value         string             `json:"value"`
	Target        string             `json:"target,omitempty"`
	ValidatedAt   string             `json:"validatedAt"`
	CreatedAt     time.Time          `json:"createdAt"`
	Error         *acme.Error        `json:"error"` // TODO(hs): a bit dangerous; should become db-specific type
	PoPOrderID    string             `json:"popOrderID,omitempty"`
	PoPAuthzID    string             `json:"popAuthzID,omitempty"`
	PoPSlot       int                `json:"popSlot,omitempty"`
	PoPVerifier   []byte             `json:"popVerifier,omitempty"`
	PoPKey        string             `json:"popKey,omitempty"`
	PoPCiphertext string             `json:"popCiphertext,omitempty"`
}

func (dbc *dbChallenge) clone() *dbChallenge {
	u := *dbc
	return &u
}

func (db *DB) getDBChallenge(ctx context.Context, id string) (*dbChallenge, error) {
	data, err := db.getBoundedContext(ctx, challengeTable, []byte(id),
		maxACMEChallengeRecordBytes)
	if nosql.IsErrNotFound(err) {
		return nil, acme.NewError(acme.ErrorMalformedType, "challenge %s not found", id)
	} else if err != nil {
		return nil, errors.Wrapf(err, "error loading acme challenge %s", id)
	}

	dbch := new(dbChallenge)
	if err := json.Unmarshal(data, dbch); err != nil {
		return nil, errors.Wrap(err, "error unmarshaling dbChallenge")
	}
	if dbch.ID != id {
		return nil, acme.NewErrorISE("stored challenge identity is invalid")
	}
	return dbch, nil
}

// CreateChallenge creates a new ACME challenge data structure in the database.
// Implements acme.DB.CreateChallenge interface.
func (db *DB) CreateChallenge(ctx context.Context, ch *acme.Challenge) error {
	if ch == nil {
		return acme.NewErrorISE("invalid challenge")
	}
	if ch.Type == acme.POP01 {
		return acme.NewErrorISE("PoP challenge requires an atomic order creation")
	}
	var err error
	ch.ID, err = randID()
	if err != nil {
		return errors.Wrap(err, "error generating random id for ACME challenge")
	}

	dbch := &dbChallenge{
		ID:        ch.ID,
		AccountID: ch.AccountID,
		Value:     ch.Value,
		Status:    acme.StatusPending,
		Token:     ch.Token,
		CreatedAt: clock.Now(),
		Type:      ch.Type,
		Target:    ch.Target,
	}
	encoded, err := json.Marshal(dbch)
	if err != nil {
		return errors.Wrap(err, "error marshaling challenge")
	}
	if len(encoded) > maxACMEChallengeRecordBytes {
		return acme.NewErrorISE("challenge exceeds stored size limit")
	}

	return db.save(ctx, ch.ID, dbch, nil, "challenge", challengeTable)
}

// GetChallenge retrieves and unmarshals an ACME challenge type from the database.
// Implements the acme.DB GetChallenge interface.
func (db *DB) GetChallenge(ctx context.Context, id, authzID string) (*acme.Challenge, error) {
	dbch, err := db.getDBChallenge(ctx, id)
	if err != nil {
		return nil, err
	}
	return dbch.toACMEChallenge(authzID)
}

func (dbch *dbChallenge) toACMEChallenge(authzID string) (*acme.Challenge, error) {
	if dbch.PoPOrderID != "" && dbch.PoPAuthzID != authzID {
		return nil, acme.NewError(acme.ErrorUnauthorizedType,
			"challenge does not belong to this authorization")
	}

	ch := &acme.Challenge{
		ID:                  dbch.ID,
		AccountID:           dbch.AccountID,
		Type:                dbch.Type,
		Value:               dbch.Value,
		Status:              dbch.Status,
		Token:               dbch.Token,
		Error:               dbch.Error,
		ValidatedAt:         dbch.ValidatedAt,
		Target:              dbch.Target,
		Key:                 dbch.PoPKey,
		ChallengeCiphertext: dbch.PoPCiphertext,
	}
	return ch, nil
}

// UpdateChallenge updates an ACME challenge type in the database.
func (db *DB) UpdateChallenge(ctx context.Context, ch *acme.Challenge) error {
	if ch == nil {
		return acme.NewErrorISE("invalid challenge")
	}
	old, err := db.getDBChallenge(ctx, ch.ID)
	if err != nil {
		return err
	}
	if (old.Type == acme.WIREOIDC01 || old.Type == acme.WIREDPOP01) &&
		ch.Status == acme.StatusValid {
		return acme.NewErrorISE("Wire challenge requires an atomic token transition")
	}
	if old.PoPOrderID != "" && old.Type != acme.POP01 {
		return db.updatePoPIdentifierChallenge(ctx, ch)
	}
	if old.Type == acme.POP01 {
		return acme.NewErrorISE("PoP challenge requires an atomic transition")
	}

	nu := old.clone()

	// These should be the only values changing in an Update request.
	nu.Status = ch.Status
	nu.Error = ch.Error
	nu.ValidatedAt = ch.ValidatedAt
	encoded, err := json.Marshal(nu)
	if err != nil {
		return errors.Wrap(err, "error marshaling challenge update")
	}
	if len(encoded) > maxACMEChallengeRecordBytes {
		return acme.NewErrorISE("challenge exceeds stored size limit")
	}

	return db.save(ctx, old.ID, nu, old, "challenge", challengeTable)
}
