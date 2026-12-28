package nosql

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math/rand"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// dbNonce contains nonce metadata used in the ACME protocol.
type dbNonce struct {
	ID        string
	CreatedAt time.Time
	DeletedAt time.Time
}

// CreateNonce creates, stores, and returns an ACME replay-nonce.
// Implements the acme.DB interface.
func (db *DB) CreateNonce(ctx context.Context) (acme.Nonce, error) {
	_id, err := randID()
	if err != nil {
		return "", acme.WrapErrorISE(err, "error generating nonce")
	}

	id := base64.RawURLEncoding.EncodeToString([]byte(_id))
	n := &dbNonce{
		ID:        id,
		CreatedAt: clock.Now(),
	}
	if err := db.save(ctx, id, n, nil, "nonce", nonceTable); err != nil {
		return "", acme.WrapErrorISE(err, "error creating nonce")
	}
	return acme.Nonce(id), nil
}

// DeleteNonce verifies that the nonce is valid (by checking if it exists),
// and if so, consumes the nonce resource by deleting it from the database.
func (db *DB) DeleteNonce(ctx context.Context, nonce acme.Nonce) error {
	tx := &database.Tx{
		Operations: []*database.TxEntry{
			{
				Bucket: nonceTable,
				Key:    []byte(nonce),
				Cmd:    database.Get,
			},
			{
				Bucket: nonceTable,
				Key:    []byte(nonce),
				Cmd:    database.Delete,
			},
		},
	}

	// Preserve the existing bound for nonce consumption after a confirmed
	// transaction abort. Only this data-only Get/Delete batch is retried;
	// an uncertain commit or any other failure must stop the request.
	const maxNonceConsumptionAttempts = 16
	var err error
	for attempt := 0; attempt < maxNonceConsumptionAttempts; attempt++ {
		err = db.updateContext(ctx, tx)
		if !errors.Is(err, database.ErrTransactionConflict) ||
			errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			break
		}
		if attempt == maxNonceConsumptionAttempts-1 {
			err = fmt.Errorf("nonce transaction conflict limit exhausted: %w", err)
			break
		}
		// Match the prior bounded exponential delay, while making cancellation
		// interrupt the wait instead of starting another transaction.
		window := time.Millisecond << min(attempt, 5)
		delay := time.NewTimer(window/2 + time.Duration(rand.Int63n(int64(window/2)+1)))
		select {
		case <-ctx.Done():
			delay.Stop()
		case <-delay.C:
		}
		if ctx.Err() != nil {
			// Keep the storage failure when cancellation races the timer.
			err = errors.Join(err, ctx.Err())
			break
		}
	}

	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return acme.WrapError(acme.ErrorServerInternalType, err, "error deleting nonce")
	case nosql.IsErrNotFound(err):
		return acme.NewError(acme.ErrorBadNonceType, "nonce %s not found", string(nonce))
	case err != nil:
		return acme.WrapError(acme.ErrorServerInternalType, err, "error deleting nonce")
	default:
		return nil
	}
}
