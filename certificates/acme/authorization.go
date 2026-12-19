package acme

import (
	"context"
	"encoding/json"
	"time"
)

// Authorization representst an ACME Authorization.
type Authorization struct {
	ID          string       `json:"-"`
	AccountID   string       `json:"-"`
	Token       string       `json:"-"`
	Fingerprint string       `json:"-"`
	Identifier  Identifier   `json:"identifier"`
	Status      Status       `json:"status"`
	Challenges  []*Challenge `json:"challenges"`
	Wildcard    bool         `json:"wildcard"`
	ExpiresAt   time.Time    `json:"expires"`
	Error       *Error       `json:"error,omitempty"`
}

// ToLog enables response logging.
func (az *Authorization) ToLog() (any, error) {
	b, err := json.Marshal(az)
	if err != nil {
		return nil, WrapErrorISE(err, "error marshaling authz for logging")
	}
	return string(b), nil
}

// UpdateStatus updates the ACME Authorization Status if necessary.
// Changes to the Authorization are saved using the database interface.
func (az *Authorization) UpdateStatus(ctx context.Context, db DB) error {
	var now time.Time
	if az.Status == StatusPending || az.Status == StatusValid {
		var err error
		now, err = acmeDecisionNow(ctx, db)
		if err != nil {
			return err
		}
	}
	expired := false
	becameValid := false

	switch az.Status {
	case StatusInvalid, StatusDeactivated, StatusRevoked:
		return nil
	case StatusValid:
		if now.Before(az.ExpiresAt) {
			return nil
		}
		az.Status = StatusInvalid
		expired = true
	case StatusPending:
		// check expiry
		if !now.Before(az.ExpiresAt) {
			az.Status = StatusInvalid
			expired = true
			break
		}

		var isValid = false
		for _, ch := range az.Challenges {
			if ch.Status == StatusValid {
				isValid = true
				break
			}
		}

		if !isValid {
			return nil
		}
		az.Status = StatusValid
		az.Error = nil
		becameValid = true
	default:
		return NewErrorISE("unrecognized authorization status: %s", az.Status)
	}

	var err error
	if expired {
		if updater, ok := db.(interface {
			UpdateExpiredAuthorization(context.Context, *Authorization) error
		}); ok {
			err = updater.UpdateExpiredAuthorization(ctx, az)
		} else if acmeSharedSQL(db) {
			err = NewErrorISE("ACME SQL authorization expiry transition is unavailable")
		} else {
			err = db.UpdateAuthorization(ctx, az)
		}
	} else if becameValid {
		if updater, ok := db.(interface {
			UpdateValidatedAuthorization(context.Context, *Authorization) error
		}); ok {
			err = updater.UpdateValidatedAuthorization(ctx, az)
		} else if acmeSharedSQL(db) {
			err = NewErrorISE("ACME SQL authorization validation is unavailable")
		} else {
			err = db.UpdateAuthorization(ctx, az)
		}
	} else {
		err = db.UpdateAuthorization(ctx, az)
	}
	if err != nil {
		return WrapErrorISE(err, "error updating authorization")
	}
	return nil
}
