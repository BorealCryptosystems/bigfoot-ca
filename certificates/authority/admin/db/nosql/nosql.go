package nosql

import (
	"context"
	"encoding/json"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/randutil"
	"github.com/pkg/errors"
	nosqlDB "github.com/smallstep/nosql/database"
)

var (
	adminsTable            = []byte("admins")
	provisionersTable      = []byte("provisioners")
	authorityPoliciesTable = []byte("authority_policies")
)

// DB is a struct that implements the AdminDB interface.
type DB struct {
	db          nosqlDB.DB
	authorityID string
}

// TableNames returns every administration table that can carry durable state.
func TableNames() [][]byte {
	return [][]byte{adminsTable, provisionersTable, authorityPoliciesTable}
}

// New configures and returns a new Authority DB backend implemented using a nosql DB.
func New(db nosqlDB.DB, authorityID string) (*DB, error) {
	tables := TableNames()
	for _, b := range tables {
		if err := db.CreateTable(b); err != nil {
			return nil, errors.Wrapf(err, "error creating table %s",
				string(b))
		}
	}
	return &DB{db, authorityID}, nil
}

// save writes the new data to the database, overwriting the old data if it
// existed.
func (db *DB) save(ctx context.Context, id string, nu, old any, typ string, table []byte) error {
	if ctx == nil {
		return errors.New("administration write context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var (
		err  error
		newB []byte
	)
	if nu == nil {
		newB = nil
	} else {
		newB, err = json.Marshal(nu)
		if err != nil {
			return errors.Wrapf(err, "error marshaling authority type: %s", typ)
		}
	}
	var oldB []byte
	if old == nil {
		oldB = nil
	} else {
		oldB, err = json.Marshal(old)
		if err != nil {
			return errors.Wrapf(err, "error marshaling admin type: %s", typ)
		}
	}

	tx := new(nosqlDB.Tx)
	tx.Cas(table, []byte(id), newB)
	tx.Operations[0].CmpValue = oldB
	err = db.updateContext(ctx, tx)
	swapped := tx.Operations[0].Swapped
	switch {
	case err != nil:
		return errors.Wrapf(err, "error saving authority %s", typ)
	case !swapped:
		return errors.Errorf("error saving authority %s; changed since last read", typ)
	default:
		return nil
	}
}

func randID() (val string, err error) {
	val, err = randutil.UUIDv4()
	if err != nil {
		return "", errors.Wrap(err, "error generating random alphanumeric ID")
	}
	return val, nil
}

// Clock that returns time in UTC rounded to seconds.
type Clock struct{}

// Now returns the UTC time rounded to seconds.
func (c *Clock) Now() time.Time {
	return time.Now().UTC().Truncate(time.Second)
}

var clock = new(Clock)
