package nssdb

import (
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // NSS uses sha1
	"errors"
	"fmt"
	"time"

	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/nssstore"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/internal/utils/convert"
)

var columnNames = make(map[string]string, len(columns))

func init() {
	for k, v := range columns {
		columnNames[v] = k
	}
}

type NSSDB struct {
	store    *nssstore.Store
	colTable map[string]bool
	// aka "intermediate key", this is derived from the user-provided password and
	// the "global salt" in the metaData. This is used as input to pbkdf2 for all
	// encryption and signing operations.
	passKey       []byte
	emptyPassword bool
}

func (db *NSSDB) Close() error {
	return db.store.Close()
}

// New opens connections to the cert9 and key4 sqlite databases in the provided
// directory. It defaults to the current directory if not set. The password
// argument is not required if the NSS database was created with the
// --empty-password flag.
func New(dir string, pw []byte) (*NSSDB, error) {
	if dir == "" {
		dir = "."
	}
	known := make([]string, 0, len(columns))
	for _, column := range columns {
		known = append(known, column)
	}
	store, err := nssstore.Open(context.Background(), dir, known)
	if err != nil {
		return nil, err
	}
	metadata, err := store.Metadata(context.Background(), "password")
	if err != nil {
		return nil, errors.Join(err, store.Close())
	}
	dbcolumns := store.Columns()
	colTable := make(map[string]bool, len(dbcolumns))
	for _, column := range dbcolumns {
		colTable[column] = true
	}
	return &NSSDB{
		store:    store,
		colTable: colTable,
		passKey:  intermediateKey(pw, metadata.Item1),
	}, nil
}

// https://github.com/nss-dev/nss/blob/NSS_3_107_RTM/lib/softoken/sftkpwd.c#L89
func intermediateKey(password, salt []byte) []byte {
	//nolint:gosec // NSS uses sha1
	h := sha1.New()
	h.Write(salt)
	h.Write(password)
	return h.Sum(nil)
}

// ListObjects fetches all objects in the nssPublic and nssPrivate tables.
func (db *NSSDB) ListObjects(ctx context.Context) ([]*Object, error) {
	pubObjs, err := db.ListObjectsPublic(ctx)
	if err != nil {
		return nil, err
	}
	privateObjs, err := db.ListObjectsPrivate(ctx)
	if err != nil {
		return nil, err
	}
	return append(privateObjs, pubObjs...), nil
}

// ListObjectsPublic fetches all objects in the nssPublic table in the cert db.
func (db *NSSDB) ListObjectsPublic(ctx context.Context) ([]*Object, error) {
	return db.readObjects(ctx, nssstore.Public, nssstore.Selection{}, false)
}

// ListObjectPrivate fetches all rows in the nssPrivate table in the key db.
func (db *NSSDB) ListObjectsPrivate(ctx context.Context) ([]*Object, error) {
	return db.readObjects(ctx, nssstore.Private, nssstore.Selection{}, false)
}

// GetObject fetches a single object by id from either the nssPublic table in the cert db
// or the nssPrivate table in the key db if not found in nssPublic.
func (db *NSSDB) GetObject(ctx context.Context, id uint32) (*Object, error) {
	obj, err := db.GetObjectPublic(ctx, id)
	if err != nil && !database.IsErrNotFound(err) {
		return nil, err
	}
	if err == nil {
		return obj, nil
	}
	return db.GetObjectPrivate(ctx, id)
}

// GetObjectPublic fetches a single object by id from the nssPublic table in the cert db.
func (db *NSSDB) GetObjectPublic(ctx context.Context, id uint32) (*Object, error) {
	record, err := db.store.Get(ctx, nssstore.Public, id)
	if err != nil {
		return nil, err
	}
	return db.objectFromRecord(ctx, record, false)
}

// GetObjectPrivate fetches a single object by id from the nssPrivate table in
// the key db.
func (db *NSSDB) GetObjectPrivate(ctx context.Context, id uint32) (*Object, error) {
	record, err := db.store.Get(ctx, nssstore.Private, id)
	if err != nil {
		return nil, err
	}
	obj, err := db.objectFromRecord(ctx, record, true)
	if err != nil {
		return nil, err
	}
	for k, v := range obj.EncryptedAttributes {
		plaintext, err := db.decrypt(v)
		if err != nil {
			return nil, fmt.Errorf("decrypt %s: %w", k, err)
		}
		obj.Attributes[k] = plaintext
	}
	return obj, nil
}

// InsertPublic adds an object to the nssPublic table of the cert db.
func (db *NSSDB) InsertPublic(ctx context.Context, obj *Object) (uint32, error) {
	id, err := db.getObjectID(ctx)
	if err != nil {
		return 0, fmt.Errorf("get new object id: %w", err)
	}
	obj.ID = id

	if err := db.insert(ctx, obj, false); err != nil {
		return 0, err
	}
	return id, nil
}

// InsertPrivate adds an object to the nssPrivate table of the key db.
func (db *NSSDB) InsertPrivate(ctx context.Context, obj *Object) (uint32, error) {
	id, err := db.getObjectID(ctx)
	if err != nil {
		return 0, fmt.Errorf("get new object id: %w", err)
	}
	obj.ID = id
	obj.EncryptedAttributes = map[string][]byte{}
	for k, plaintext := range obj.Attributes {
		if !privateAttributes[k] {
			continue
		}
		encrypted, err := db.encrypt(plaintext)
		if err != nil {
			return 0, fmt.Errorf("encrypt %s: %w", k, err)
		}
		obj.EncryptedAttributes[k] = encrypted

		metadata, err := db.sign(id, plaintext)
		if err != nil {
			return 0, err
		}
		obj.Metadata = append(obj.Metadata, metadata)
	}
	if err := db.insert(ctx, obj, true); err != nil {
		return 0, err
	}
	return id, nil
}

func (db *NSSDB) insert(ctx context.Context, obj *Object, private bool) error {
	attributes := make(map[string][]byte)
	add := func(name string, value []byte) error {
		column := columns[name]
		if !db.colTable[column] {
			return fmt.Errorf("db does not have a column for %q", name)
		}
		if _, exists := attributes[column]; exists {
			return fmt.Errorf("duplicate NSS attribute %q", name)
		}
		attributes[column] = value
		return nil
	}
	for name, value := range obj.Attributes {
		if _, encrypted := obj.EncryptedAttributes[name]; encrypted {
			continue
		}
		if err := add(name, value); err != nil {
			return err
		}
	}
	for name, value := range obj.EncryptedAttributes {
		if err := add(name, value); err != nil {
			return err
		}
	}
	for name, value := range obj.ULongAttributes {
		if err := add(name, encodeDBUlong(value)); err != nil {
			return err
		}
	}
	metadata := make([]nssstore.Metadata, 0, len(obj.Metadata))
	for _, item := range obj.Metadata {
		metadata = append(metadata, nssstore.Metadata{ID: item.ID, Item1: item.Item1, Item2: item.Item2})
	}
	area := nssstore.Public
	if private {
		area = nssstore.Private
	}
	return db.store.Insert(ctx, area, nssstore.Record{ID: obj.ID, Attributes: attributes}, metadata)
}

// Delete deletes an object.
func (db *NSSDB) DeleteObject(ctx context.Context, id uint32) error {
	if err := db.DeleteObjectPublic(ctx, id); err != nil {
		return err
	}
	if err := db.DeleteObjectPrivate(ctx, id); err != nil {
		return err
	}
	return nil
}

// DeletePublic deletes an object from the nssPublic database in the cert db.
func (db *NSSDB) DeleteObjectPublic(ctx context.Context, id uint32) error {
	return db.store.Delete(ctx, nssstore.Public, id)
}

// DeletePrivate deletes an object from the nssPrivate database in the key db.
func (db *NSSDB) DeleteObjectPrivate(ctx context.Context, id uint32) error {
	err := db.store.Delete(ctx, nssstore.Private, id)
	if err != nil {
		return err
	}
	err = db.deleteSignatures(ctx, id)
	if err != nil {
		return fmt.Errorf("delete object metadata: %w", err)
	}
	return nil
}

// Reset deletes all objects and their metadata from the certificate and key
// databases. It does not delete the password from the metaData table.
func (db *NSSDB) Reset(ctx context.Context) error {
	return db.store.Reset(ctx)
}

func (db *NSSDB) readObjects(ctx context.Context, area nssstore.Area, selection nssstore.Selection, private bool) ([]*Object, error) {
	objects := []*Object{}
	err := db.store.Read(ctx, area, selection, func(record nssstore.Record) error {
		object, err := db.objectFromRecord(ctx, record, private)
		if err != nil {
			return err
		}
		objects = append(objects, object)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return objects, nil
}

func (db *NSSDB) objectFromRecord(ctx context.Context, record nssstore.Record, private bool) (*Object, error) {
	row := &Object{
		ID:                  record.ID,
		Attributes:          map[string][]byte{},
		ULongAttributes:     map[string]uint32{},
		EncryptedAttributes: map[string][]byte{},
	}
	for column, data := range record.Attributes {
		name := columnNames[column]
		if _, ok := ulongAttributes[name]; ok {
			if len(data) != 4 {
				return nil, fmt.Errorf("invalid NSS integer attribute %q length", name)
			}
			row.ULongAttributes[name] = decodeDBUlong(data)
		} else if _, ok := privateAttributes[name]; ok && private {
			row.EncryptedAttributes[name] = data
		} else {
			row.Attributes[name] = data
		}
	}
	if _, ok := row.EncryptedAttributes["CKA_VALUE"]; ok {
		md, err := db.GetMetadata(ctx, keySignatureID(row.ID))
		switch {
		case database.IsErrNotFound(err):
		case err != nil:
			return nil, err
		default:
			row.Metadata = append(row.Metadata, md)
		}
	}
	return row, nil
}

// https://github.com/nss-dev/nss/blob/NSS_3_107_RTM/lib/softoken/sdb.c#L1260
func (db *NSSDB) getObjectID(ctx context.Context) (uint32, error) {
	id, err := convert.SafeUint32(time.Now().Unix() & 0x3fffffff)
	if err != nil {
		return 0, fmt.Errorf("failed converting timestamp to uint32: %w", err)
	}

	return db.findObjectID(ctx, id)
}

// findObjectID skips reserved zero and stops promptly if the scan is canceled.
func (db *NSSDB) findObjectID(ctx context.Context, id uint32) (uint32, error) {
	for range 0x40000000 {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		id &= 0x3fffffff
		if id == 0 {
			id++
			continue
		}
		_, err := db.GetObject(ctx, id)
		switch {
		case database.IsErrNotFound(err):
			return id, nil
		case err != nil:
			return 0, err
		}
		id++
	}

	return 0, errors.New("no id available")
}

// findByAttr returns ids of objects having the specified attribute value.
func (db *NSSDB) findByAttr(ctx context.Context, ckaClass uint32, name string, val []byte) ([]uint32, error) {
	column := columns[name]
	if !db.colTable[column] {
		return nil, fmt.Errorf("this nss db does not have a column for the attribute %q", name)
	}
	area := nssstore.Public
	equal := map[string][]byte{
		"a0": encodeDBUlong(ckaClass),
	}
	switch ckaClass {
	case CKO_PRIVATE_KEY:
		area = nssstore.Private
	case CKO_PUBLIC_KEY:
	case CKO_CERTIFICATE:
		equal["a80"] = encodeDBUlong(CKC_X_509)
	default:
		return nil, fmt.Errorf("unsupported class %d", ckaClass)
	}
	if fixed, exists := equal[column]; exists && !bytes.Equal(fixed, val) {
		return nil, nil
	}
	equal[column] = val
	var ids []uint32
	err := db.store.Read(ctx, area, nssstore.Selection{Equal: equal}, func(record nssstore.Record) error {
		ids = append(ids, record.ID)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return ids, nil
}
