// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"runtime"
	"unicode"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

const (
	kemAccountURLMaxBytes          = 8000
	kemAccountJWKMaxBytes          = 4096
	kemAccountJSONOverhead         = 256
	kemAccountHeaderMaxBytes       = 512
	kemAccountEncryptedKeyMaxBytes = 64
	kemAccountIVMaxBytes           = 16
	kemAccountTagMaxBytes          = 22
	kemAccountContentType          = "application/vnd.bigfoot-acme-account+json"
)

// The compact JWE has five Base64URL segments. The plaintext allowance covers
// three HTTP URI references, the largest generated account JWK and JSON keys.
var kemAccountFileMaxBytes = base64.RawURLEncoding.EncodedLen(kemAccountHeaderMaxBytes) +
	1 + kemAccountEncryptedKeyMaxBytes + 1 +
	base64.RawURLEncoding.EncodedLen(3*kemAccountURLMaxBytes+
		kemAccountJWKMaxBytes+kemAccountJSONOverhead) +
	1 + kemAccountIVMaxBytes + 1 + kemAccountTagMaxBytes

type kemAccountCredential struct {
	Version      int              `json:"version"`
	DirectoryURL string           `json:"directoryURL"`
	Origin       string           `json:"origin"`
	AccountURL   string           `json:"accountURL"`
	Key          *jose.JSONWebKey `json:"key"`
}

// OpenKEMACMEAccount opens exactly the selected account. A stale key, changed
// URL or disabled account fails without registering another account.
func OpenKEMACMEAccount(endpoint, accountFile, passwordFile string,
	options ...ca.ClientOption,
) (*ca.ACMEClient, error) {
	return openKEMAccountContext(context.Background(), endpoint, accountFile, passwordFile, options...)
}

func openKEMAccountContext(ctx context.Context, endpoint, accountFile, passwordFile string,
	options ...ca.ClientOption,
) (*ca.ACMEClient, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if accountFile == "" {
		return nil, errors.New("ACME account file is required")
	}
	password, err := kemAccountPassword(passwordFile, false)
	if err != nil {
		return nil, err
	}
	defer clear(password[:cap(password)])
	credential, err := readKEMAccountCredential(accountFile, endpoint, password)
	if err != nil {
		return nil, err
	}
	return ca.OpenACMEClientWithAccountKeyContext(ctx, endpoint, credential.AccountURL,
		credential.Key, options...)
}

// OpenOrCreateKEMACMEAccount creates a durable account only when the named
// file does not already exist. An invalid existing file never creates a
// replacement account. The file is written before any certificate order.
func OpenOrCreateKEMACMEAccount(endpoint, accountFile, passwordFile,
	algorithm string, contact []string, options ...ca.ClientOption,
) (*ca.ACMEClient, error) {
	return openOrCreateKEMAccountContext(context.Background(), endpoint, accountFile, passwordFile, algorithm, contact, options...)
}

func openOrCreateKEMAccountContext(ctx context.Context, endpoint, accountFile, passwordFile,
	algorithm string, contact []string, options ...ca.ClientOption,
) (*ca.ACMEClient, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if accountFile == "" {
		return nil, errors.New("ACME account file is required")
	}
	if _, err := kemDirectoryOrigin(endpoint); err != nil {
		return nil, err
	}
	info, err := os.Lstat(accountFile)
	if err == nil {
		if !info.Mode().IsRegular() {
			return nil, errors.New("ACME account path is not a regular file")
		}
		return openKEMAccountContext(ctx, endpoint, accountFile, passwordFile, options...)
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	password, err := kemAccountPassword(passwordFile, true)
	if err != nil {
		return nil, err
	}
	defer clear(password[:cap(password)])
	key, err := generateAccountKey(algorithm)
	if err != nil {
		return nil, err
	}
	client, err := ca.NewACMEClientWithAccountKeyContext(ctx, endpoint, contact, key, options...)
	if err != nil {
		return nil, err
	}
	if err := writeKEMAccountCredential(accountFile, endpoint,
		client.AccountURL(), key, password); err != nil {
		return nil, fmt.Errorf("persist ACME account before order: %w", err)
	}
	return client, nil
}

func kemAccountPassword(path string, confirm bool) (out []byte, result error) {
	if path == "" {
		password, err := ui.PromptPassword("ACME account file password")
		if err != nil || len(password) == 0 {
			clear(password[:cap(password)])
			return nil, errors.New("ACME account password is unavailable")
		}
		if confirm {
			repeated, repeatErr := ui.PromptPassword("Confirm ACME account file password")
			matches := bytes.Equal(password, repeated)
			clear(repeated[:cap(repeated)])
			if repeatErr != nil || !matches {
				clear(password[:cap(password)])
				return nil, errors.New("ACME account password confirmation failed")
			}
		}
		return password, nil
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil {
			clear(out[:cap(out)])
			out = nil
			result = errors.Join(result, closeErr)
		}
	}()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() ||
		info.Size() > int64(kemAccountFileMaxBytes) ||
		runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("ACME account password file is not private")
	}
	password, err := io.ReadAll(io.LimitReader(file,
		int64(kemAccountFileMaxBytes)+1))
	if err != nil || len(password) > kemAccountFileMaxBytes {
		clear(password)
		return nil, errors.New("ACME account password file exceeds its read limit")
	}
	password = bytes.TrimRightFunc(password, unicode.IsSpace)
	if len(password) == 0 {
		clear(password[:cap(password)])
		return nil, errors.New("ACME account password file is empty or invalid")
	}
	return password, nil
}

func (c *kemAccountCredential) validate(endpoint string) error {
	if c == nil || c.Version != 1 || c.Key == nil || !c.Key.Valid() ||
		c.Key.IsPublic() || c.DirectoryURL != endpoint ||
		len(c.DirectoryURL) > kemAccountURLMaxBytes ||
		len(c.AccountURL) > kemAccountURLMaxBytes ||
		len(c.Origin) > kemAccountURLMaxBytes {
		return errors.New("ACME account credential has invalid identity or key")
	}
	origin, err := kemDirectoryOrigin(c.DirectoryURL)
	if err != nil {
		return err
	}
	directory, _ := url.Parse(c.DirectoryURL)
	account, err := url.Parse(c.AccountURL)
	if err != nil || account.Scheme != "https" ||
		account.Host != directory.Host || account.User != nil ||
		account.RawQuery != "" || account.Fragment != "" ||
		account.Path == "" || c.Origin != origin {
		return errors.New("ACME account URL is outside the selected directory origin")
	}
	switch c.Key.Algorithm {
	case jose.ES256, jose.MLDSA44, jose.MLDSA65, jose.MLDSA87:
		return nil
	default:
		return errors.New("ACME account credential uses an unsupported key algorithm")
	}
}

func kemDirectoryOrigin(endpoint string) (string, error) {
	if len(endpoint) == 0 || len(endpoint) > kemAccountURLMaxBytes {
		return "", errors.New("ACME account directory URL length is invalid")
	}
	directory, err := url.Parse(endpoint)
	if err != nil || directory.Scheme != "https" || directory.Host == "" ||
		directory.User != nil || directory.RawQuery != "" ||
		directory.Fragment != "" || directory.Path == "" {
		return "", errors.New("ACME account directory URL is invalid")
	}
	return "https://" + directory.Host, nil
}

// writeKEMAccountCredential creates one encrypted account file. It never
// overwrites an existing path, so a failed network operation cannot replace a
// previously usable account. The caller retains the key and password.
func writeKEMAccountCredential(path, endpoint, accountURL string,
	key *jose.JSONWebKey, password []byte,
) error {
	if len(password) == 0 {
		return errors.New("ACME account password is empty")
	}
	origin, err := kemDirectoryOrigin(endpoint)
	if err != nil {
		return err
	}
	credential := &kemAccountCredential{
		Version: 1, DirectoryURL: endpoint,
		Origin:     origin,
		AccountURL: accountURL, Key: key,
	}
	if err := credential.validate(endpoint); err != nil {
		return err
	}
	encodedKey, err := json.Marshal(key)
	if err != nil {
		return err
	}
	if len(encodedKey) > kemAccountJWKMaxBytes {
		clear(encodedKey)
		return errors.New("ACME account key exceeds the generated-key budget")
	}
	clear(encodedKey)
	plaintext, err := json.Marshal(credential)
	if err != nil {
		return err
	}
	defer clear(plaintext)
	if len(plaintext) > 3*kemAccountURLMaxBytes+
		kemAccountJWKMaxBytes+kemAccountJSONOverhead {
		return errors.New("ACME account credential exceeds its plaintext budget")
	}
	encrypted, err := jose.Encrypt(plaintext, jose.WithPassword(password),
		jose.WithContentType(kemAccountContentType))
	if err != nil {
		return fmt.Errorf("encrypt ACME account credential: %w", err)
	}
	serialized, err := encrypted.CompactSerialize()
	if err != nil {
		return fmt.Errorf("serialize ACME account credential: %w", err)
	}
	if len(serialized) > kemAccountFileMaxBytes {
		return errors.New("encrypted ACME account credential exceeds its file budget")
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	written, writeErr := io.WriteString(file, serialized)
	if writeErr == nil {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if writeErr != nil || written != len(serialized) || closeErr != nil {
		if writeErr == nil && written != len(serialized) {
			writeErr = io.ErrShortWrite
		}
		_ = os.Remove(path)
		return errors.Join(writeErr, closeErr)
	}
	return nil
}

// readKEMAccountCredential rejects plaintext and all JWE variants other than
// the pinned compact PBES2/A256GCM form before decryption. The file is read
// through a bounded reader even when its size metadata is incorrect.
func readKEMAccountCredential(path, endpoint string, password []byte,
) (out *kemAccountCredential, result error) {
	if len(password) == 0 {
		return nil, errors.New("ACME account password is empty")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil {
			out = nil
			result = errors.Join(result, closeErr)
		}
	}()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() ||
		info.Size() > int64(kemAccountFileMaxBytes) {
		return nil, errors.New("ACME account file is not a bounded regular file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("ACME account file is readable by another user")
	}
	encoded, err := io.ReadAll(io.LimitReader(file,
		int64(kemAccountFileMaxBytes)+1))
	if err != nil || len(encoded) > kemAccountFileMaxBytes {
		return nil, errors.New("ACME account file exceeds its read limit")
	}
	defer clear(encoded)
	segments := bytes.Split(encoded, []byte{'.'})
	if len(segments) != 5 || len(segments[0]) >
		base64.RawURLEncoding.EncodedLen(kemAccountHeaderMaxBytes) ||
		len(segments[1]) > kemAccountEncryptedKeyMaxBytes ||
		len(segments[2]) > kemAccountIVMaxBytes ||
		len(segments[4]) > kemAccountTagMaxBytes ||
		len(segments[3]) > base64.RawURLEncoding.EncodedLen(
			3*kemAccountURLMaxBytes+kemAccountJWKMaxBytes+
				kemAccountJSONOverhead) {
		return nil, errors.New("ACME account file is not a bounded compact JWE")
	}
	protected, err := base64.RawURLEncoding.Strict().DecodeString(
		string(segments[0]))
	if err != nil || len(protected) > kemAccountHeaderMaxBytes {
		return nil, errors.New("ACME account protected header is invalid")
	}
	if err := validateKEMAccountHeader(protected); err != nil {
		return nil, err
	}
	object, err := jose.ParseEncrypted(string(encoded))
	if err != nil {
		return nil, fmt.Errorf("parse ACME account JWE: %w", err)
	}
	plaintext, err := object.Decrypt(password)
	if err != nil {
		return nil, errors.New("ACME account JWE decryption failed")
	}
	defer clear(plaintext)
	if fields, err := uniqueKEMJSONObject(plaintext); err != nil || len(fields) != 5 {
		return nil, errors.New("ACME account credential JSON is ambiguous")
	}
	var record kemAccountCredential
	decoder := json.NewDecoder(bytes.NewReader(plaintext))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&record); err != nil {
		return nil, errors.New("ACME account credential payload is invalid")
	}
	if decoder.Decode(new(any)) != io.EOF {
		return nil, errors.New("ACME account credential has trailing data")
	}
	if err := record.validate(endpoint); err != nil {
		return nil, err
	}
	return &record, nil
}

func validateKEMAccountHeader(encoded []byte) error {
	header, err := uniqueKEMJSONObject(encoded)
	if err != nil || len(header) != 5 {
		return errors.New("ACME account JWE header is invalid")
	}
	var algorithm, encryption, contentType, salt string
	var iterations int
	if json.Unmarshal(header["alg"], &algorithm) != nil ||
		json.Unmarshal(header["enc"], &encryption) != nil ||
		json.Unmarshal(header["cty"], &contentType) != nil ||
		json.Unmarshal(header["p2c"], &iterations) != nil ||
		json.Unmarshal(header["p2s"], &salt) != nil ||
		algorithm != string(jose.PBES2_HS256_A128KW) ||
		encryption != string(jose.A256GCM) ||
		contentType != kemAccountContentType ||
		iterations != jose.PBKDF2Iterations {
		return errors.New("ACME account JWE parameters are not the required profile")
	}
	decodedSalt, err := base64.RawURLEncoding.Strict().DecodeString(salt)
	if err != nil || len(decodedSalt) != jose.PBKDF2SaltSize {
		return errors.New("ACME account JWE salt is invalid")
	}
	return nil
}

func uniqueKEMJSONObject(encoded []byte) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') {
		return nil, errors.New("expected a JSON object")
	}
	values := make(map[string]json.RawMessage)
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		name, ok := token.(string)
		if !ok || values[name] != nil {
			return nil, errors.New("duplicate or invalid JSON key")
		}
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return nil, err
		}
		values[name] = raw
	}
	last, err := decoder.Token()
	if err != nil || last != json.Delim('}') ||
		decoder.Decode(new(any)) != io.EOF {
		return nil, errors.New("invalid JSON object end")
	}
	return values, nil
}

func generateAccountKey(algorithm string) (*jose.JSONWebKey, error) {
	var err error
	var key *jose.JSONWebKey
	switch algorithm {
	case "", jose.ES256:
		key, err = jose.GenerateJWK("EC", "P-256", jose.ES256, "sig", "", 0)
	case jose.MLDSA44, jose.MLDSA65, jose.MLDSA87:
		key, err = jose.GenerateJWK(jose.AKP, algorithm, algorithm, "sig", "", 0)
	default:
		return nil, errors.New("unsupported ACME account algorithm")
	}
	return key, err
}
