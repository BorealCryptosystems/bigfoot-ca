package cautils

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/urfave/cli"
)

// ManagedAccount opens the exact encrypted credential selected by the
// operator. Reads and mutations never use registration as a fallback.
func ManagedAccount(ctx context.Context, cmd *cli.Context) (*ca.ACMEClient, *acme.Account, error) {
	file := cmd.String("acme-account-file")
	endpoint := cmd.String("acme")
	if file == "" || endpoint == "" || cmd.String("root") == "" {
		return nil, nil, errors.New("ACME directory, account file and service root are required")
	}
	password, err := kemAccountPassword(cmd.String("acme-account-password-file"), false)
	if err != nil {
		return nil, nil, err
	}
	defer clear(password[:cap(password)])
	credential, err := readKEMAccountCredential(file, endpoint, password)
	if err != nil {
		return nil, nil, err
	}
	opts, err := TransportOptions(cmd, endpoint, ca.WithNoDefaultIdentity(), ca.WithRootFile(cmd.String("root")))
	if err != nil {
		return nil, nil, err
	}
	return ca.OpenManagedACMEAccountContext(ctx, endpoint, credential.AccountURL, credential.Key, opts...)
}

// RotateManagedAccount stages and reads back a distinct encrypted account
// file before the one key-change request. Neither credential is overwritten.
// After an uncertain outcome, use account show with each file, never retry.
func RotateManagedAccount(ctx context.Context, cmd *cli.Context, client *ca.ACMEClient) (*acme.Account, error) {
	dest := cmd.String("new-account-file")
	endpoint := cmd.String("acme")
	if dest == "" || sameKEMPath(dest, cmd.String("acme-account-file")) {
		return nil, errors.New("a separate new account file is required")
	}
	pass, err := kemAccountPassword(cmd.String("acme-account-password-file"), false)
	if err != nil {
		return nil, err
	}
	defer clear(pass[:cap(pass)])
	key, err := generateAccountKey(cmd.String("acme-account-algorithm"))
	if err != nil {
		return nil, err
	}
	if err := writeKEMAccountCredential(dest, endpoint, client.AccountURL(), key, pass); err != nil {
		return nil, err
	}
	if runtime.GOOS != "windows" {
		parent, err := os.Open(filepath.Dir(dest))
		if err != nil {
			return nil, err
		}
		if err := errors.Join(parent.Sync(), parent.Close()); err != nil {
			return nil, err
		}
	}
	staged, err := readKEMAccountCredential(dest, endpoint, pass)
	if err != nil || staged.AccountURL != client.AccountURL() {
		return nil, errors.New("cannot verify staged ACME credential")
	}
	pub, stagedPub := key.Public(), staged.Key.Public()
	expected, err := jose.Thumbprint(&pub)
	if err != nil {
		return nil, err
	}
	actual, err := jose.Thumbprint(&stagedPub)
	if err != nil || actual != expected {
		return nil, errors.New("staged ACME credential mismatch")
	}
	if err := client.RotateAccountKeyWithKeyContext(ctx, staged.Key); err != nil {
		return nil, fmt.Errorf("%w: key change not confirmed, keep both files and use account show with each before any further change", ACMEFailure(err))
	}
	account, err := client.GetGenericACMEAccountContext(ctx)
	if err != nil || account.Status != acme.StatusValid || account.OrdersURL != client.AccountURL()+"/orders" {
		return nil, fmt.Errorf("%w: new account key not confirmed, keep both files and reconcile with account show", OutcomeUnknown)
	}
	return account, nil
}

// ReadManagedOrderReference reads a protected URL; it never selects by name.
func ReadManagedOrderReference(file string) (string, error) { return readOrderReference(file) }
