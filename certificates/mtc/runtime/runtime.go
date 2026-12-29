// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package runtime opens the CA-owned MTC state and checks its independent
// guard and mirror before a CA exposes MTC issuance.
package runtime

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/issuer"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/landmark"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/worker"
)

var ErrConfiguration = errors.New("mtc runtime: invalid configuration")

// Mirror is the authenticated mirror client needed by both issuance and
// checkpoint coordination. It must address an independent restoration domain.
type Mirror interface {
	issuer.Mirror
	worker.Mirror
}

// Options contains only CA-owned state and already configured service clients.
// The caller owns the signer and remote clients. Open requires distinct local
// JournalPath and ViewPath files; OpenFencedStores requires both paths empty
// and accepts preinitialized stores selected by the CA driver. No private key
// is persisted by the runtime.
type Options struct {
	JournalPath     string
	ViewPath        string
	Trust           certificate.Trust
	Signer          crypto.Signer
	Guard           worker.Guard
	Mirror          Mirror
	MaxEntries      uint64
	MaxBatch        int
	LandmarkCadence time.Duration
	MaxLifetime     time.Duration
	LDP             *LDPIssuanceOptions
}

// LDPIssuanceOptions selects one configured LDP endpoint.
// The extension is fixed before any journal entry is appended.
type LDPIssuanceOptions struct {
	ExperimentalOID   string
	BaseURI           string
	MaxExtensionBytes int
}

// Journal is the storage contract shared by issuance, checkpoint coordination,
// landmark allocation and distribution. The selected implementation owns all
// of these records in one persistence driver.
type Journal interface {
	issuer.Log
	worker.Log
	landmark.Log
	transport.DistributionLog
	Close() error
}

// View is the independently restorable CA signing state.
type View interface {
	issuer.SigningView
	worker.SigningView
	transport.CheckpointView
	Close() error
}

var _ Journal = (*ledger.Journal)(nil)
var _ Journal = (*ledger.NoSQLJournal)(nil)
var _ View = (*cosign.View)(nil)
var _ View = (*cosign.NoSQLView)(nil)

// Runtime owns the journal and the local cosigner view. Worker and Landmark
// are blocking services that the CA must supervise and stop before Close.
type Runtime struct {
	Journal  Journal
	View     View
	Issuer   *issuer.Issuer
	Worker   *worker.Worker
	Landmark *landmark.Manager
}

// Open validates the signer and store boundaries, opens only the CA-owned
// files, and reconciles with the independent guard and mirror before return.
// An error closes every file opened by this call and never grants issuance.
func Open(ctx context.Context, options Options) (_ *Runtime, err error) {
	if ctx == nil || ctx.Err() != nil || isNilService(options.Signer) ||
		isNilService(options.Guard) || isNilService(options.Mirror) ||
		options.MaxEntries == 0 || options.MaxBatch <= 0 ||
		options.LandmarkCadence < time.Second ||
		options.MaxLifetime < time.Second ||
		options.Trust.CAPublic == nil {
		return nil, ErrConfiguration
	}
	journalPath, err := canonicalStorePath(options.JournalPath)
	if err != nil {
		return nil, err
	}
	viewPath, err := canonicalStorePath(options.ViewPath)
	if err != nil || sameStorePath(journalPath, viewPath) {
		return nil, ErrConfiguration
	}
	caName, err := certificate.Name(options.Trust.CAID)
	if err != nil {
		return nil, ErrConfiguration
	}
	signer, err := cosign.NewSigner(caName, options.Signer)
	if err != nil || !bytes.Equal(signer.Public().Bytes(), options.Trust.CAPublic.Bytes()) {
		return nil, ErrConfiguration
	}
	origin, err := certificate.LogOrigin(options.Trust.CAID,
		options.Trust.LogNumber)
	if err != nil {
		return nil, ErrConfiguration
	}
	journal, err := ledger.Open(journalPath, origin, options.MaxEntries)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = journal.Close()
		}
	}()
	view, err := cosign.OpenView(viewPath, origin, signer, options.Guard)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = view.Close()
		}
	}()
	return openLocalComponents(ctx, options, journal, view)
}

func openLocalComponents(ctx context.Context, options Options,
	journal Journal, view View,
) (*Runtime, error) {
	opened, err := prepareLocalComponents(options, journal, view)
	if err != nil {
		return nil, err
	}
	if _, err := opened.Worker.Step(ctx); err != nil {
		return nil, fmt.Errorf("mtc runtime reconciliation: %w", err)
	}
	return opened, nil
}

func prepareLocalComponents(options Options, journal Journal, view View) (*Runtime, error) {
	components, err := prepareJournalComponents(options, journal, view)
	if err != nil {
		return nil, err
	}
	manager, err := landmark.New(journal, options.LandmarkCadence, options.MaxLifetime)
	if err != nil {
		return nil, err
	}
	return &Runtime{
		Journal:  components.Journal,
		View:     components.View,
		Issuer:   components.Issuer,
		Worker:   components.Worker,
		Landmark: manager,
	}, nil
}

func prepareJournalComponents(options Options, journal Journal, view View) (*JournalRuntime, error) {
	var engine *issuer.Issuer
	var err error
	if options.LDP == nil {
		engine, err = issuer.New(journal, view, options.Mirror,
			options.Trust)
	} else {
		engine, err = issuer.NewWithLDP(journal, view, options.Mirror,
			options.Trust, options.LDP.ExperimentalOID,
			options.LDP.BaseURI, options.LDP.MaxExtensionBytes)
	}
	if err != nil {
		return nil, err
	}
	coordinator, err := worker.New(journal, view, options.Guard,
		options.Mirror, options.Trust.CAPublic,
		options.Trust.MirrorPublic,
		options.MaxBatch)
	if err != nil {
		return nil, err
	}
	return &JournalRuntime{
		Journal: journal,
		View:    view,
		Issuer:  engine,
		Worker:  coordinator,
	}, nil
}

// Close releases resources owned by the journal and view wrappers after the
// caller stops Worker and Landmark. Stores borrowed by OpenLocalStores remain
// owned by its caller and must be closed separately.
func (r *Runtime) Close() error {
	if r == nil {
		return nil
	}
	return errors.Join(r.View.Close(), r.Journal.Close())
}

func canonicalStorePath(path string) (string, error) {
	if path == "" {
		return "", ErrConfiguration
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", ErrConfiguration
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", ErrConfiguration
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return "", ErrConfiguration
	}
	return filepath.Join(parent, filepath.Base(abs)), nil
}

func sameStorePath(a, b string) bool {
	if runtime.GOOS == "windows" {
		if strings.EqualFold(a, b) {
			return true
		}
	} else if a == b {
		return true
	}
	first, firstErr := os.Stat(a)
	second, secondErr := os.Stat(b)
	return firstErr == nil && secondErr == nil && os.SameFile(first, second)
}

func isNilService(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map,
		reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}
