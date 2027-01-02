// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
)

// IssuerServiceFile is local operator configuration, not a remote API input.
// RegistryConfiguration and Revision are independently retained approved
// values. Never derive them by adopting the current contents of the store.
// Paths must be absolute. Secrets are read from files, never embedded here.
// OtherRoles contains the complete DER SPKI inventory for other service roles;
// an explicitly empty list is different from an omitted inventory.
type IssuerServiceFile struct {
	Checkpoint            *issuerCheckpoint            `json:"issuerCheckpoint,omitempty"`
	OperatorSocket        string                       `json:"operatorSocket,omitempty"`
	ReplicaID             uuid.UUID                    `json:"replicaId,omitempty"`
	RegistryDatabase      *IssuerRegistryDatabase      `json:"registryDatabase,omitempty"`
	RegistryDirectory     string                       `json:"registryDirectory"`
	RegistryConfiguration registry.Config              `json:"registryConfiguration"`
	Revision              registry.Revision            `json:"revision"`
	AdmissionWaitSeconds  uint32                       `json:"admissionWaitSeconds"`
	AdmissionCapacity     uint32                       `json:"admissionCapacity"`
	Sources               []IssuerSourceFile           `json:"sources"`
	TokenManagers         []IssuerTokenManager         `json:"tokenManagers,omitempty"`
	OtherRoles            [][]byte                     `json:"otherRoles"`
	Administration        []authority.IssuerAdminGrant `json:"administration,omitempty"`
	PendingRevision       *IssuerPendingRevisionFile   `json:"pendingRevision,omitempty"`
}

// LocalIssuerService owns the catalog, registry and provider managers opened
// by LoadIssuerService. Stop the attached CA before Close. Close is idempotent;
// an incomplete catalog close retains providers and the registry rather than
// invalidating resources that may still be used by an operation.
type LocalIssuerService struct {
	witness        *issuerWitness
	operator       *planService
	document       IssuerServiceFile
	service        *IssuerService
	store          *registry.Store
	managers       []io.Closer
	resources      sync.Mutex
	pool           *issuerProviderPool
	life           sync.RWMutex
	closed         bool
	settings       registry.Digest
	administration *authority.IssuerAdministration
	once           sync.Once
	closeErr       error
}

var ErrIssuerServiceFile = errors.New("invalid or unavailable local issuer service configuration")

func (s *LocalIssuerService) Service() *IssuerService {
	if s == nil {
		return nil
	}
	return s.service
}

func (s *LocalIssuerService) Close() error {
	if s == nil {
		return nil
	}
	s.life.Lock()
	defer s.life.Unlock()
	s.closed = true
	s.once.Do(func() {
		if s.witness != nil {
			defer func() { s.closeErr = errors.Join(s.closeErr, s.witness.lease.Close()) }()
		}
		if s.operator != nil {
			s.closeErr = s.operator.listener.Close()
		}
		if s.service != nil {
			if err := s.service.Runtime().Close(); err != nil {
				s.closeErr = errors.Join(s.closeErr, err)
				return
			}
		}
		s.closeErr = errors.Join(s.closeErr, s.releaseManagers())
		if s.store != nil {
			s.closeErr = errors.Join(s.closeErr, s.store.Close())
		}
	})
	return s.closeErr
}

// LoadIssuerService opens an existing, pinned local registry through nosql.
// It neither creates a registry nor changes the active revision or repairs a
// publication. AdmissionWaitSeconds limits resource acquisition, not signing
// time; AdmissionCapacity bounds admitted and queued work. Both are explicit.
// The caller must protect the configuration and secret files and their parent
// directories against untrusted replacement while loading.
func LoadIssuerService(ctx context.Context, cfg *config.Config, filename string) (*LocalIssuerService, error) {
	return loadIssuerService(ctx, cfg, filename, authority.ReopenRevision, "")
}

func loadIssuerService(ctx context.Context, cfg *config.Config, filename string, action authority.RevisionAction, reference string) (*LocalIssuerService, error) {
	if action != authority.ReopenRevision && action != authority.RepairPublication {
		return nil, ErrIssuerServiceFile
	}
	if ctx == nil || ctx.Err() != nil {
		if ctx != nil {
			return nil, ctx.Err()
		}
		return nil, ErrIssuerServiceFile
	}
	if cfg != nil && cfg.Restoration != "" && reference == "" {
		return nil, errIssuerFreshness
	}
	plan, err := cfg.ConfiguredIssuerPlan()
	if err != nil {
		return nil, err
	}
	raw, err := readIssuerFile(filename, config.MaxConfigurationFileSize)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	var doc IssuerServiceFile
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if checkIssuerJSON(raw) != nil || decoder.Decode(&doc) != nil ||
		!issuerFilePath(doc.RegistryDirectory) || doc.Revision.Number == 0 ||
		doc.Revision.Candidate == (registry.Digest{}) || doc.AdmissionWaitSeconds == 0 ||
		doc.AdmissionCapacity == 0 || doc.AdmissionCapacity > registry.MaxPlanBindings ||
		len(doc.Sources) > registry.MaxPlanIssuers || len(doc.TokenManagers) > registry.MaxPlanIssuers ||
		len(doc.Administration) > registry.MaxPlanBindings || len(doc.Administration) > 0 && !cfg.AuthorityConfig.EnableAdmin ||
		doc.PendingRevision != nil && (len(doc.Administration) == 0 || !doc.PendingRevision.valid()) ||
		doc.OtherRoles == nil || len(doc.OtherRoles) > registry.MaxPlanBindings {
		return nil, ErrIssuerServiceFile
	}
	roles := make([]identity.PublicKey, 0, len(doc.OtherRoles))
	for _, raw := range doc.OtherRoles {
		key, err := identity.ParseSPKI(raw)
		if err != nil {
			return nil, ErrIssuerServiceFile
		}
		roles = append(roles, key)
	}
	settings, err := issuerServiceSettings(cfg)
	if err != nil {
		return nil, ErrIssuerServiceFile
	}
	owned := &LocalIssuerService{document: doc, settings: settings}
	resources := &LocalIssuerService{pool: owned.providerPool()}
	fail := func(err error) (*LocalIssuerService, error) {
		if errors.Is(err, issuers.ErrClose) {
			return nil, err
		}
		closeErr := owned.Close()
		if errors.Is(closeErr, issuers.ErrClose) {
			return nil, errors.Join(err, closeErr)
		}
		return nil, errors.Join(err, closeErr, resources.Close())
	}
	if doc.OperatorSocket != "" {
		owned.witness, err = openIssuerWitness(filename, raw, doc, cfg)
		if err != nil {
			return nil, err
		}
	} else if doc.Checkpoint != nil {
		return nil, ErrIssuerServiceFile
	}
	owned.store, err = openIssuerRegistry(doc.RegistryDirectory, doc.RegistryConfiguration, doc.RegistryDatabase)
	if err != nil {
		return fail(err)
	}
	head, err := owned.store.CurrentRevision()
	if err != nil || head.Number < doc.Revision.Number || owned.store.AuthorityID().String() != cfg.AuthorityConfig.AuthorityID {
		return fail(errors.Join(ErrIssuerServiceFile, err))
	}
	if reference != "" {
		if err = checkIndependentReference(reference, filename+".revision", confirmedIssuerReference(doc, head)); err != nil {
			return fail(err)
		}
		if owned.witness != nil {
			// The independently supplied revision may replace a missing public
			// copy, never an invalid private witness or a missing approval.
			owned.witness.allowMissingReference = true
		}
	}
	var selected issuerSelection
	originalPlan := plan
	if owned.witness != nil && (doc.Checkpoint != nil || head != doc.Revision) {
		doc, plan, selected, err = owned.recoverSelection(ctx, cfg, plan, head)
		if err != nil {
			return fail(err)
		}
	}
	if head != doc.Revision {
		return fail(errors.Join(ErrIssuerServiceFile, err))
	}
	if owned.witness != nil {
		if err = owned.witness.checkAdvance(ctx, owned.store, head, selected); err != nil {
			return fail(err)
		}
	}
	guard, err := openIssuerGuard(owned.store, doc)
	if err != nil {
		return fail(err)
	}
	sources, clearSecrets, err := resources.openSources(ctx, owned.store, doc, plan.Spec())
	defer clearSecrets()
	if err != nil {
		return fail(err)
	}
	owned.service, err = openIssuerService(ctx, cfg, owned.store, guard, IssuerStartup{
		Revision: doc.Revision, Plan: plan, Sources: sources, OtherRoles: roles,
	}, action, resources)
	if err != nil {
		if errors.Is(err, issuers.ErrClose) {
			// The catalog could not prove retirement of every signer. Do not
			// close a provider beneath an uncertain handle.
			return nil, err
		}
		return fail(err)
	}
	if owned.witness != nil {
		if err = owned.witness.finish(ctx, owned.store, head, selected); err != nil {
			return fail(err)
		}
	}
	if action == authority.RepairPublication {
		owned.document.Revision = head
		// Maintenance must not stage a future catalog or enable administrative
		// mutation. The caller receives only the maintenance result, not a CA.
		return owned, nil
	}
	if len(doc.Administration) > 0 {
		management, err := owned.service.Runtime().EnableAdministration(doc.Administration)
		if err != nil {
			return fail(err)
		}
		owned.administration = management
		if doc.PendingRevision != nil {
			if err := owned.stagePendingRevision(ctx, cfg, management, *doc.PendingRevision); err != nil {
				return fail(err)
			}
		}
	}
	if doc.OperatorSocket != "" {
		if err = owned.startOperator(originalPlan); err != nil {
			return fail(err)
		}
	}
	if selected.Issuers != nil {
		cfg.Issuers, cfg.IssuerBindings = selected.Issuers, selected.Bindings
		cfg.MaxPopulationPrincipals = selected.MaxPopulationPrincipals
	}
	return owned, nil
}

func issuerFilePath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path &&
		!strings.HasPrefix(path, `\`) && !strings.ContainsAny(path, "\r\n\x00")
}

func readIssuerFile(path string, limit int) ([]byte, error) {
	if !issuerFilePath(path) {
		return nil, ErrIssuerServiceFile
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > int64(limit) {
		return nil, ErrIssuerServiceFile
	}
	f, err := fileutil.OpenRegularReadOnly(path)
	if err != nil {
		return nil, ErrIssuerServiceFile
	}
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, errors.Join(ErrIssuerServiceFile, issuerFileClose(f))
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	closeErr := issuerFileClose(f)
	if readErr != nil || closeErr != nil || len(raw) > limit {
		clear(raw)
		return nil, errors.Join(ErrIssuerServiceFile, closeErr)
	}
	return raw, nil
}

func issuerFileClose(f *os.File) error {
	if f.Close() != nil {
		return issuers.ErrClose
	}
	return nil
}

// Reject duplicate keys, including case aliases recognized by encoding/json,
// and bound nesting before decoding the typed local configuration.
func checkIssuerJSON(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var value func(int) error
	value = func(depth int) error {
		if depth > 16 {
			return ErrIssuerServiceFile
		}
		token, err := d.Token()
		if err != nil {
			return ErrIssuerServiceFile
		}
		delim, compound := token.(json.Delim)
		if !compound {
			return nil
		}
		if delim != '{' && delim != '[' {
			return ErrIssuerServiceFile
		}
		seen := map[string]bool{}
		for d.More() {
			if delim == '{' {
				name, err := d.Token()
				key, ok := name.(string)
				key = strings.ToLower(key)
				if err != nil || !ok || seen[key] {
					return ErrIssuerServiceFile
				}
				seen[key] = true
			}
			if err := value(depth + 1); err != nil {
				return err
			}
		}
		_, err = d.Token()
		return err
	}
	if value(0) != nil {
		return ErrIssuerServiceFile
	}
	if _, err := d.Token(); err != io.EOF {
		return ErrIssuerServiceFile
	}
	return nil
}
