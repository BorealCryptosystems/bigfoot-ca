package authority

import (
	"context"
	"crypto/x509"
	"log"
	"sync"
	"time"

	"github.com/pkg/errors"
	"github.com/smallstep/linkedca"
	"golang.org/x/crypto/ssh"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/administrator"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/internal/constraints"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/policy"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/androidkey"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/httptransport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/scep"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/templates"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms"
)

// Authority implements the Certificate Authority internal interface.
type Authority struct {
	issuerRuntime          *IssuerRuntime
	scopedLists            *ScopedLists
	config                 *config.Config
	mtcRole                bool
	keyManager             kms.KeyManager
	provisioners           *provisioner.Collection
	admins                 *administrator.Collection
	db                     db.AuthDB
	slhProofReplay         db.SLHProofReplayStore
	slhProofValidationGate slhProofValidationGate
	adminDB                admin.DB
	templates              *templates.Templates
	linkedCAToken          string
	wrapTransport          httptransport.Wrapper
	webhookClient          provisioner.HTTPClient
	httpClient             provisioner.HTTPClient
	androidKeyCRLChecker   androidkey.CRLChecker

	// X509 CA
	password              []byte
	issuerPassword        []byte
	retiredIssuer         *x509.Certificate
	x509CAService         cas.CertificateAuthorityService
	compositeKMS          *composite.KMSSigner
	rootX509Certs         []*x509.Certificate
	rootX509CertPool      *x509.CertPool
	federatedX509Certs    []*x509.Certificate
	intermediateX509Certs []*x509.Certificate
	compositeParent       bool
	certificates          *sync.Map
	x509Enforcers         []provisioner.CertificateEnforcer

	// SCEP CA
	scepOptions    *scep.Options
	validateSCEP   bool
	scepAuthority  *scep.Authority
	scepKeyManager provisioner.SCEPKeyManager

	// SSH CA
	sshHostPassword         []byte
	sshUserPassword         []byte
	sshCAUserCertSignKey    ssh.Signer
	sshCAHostCertSignKey    ssh.Signer
	sshCAUserCerts          []ssh.PublicKey
	sshCAHostCerts          []ssh.PublicKey
	sshCAUserFederatedCerts []ssh.PublicKey
	sshCAHostFederatedCerts []ssh.PublicKey

	// CRL vars
	offlineCRLIssuer string
	crlTicker        *time.Ticker
	crlStopper       chan struct{}
	crlCancel        context.CancelFunc
	crlDone          chan struct{}
	crlMutex         sync.Mutex

	// If true, do not re-initialize
	initOnce  bool
	startTime time.Time

	// Custom functions
	sshBastionFunc        func(ctx context.Context, user, hostname string) (*config.Bastion, error)
	sshCheckHostFunc      func(ctx context.Context, principal string, tok string, roots []*x509.Certificate) (bool, error)
	sshGetHostsFunc       func(ctx context.Context, cert *x509.Certificate) ([]config.Host, error)
	getIdentityFunc       provisioner.GetIdentityFunc
	authorizeRenewFunc    provisioner.AuthorizeRenewFunc
	authorizeSSHRenewFunc provisioner.AuthorizeSSHRenewFunc

	// Constraints and Policy engines
	constraintsEngine *constraints.Engine
	policyMutex       sync.RWMutex
	policyEngine      *policy.Engine
	configuredPolicy  *policy.Engine

	adminMutex sync.RWMutex
	// The dedicated RA verifier is never registered for ordinary authentication.
	raVerifier *provisioner.JWK

	// If true, do not initialize the authority
	skipInit bool

	// If true, do not output initialization logs
	quietInit bool

	// Called whenever applicable, in order to instrument the authority.
	meter Meter
}

// Info contains information about the authority.
type Info struct {
	StartTime          time.Time
	RootX509Certs      []*x509.Certificate
	SSHCAUserPublicKey []byte
	SSHCAHostPublicKey []byte
	DNSNames           []string
}

type authorityKey struct{}

// NewContext adds the given authority to the context.
func NewContext(ctx context.Context, a *Authority) context.Context {
	return context.WithValue(ctx, authorityKey{}, a)
}

// FromContext returns the current authority from the given context.
func FromContext(ctx context.Context) (a *Authority, ok bool) {
	a, ok = ctx.Value(authorityKey{}).(*Authority)
	return
}

// MustFromContext returns the current authority from the given context. It will
// panic if the authority is not in the context.
func MustFromContext(ctx context.Context) *Authority {
	var (
		a  *Authority
		ok bool
	)
	if a, ok = FromContext(ctx); !ok {
		panic("authority is not in the context")
	}
	return a
}

// ReloadAdminResources reloads admins and provisioners from the DB.
func (a *Authority) ReloadAdminResources(ctx context.Context) (result error) {
	defer func() {
		if result != nil {
			a.blockUnconfirmedSQLAdmin()
		}
	}()
	if a.mtcRole && a.initOnce {
		return errors.New("MTC role uses static provisioners and cannot reload administration")
	}
	var (
		provList  provisioner.List
		adminList []*linkedca.Admin
	)
	if a.config.AuthorityConfig.EnableAdmin {
		provs, err := a.adminDB.GetProvisioners(ctx)
		if err != nil {
			return admin.WrapErrorISE(err, "error getting provisioners to initialize authority")
		}
		if err := a.checkSharedDeclarations(provs); err != nil {
			return err
		}
		for _, p := range provs {
			if err := a.validateStoredProfile(p); err != nil {
				return err
			}
		}
		provList, err = provisionerListToCertificates(provs)
		if err != nil {
			return admin.WrapErrorISE(err, "error converting provisioner list to certificates")
		}
		adminList, err = a.adminDB.GetAdmins(ctx)
		if err != nil {
			return admin.WrapErrorISE(err, "error getting admins to initialize authority")
		}
	} else {
		provList = a.config.AuthorityConfig.Provisioners
		adminList = a.config.AuthorityConfig.Admins
	}

	// Administration may load a different declaration from persistent storage.
	// Check it against the runtime binding before initializing any provider or
	// replacing the live collection; configuration alone is not that evidence.
	if a.issuerRuntime != nil {
		if err := a.issuerRuntime.bindProvisioners(provList); err != nil {
			return err
		}
	}
	provisionerConfig, err := a.generateProvisionerConfig(ctx)
	if err != nil {
		return admin.WrapErrorISE(err, "error generating provisioner config")
	}

	// Create provisioner collection.
	if err := provList.ValidateIdentities(); err != nil {
		return err
	}
	// Validate the entire persisted selection before initializing any
	// provider. An invalid restriction must not publish a disabled wrapper.
	for _, p := range provList {
		if err := provisionerConfig.ValidateAdapterSettings(p); err != nil {
			return err
		}
		if ac, ok := p.(*provisioner.ACME); ok {
			if err := ac.ValidateProfileSettings(provisionerConfig.CompositeIssuer); err != nil {
				return err
			}
		}
	}
	provClxn := provisioner.NewCollection(provisionerConfig.Audiences)
	for _, p := range provList {
		if err := p.Init(provisionerConfig); err != nil {
			if a.mtcRole {
				return errors.Wrap(err, "MTC provisioner initialization failed")
			}
			log.Printf("failed to initialize %s provisioner %q: %v\n", p.GetType(), p.GetName(), err)
			p = provisioner.Uninitialized{
				Interface: p, Reason: err,
			}
		}
		if err := provClxn.Store(p); err != nil {
			return err
		}
	}
	// Create admin collection.
	adminClxn := administrator.NewCollection(provClxn)
	for _, adm := range adminList {
		p, ok := provClxn.Load(adm.ProvisionerId)
		if !ok {
			return admin.NewErrorISE("provisioner %s not found when loading admin %s",
				adm.ProvisionerId, adm.Id)
		}
		if err := adminClxn.Store(adm, p); err != nil {
			return err
		}
	}

	a.config.AuthorityConfig.Provisioners = provList
	a.provisioners = provClxn
	a.config.AuthorityConfig.Admins = adminList
	a.admins = adminClxn

	switch {
	case a.requiresSCEP() && a.GetSCEP() == nil:
		// TODO(hs): try to initialize SCEP here too? It's a bit
		// problematic if this method is called as part of an update
		// via Admin API and a password needs to be provided.
	case a.requiresSCEP() && a.GetSCEP() != nil:
		// update the SCEP Authority with the currently active SCEP
		// provisioner names and revalidate the configuration.
		a.scepAuthority.UpdateProvisioners(a.getSCEPProvisionerNames())
		if err := a.scepAuthority.Validate(); err != nil {
			log.Printf("failed validating SCEP authority: %v\n", err)
		}
	case !a.requiresSCEP() && a.GetSCEP() != nil:
		// TODO(hs): don't remove the authority if we can't also
		// reload it.
		//a.scepAuthority = nil
	}

	return nil
}

func (a *Authority) blockUnconfirmedSQLAdmin() {
	if store, ok := a.db.(*db.DB); ok {
		store.BlockSQLAdmin()
	}
}

func (a *Authority) checkSQLAdminLease() error {
	if a.config == nil || a.config.AuthorityConfig == nil || !a.config.AuthorityConfig.ExclusiveSQLAdmin {
		return nil
	}
	store, ok := a.db.(*db.DB)
	if !ok {
		return errors.New("missing exclusive SQL administration store")
	}
	return store.SQLAdminLeaseHealth()
}

// GetID returns the define authority id or a zero uuid.
func (a *Authority) GetID() string {
	const zeroUUID = "00000000-0000-0000-0000-000000000000"
	if id := a.config.AuthorityConfig.AuthorityID; id != "" {
		return id
	}
	return zeroUUID
}

// GetDatabase returns the authority database. If the configuration does not
// define a database, GetDatabase will return a db.SimpleDB instance.
func (a *Authority) GetDatabase() db.AuthDB {
	return a.db
}

// GetAdminDatabase returns the admin database, if one exists.
func (a *Authority) GetAdminDatabase() admin.DB {
	return a.adminDB
}

// GetConfig returns the config.
func (a *Authority) GetConfig() *config.Config {
	return a.config
}

// GetBackdate returns the [time.Duration] representing the
// amount of time that is to be subtracted from the current
// time when issuing a new certificate.
func (a *Authority) GetBackdate() *time.Duration {
	if a.config == nil || a.config.AuthorityConfig == nil || a.config.AuthorityConfig.Backdate == nil {
		return nil
	}

	return &a.config.AuthorityConfig.Backdate.Duration
}

// GetInfo returns information about the authority.
func (a *Authority) GetInfo() Info {
	ai := Info{
		StartTime:     a.startTime,
		RootX509Certs: a.rootX509Certs,
		DNSNames:      a.config.DNSNames,
	}
	if a.sshCAUserCertSignKey != nil {
		ai.SSHCAUserPublicKey = ssh.MarshalAuthorizedKey(a.sshCAUserCertSignKey.PublicKey())
	}
	if a.sshCAHostCertSignKey != nil {
		ai.SSHCAHostPublicKey = ssh.MarshalAuthorizedKey(a.sshCAHostCertSignKey.PublicKey())
	}
	return ai
}

// IsAdminAPIEnabled returns a boolean indicating whether the Admin API has
// been enabled.
func (a *Authority) IsAdminAPIEnabled() bool {
	return a.config.AuthorityConfig.EnableAdmin
}

// Shutdown safely shuts down any clients, databases, etc. held by the Authority.
func (a *Authority) Shutdown() error {
	signerErr := a.compositeKMS.Close()
	if a.crlTicker != nil {
		a.crlTicker.Stop()
		close(a.crlStopper)
		if a.crlCancel != nil {
			a.crlCancel()
			<-a.crlDone
		}
	}

	if err := a.keyManager.Close(); err != nil {
		log.Printf("error closing the key manager: %v", err)
	}
	if err := a.db.Shutdown(); err != nil {
		return err
	}
	return signerErr
}

// CloseForReload closes internal services, to allow a safe reload.
func (a *Authority) CloseForReload() {
	if err := a.compositeKMS.Close(); err != nil {
		log.Print("composite signer cleanup failed")
	}
	if a.crlTicker != nil {
		a.crlTicker.Stop()
		close(a.crlStopper)
		if a.crlCancel != nil {
			a.crlCancel()
			<-a.crlDone
		}
	}

	if err := a.keyManager.Close(); err != nil {
		log.Printf("error closing the key manager: %v", err)
	}
	if client, ok := a.adminDB.(*linkedCaClient); ok {
		client.Stop()
	}
}

// IsRevoked returns whether or not a certificate has been
// revoked before.
func (a *Authority) IsRevoked(sn string) (bool, error) {
	// Check the passive revocation table.
	if lca, ok := a.adminDB.(interface {
		IsRevoked(string) (bool, error)
	}); ok {
		return lca.IsRevoked(sn)
	}

	return a.db.IsRevoked(sn)
}

// requiresSCEP iterates over the configured provisioners
// and determines if at least one of them is a SCEP provisioner.
func (a *Authority) requiresSCEP() bool {
	for _, p := range a.config.AuthorityConfig.Provisioners {
		if p.GetType() == provisioner.TypeSCEP {
			return true
		}
	}
	return false
}

// getSCEPProvisionerNames returns the names of the SCEP provisioners
// that are currently available in the CA.
func (a *Authority) getSCEPProvisionerNames() (names []string) {
	for _, p := range a.config.AuthorityConfig.Provisioners {
		if p.GetType() == provisioner.TypeSCEP {
			names = append(names, p.GetName())
		}
	}

	return
}

// GetSCEP returns the configured SCEP Authority
func (a *Authority) GetSCEP() *scep.Authority {
	return a.scepAuthority
}

// HasACMEProvisioner returns true if at least one ACME provisioner is configured.
func (a *Authority) HasACMEProvisioner() bool {
	for _, p := range a.config.AuthorityConfig.Provisioners {
		if p.GetType() == provisioner.TypeACME {
			return true
		}
	}
	return false
}

func (a *Authority) startCRLGenerator() error {
	if !a.config.CRL.IsEnabled() {
		return nil
	}

	// Check that there is a valid CRL in the DB right now. If it doesn't exist
	// or is expired, generate one now
	_, ok := a.db.(db.CertificateRevocationListDB)
	if !ok && !a.hasScopedLists() {
		return errors.Errorf("CRL Generation requested, but database does not support CRL generation")
	}

	// Always create a new CRL on startup in case the CA has been down and the
	// time to next expected CRL update is less than the cache duration.
	if a.hasScopedLists() {
		if a.config.CRL.TickerDuration() <= 0 || a.config.CRL.TickerDuration() >= a.scopedLifetime() {
			return errors.New("scoped CRL renewal must precede expiration")
		}
		if err := a.refreshScoped(context.Background(), false); err != nil {
			return errors.Wrap(err, "scoped CRL startup")
		}
	} else if err := a.GenerateCertificateRevocationList(); err != nil {
		return errors.Wrap(err, "could not generate a CRL")
	}

	a.crlStopper = make(chan struct{}, 1)
	a.crlTicker = time.NewTicker(a.config.CRL.TickerDuration())
	var scopedContext context.Context
	if a.hasScopedLists() {
		scopedContext, a.crlCancel = context.WithCancel(context.Background())
		a.crlDone = make(chan struct{})
	}
	go func() {
		if scopedContext != nil {
			defer close(a.crlDone)
		}
		for {
			select {
			case <-a.crlTicker.C:
				if scopedContext != nil {
					if err := a.refreshScoped(scopedContext, true); err != nil && scopedContext.Err() == nil {
						log.Printf("scoped CRL refresh failed: %v", err)
					}
					continue
				}
				log.Println("Regenerating CRL")
				if err := a.GenerateCertificateRevocationList(); err != nil {
					log.Printf("error regenerating the CRL: %v", err)
				}
			case <-a.crlStopper:
				return
			}
		}
	}()

	return nil
}
