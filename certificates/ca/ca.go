package ca

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-systemd/v22/daemon"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"golang.org/x/sync/errgroup"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/step"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
	"github.com/smallstep/nosql"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeAPI "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/caa"
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin"
	adminAPI "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/httptransport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/metrix"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/logging"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/middleware/requestid"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/monitoring"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ra"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/scep"
	scepAPI "github.com/BorealCryptosystems/bigfoot-ca/certificates/scep/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/server"
)

type options struct {
	issuerService        *IssuerService
	initializeLocalStore bool

	initializeKEMStore bool
	configFile         string
	linkedCAToken      string
	quiet              bool
	password           []byte
	issuerPassword     []byte
	sshHostPassword    []byte
	sshUserPassword    []byte
	database           db.AuthDB
	acmeDatabase       acme.DB
	popWorker          *popServices
	x509CAService      apiv1.CertificateAuthorityService
	tlsConfig          *tls.Config
	mtc                *mtcOptions
	listenerGate       *listenerRequestGate
	deferTLSRenewer    bool
}

func (o *options) apply(opts []Option) {
	for _, fn := range opts {
		fn(o)
	}
}

// Option is the type of options passed to the CA constructor.
type Option func(o *options)

func withPoPReloadState(database acme.DB, worker *popServices) Option {
	return func(o *options) {
		o.acmeDatabase = database
		o.popWorker = worker
	}
}

func withListenerRequestGate(gate *listenerRequestGate) Option {
	return func(o *options) {
		o.listenerGate = gate
	}
}

func withDeferredTLSRenewer() Option {
	return func(o *options) {
		o.deferTLSRenewer = true
	}
}

func closeRejectedAuthority(auth *authority.Authority, borrowed bool) error {
	if borrowed {
		auth.CloseForReload()
		return nil
	}
	return auth.Shutdown()
}

// WithConfigFile sets the given name as the configuration file name in the CA
// options.
func WithConfigFile(name string) Option {
	return func(o *options) {
		o.configFile = name
	}
}

// WithX509CAService provides the x509CAService to be used for signing x509 requests
func WithX509CAService(svc apiv1.CertificateAuthorityService) Option {
	return func(o *options) {
		o.x509CAService = svc
	}
}

// WithPassword sets the given password as the configured password in the CA
// options.
func WithPassword(password []byte) Option {
	return func(o *options) {
		o.password = password
	}
}

// WithSSHHostPassword sets the given password to decrypt the key used to sign
// ssh host certificates.
func WithSSHHostPassword(password []byte) Option {
	return func(o *options) {
		o.sshHostPassword = password
	}
}

// WithSSHUserPassword sets the given password to decrypt the key used to sign
// ssh user certificates.
func WithSSHUserPassword(password []byte) Option {
	return func(o *options) {
		o.sshUserPassword = password
	}
}

// WithIssuerPassword sets the given password as the configured certificate
// issuer password in the CA options.
func WithIssuerPassword(password []byte) Option {
	return func(o *options) {
		o.issuerPassword = password
	}
}

// WithDatabase sets the given authority database to the CA options.
func WithDatabase(d db.AuthDB) Option {
	return func(o *options) {
		o.database = d
	}
}

// WithTLSConfig sets the TLS configuration to be used by the HTTP(s) server
// spun by step-ca.
func WithTLSConfig(t *tls.Config) Option {
	return func(o *options) {
		o.tlsConfig = t
	}
}

// WithLinkedCAToken sets the token used to authenticate with the linkedca.
func WithLinkedCAToken(token string) Option {
	return func(o *options) {
		o.linkedCAToken = token
	}
}

// WithQuiet sets the quiet flag.
func WithQuiet(quiet bool) Option {
	return func(o *options) {
		o.quiet = quiet
	}
}

// CA is the type used to build the complete certificate authority. It builds
// the HTTP server, set ups the middlewares and the HTTP handlers.
type CA struct {
	auth                     *authority.Authority
	config                   *config.Config
	acmePublicURL            string
	listenerSecurity         listenerSecurity
	role                     authorityRole
	srv                      *server.Server
	acmeSrv                  *server.Server
	insecureSrv              *server.Server
	metricsSrv               *server.Server
	opts                     *options
	renewer                  *TLSRenewer
	mtc                      *mtcServices
	pop                      *popServices
	acmeDB                   acme.DB
	mtcDistributionSrv       *server.Server
	mtcPublicSrv             *server.Server
	compactStop              chan struct{}
	orderCleanupMu           sync.Mutex
	orderCleanupCancel       context.CancelFunc
	orderCleanupDone         chan struct{}
	orderCleanupPauseRequest chan struct{}
	orderCleanupPaused       chan struct{}
	orderCleanupResume       chan struct{}
	orderCleanupPassCancel   context.CancelFunc
	orderCleanupSLHCursor    []byte
	stopOnce                 sync.Once
	stopErr                  error
	shutdownOnce             sync.Once
	shutdownErr              error
	listenerGate             *listenerRequestGate
	reloadMu                 sync.Mutex
	lifecycleMu              sync.Mutex
	reloadDone               chan struct{}
	stopping                 bool
	retainedAuthority        bool
}

// New creates and initializes the CA with the given configuration and options.
func New(cfg *config.Config, opts ...Option) (*CA, error) {
	ca := &CA{
		config:      cfg,
		opts:        new(options),
		compactStop: make(chan struct{}),
	}
	ca.opts.apply(opts)
	ca.listenerGate = ca.opts.listenerGate
	if ca.listenerGate == nil {
		ca.listenerGate = newListenerRequestGate()
	}
	return ca.Init(cfg)
}

// Init initializes the CA with the given configuration.
func (ca *CA) Init(cfg *config.Config) (result *CA, initErr error) {
	if cfg != nil && cfg.Restoration != "" {
		if ca.opts.database != nil || ca.opts.initializingLocalStore() {
			return nil, errors.New("recovery requires a stopped local store")
		}
		verified, err := verifyRecoveryCopy(cfg)
		if err != nil {
			return nil, err
		}
		cfg = verified
		ca.config = verified
	}
	role, err := selectAuthorityRole(cfg, ca.opts)
	if err != nil {
		return nil, err
	}
	if err := cfg.ValidateListenerAddresses(); err != nil {
		return nil, err
	}
	if err := validateMTCOptionListenerAddresses(cfg, ca.opts.mtc); err != nil {
		return nil, err
	}
	ca.acmePublicURL = cfg.ACMEPublicURL
	listenerPolicy, err := cfg.ResolveListenerTLS()
	if err != nil {
		return nil, err
	}
	if listenerPolicy.Explicit && (role.isMTC() || ca.opts.tlsConfig != nil) {
		return nil, errors.New("listener TLS policy requires CA-managed HTTPS")
	}
	if err := cfg.ValidateExclusiveSQLAdmin(); err != nil {
		return nil, err
	}
	if cfg.AuthorityConfig != nil && cfg.AuthorityConfig.ExclusiveSQLAdmin &&
		(ca.opts.database != nil || ca.opts.acmeDatabase != nil || ca.opts.linkedCAToken != "") {
		return nil, errors.New("exclusive SQL administration requires CA-managed stores and a local authority")
	}
	if err := cfg.ValidateRAOperations(); err != nil {
		return nil, err
	}
	if cfg.RAOperations != nil && (role.isMTC() || ca.opts.tlsConfig != nil || ca.opts.x509CAService != nil || ca.opts.linkedCAToken != "" || ca.opts.database != nil ||
		(listenerPolicy.ClientAuth != tls.VerifyClientCertIfGiven && listenerPolicy.ClientAuth != tls.RequireAndVerifyClientCert)) {
		return nil, errors.New("RA requires local persistent authority and CA-managed client verification")
	}
	ca.listenerSecurity = snapshotListenerSecurity(cfg.TLS, listenerPolicy)
	// Resolve the mode before any storage, SCEP, version or request-gate checks.
	cfg.RequireClientCertificate = listenerPolicy.ClientAuth == tls.RequireAndVerifyClientCert
	if cfg.RequireClientCertificate {
		if role.isMTC() {
			return nil, errors.New("strict HTTPS client authentication is unavailable for an MTC authority")
		}
		if ca.opts.tlsConfig != nil {
			return nil, errors.New("strict HTTPS client authentication cannot use an injected TLS configuration")
		}
		if cfg.DB == nil && ca.opts.database == nil {
			return nil, errors.New("strict HTTPS client authentication requires a revocation database")
		}
		if cfg.InsecureAddress != "" && cfg.AuthorityConfig != nil {
			for _, p := range cfg.AuthorityConfig.Provisioners {
				if p != nil && p.GetType() == provisioner.TypeSCEP {
					return nil, errors.New("strict HTTPS client authentication cannot serve SCEP over HTTP")
				}
			}
		}
	}
	ca.role = role
	var openedRoleDB *db.DB
	var leasedRoleDB *db.DB
	defer func() {
		if initErr != nil {
			if openedRoleDB != nil {
				initErr = errors.Join(initErr, openedRoleDB.Shutdown())
			} else if leasedRoleDB != nil {
				initErr = errors.Join(initErr,
					leasedRoleDB.ReleaseSQLAuthorityFence())
			}
		}
	}()
	if role.isMTC() {
		if cfg.DB == nil {
			return nil, errors.New("MTC authority requires persistent database configuration")
		}
	}
	if err := cfg.ValidateSLHProofIdentity(); err != nil {
		return nil, err
	}
	if cfg.ACMEPoP == nil && cfg.AuthorityConfig != nil {
		for _, item := range cfg.AuthorityConfig.Provisioners {
			if p, ok := item.(*provisioner.ACME); ok && p != nil &&
				(p.KEMEnrollment != nil || p.KEMPolicy != nil) {
				return nil, errors.New("KEM enrollment requires a configured acmePoP service")
			}
		}
	}
	if err := validateLocalBootstrap(cfg, ca.opts); err != nil {
		return nil, err
	}
	if cfg.ACMEPoP != nil {
		if cfg.DB == nil {
			return nil, errors.New("ACME PoP requires a persistent database")
		}
		if _, err := configuredAuthorityRole(cfg, ca.opts); err != nil {
			return nil, err
		}
	}
	if _, persistent := ca.opts.database.(*db.DB); persistent && cfg.DB == nil {
		return nil, errors.New("a persistent store requires its authority database configuration")
	}
	if cfg.DB != nil {
		if ca.opts.database == nil {
			var err error
			openedRoleDB, err = openRoleStore(cfg.DB, ca.opts.initializingLocalStore())
			if err != nil {
				return nil, err
			}
			ca.opts.database = openedRoleDB
		}
		roleDB, ok := ca.opts.database.(*db.DB)
		if !ok {
			return nil, errors.New("authority role requires a qualified persistent store")
		} else {
			if isSQLAuthorityStore(cfg.DB) && !roleDB.SQLSchemaValidationOnly() {
				return nil, errors.New("SQL CA service requires a schema validation-only connection")
			}
			if err := ensureAuthorityRole(roleDB, cfg, ca.opts); err != nil {
				return nil, err
			}
			if isSQLAuthorityStore(cfg.DB) && role.isMTC() {
				if err := activateSQLMTCOwner(roleDB, cfg, ca.opts); err != nil {
					return nil, err
				}
				leasedRoleDB = roleDB
			}
			if cfg.AuthorityConfig != nil && cfg.AuthorityConfig.ExclusiveSQLAdmin {
				if err := acquireSQLAdminLease(roleDB, cfg, ca.opts); err != nil {
					return nil, err
				}
			}
			if err := roleDB.PrepareAuthorityTables(); err != nil {
				return nil, err
			}
		}
	}
	// Set password, it's ok to set nil password, the ca will prompt for them if
	// they are required.
	opts := []authority.Option{
		authority.WithPassword(ca.opts.password),
		authority.WithSSHHostPassword(ca.opts.sshHostPassword),
		authority.WithSSHUserPassword(ca.opts.sshUserPassword),
		authority.WithIssuerPassword(ca.opts.issuerPassword),
	}
	if service := ca.opts.issuerService; service != nil {
		if !service.matches(cfg) || role.isMTC() || ca.opts.linkedCAToken != "" || ca.opts.x509CAService != nil {
			return nil, errors.New("issuer service requires matching local X.509 listeners and authority")
		}
		opts = append(opts, authority.WithIssuerRuntime(service.runtime))
	}
	if ca.opts.linkedCAToken != "" {
		opts = append(opts, authority.WithLinkedCAToken(ca.opts.linkedCAToken))
	}
	if role.isMTC() {
		opts = append(opts, authority.WithMTCRole())
	}

	if ca.opts.database != nil {
		opts = append(opts, authority.WithDatabase(ca.opts.database))
	}

	if ca.opts.quiet {
		opts = append(opts, authority.WithQuietInit())
	}

	if ca.opts.x509CAService != nil {
		opts = append(opts, authority.WithX509CAService(ca.opts.x509CAService))
	}

	var meter *metrix.Meter
	if ca.config.MetricsAddress != "" {
		meter = metrix.New()
		opts = append(opts, authority.WithMeter(meter))
	}

	webhookTransport := httptransport.New()
	opts = append(opts,
		authority.WithWebhookClient(&http.Client{Transport: webhookTransport}),
	)

	auth, err := authority.New(cfg, opts...)
	if err != nil {
		return nil, err
	}
	ca.auth = auth
	defer func() {
		if initErr == nil {
			return
		}
		if ca.pop != nil && ca.opts.popWorker == nil {
			if popErr := ca.pop.stop(); popErr != nil {
				openedRoleDB = nil
				leasedRoleDB = nil
				initErr = errors.Join(initErr, popErr,
					errors.New("rejected authority retained after active ACME PoP worker"))
				return
			}
			if ca.pop.release != nil {
				ca.pop.release()
			}
			ca.pop = nil
		}
		if ca.renewer != nil {
			waitContext, cancel := context.WithTimeout(context.Background(),
				server.ServerShutdownTimeout)
			renewerErr := ca.renewer.StopAndWait(waitContext)
			cancel()
			if renewerErr != nil {
				// The renewal callback may still use the rejected authority and DB.
				// The outer Init defer must not close either resource on this path.
				openedRoleDB = nil
				leasedRoleDB = nil
				initErr = errors.Join(initErr, renewerErr,
					errors.New("rejected authority retained after active TLS renewal"))
				return
			}
		}
		if closeErr := closeRejectedAuthority(auth,
			ca.opts.database != nil); closeErr != nil {
			initErr = errors.Join(initErr,
				errors.New("closing rejected authority failed"))
		}
	}()
	if err := validateDynamicCAAProvisioners(auth, cfg.CAAResolver); err != nil {
		return nil, err
	}
	if err := validateStrictSCEPHTTP(cfg, auth.GetSCEP()); err != nil {
		return nil, err
	}
	var strictClientStore *db.DB
	if cfg.RequireClientCertificate {
		strictClientStore, err = validateStrictClientRevocationStore(auth.GetDatabase())
		if err != nil {
			return nil, err
		}
	}
	if err := auth.ConfigureSLHProofHTTP(); err != nil {
		return nil, err
	}

	var tlsConfig *tls.Config
	var clientTLSConfig *tls.Config
	if ca.opts.tlsConfig != nil {
		// try using the tls Configuration supplied by the caller
		log.Print("Using tls configuration supplied by the application")
		tlsConfig = ca.opts.tlsConfig
		clientTLSConfig = ca.opts.tlsConfig
	} else {
		// Use the Bigfoot CA X.509 signer interface by default.
		log.Print("Building new TLS configuration using the bigfoot-ca X.509 signer interface")
		tlsConfig, clientTLSConfig, err = ca.getTLSConfig(auth)
		if err != nil {
			return nil, err
		}
	}
	if cfg.RequireClientCertificate {
		if err := configureStrictClientAuth(tlsConfig, auth.GetRootCertificates()); err != nil {
			return nil, err
		}
		if cfg.PQClientTLSProfile {
			if err := configurePQClientTLSProfile(tlsConfig); err != nil {
				return nil, err
			}
		}
	}

	webhookTransport.TLSClientConfig = clientTLSConfig

	// API and ACME have distinct HTTPS route surfaces in both CA roles.
	apiMux := chi.NewRouter()
	apiHandler := http.Handler(apiMux)
	acmeMux := chi.NewRouter()
	acmeHandler := http.Handler(acmeMux)

	insecureMux := chi.NewRouter()
	insecureHandler := http.Handler(insecureMux)

	if cfg.AuthorityConfig.ExclusiveSQLAdmin {
		guard := requireSQLAdminLease(openedRoleDB)
		apiMux.Use(guard)
		acmeMux.Use(guard)
		insecureMux.Use(guard)
	}

	if cfg.AuthorityConfig.RevocationOnlyIssuerSHA256 != "" {
		apiMux.Use(restrictRetiredRoutes)
		acmeMux.Use(restrictRetiredRoutes)
		insecureMux.Use(restrictRetiredRoutes)
	}
	// Add HEAD middleware
	apiMux.Use(middleware.GetHead)
	acmeMux.Use(middleware.GetHead)
	insecureMux.Use(middleware.GetHead)

	// Only the classical role mounts direct certificate and SSH operations.
	if err := routeAuthorityAPI(apiMux, role); err != nil {
		return nil, err
	}

	var raService *ra.Service
	if cfg.RAOperations != nil {
		service, e := ra.New(auth, cfg)
		if e != nil {
			return nil, e
		}
		apiMux.Method(http.MethodPost, ra.SignPath, service)
		apiMux.Method(http.MethodPost, ra.RevokePath, service)
		apiMux.Method(http.MethodGet, ra.ReadPath, service)
		raService = service
	}

	// Mount the CRL to the insecure mux
	insecureMux.Get("/crl", api.CRL)
	insecureMux.Get("/1.0/crl", api.CRL)
	if auth.ScopedLists() != nil {
		insecureMux.Get("/crl/{scope}", api.ScopedCRL)
		insecureMux.Get("/1.0/crl/{scope}", api.ScopedCRL)
	}

	// Add ACME endpoints only to the ACME listener.
	// ACME Router is only available if we have a database.
	var acmeDB acme.DB
	var acmeLinker acme.Linker
	if cfg.DB == nil && auth.HasACMEProvisioner() {
		log.Println("WARNING: No database is configured. ACME provisioners are disabled.")
	}
	if cfg.DB == nil && cfg.ACMEOrderLimits != nil {
		return nil, errors.New("ACME order limits require a configured database")
	}
	if cfg.DB != nil {
		if ca.opts.acmeDatabase != nil {
			acmeDB = ca.opts.acmeDatabase
		} else {
			backend, compatible := auth.GetDatabase().(nosql.DB)
			if !compatible {
				return nil, errors.New("ACME requires a compatible NoSQL database")
			}
			acmeDB, err = acmeNoSQL.New(backend)
		}
		if err != nil {
			return nil, fmt.Errorf("error configuring ACME DB interface: %w", err)
		}
		orderStore, hasOrderStore := acmeDB.(*acmeNoSQL.DB)
		if ca.opts.issuerService != nil && (!hasOrderStore || !orderStore.SharesAuthorityStore(auth.GetDatabase())) {
			return nil, errors.New("issuer assignments require the transactional authority order store")
		}
		if isSQLAuthorityStore(cfg.DB) && role.isMTC() &&
			(!hasOrderStore || !orderStore.SharesAuthorityStore(auth.GetDatabase())) {
			return nil, errors.New("MTC SQL ACME requires the fenced authority transaction store")
		}
		if auth.HasACMEProvisioner() && cfg.AuthorityConfig != nil &&
			capability.IsSLH(cfg.AuthorityConfig.X509Profile) &&
			(!hasOrderStore || !orderStore.SharesAuthorityStore(auth.GetDatabase())) {
			return nil, errors.New("SLH ACME requires the same qualified authority and ACME store")
		}
		if !hasOrderStore && cfg.ACMEOrderLimits != nil {
			return nil, errors.New("ACME order limits require the transactional ACME store")
		}
		if hasOrderStore {
			if err := orderStore.SetOrderListConcurrencyLimit(
				config.EffectiveACMEOrderLimits(cfg.ACMEOrderLimits).MaxConcurrentLists,
			); err != nil {
				return nil, fmt.Errorf("configure ACME order lists: %w", err)
			}
			limits, err := configuredOrderV3Limits(cfg.ACMEOrderLimits)
			if err != nil {
				return nil, fmt.Errorf("configure ACME order limits: %w", err)
			}
			if err := orderStore.SetOrderV3Limits(limits); err != nil {
				return nil, fmt.Errorf("configure ACME order limits: %w", err)
			}
		}
		ca.acmeDB = acmeDB
		acmeLinker, err = acme.NewCanonicalLinker(cfg.ACMEPublicURL, "acme")
		if err != nil {
			return nil, err
		}
		acmeMux.Route("/acme", func(r chi.Router) {
			acmeAPI.Route(r)
		})
		// Use 2.0 because, at the moment, our ACME api is only compatible with v2.0
		// of the ACME spec.
		acmeMux.Route("/2.0/acme", func(r chi.Router) {
			acmeAPI.Route(r)
		})
	}

	// Admin API Router
	if cfg.AuthorityConfig.EnableAdmin {
		adminDB := auth.GetAdminDatabase()
		if adminDB != nil {
			acmeAdminResponder := adminAPI.NewACMEAdminResponder()
			policyAdminResponder := adminAPI.NewPolicyAdminResponder()
			webhookAdminResponder := adminAPI.NewWebhookAdminResponder()
			apiMux.Route("/admin", func(r chi.Router) {
				adminAPI.Route(
					r,
					adminAPI.WithACMEResponder(acmeAdminResponder),
					adminAPI.WithPolicyResponder(policyAdminResponder),
					adminAPI.WithWebhookResponder(webhookAdminResponder),
				)
			})
		}
	}

	var scepAuthority *scep.Authority
	if ca.shouldServeSCEPEndpoints() {
		// get the SCEP authority configuration. Validation is
		// performed within the authority instantiation process.
		scepAuthority = auth.GetSCEP()

		// According to the RFC (https://tools.ietf.org/html/rfc8894#section-7.10),
		// SCEP operations are performed using HTTP, so that's why the API is mounted
		// to the insecure mux.
		scepPrefix := "scep"
		insecureMux.Route("/"+scepPrefix, func(r chi.Router) {
			scepAPI.Route(r)
		})

		// The RFC also mentions usage of HTTPS, but seems to advise
		// against it, because of potential interoperability issues.
		// Currently I think it's not bad to use HTTPS also, so that's
		// why I've kept the API endpoints in both muxes and both HTTP
		// as well as HTTPS can be used to request certificates
		// using SCEP.
		apiMux.Route("/"+scepPrefix, func(r chi.Router) {
			scepAPI.Route(r)
		})
	}

	// helpful routine for logging all routes
	//dumpRoutes(mux)
	//dumpRoutes(insecureMux)

	// Add monitoring if configured
	if len(cfg.Monitoring) > 0 {
		m, err := monitoring.New(cfg.Monitoring)
		if err != nil {
			return nil, err
		}
		apiHandler = m.Middleware(apiHandler)
		acmeHandler = m.Middleware(acmeHandler)
		insecureHandler = m.Middleware(insecureHandler)
	}

	// Add logger if configured
	var legacyTraceHeader string
	if len(cfg.Logger) > 0 {
		logger, err := logging.New("ca", cfg.Logger)
		if err != nil {
			return nil, err
		}
		legacyTraceHeader = logger.GetTraceHeader()
		apiHandler = logger.Middleware(apiHandler)
		acmeHandler = logger.Middleware(acmeHandler)
		insecureHandler = logger.Middleware(insecureHandler)
	}

	// always use request ID middleware; traceHeader is provided for backwards compatibility (for now)
	apiHandler = requestid.New(legacyTraceHeader).Middleware(apiHandler)
	acmeHandler = requestid.New(legacyTraceHeader).Middleware(acmeHandler)
	insecureHandler = requestid.New(legacyTraceHeader).Middleware(insecureHandler)
	if cfg.RequireClientCertificate {
		revocation := boundedClientRevocationChecker{store: strictClientStore}
		apiHandler = requireUnrevokedTLSClient(revocation, apiHandler)
		acmeHandler = requireUnrevokedTLSClient(revocation, acmeHandler)
		apiHandler = requireIssuedTLSClient(strictClientStore, apiHandler)
		acmeHandler = requireIssuedTLSClient(strictClientStore, acmeHandler)
	}
	apiHandler = ca.listenerGate.wrap(apiHandler, false, cfg.RequireClientCertificate)
	if raService != nil {
		apiHandler = raService.Guard(apiHandler)
	}
	acmeHandler = ca.listenerGate.wrap(acmeHandler, true, cfg.RequireClientCertificate)
	acmeHandler = requireCanonicalACMEHost(cfg.ACMEPublicURL, acmeHandler)
	insecureHandler = ca.listenerGate.wrapWithoutLiveness(insecureHandler)

	// Create context with all the necessary values.
	baseContext := buildContext(auth, scepAuthority, acmeDB, acmeLinker)
	if cfg.CAAResolver != "" {
		baseContext = acme.NewCAACheckerContext(baseContext,
			caa.NewChecker(cfg.CAAResolver))
	}

	apiTLSConfig := tlsConfig.Clone()
	acmeTLSConfig := tlsConfig.Clone()
	if tlsConfig.ClientCAs != nil {
		apiTLSConfig.ClientCAs = tlsConfig.ClientCAs.Clone()
		acmeTLSConfig.ClientCAs = tlsConfig.ClientCAs.Clone()
	}
	ca.srv = server.New(cfg.Address, apiHandler, apiTLSConfig)
	ca.srv.RequireHTTPS = true
	ca.srv.RequireTLS = cfg.RequireClientCertificate
	ca.srv.RequirePQProfile = cfg.PQClientTLSProfile
	ca.srv.BaseContext = func(net.Listener) context.Context {
		return baseContext
	}
	ca.acmeSrv = server.New(cfg.ACMEAddress, acmeHandler, acmeTLSConfig)
	ca.acmeSrv.RequireHTTPS = true
	ca.acmeSrv.RequireTLS = cfg.RequireClientCertificate
	ca.acmeSrv.RequirePQProfile = cfg.PQClientTLSProfile
	// net/http starts the response deadline before the handler signs.
	// Keep header, request body, idle and auxiliary listener limits separate.
	if !role.isMTC() {
		ca.srv.WriteTimeout = defaultRequestTimeout
		ca.acmeSrv.WriteTimeout = defaultRequestTimeout
	}
	if !role.isMTC() && ca.opts.tlsConfig == nil {
		for _, listener := range []*server.Server{ca.srv, ca.acmeSrv} {
			if err := listener.ConfigureListenerTLS(listenerPolicy, auth.GetRootCertificates()); err != nil {
				return nil, fmt.Errorf("invalid HTTPS listener policy: %w", err)
			}
		}
	}
	ca.acmeSrv.BaseContext = func(net.Listener) context.Context {
		return baseContext
	}

	// only start the insecure server if the insecure address is configured
	// and, currently, also only when it should serve SCEP endpoints.
	if ca.shouldServeInsecureServer() {
		// TODO: instead opt for having a single server.Server but two
		// http.Servers handling the HTTP and HTTPS handler? The latter
		// will probably introduce more complexity in terms of graceful
		// reload.
		ca.insecureSrv = server.New(cfg.InsecureAddress, insecureHandler, nil)
		if ca.shouldServeSCEPEndpoints() {
			// SCEP can issue a certificate over HTTP. A CRL-only listener
			// has no such signing path and retains its shorter deadline.
			ca.insecureSrv.WriteTimeout = defaultRequestTimeout
		}
		ca.insecureSrv.BaseContext = func(net.Listener) context.Context {
			return baseContext
		}
	}

	if meter != nil {
		// Metrics reads counters only; it does not enter an authority handler
		// or expose a certificate operation during listener replacement.
		ca.metricsSrv = server.New(ca.config.MetricsAddress, meter, nil)
		ca.metricsSrv.BaseContext = func(net.Listener) context.Context {
			return baseContext
		}
	}
	mtcConfiguration := ca.opts.mtc
	if cfg.MTC != nil {
		if mtcConfiguration != nil {
			return nil, errMTCServices
		}
		fromFile, configErr := ca.mtcOptionsFromConfig(cfg.MTC,
			clientTLSConfig)
		if configErr != nil {
			return nil, configErr
		}
		mtcConfiguration = &fromFile
	}
	if mtcConfiguration != nil {
		mtcIssuer, mtcErr := ca.attachMTC(context.Background(), acmeDB,
			*mtcConfiguration)
		if mtcErr != nil {
			return nil, mtcErr
		}
		baseContext = acme.NewMTCOrderIssuerContext(baseContext, mtcIssuer)
	}
	if cfg.ACMEPoP != nil {
		if ca.opts.popWorker != nil {
			ca.pop = ca.opts.popWorker
		} else {
			popDB, ok := acmeDB.(*acmeNoSQL.DB)
			if !ok {
				return nil, errors.New("ACME PoP requires qualified NoSQL storage")
			} else {
				ca.pop, err = startPoPServices(context.Background(), popDB,
					cfg.ACMEPoP, auth)
				if err != nil {
					return nil, fmt.Errorf("start ACME PoP services: %w", err)
				}
			}
		}
	}
	if orderStore, ok := acmeDB.(*acmeNoSQL.DB); ok && !role.isMTC() {
		if err := orderStore.StartClassicSQLFinalizer(
			context.Background(), "bigfoot-ca"); err != nil {
			return nil, err
		}
	}

	return ca, nil
}

// shouldServeInsecureServer returns whether or not the insecure
// server should also be started. This is (currently) only the case
// if the insecure address has been configured AND when a SCEP
// provisioner is configured or when a CRL is configured.
func (ca *CA) shouldServeInsecureServer() bool {
	switch {
	case ca.config.InsecureAddress == "":
		return false
	case ca.shouldServeSCEPEndpoints():
		return true
	case ca.config.CRL.IsEnabled():
		return true
	default:
		return false
	}
}

// buildContext builds the server base context.
func buildContext(a *authority.Authority, scepAuthority *scep.Authority, acmeDB acme.DB, acmeLinker acme.Linker) context.Context {
	ctx := authority.NewContext(context.Background(), a)
	if authDB := a.GetDatabase(); authDB != nil {
		ctx = db.NewContext(ctx, authDB)
	}
	if adminDB := a.GetAdminDatabase(); adminDB != nil {
		ctx = admin.NewContext(ctx, adminDB)
	}
	if scepAuthority != nil {
		ctx = scep.NewContext(ctx, scepAuthority)
	}
	if acmeDB != nil {
		ctx = acme.NewContext(ctx, acmeDB, acme.NewClient(), acmeLinker, nil)
	}
	return ctx
}

// Run starts the CA calling to the server ListenAndServe method.
func (ca *CA) Run() error {
	if !ca.opts.quiet {
		authorityInfo := ca.auth.GetInfo()
		log.Printf("Starting %s", step.Version())
		if step.Contexts().GetCurrent() != nil {
			log.Printf("Current context: %s", step.Contexts().GetCurrent().Name)
		}
		log.Printf("Config file: %s", ca.getConfigFileOutput())
		baseURL := fmt.Sprintf("https://%s%s",
			authorityInfo.DNSNames[0],
			ca.config.Address[strings.LastIndex(ca.config.Address, ":"):])
		log.Printf("The primary server URL is %s", baseURL)
		log.Printf("The ACME public origin is %s", ca.config.ACMEPublicURL)
		log.Printf("Root certificates are available at %s/roots.pem", baseURL)
		if len(authorityInfo.DNSNames) > 1 {
			log.Printf("Additional configured hostnames: %s",
				strings.Join(authorityInfo.DNSNames[1:], ", "))
		}
		for _, crt := range authorityInfo.RootX509Certs {
			log.Printf("X.509 Root Fingerprint: %s", x509util.Fingerprint(crt))
		}
		if authorityInfo.SSHCAHostPublicKey != nil {
			log.Printf("SSH Host CA Key: %s\n", bytes.TrimSpace(authorityInfo.SSHCAHostPublicKey))
		}
		if authorityInfo.SSHCAUserPublicKey != nil {
			log.Printf("SSH User CA Key: %s\n", bytes.TrimSpace(authorityInfo.SSHCAUserPublicKey))
		}
	}

	orderCleanupStore, orderCleanupInterval, err :=
		ca.orderV3CleanupConfiguration()
	if err != nil {
		return errors.Join(err, ca.Stop())
	}
	bound, err := ca.bindListeners()
	if err != nil {
		return errors.Join(err, ca.Stop())
	}
	defer closeBoundCAListeners(bound)
	eg, runContext := errgroup.WithContext(context.Background())
	eg.Go(func() error {
		<-runContext.Done()
		_ = ca.shutdownServers()
		return nil
	})
	if ca.mtc != nil {
		eg.Go(func() error {
			return ca.mtc.run(runContext)
		})
	}
	eg.Go(func() error {
		ca.runCompactJob(runContext)
		return nil
	})
	if orderCleanupStore != nil {
		if err := ca.startOrderV3Cleanup(runContext, eg,
			orderCleanupStore, orderCleanupInterval); err != nil {
			eg.Go(func() error { return err })
			_ = eg.Wait()
			return errors.Join(err, ca.Stop())
		}
	}

	for _, listener := range bound {
		listener := listener
		eg.Go(func() error {
			return listener.server.Serve(listener.socket)
		})
	}

	allServing := true
	for _, listener := range bound {
		select {
		case <-listener.server.ServeReady():
		case <-runContext.Done():
			allServing = false
		}
		if !allServing {
			break
		}
	}
	if allServing && runContext.Err() == nil {
		_, _ = daemon.SdNotify(true, daemon.SdNotifyReady)
	}

	err = eg.Wait()

	_, _ = daemon.SdNotify(true, daemon.SdNotifyStopping)

	// if the error is not the usual HTTP server closed error, it is
	// highly likely that an error occurred when starting one of the
	// CA servers, possibly because of a port already being in use or
	// some part of the configuration not being correct. This case is
	// handled by stopping the CA in its entirety.
	if !errors.Is(err, http.ErrServerClosed) {
		log.Println("shutting down due to startup error ...")
		if stopErr := ca.Stop(); stopErr != nil {
			err = fmt.Errorf("failed stopping CA after error occurred: %w: %w", err, stopErr)
		} else {
			err = fmt.Errorf("stopped CA after error occurred: %w", err)
		}
	}

	return err
}

// Stop stops the CA calling to the server Shutdown method.
func (ca *CA) Stop() error {
	reloadDone, renewer := ca.markStopping()
	if renewer != nil {
		renewer.Stop()
	}
	ca.stopOnce.Do(func() {
		ca.stopErr = ca.stop(reloadDone, renewer)
	})
	return ca.stopErr
}

func (ca *CA) stop(reloadDone <-chan struct{}, renewer *TLSRenewer) error {
	close(ca.compactStop)
	cleanupErr := ca.stopOrderV3Cleanup()
	serverErr := ca.shutdownServers()
	if reloadErr := waitForReloadRetirement(reloadDone); reloadErr != nil {
		return errors.Join(serverErr, cleanupErr, reloadErr,
			errors.New("CA database and authority retained after uncertain reload retirement"))
	}
	if ca.hasRetainedAuthority() {
		return errors.Join(serverErr, cleanupErr,
			errors.New("CA database and authority retained after uncertain TLS renewal retirement"))
	}
	if renewer != nil {
		waitContext, cancel := context.WithTimeout(context.Background(),
			server.ServerShutdownTimeout)
		renewerErr := renewer.StopAndWait(waitContext)
		cancel()
		if renewerErr != nil {
			return errors.Join(serverErr, cleanupErr, renewerErr,
				errors.New("CA database and authority retained after active TLS renewal"))
		}
	}
	if ca.mtc != nil || ca.pop != nil {
		// Drain HTTP requests before closing the MTC journal and its workers.
		if cleanupErr != nil {
			return errors.Join(serverErr, cleanupErr,
				errors.New("CA database retained after incomplete order cleanup"))
		}
		if serverErr != nil {
			if ca.pop != nil {
				ca.pop.cancel()
			}
			return errors.Join(serverErr,
				errors.New("CA database retained after incomplete request drainage"))
		}
		if ca.pop != nil {
			if popErr := ca.pop.stop(); popErr != nil {
				return errors.Join(popErr,
					errors.New("CA database retained after incomplete request drainage"))
			}
			if ca.pop.release != nil {
				ca.pop.release()
			}
		}
		var mtcErr error
		if ca.mtc != nil {
			mtcErr = ca.mtc.stop()
		}
		if mtcErr != nil {
			return errors.Join(mtcErr,
				errors.New("CA database retained after incomplete MTC shutdown"))
		}
		classicErr := ca.stopClassicSQLFinalizer()
		if classicErr != nil {
			return errors.Join(serverErr, mtcErr, classicErr,
				errors.New("CA database retained after uncertain SQL finalizer retirement"))
		}
		authErr := ca.auth.Shutdown()
		return errors.Join(serverErr, mtcErr, authErr)
	}

	if cleanupErr != nil {
		return errors.Join(serverErr, cleanupErr,
			errors.New("CA database retained after incomplete order cleanup"))
	}
	if serverErr != nil {
		return errors.Join(serverErr,
			errors.New("CA database retained after incomplete request drainage"))
	}
	if err := ca.stopClassicSQLFinalizer(); err != nil {
		return errors.Join(err,
			errors.New("CA database retained after uncertain SQL finalizer retirement"))
	}
	return ca.auth.Shutdown()
}

func (ca *CA) stopClassicSQLFinalizer() error {
	store, ok := ca.acmeDB.(*acmeNoSQL.DB)
	if !ok {
		return nil
	}
	return store.StopClassicSQLFinalizer(context.Background())
}

func (ca *CA) shutdownServers() error {
	ca.shutdownOnce.Do(func() {
		var eg errgroup.Group
		if ca.insecureSrv != nil {
			eg.Go(func() error {
				return ca.insecureSrv.Shutdown()
			})
		}
		if ca.metricsSrv != nil {
			eg.Go(func() error {
				return ca.metricsSrv.Shutdown()
			})
		}
		if ca.mtcDistributionSrv != nil {
			eg.Go(func() error {
				return ca.mtcDistributionSrv.Shutdown()
			})
		}
		if ca.mtcPublicSrv != nil {
			eg.Go(func() error {
				return ca.mtcPublicSrv.Shutdown()
			})
		}
		if ca.srv != nil {
			eg.Go(func() error {
				return ca.srv.Shutdown()
			})
		}
		if ca.acmeSrv != nil {
			eg.Go(func() error {
				return ca.acmeSrv.Shutdown()
			})
		}
		ca.shutdownErr = eg.Wait()
	})
	return ca.shutdownErr
}

// Reload reloads the configuration of the CA and calls to the server Reload
// method.
func (ca *CA) Reload() (reloadErr error) {
	ca.reloadMu.Lock()
	defer ca.reloadMu.Unlock()
	if ca.opts != nil && ca.opts.issuerService != nil {
		return errors.New("use an approved issuer revision for hot changes")
	}
	if ca.role.isMTC() {
		return errors.New("MTC authority reload requires a full CA restart")
	}
	if err := ca.beginReload(); err != nil {
		return err
	}
	stopAfterCommitFailure := false
	listenersCommitted := false
	defer func() {
		ca.endReload()
		if stopAfterCommitFailure {
			reloadErr = errors.Join(reloadErr, ca.Stop())
		}
	}()
	_, _ = daemon.SdNotify(true, daemon.SdNotifyReloading)

	cfg, err := config.LoadConfiguration(ca.opts.configFile)
	if err != nil {
		return fmt.Errorf("error reloading ca configuration: %w", err)
	}
	if err := cfg.CheckRecoverySuspension(); err != nil {
		return errors.New("recovery requires a complete stop before replacing any data")
	}
	if (cfg.AuthorityConfig != nil && cfg.AuthorityConfig.ExclusiveSQLAdmin) ||
		(ca.config.AuthorityConfig != nil && ca.config.AuthorityConfig.ExclusiveSQLAdmin) {
		return errors.New("exclusive SQL administration requires a full CA restart")
	}
	if cfg.RAOperations != nil || ca.config.RAOperations != nil {
		return errors.New("RA operations configuration requires a full CA restart")
	}
	newRole, err := selectAuthorityRole(cfg, &options{})
	if err != nil {
		return fmt.Errorf("error reloading ca configuration: %w", err)
	}
	if newRole != ca.role {
		return errors.New("error reloading ca: authority role cannot change")
	}
	nextPolicy, err := cfg.ResolveListenerTLS()
	if err != nil {
		return fmt.Errorf("invalid replacement HTTPS policy: %w", err)
	}
	if !ca.listenerSecurity.allowsReload(snapshotListenerSecurity(cfg.TLS, nextPolicy)) {
		return errors.New("error reloading ca: changing explicit TLS policy requires restart")
	}
	if ca.srv.RequireTLS && nextPolicy.ClientAuth != tls.RequireAndVerifyClientCert {
		return errors.New("error reloading ca: strict HTTPS client authentication cannot be disabled by reload")
	}
	if ca.srv.RequirePQProfile && !cfg.PQClientTLSProfile {
		return errors.New("error reloading ca: PQ client TLS profile cannot be disabled by reload")
	}
	if ca.acmePublicURL != cfg.ACMEPublicURL {
		return errors.New("error reloading ca: ACME public origin change requires restart")
	}

	logContinue := func(reason string) {
		log.Println(reason)
		log.Println("Continuing to run with the original configuration.")
		log.Println("You can force a restart by sending a SIGTERM signal and then restarting bigfoot-ca.")
	}

	// Do not allow reload if the database configuration has changed.
	if !reflect.DeepEqual(ca.config.DB, cfg.DB) {
		logContinue("Reload failed because the database configuration has changed.")
		return errors.New("error reloading ca: database configuration cannot change")
	}
	if ca.config.AuthorityConfig != nil && cfg.AuthorityConfig != nil && ca.config.AuthorityConfig.RevocationOnlyIssuerSHA256 != cfg.AuthorityConfig.RevocationOnlyIssuerSHA256 {
		return errors.New("issuer retirement requires all writers to be stopped")
	}
	if !reflect.DeepEqual(ca.config.ACMEPoP, cfg.ACMEPoP) {
		logContinue("Reload failed because ACME PoP configuration changed; restart required.")
		return errors.New("error reloading ca: ACME PoP configuration cannot change")
	}
	if !reflect.DeepEqual(
		config.EffectiveACMEOrderLimits(ca.config.ACMEOrderLimits),
		config.EffectiveACMEOrderLimits(cfg.ACMEOrderLimits),
	) {
		logContinue("Reload failed because ACME order limits changed; restart required.")
		return errors.New("error reloading ca: ACME order limits cannot change")
	}

	newCA, err := New(cfg,
		WithPassword(ca.opts.password),
		WithSSHHostPassword(ca.opts.sshHostPassword),
		WithSSHUserPassword(ca.opts.sshUserPassword),
		WithIssuerPassword(ca.opts.issuerPassword),
		WithLinkedCAToken(ca.opts.linkedCAToken),
		WithQuiet(ca.opts.quiet),
		WithConfigFile(ca.opts.configFile),
		WithDatabase(ca.auth.GetDatabase()),
		WithTLSConfig(ca.opts.tlsConfig),
		withPoPReloadState(ca.acmeDB, ca.pop),
		withListenerRequestGate(ca.listenerGate),
		withDeferredTLSRenewer(),
	)
	if err != nil {
		logContinue("Reload failed because the CA with new configuration could not be initialized.")
		return fmt.Errorf("error reloading ca: %w", err)
	}
	adopted := false
	defer func() {
		if adopted {
			return
		}
		if stopAfterCommitFailure || listenersCommitted {
			if err := ca.shutdownServers(); err != nil {
				ca.retainAuthority()
				reloadErr = errors.Join(reloadErr, err,
					errors.New("rejected reload authority retained after incomplete listener shutdown"))
				return
			}
		}
		if newCA.renewer != nil {
			waitContext, cancel := context.WithTimeout(context.Background(),
				server.ServerShutdownTimeout)
			renewerErr := newCA.renewer.StopAndWait(waitContext)
			cancel()
			if renewerErr != nil {
				ca.retainAuthority()
				reloadErr = errors.Join(reloadErr, renewerErr,
					errors.New("rejected reload authority retained after active TLS renewal"))
				return
			}
		}
		newCA.auth.CloseForReload()
	}()
	if ca.isStopping() {
		return errors.New("CA stopped before reload preparation")
	}
	prepared, err := prepareCAListeners(ca, newCA)
	if err != nil {
		logContinue("Reload failed while preparing listeners.")
		return fmt.Errorf("error preparing CA listeners: %w", err)
	}
	defer closePreparedCAListeners(prepared)
	drainContext, cancelDrain := context.WithTimeout(context.Background(), server.ServerShutdownTimeout)
	defer cancelDrain()
	gateStart := time.Now()
	log.Println("CA reload request admission closing")
	if err := ca.commitPreparedListenersWithRenewer(drainContext, prepared,
		newCA.renewer); err != nil {
		log.Printf("CA reload admission failed after %d ms", time.Since(gateStart).Milliseconds())
		stopAfterCommitFailure = errors.Is(err, errCAListenerCommitFailed)
		return err
	}
	listenersCommitted = true

	ca.lifecycleMu.Lock()
	if ca.stopping {
		ca.lifecycleMu.Unlock()
		return errors.New("CA stopped before reload adoption")
	}
	oldAuth := ca.auth
	oldRenewer := ca.renewer
	ca.auth = newCA.auth
	ca.config = newCA.config
	ca.acmePublicURL = newCA.acmePublicURL
	ca.listenerSecurity = newCA.listenerSecurity
	ca.role = newCA.role
	ca.opts = newCA.opts
	ca.renewer = newCA.renewer
	ca.pop = newCA.pop
	ca.acmeDB = newCA.acmeDB
	adopted = true
	ca.lifecycleMu.Unlock()

	if oldRenewer != nil {
		waitContext, cancel := context.WithTimeout(context.Background(),
			server.ServerShutdownTimeout)
		renewerErr := oldRenewer.StopAndWait(waitContext)
		cancel()
		if renewerErr != nil {
			ca.retainAuthority()
			ca.markStopping()
			stopAfterCommitFailure = true
			return errors.Join(renewerErr,
				errors.New("previous authority retained after active TLS renewal"))
		}
	}
	oldAuth.CloseForReload()
	ca.lifecycleMu.Lock()
	if ca.stopping {
		ca.lifecycleMu.Unlock()
		return errors.New("CA stopped before reload admission reopened")
	}
	if err := ca.rejectExpiredCandidateLocked(); err != nil {
		ca.lifecycleMu.Unlock()
		stopAfterCommitFailure = true
		return err
	}
	if ca.renewer != nil && !ca.renewer.Resume() {
		ca.stopping = true
		ca.listenerGate.closeForever()
		ca.lifecycleMu.Unlock()
		stopAfterCommitFailure = true
		return errors.New("replacement TLS renewal did not start")
	}
	ca.opts.deferTLSRenewer = false
	ca.lifecycleMu.Unlock()
	ca.resumeOrderV3Cleanup()
	ca.lifecycleMu.Lock()
	if ca.stopping {
		ca.lifecycleMu.Unlock()
		return errors.New("CA stopped before reload admission reopened")
	}
	if err := ca.rejectExpiredCandidateLocked(); err != nil {
		ca.lifecycleMu.Unlock()
		stopAfterCommitFailure = true
		return err
	}
	ca.listenerGate.open()
	log.Printf("CA reload request admission reopened after %d ms", time.Since(gateStart).Milliseconds())

	_, _ = daemon.SdNotify(true, daemon.SdNotifyReady)
	ca.lifecycleMu.Unlock()

	return nil
}

// get TLSConfig returns separate TLSConfigs for server and client with the
// same self-renewing certificate.
func (ca *CA) getTLSConfig(auth *authority.Authority) (*tls.Config, *tls.Config, error) {
	var serviceRoot *x509.Certificate
	if ca.config.AuthorityConfig != nil && (capability.IsComposite(ca.config.AuthorityConfig.X509Profile) || auth.RequiresSeparateServiceTLS()) {
		if ca.config.ServiceTLS == nil {
			return nil, nil, errors.New("separate service TLS identity is absent")
		}
		var err error
		serviceRoot, err = authority.LoadServiceTLSRoot(ca.config.ServiceTLS.Root)
		if err != nil {
			return nil, nil, err
		}
	}
	// Create initial TLS certificate
	tlsCrt, err := auth.GetTLSCertificate()
	if err != nil {
		return nil, nil, err
	}
	if serviceRoot != nil {
		if err := authority.VerifyServiceTLSIdentity(tlsCrt, serviceRoot, ca.config.DNSNames); err != nil {
			return nil, nil, err
		}
	}

	// Start tls renewer with the new certificate.
	// If a renewer was started, attempt to stop it before.
	if ca.renewer != nil {
		ca.renewer.Stop()
	}

	renew := RenewFunc(auth.GetTLSCertificate)
	if !ca.role.isMTC() {
		renew = ca.listenerSecurity.checkedRenewal(renew, ca.config.PQClientTLSProfile)
	}
	ca.renewer, err = NewTLSRenewer(tlsCrt, renew)
	if err != nil {
		return nil, nil, err
	}
	// A new signature cannot extend a certificate beyond its issuer.
	// Keep the validity checks used during listener transitions.
	ca.renewer.fixedExpiry = ca.config.MTC != nil && ca.config.MTC.ServiceTLSUntilIssuerExpiry
	if ca.opts.deferTLSRenewer {
		if err := ca.renewer.startPaused(); err != nil {
			return nil, nil, err
		}
	} else {
		ca.renewer.Run()
	}

	var serverTLSConfig *tls.Config
	if ca.config.TLS != nil {
		serverTLSConfig = ca.config.TLS.TLSConfig()
	} else {
		serverTLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
		}
	}

	// GetCertificate will only be called if the client supplies SNI
	// information or if tlsConfig.Certificates is empty.
	// When client requests are made using an IP address (as opposed to a domain
	// name) the server does not receive any SNI and may fallback to using the
	// first entry in the Certificates attribute; by setting the attribute to
	// empty we are implicitly forcing GetCertificate to be the only mechanism
	// by which the server can find it's own leaf Certificate.
	serverTLSConfig.Certificates = []tls.Certificate{}

	clientTLSConfig := serverTLSConfig.Clone()

	serverTLSConfig.GetCertificate = ca.renewer.GetCertificateForCA
	clientTLSConfig.GetClientCertificate = ca.renewer.GetClientCertificate
	if serviceRoot != nil && capability.IsComposite(ca.config.AuthorityConfig.X509Profile) {
		pool, err := x509.SystemCertPool()
		if err != nil {
			return nil, nil, err
		}
		pool.AddCert(serviceRoot)
		serverTLSConfig.ClientAuth = tls.NoClientCert
		serverTLSConfig.ClientCAs = nil
		clientTLSConfig.GetClientCertificate = nil
		clientTLSConfig.RootCAs = pool
		return serverTLSConfig, clientTLSConfig, nil
	}

	// initialize a certificate pool with root CA certificates to trust when doing mTLS.
	certPool := x509.NewCertPool()
	// initialize a certificate pool with root CA certificates to trust when connecting
	// to webhook servers
	rootCAsPool, err := x509.SystemCertPool()
	if err != nil {
		return nil, nil, err
	}
	for _, crt := range auth.GetRootCertificates() {
		certPool.AddCert(crt)
		rootCAsPool.AddCert(crt)
	}

	// adding the intermediate CA certificates to the pool will allow clients that
	// do mTLS but don't send an intermediate to successfully connect. The intermediates
	// added here are used when building a certificate chain.
	intermediates := tlsCrt.Certificate[1:]
	if serviceRoot != nil {
		rootCAsPool.AddCert(serviceRoot)
	}
	if serviceRoot != nil || ca.config.AuthorityConfig != nil && capability.IsSLH(ca.config.AuthorityConfig.X509Profile) {
		// A dedicated service identity is unrelated to the issuance hierarchy.
		intermediates = nil
		clientTLSConfig.GetClientCertificate = nil
	}
	for _, certBytes := range intermediates {
		cert, err := x509.ParseCertificate(certBytes)
		if err != nil {
			return nil, nil, err
		}
		certPool.AddCert(cert)
		rootCAsPool.AddCert(cert)
	}

	// Add support for mutual tls to renew certificates
	serverTLSConfig.ClientAuth = tls.VerifyClientCertIfGiven
	serverTLSConfig.ClientCAs = certPool

	clientTLSConfig.RootCAs = rootCAsPool

	return serverTLSConfig, clientTLSConfig, nil
}

// shouldServeSCEPEndpoints returns if the CA should be
// configured with endpoints for SCEP. This is assumed to be
// true if a SCEPService exists, which is true in case at
// least one SCEP provisioner was configured.
func (ca *CA) shouldServeSCEPEndpoints() bool {
	return ca.auth.GetSCEP() != nil
}

//nolint:unused // useful for debugging
func dumpRoutes(mux chi.Routes) {
	// helpful routine for logging all routes
	walkFunc := func(method string, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		fmt.Printf("%s %s\n", method, route)
		return nil
	}
	if err := chi.Walk(mux, walkFunc); err != nil {
		fmt.Printf("Logging err: %s\n", err.Error())
	}
}

func (ca *CA) getConfigFileOutput() string {
	if ca.config.WasLoadedFromFile() {
		return ca.config.Filepath()
	}
	return "loaded from token"
}

// runCompactJob will run the value log garbage collector if the nosql database
// supports it.
func (ca *CA) runCompactJob(ctx context.Context) {
	caDB, ok := ca.auth.GetDatabase().(*db.DB)
	if !ok {
		return
	}
	compactor, ok := caDB.DB.(nosql.Compactor)
	if !ok {
		return
	}

	// Compact database at start.
	runCompact(ctx, compactor)

	// Compact database every minute.
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ca.compactStop:
			return
		case <-ticker.C:
			runCompact(ctx, compactor)
		}
	}
}

// runCompact executes the compact job until it returns an error.
func runCompact(ctx context.Context, c nosql.Compactor) {
	for err := error(nil); err == nil && ctx.Err() == nil; {
		err = c.Compact(0.7)
	}
}
