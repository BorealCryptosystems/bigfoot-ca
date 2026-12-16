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
	"net/url"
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
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin"
	adminAPI "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/httptransport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/metrix"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/logging"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/middleware/requestid"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/monitoring"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/scep"
	scepAPI "github.com/BorealCryptosystems/bigfoot-ca/certificates/scep/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/server"
)

type options struct {
	configFile      string
	linkedCAToken   string
	quiet           bool
	password        []byte
	issuerPassword  []byte
	sshHostPassword []byte
	sshUserPassword []byte
	database        db.AuthDB
	acmeDatabase    acme.DB
	popWorker       *popServices
	x509CAService   apiv1.CertificateAuthorityService
	tlsConfig       *tls.Config
	mtc             *mtcOptions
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
	auth               *authority.Authority
	config             *config.Config
	srv                *server.Server
	insecureSrv        *server.Server
	metricsSrv         *server.Server
	opts               *options
	renewer            *TLSRenewer
	mtc                *mtcServices
	pop                *popServices
	acmeDB             acme.DB
	mtcDistributionSrv *server.Server
	mtcPublicSrv       *server.Server
	compactStop        chan struct{}
	shutdownOnce       sync.Once
	shutdownErr        error
}

// New creates and initializes the CA with the given configuration and options.
func New(cfg *config.Config, opts ...Option) (*CA, error) {
	ca := &CA{
		config:      cfg,
		opts:        new(options),
		compactStop: make(chan struct{}),
	}
	ca.opts.apply(opts)
	return ca.Init(cfg)
}

// Init initializes the CA with the given configuration.
func (ca *CA) Init(cfg *config.Config) (result *CA, initErr error) {
	if err := validateMTCRoleConfig(cfg, ca.opts); err != nil {
		return nil, err
	}
	if (cfg.MTC != nil || ca.opts.mtc != nil) &&
		isSQLAuthorityStore(cfg.DB) {
		return nil, errors.New("MTC SQL requires PostgreSQL and MySQL qualification")
	}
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
	if cfg.MTC != nil || ca.opts.mtc != nil {
		if cfg.DB == nil {
			return nil, errors.New("MTC authority requires persistent database configuration")
		}
	}
	if cfg.DB != nil {
		if ca.opts.database == nil {
			var err error
			openedRoleDB, err = db.OpenForRole(cfg.DB)
			if err != nil {
				return nil, err
			}
			ca.opts.database = openedRoleDB
		}
		roleDB, ok := ca.opts.database.(*db.DB)
		if !ok {
			if isSQLAuthorityStore(cfg.DB) || cfg.MTC != nil || ca.opts.mtc != nil {
				return nil, errors.New("authority role requires a qualified persistent store")
			}
		} else {
			if isSQLAuthorityStore(cfg.DB) && !roleDB.SQLSchemaValidationOnly() {
				return nil, errors.New("SQL CA service requires a schema validation-only connection")
			}
			if err := ensureAuthorityRole(roleDB, cfg, ca.opts); err != nil {
				return nil, err
			}
			if isSQLAuthorityStore(cfg.DB) &&
				(cfg.MTC != nil || ca.opts.mtc != nil) {
				if err := activateSQLMTCOwner(roleDB, cfg, ca.opts); err != nil {
					return nil, err
				}
				leasedRoleDB = roleDB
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
	if ca.opts.linkedCAToken != "" {
		opts = append(opts, authority.WithLinkedCAToken(ca.opts.linkedCAToken))
	}
	if cfg.MTC != nil || ca.opts.mtc != nil {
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
	if err := auth.ConfigureSLHProofHTTP(); err != nil {
		if closeErr := closeRejectedAuthority(auth,
			ca.opts.database != nil); closeErr != nil {
			return nil, errors.Join(err, fmt.Errorf("closing rejected SLH proof authority: %w", closeErr))
		}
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

	webhookTransport.TLSClientConfig = clientTLSConfig

	// Using chi as the main router
	mux := chi.NewRouter()
	handler := http.Handler(mux)

	insecureMux := chi.NewRouter()
	insecureHandler := http.Handler(insecureMux)

	// Add HEAD middleware
	mux.Use(middleware.GetHead)
	insecureMux.Use(middleware.GetHead)

	// Both roles retain the same read paths; only the classical role mounts
	// direct certificate and SSH operations.
	if cfg.MTC != nil || ca.opts.mtc != nil {
		api.RouteMTC(mux)
		mux.Route("/1.0", func(r chi.Router) {
			api.RouteMTC(r)
		})
	} else {
		api.Route(mux)
		mux.Route("/1.0", func(r chi.Router) {
			api.Route(r)
		})
	}

	// Mount the CRL to the insecure mux
	insecureMux.Get("/crl", api.CRL)
	insecureMux.Get("/1.0/crl", api.CRL)

	// Add ACME api endpoints in /acme and /1.0/acme
	dns := cfg.DNSNames[0]
	u, err := url.Parse("https://" + cfg.Address)
	if err != nil {
		return nil, err
	}
	port := u.Port()
	if port != "" && port != "443" {
		dns = fmt.Sprintf("%s:%s", dns, port)
	}

	// ACME Router is only available if we have a database.
	var acmeDB acme.DB
	var acmeLinker acme.Linker
	if cfg.DB == nil && auth.HasACMEProvisioner() {
		log.Println("WARNING: No database is configured. ACME provisioners are disabled.")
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
		ca.acmeDB = acmeDB
		acmeLinker = acme.NewLinker(dns, "acme")
		mux.Route("/acme", func(r chi.Router) {
			acmeAPI.Route(r)
		})
		// Use 2.0 because, at the moment, our ACME api is only compatible with v2.0
		// of the ACME spec.
		mux.Route("/2.0/acme", func(r chi.Router) {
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
			mux.Route("/admin", func(r chi.Router) {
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
		mux.Route("/"+scepPrefix, func(r chi.Router) {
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
		handler = m.Middleware(handler)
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
		handler = logger.Middleware(handler)
		insecureHandler = logger.Middleware(insecureHandler)
	}

	// always use request ID middleware; traceHeader is provided for backwards compatibility (for now)
	handler = requestid.New(legacyTraceHeader).Middleware(handler)
	insecureHandler = requestid.New(legacyTraceHeader).Middleware(insecureHandler)

	// Create context with all the necessary values.
	baseContext := buildContext(auth, scepAuthority, acmeDB, acmeLinker)

	ca.srv = server.New(cfg.Address, handler, tlsConfig)
	ca.srv.BaseContext = func(net.Listener) context.Context {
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
		ca.insecureSrv.BaseContext = func(net.Listener) context.Context {
			return baseContext
		}
	}

	if meter != nil {
		ca.metricsSrv = server.New(ca.config.MetricsAddress, meter, nil)
		ca.metricsSrv.BaseContext = func(net.Listener) context.Context {
			return baseContext
		}
	}
	mtcConfiguration := ca.opts.mtc
	if cfg.MTC != nil {
		if mtcConfiguration != nil {
			if ca.renewer != nil {
				ca.renewer.Stop()
			}
			return nil, errors.Join(errMTCServices,
				closeRejectedAuthority(auth, ca.opts.database != nil))
		}
		fromFile, configErr := ca.mtcOptionsFromConfig(cfg.MTC,
			clientTLSConfig)
		if configErr != nil {
			if ca.renewer != nil {
				ca.renewer.Stop()
			}
			return nil, errors.Join(configErr,
				closeRejectedAuthority(auth, ca.opts.database != nil))
		}
		mtcConfiguration = &fromFile
	}
	if mtcConfiguration != nil {
		mtcIssuer, mtcErr := ca.attachMTC(context.Background(), acmeDB,
			*mtcConfiguration)
		if mtcErr != nil {
			if ca.renewer != nil {
				ca.renewer.Stop()
			}
			return nil, errors.Join(mtcErr,
				closeRejectedAuthority(auth, ca.opts.database != nil))
		}
		baseContext = acme.NewMTCOrderIssuerContext(baseContext, mtcIssuer)
	}
	if cfg.ACMEPoP != nil {
		if ca.opts.popWorker != nil {
			ca.pop = ca.opts.popWorker
		} else {
			popDB, ok := acmeDB.(*acmeNoSQL.DB)
			if !ok {
				log.Print("ACME PoP unavailable: qualified NoSQL storage is absent")
			} else {
				ca.pop, err = startPoPServices(context.Background(), popDB,
					cfg.ACMEPoP, auth)
				if err != nil {
					log.Printf("ACME PoP unavailable: %v", err)
				}
			}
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

	eg, runContext := errgroup.WithContext(context.Background())
	if ca.mtc != nil {
		eg.Go(func() error {
			return ca.mtc.run(runContext)
		})
		eg.Go(func() error {
			<-runContext.Done()
			_ = ca.shutdownServers()
			return nil
		})
	}
	eg.Go(func() error {
		ca.runCompactJob()
		return nil
	})

	if ca.insecureSrv != nil {
		eg.Go(func() error {
			return ca.insecureSrv.ListenAndServe()
		})
	}

	if ca.metricsSrv != nil {
		eg.Go(func() error {
			return ca.metricsSrv.ListenAndServe()
		})
	}
	if ca.mtcDistributionSrv != nil {
		eg.Go(func() error {
			return ca.mtcDistributionSrv.ListenAndServe()
		})
	}
	if ca.mtcPublicSrv != nil {
		eg.Go(func() error {
			return ca.mtcPublicSrv.ListenAndServe()
		})
	}

	eg.Go(func() error {
		return ca.srv.ListenAndServe()
	})

	_, _ = daemon.SdNotify(true, daemon.SdNotifyReady)

	err := eg.Wait()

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
	close(ca.compactStop)
	if ca.renewer != nil {
		ca.renewer.Stop()
	}
	if ca.mtc != nil || ca.pop != nil {
		// Drain HTTP requests before closing the MTC journal and its workers.
		serverErr := ca.shutdownServers()
		if serverErr != nil && ca.pop != nil {
			ca.pop.cancel()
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
		authErr := ca.auth.Shutdown()
		return errors.Join(serverErr, mtcErr, authErr)
	}

	if err := ca.auth.Shutdown(); err != nil {
		log.Printf("error stopping ca.Authority: %+v\n", err)
	}
	return ca.shutdownServers()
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
		ca.shutdownErr = eg.Wait()
	})
	return ca.shutdownErr
}

// Reload reloads the configuration of the CA and calls to the server Reload
// method.
func (ca *CA) Reload() error {
	if ca.mtc != nil {
		return errors.New("MTC authority reload requires a full CA restart")
	}
	_, _ = daemon.SdNotify(true, daemon.SdNotifyReloading)

	cfg, err := config.LoadConfiguration(ca.opts.configFile)
	if err != nil {
		return fmt.Errorf("error reloading ca configuration: %w", err)
	}
	if cfg.MTC != nil {
		return errors.New("error reloading ca: authority role cannot change")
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
	if !reflect.DeepEqual(ca.config.ACMEPoP, cfg.ACMEPoP) {
		logContinue("Reload failed because ACME PoP configuration changed; restart required.")
		return errors.New("error reloading ca: ACME PoP configuration cannot change")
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
		withPoPReloadState(ca.acmeDB, ca.pop),
	)
	if err != nil {
		logContinue("Reload failed because the CA with new configuration could not be initialized.")
		return fmt.Errorf("error reloading ca: %w", err)
	}

	if ca.insecureSrv != nil {
		if err = ca.insecureSrv.Reload(newCA.insecureSrv); err != nil {
			logContinue("Reload failed because insecure server could not be replaced.")
			return fmt.Errorf("error reloading insecure server: %w", err)
		}
	}

	if ca.metricsSrv != nil {
		if err = ca.metricsSrv.Reload(newCA.metricsSrv); err != nil {
			logContinue("Reload failed because metrics server could not be replaced.")
			return fmt.Errorf("error reloading metrics server: %w", err)
		}
	}

	if err = ca.srv.Reload(newCA.srv); err != nil {
		logContinue("Reload failed because server could not be replaced.")
		return fmt.Errorf("error reloading server: %w", err)
	}

	// 1. Stop previous renewer
	// 2. Safely shutdown any internal resources (e.g. key manager)
	// 3. Replace ca properties
	// Do not replace ca.srv
	if ca.renewer != nil {
		ca.renewer.Stop()
	}

	ca.auth.CloseForReload()
	ca.auth = newCA.auth
	ca.config = newCA.config
	ca.opts = newCA.opts
	ca.renewer = newCA.renewer
	ca.pop = newCA.pop
	ca.acmeDB = newCA.acmeDB

	_, _ = daemon.SdNotify(true, daemon.SdNotifyReady)

	return nil
}

// get TLSConfig returns separate TLSConfigs for server and client with the
// same self-renewing certificate.
func (ca *CA) getTLSConfig(auth *authority.Authority) (*tls.Config, *tls.Config, error) {
	var serviceRoot *x509.Certificate
	if ca.config.AuthorityConfig != nil && capability.IsComposite(ca.config.AuthorityConfig.X509Profile) {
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

	ca.renewer, err = NewTLSRenewer(tlsCrt, auth.GetTLSCertificate)
	if err != nil {
		return nil, nil, err
	}
	ca.renewer.Run()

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
	if serviceRoot != nil {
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
func (ca *CA) runCompactJob() {
	caDB, ok := ca.auth.GetDatabase().(*db.DB)
	if !ok {
		return
	}
	compactor, ok := caDB.DB.(nosql.Compactor)
	if !ok {
		return
	}

	// Compact database at start.
	runCompact(compactor)

	// Compact database every minute.
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ca.compactStop:
			return
		case <-ticker.C:
			runCompact(compactor)
		}
	}
}

// runCompact executes the compact job until it returns an error.
func runCompact(c nosql.Compactor) {
	for err := error(nil); err == nil; {
		err = c.Compact(0.7)
	}
}
