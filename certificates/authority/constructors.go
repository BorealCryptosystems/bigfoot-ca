package authority

import (
	"fmt"
	"sync"

	"github.com/pkg/errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/httptransport"
)

// New creates and initiates a new Authority type.
func New(cfg *config.Config, opts ...Option) (*Authority, error) {
	err := cfg.Validate()
	if err != nil {
		return nil, err
	}

	var a = &Authority{
		config:        cfg,
		mtcRole:       cfg.MTC != nil,
		certificates:  new(sync.Map),
		validateSCEP:  true,
		meter:         noopMeter{},
		wrapTransport: httptransport.NoopWrapper(),
	}

	// Apply options.
	for _, fn := range opts {
		if err := fn(a); err != nil {
			return nil, err
		}
	}
	if a.config == nil {
		return nil, errors.New("cannot create an authority without a configuration")
	}
	if a.config.MTC != nil {
		a.mtcRole = true
	}
	if err := a.validateMTCRole(); err != nil {
		return nil, err
	}
	if err := a.config.ValidateX509Profile(); err != nil {
		return nil, err
	}
	if err := a.validateIssuerServiceOption(); err != nil {
		return nil, err
	}
	if a.keyManager != nil {
		a.keyManager = newInstrumentedKeyManager(a.keyManager, a.meter)
	}

	// Initialize system cert pool
	if err := initializeSystemCertPool(); err != nil {
		return nil, fmt.Errorf("failed to initialize the system cert pool: %w", err)
	}

	if !a.skipInit {
		// Initialize authority from options or configuration.
		if err := a.init(); err != nil {
			return nil, err
		}
	}

	return a, nil
}

// NewEmbedded initializes an authority that can be embedded in a different
// project without the limitations of the config.
func NewEmbedded(opts ...Option) (*Authority, error) {
	a := &Authority{
		config:        &config.Config{},
		certificates:  new(sync.Map),
		meter:         noopMeter{},
		wrapTransport: httptransport.NoopWrapper(),
	}

	// Apply options.
	for _, fn := range opts {
		if err := fn(a); err != nil {
			return nil, err
		}
	}
	if a.config == nil {
		return nil, errors.New("cannot create an authority without a configuration")
	}
	if a.config.MTC != nil {
		a.mtcRole = true
	}
	if err := a.validateMTCRole(); err != nil {
		return nil, err
	}
	if err := a.config.ValidateX509Profile(); err != nil {
		return nil, err
	}
	if err := a.validateIssuerServiceOption(); err != nil {
		return nil, err
	}
	if a.keyManager != nil {
		a.keyManager = newInstrumentedKeyManager(a.keyManager, a.meter)
	}

	// Initialize system cert pool
	if err := initializeSystemCertPool(); err != nil {
		return nil, fmt.Errorf("failed to initialize the system cert pool: %w", err)
	}

	// Validate required options
	switch {
	case len(a.rootX509Certs) == 0 && a.config.Root.HasEmpties():
		return nil, errors.New("cannot create an authority without a root certificate")
	case a.x509CAService == nil && !a.managedServiceTLS() && a.config.IntermediateCert == "":
		return nil, errors.New("cannot create an authority without an issuer certificate")
	case a.x509CAService == nil && !a.managedServiceTLS() && a.config.IntermediateKey == "":
		return nil, errors.New("cannot create an authority without an issuer signer")
	}

	// Initialize config required fields.
	a.config.Init()

	if !a.skipInit {
		// Initialize authority from options or configuration.
		if err := a.init(); err != nil {
			return nil, err
		}
	}

	return a, nil
}
