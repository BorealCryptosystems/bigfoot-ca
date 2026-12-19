package acme

import (
	"context"
	"crypto/x509"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

// Clock that returns time in UTC rounded to seconds.
type Clock struct{}

// Now returns the UTC time rounded to seconds.
func (c *Clock) Now() time.Time {
	return time.Now().UTC().Truncate(time.Second)
}

var clock Clock

// CertificateAuthority is the interface implemented by a CA authority.
type CertificateAuthority interface {
	SignWithContext(ctx context.Context, cr *x509.CertificateRequest, opts provisioner.SignOptions, signOpts ...provisioner.SignOption) ([]*x509.Certificate, error)
	AreSANsAllowed(ctx context.Context, sans []string) error
	IsRevoked(sn string) (bool, error)
	Revoke(context.Context, *authority.RevokeOptions) error
	LoadProvisionerByName(string) (provisioner.Interface, error)
	GetBackdate() *time.Duration
}

// CompositeCertificateAuthority extends the existing ACME authority with the
// local composite signing path. ACME account and challenge methods are shared.
type CompositeCertificateAuthority interface {
	CertificateAuthority
	CompositeX509Profile() (string, bool)
	SignCompositeWithContext(
		ctx context.Context,
		request casapi.X509Request,
		opts provisioner.SignOptions,
		signOpts ...provisioner.SignOption,
	) ([]casapi.X509Certificate, error)
}

// SLHCertificateAuthority signs a verified RFC 9909 request through the
// selected issuer while retaining the exact signed DER for ACME publication.
type SLHCertificateAuthority interface {
	CertificateAuthority
	SLHX509Profile() (string, bool)
	SignSLHWithContext(ctx context.Context, request casapi.X509Request,
		opts provisioner.SignOptions,
		signOpts ...provisioner.SignOption) ([]casapi.X509Certificate, error)
}

// SLHClaimCertificateAuthority invokes the durable ACME signing claim after
// policy checks and immediately before the issuer receives the request.
type SLHClaimCertificateAuthority interface {
	SLHCertificateAuthority
	SignSLHWithContextClaim(ctx context.Context,
		request casapi.X509Request, opts provisioner.SignOptions,
		claim func(context.Context, []byte) error,
		stage func(context.Context, []casapi.X509Certificate) error,
		signOpts ...provisioner.SignOption) ([]casapi.X509Certificate, error)
}

// KEMCertificateAuthority signs a proved ML-KEM subject only after the
// storage callback has atomically reserved its authorized ACME order.
type KEMCertificateAuthority interface {
	CertificateAuthority
	SignKEMWithContext(ctx context.Context, subject *mlkem.PublicKey,
		template *x509.Certificate, opts provisioner.SignOptions,
		reserve func(context.Context) error,
		beforeStore func(context.Context, []*x509.Certificate) error,
		signOpts ...provisioner.SignOption) ([]*x509.Certificate, error)
}

// MTCOrderIssuer appends an ACME order after the ordinary ACME checks have
// authorized its account, identifiers, CSR and provisioner. The implementation
// must apply the authority's template, policy and webhook controls on retries.
type MTCOrderIssuer interface {
	Origin() string
	ProvisionerID() string
	CertificatePropertiesPEM() []byte
	CompleteLandmarkRelative(ctx context.Context, requestID [32]byte) ([]byte, []byte, error)
	LandmarkRetryAfter() time.Duration
	BindMTCOrder(ctx context.Context, orderID, accountID string,
		requestID, csrHash [32]byte) error
	SubmitACMEMTCWithContext(ctx context.Context, requestID [32]byte,
		provisionerID string, csr *x509.CertificateRequest,
		opts provisioner.SignOptions,
		signOpts ...provisioner.SignOption) (uint64, error)
}

// MTCLifecycleProofPolicy bounds the experimental old-key JWS. The limits
// belong to the selected MTC issuer and are never inferred from other ACME
// provisioners or a global HTTP default.
type MTCLifecycleProofPolicy struct {
	MaxTokenBytes  int64
	MaxHeaderBytes int64
	MaxLifetime    time.Duration
	ClockSkew      time.Duration
}

// MTCLifecycleIssuer is present only when the configured MTC issuer can
// validate both standalone and landmark-relative old certificates.
type MTCLifecycleIssuer interface {
	MTCOrderIssuer
	MTCLifecycleProofPolicy() (MTCLifecycleProofPolicy, bool)
	MTCLifecycleIdentity() ([]byte, uint16)
	VerifyMTCLifecyclePrevious(context.Context, []byte) (*x509.Certificate, error)
}

// MTCRevocationIssuer is the optional revocation capability of an MTC order
// issuer. An issuer without it cannot revoke MTC certificates through ACME.
type MTCRevocationIssuer interface {
	MTCOrderIssuer
	RevokeMTC(context.Context, *authority.RevokeOptions) error
}

type mtcOrderIssuerKey struct{}

// NewMTCOrderIssuerContext selects one explicitly configured ACME
// provisioner for deferred MTC issuance. Other provisioners retain their
// configured classic or composite path.
func NewMTCOrderIssuerContext(ctx context.Context, issuer MTCOrderIssuer) context.Context {
	return context.WithValue(ctx, mtcOrderIssuerKey{}, issuer)
}

// MTCOrderIssuerFromContext returns the configured issuer, if present.
func MTCOrderIssuerFromContext(ctx context.Context) (MTCOrderIssuer, bool) {
	issuer, ok := ctx.Value(mtcOrderIssuerKey{}).(MTCOrderIssuer)
	return issuer, ok && issuer != nil
}

// NewContext adds the given acme components to the context.
func NewContext(ctx context.Context, db DB, client Client, linker Linker, fn PrerequisitesChecker) context.Context {
	ctx = NewDatabaseContext(ctx, db)
	ctx = NewClientContext(ctx, client)
	ctx = NewLinkerContext(ctx, linker)
	// Prerequisite checker is optional.
	if fn != nil {
		ctx = NewPrerequisitesCheckerContext(ctx, fn)
	}
	return ctx
}

// PrerequisitesChecker is a function that checks if all prerequisites for
// serving ACME are met by the CA configuration.
type PrerequisitesChecker func(ctx context.Context) (bool, error)

// DefaultPrerequisitesChecker is the default PrerequisiteChecker and returns
// always true.
func DefaultPrerequisitesChecker(context.Context) (bool, error) {
	return true, nil
}

type prerequisitesKey struct{}

// NewPrerequisitesCheckerContext adds the given PrerequisitesChecker to the
// context.
func NewPrerequisitesCheckerContext(ctx context.Context, fn PrerequisitesChecker) context.Context {
	return context.WithValue(ctx, prerequisitesKey{}, fn)
}

// PrerequisitesCheckerFromContext returns the PrerequisitesChecker in the
// context.
func PrerequisitesCheckerFromContext(ctx context.Context) (PrerequisitesChecker, bool) {
	fn, ok := ctx.Value(prerequisitesKey{}).(PrerequisitesChecker)
	return fn, ok && fn != nil
}

// Provisioner is an interface that implements a subset of the provisioner.Interface --
// only those methods required by the ACME api/authority.
type Provisioner interface {
	AuthorizeOrderIdentifier(ctx context.Context, identifier provisioner.ACMEIdentifier) error
	AuthorizeSign(ctx context.Context, token string) ([]provisioner.SignOption, error)
	AuthorizeRevoke(ctx context.Context, token string) error
	IsChallengeEnabled(ctx context.Context, challenge provisioner.ACMEChallenge) bool
	IsAttestationFormatEnabled(ctx context.Context, format provisioner.ACMEAttestationFormat) bool
	GetAttestationRoots() (*x509.CertPool, bool)
	GetID() string
	GetName() string
	DefaultTLSCertDuration() time.Duration
	GetOptions() *provisioner.Options
}

type provisionerKey struct{}

// NewProvisionerContext adds the given provisioner to the context.
func NewProvisionerContext(ctx context.Context, v Provisioner) context.Context {
	return context.WithValue(ctx, provisionerKey{}, v)
}

// ProvisionerFromContext returns the current provisioner from the given context.
func ProvisionerFromContext(ctx context.Context) (v Provisioner, ok bool) {
	v, ok = ctx.Value(provisionerKey{}).(Provisioner)
	return
}

// MustProvisionerFromContext returns the current provisioner from the given context.
// It will panic if it's not in the context.
func MustProvisionerFromContext(ctx context.Context) Provisioner {
	var (
		v  Provisioner
		ok bool
	)
	if v, ok = ProvisionerFromContext(ctx); !ok {
		panic("acme provisioner is not the context")
	}
	return v
}

// MockProvisioner for testing
type MockProvisioner struct {
	Mret1                     any
	Merr                      error
	MgetID                    func() string
	MgetName                  func() string
	MauthorizeOrderIdentifier func(ctx context.Context, identifier provisioner.ACMEIdentifier) error
	MauthorizeSign            func(ctx context.Context, ott string) ([]provisioner.SignOption, error)
	MauthorizeRevoke          func(ctx context.Context, token string) error
	MisChallengeEnabled       func(ctx context.Context, challenge provisioner.ACMEChallenge) bool
	MisAttFormatEnabled       func(ctx context.Context, format provisioner.ACMEAttestationFormat) bool
	MgetAttestationRoots      func() (*x509.CertPool, bool)
	MdefaultTLSCertDuration   func() time.Duration
	MgetOptions               func() *provisioner.Options
}

// GetName mock
func (m *MockProvisioner) GetName() string {
	if m.MgetName != nil {
		return m.MgetName()
	}
	return m.Mret1.(string)
}

// AuthorizeOrderIdentifier mock
func (m *MockProvisioner) AuthorizeOrderIdentifier(ctx context.Context, identifier provisioner.ACMEIdentifier) error {
	if m.MauthorizeOrderIdentifier != nil {
		return m.MauthorizeOrderIdentifier(ctx, identifier)
	}
	return m.Merr
}

// AuthorizeSign mock
func (m *MockProvisioner) AuthorizeSign(ctx context.Context, ott string) ([]provisioner.SignOption, error) {
	if m.MauthorizeSign != nil {
		return m.MauthorizeSign(ctx, ott)
	}
	return m.Mret1.([]provisioner.SignOption), m.Merr
}

// AuthorizeRevoke mock
func (m *MockProvisioner) AuthorizeRevoke(ctx context.Context, token string) error {
	if m.MauthorizeRevoke != nil {
		return m.MauthorizeRevoke(ctx, token)
	}
	return m.Merr
}

// IsChallengeEnabled mock
func (m *MockProvisioner) IsChallengeEnabled(ctx context.Context, challenge provisioner.ACMEChallenge) bool {
	if m.MisChallengeEnabled != nil {
		return m.MisChallengeEnabled(ctx, challenge)
	}
	return m.Merr == nil
}

// IsAttestationFormatEnabled mock
func (m *MockProvisioner) IsAttestationFormatEnabled(ctx context.Context, format provisioner.ACMEAttestationFormat) bool {
	if m.MisAttFormatEnabled != nil {
		return m.MisAttFormatEnabled(ctx, format)
	}
	return m.Merr == nil
}

func (m *MockProvisioner) GetAttestationRoots() (*x509.CertPool, bool) {
	if m.MgetAttestationRoots != nil {
		return m.MgetAttestationRoots()
	}
	return m.Mret1.(*x509.CertPool), m.Mret1 != nil
}

// DefaultTLSCertDuration mock
func (m *MockProvisioner) DefaultTLSCertDuration() time.Duration {
	if m.MdefaultTLSCertDuration != nil {
		return m.MdefaultTLSCertDuration()
	}
	return m.Mret1.(time.Duration)
}

// GetOptions mock
func (m *MockProvisioner) GetOptions() *provisioner.Options {
	if m.MgetOptions != nil {
		return m.MgetOptions()
	}
	return m.Mret1.(*provisioner.Options)
}

// GetID mock
func (m *MockProvisioner) GetID() string {
	if m.MgetID != nil {
		return m.MgetID()
	}
	return m.Mret1.(string)
}
