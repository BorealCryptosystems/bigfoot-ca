package config

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/pkg/errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	kms "github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/softkms"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/sshpop"
	"github.com/smallstep/linkedca"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/policy"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	cas "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/templates"
)

const legacyAuthority = "step-certificate-authority"

// MaxConfigurationFileSize bounds serialized ca.json input and output to 36 MiB.
const MaxConfigurationFileSize = 36 << 20

// DefaultCompositeRequestLimitBytes covers one composite CSR encoded in JSON.
// It uses Go's default total HTTP header budget as a transport reference.
const DefaultCompositeRequestLimitBytes int64 = composite.GoHTTPHeaderBytes

// DefaultSLHRequestLimitBytes bounds a signed SLH PKCS#10 PEM in sign JSON.
// The largest measured minimal body across the 24 RFC 9909 profiles is
// 68,902 bytes. The default exceeds twice that size, rounded to 64 KiB,
// allowing token and template metadata without allocating the limit upfront.
const DefaultSLHRequestLimitBytes int64 = 192 << 10

// DefaultCompositeLifecycleLimitBytes accommodates one header-sized JWS proof
// plus one composite CSR in a JSON rekey body. This is a maximum, not an
// allocation on each request.
const DefaultCompositeLifecycleLimitBytes int64 = 2 * composite.GoHTTPHeaderBytes

// ErrConfigurationTooLarge is returned before decoding or replacing a ca.json
// that exceeds MaxConfigurationFileSize.
var ErrConfigurationTooLarge = errors.New("configuration exceeds the 36 MiB limit")

var (
	// DefaultBackdate length of time to backdate certificates to avoid
	// clock skew validation issues.
	DefaultBackdate = time.Minute
	// DefaultDisableRenewal disables renewals per provisioner.
	DefaultDisableRenewal = false
	// DefaultAllowRenewalAfterExpiry allows renewals even if the certificate is
	// expired.
	DefaultAllowRenewalAfterExpiry = false
	// DefaultEnableSSHCA enable SSH CA features per provisioner or globally
	// for all provisioners.
	DefaultEnableSSHCA = false
	// DefaultDisableSmallstepExtensions is the default value for the
	// DisableSmallstepExtensions provisioner claim.
	DefaultDisableSmallstepExtensions = false
	// DefaultCRLCacheDuration is the default cache duration for the CRL.
	DefaultCRLCacheDuration = &provisioner.Duration{Duration: 24 * time.Hour}
	// DefaultCRLExpiredDuration is the default duration in which expired
	// certificates will remain in the CRL after expiration.
	DefaultCRLExpiredDuration = time.Hour
	// GlobalProvisionerClaims is the default duration that expired certificates
	// remain in the CRL after expiration.
	GlobalProvisionerClaims = provisioner.Claims{
		MinTLSDur:                  &provisioner.Duration{Duration: 5 * time.Minute}, // TLS certs
		MaxTLSDur:                  &provisioner.Duration{Duration: 24 * time.Hour},
		DefaultTLSDur:              &provisioner.Duration{Duration: 24 * time.Hour},
		MinUserSSHDur:              &provisioner.Duration{Duration: 5 * time.Minute}, // User SSH certs
		MaxUserSSHDur:              &provisioner.Duration{Duration: 24 * time.Hour},
		DefaultUserSSHDur:          &provisioner.Duration{Duration: 16 * time.Hour},
		MinHostSSHDur:              &provisioner.Duration{Duration: 5 * time.Minute}, // Host SSH certs
		MaxHostSSHDur:              &provisioner.Duration{Duration: 30 * 24 * time.Hour},
		DefaultHostSSHDur:          &provisioner.Duration{Duration: 30 * 24 * time.Hour},
		EnableSSHCA:                &DefaultEnableSSHCA,
		DisableRenewal:             &DefaultDisableRenewal,
		AllowRenewalAfterExpiry:    &DefaultAllowRenewalAfterExpiry,
		DisableSmallstepExtensions: &DefaultDisableSmallstepExtensions,
	}
)

// Config represents the CA configuration and it's mapped to a JSON object.
type Config struct {
	Root                     multiString            `json:"root"`
	Issuers                  json.RawMessage        `json:"issuers,omitempty"`
	MaxPopulationPrincipals  int                    `json:"maxPopulationPrincipals,omitempty"`
	IssuerBindings           json.RawMessage        `json:"issuerBindings,omitempty"`
	FederatedRoots           []string               `json:"federatedRoots"`
	IntermediateCert         string                 `json:"crt,omitempty"`
	IntermediateKey          string                 `json:"key,omitempty"`
	Address                  string                 `json:"address"`
	ACMEAddress              string                 `json:"acmeAddress"`
	ACMEPublicURL            string                 `json:"acmePublicURL"`
	InsecureAddress          string                 `json:"insecureAddress"`
	DNSNames                 []string               `json:"dnsNames"`
	CAAResolver              string                 `json:"caaResolver,omitempty"`
	KMS                      *kms.Options           `json:"kms,omitempty"`
	SSH                      *SSHConfig             `json:"ssh,omitempty"`
	Logger                   json.RawMessage        `json:"logger,omitempty"`
	DB                       *db.Config             `json:"db,omitempty"`
	Monitoring               json.RawMessage        `json:"monitoring,omitempty"`
	AuthorityConfig          *AuthConfig            `json:"authority,omitempty"`
	TLS                      *TLSOptions            `json:"tls,omitempty"`
	RequireClientCertificate bool                   `json:"requireClientCertificate,omitempty"`
	PQClientTLSProfile       bool                   `json:"pqClientTLSProfile,omitempty"`
	ServiceTLS               *ServiceTLSConfig      `json:"serviceTLS,omitempty"`
	MTC                      *MTCConfig             `json:"mtc,omitempty"`
	RAOperations             *RAOperationsConfig    `json:"raOperations,omitempty"`
	ACMEPoP                  *ACMEPoPConfig         `json:"acmePoP,omitempty"`
	ACMEOrderLimits          *ACMEOrderLimitsConfig `json:"acmeOrderLimits,omitempty"`
	Restoration              string                 `json:"restoration,omitempty"`
	Password                 string                 `json:"password,omitempty"`
	Templates                *templates.Templates   `json:"templates,omitempty"`
	CommonName               string                 `json:"commonName,omitempty"`
	CRL                      *CRLConfig             `json:"crl,omitempty"`
	MetricsAddress           string                 `json:"metricsAddress,omitempty"`
	SkipValidation           bool                   `json:"-"`

	// Keeps record of the filename the Config is read from
	loadedFromFilepath string
}

// CRLConfig represents config options for CRL generation
type CRLConfig struct {
	Enabled          bool                  `json:"enabled"`
	GenerateOnRevoke bool                  `json:"generateOnRevoke,omitempty"`
	CacheDuration    *provisioner.Duration `json:"cacheDuration,omitempty"`
	RenewPeriod      *provisioner.Duration `json:"renewPeriod,omitempty"`
	IDPurl           string                `json:"idpURL,omitempty"`
}

// IsEnabled returns if the CRL is enabled.
func (c *CRLConfig) IsEnabled() bool {
	return c != nil && c.Enabled
}

// Validate validates the CRL configuration.
func (c *CRLConfig) Validate() error {
	if c == nil {
		return nil
	}

	if c.CacheDuration != nil && c.CacheDuration.Duration < 0 {
		return errors.New("crl.cacheDuration must be greater than or equal to 0")
	}

	if c.RenewPeriod != nil && c.RenewPeriod.Duration < 0 {
		return errors.New("crl.renewPeriod must be greater than or equal to 0")
	}

	if c.RenewPeriod != nil && c.CacheDuration != nil &&
		c.RenewPeriod.Duration > c.CacheDuration.Duration {
		return errors.New("crl.cacheDuration must be greater than or equal to crl.renewPeriod")
	}

	return nil
}

// TickerDuration the renewal ticker duration. This is set by renewPeriod, of it
// is not set is ~2/3 of cacheDuration.
func (c *CRLConfig) TickerDuration() time.Duration {
	if !c.IsEnabled() {
		return 0
	}

	if c.RenewPeriod != nil && c.RenewPeriod.Duration > 0 {
		return c.RenewPeriod.Duration
	}

	return (c.CacheDuration.Duration / 3) * 2
}

// ASN1DN contains ASN1.DN attributes that are used in Subject and Issuer
// x509 Certificate blocks.
type ASN1DN struct {
	Country            string `json:"country,omitempty"`
	Organization       string `json:"organization,omitempty"`
	OrganizationalUnit string `json:"organizationalUnit,omitempty"`
	Locality           string `json:"locality,omitempty"`
	Province           string `json:"province,omitempty"`
	StreetAddress      string `json:"streetAddress,omitempty"`
	SerialNumber       string `json:"serialNumber,omitempty"`
	CommonName         string `json:"commonName,omitempty"`
}

// AuthConfig represents the configuration options for the authority. An
// underlying registration authority can also be configured using the
// cas.Options.
type AuthConfig struct {
	*cas.Options
	AuthorityID                       string                `json:"authorityId,omitempty"`
	DeploymentType                    string                `json:"deploymentType,omitempty"`
	Provisioners                      provisioner.List      `json:"provisioners,omitempty"`
	Admins                            []*linkedca.Admin     `json:"-"`
	Template                          *ASN1DN               `json:"template,omitempty"`
	Claims                            *provisioner.Claims   `json:"claims,omitempty"`
	Policy                            *policy.Options       `json:"policy,omitempty"`
	DisableIssuedAtCheck              bool                  `json:"disableIssuedAtCheck,omitempty"`
	Backdate                          *provisioner.Duration `json:"backdate,omitempty"`
	EnableAdmin                       bool                  `json:"enableAdmin,omitempty"`
	ExclusiveSQLAdmin                 bool                  `json:"exclusiveSQLAdmin,omitempty"`
	DisableGetSSHHosts                bool                  `json:"disableGetSSHHosts,omitempty"`
	RevocationOnlyIssuerSHA256        string                `json:"revocationOnlyIssuerSHA256,omitempty"`
	X509Profile                       string                `json:"x509Profile,omitempty"`
	CompositeRequestLimitBytes        *int64                `json:"compositeRequestLimitBytes,omitempty"`
	SLHRequestLimitBytes              *int64                `json:"slhRequestLimitBytes,omitempty"`
	CompositeLifecycleLimitBytes      *int64                `json:"compositeLifecycleLimitBytes,omitempty"`
	SSHCompositeCertificateLimitBytes *int64                `json:"sshCompositeCertificateLimitBytes,omitempty"`
	SLHProof                          *SLHProofOptions      `json:"slhProof,omitempty"`
}

// MaxSSHCompositeCertificateBytes bounds composite SSHPOP certificates and
// derives the maximum token size without changing classic SSH.
func (c *Config) MaxSSHCompositeCertificateBytes() int64 {
	if c != nil && c.AuthorityConfig != nil && c.AuthorityConfig.SSHCompositeCertificateLimitBytes != nil {
		return *c.AuthorityConfig.SSHCompositeCertificateLimitBytes
	}
	return sshpop.DefaultCertificateLimit
}

// MaxCompositeRequestBytes returns the configured HTTP JSON body limit for
// composite sign and rekey requests. Classical and ML-DSA routes are unchanged.
func (c *Config) MaxCompositeRequestBytes() int64 {
	if c != nil && c.AuthorityConfig != nil && c.AuthorityConfig.CompositeRequestLimitBytes != nil {
		return *c.AuthorityConfig.CompositeRequestLimitBytes
	}
	return DefaultCompositeRequestLimitBytes
}

// MaxSLHRequestBytes is the HTTP JSON body bound for SLH signing requests.
func (c *Config) MaxSLHRequestBytes() int64 {
	if c != nil && c.AuthorityConfig != nil && c.AuthorityConfig.SLHRequestLimitBytes != nil {
		return *c.AuthorityConfig.SLHRequestLimitBytes
	}
	return DefaultSLHRequestLimitBytes
}

// MaxCompositeLifecycleBytes returns the JSON body limit for composite
// renewal and rekey. It does not change the sign request limit.
func (c *Config) MaxCompositeLifecycleBytes() int64 {
	if c != nil && c.AuthorityConfig != nil && c.AuthorityConfig.CompositeLifecycleLimitBytes != nil {
		return *c.AuthorityConfig.CompositeLifecycleLimitBytes
	}
	return DefaultCompositeLifecycleLimitBytes
}

// init initializes the required fields in the AuthConfig if they are not
// provided.
func (c *AuthConfig) init() {
	if c.Provisioners == nil {
		c.Provisioners = provisioner.List{}
	}
	if c.Template == nil {
		c.Template = &ASN1DN{}
	}
	if c.Backdate == nil {
		c.Backdate = &provisioner.Duration{
			Duration: DefaultBackdate,
		}
	}
}

// Validate validates the authority configuration.
func (c *AuthConfig) Validate(provisioner.Audiences) error {
	if c == nil {
		return errors.New("authority cannot be undefined")
	}

	// Initialize required fields.
	c.init()

	// Check that only one K8sSA is enabled
	var k8sCount int
	for _, p := range c.Provisioners {
		if p.GetType() == provisioner.TypeK8sSA {
			k8sCount++
		}
	}
	if k8sCount > 1 {
		return errors.New("cannot have more than one kubernetes service account provisioner")
	}

	if c.Backdate.Duration < 0 {
		return errors.New("authority.backdate cannot be less than 0")
	}

	return nil
}

// LoadConfiguration parses the given filename in JSON format and returns the
// configuration struct.
func LoadConfiguration(filename string) (*Config, error) {
	f, err := os.Open(filename)
	if err != nil {
		return nil, errors.Wrapf(err, "error opening %s", filename)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxConfigurationFileSize+1))
	if err != nil {
		return nil, errors.Wrapf(err, "error reading %s", filename)
	}
	if len(data) > MaxConfigurationFileSize {
		return nil, errors.Wrapf(ErrConfigurationTooLarge, "error reading %s", filename)
	}
	return ParseConfigurationBytes(data, filename)
}

// ParseConfigurationBytes parses configuration bytes already read by the caller.
// The source filename is retained for later saves; this does not rebase every
// relative path in the configuration. Callers reading untrusted files must
// validate the file and its open descriptor before passing the bytes; this
// function does not establish file ownership.
func ParseConfigurationBytes(data []byte, filename string) (*Config, error) {
	if len(data) > MaxConfigurationFileSize {
		return nil, errors.Wrapf(ErrConfigurationTooLarge, "error parsing %s", filename)
	}
	if err := checkProfileJSON(bytes.NewReader(data)); err != nil {
		return nil, errors.Wrapf(err, "error parsing %s", filename)
	}

	var c Config
	if err := json.NewDecoder(bytes.NewReader(data)).Decode(&c); err != nil {
		return nil, errors.Wrapf(err, "error parsing %s", filename)
	}

	if c.HasIssuerPlan() {
		if _, err := ParseIssuerPlan(data, filename, IssuerInputs{}); err != nil {
			return nil, err
		}
	}

	// store filename that was read to populate Config
	c.loadedFromFilepath = filename

	// initialize the Config
	c.Init()
	if _, err := c.ResolveListenerTLS(); err != nil {
		return nil, err
	}
	if err := c.ValidateX509Profile(); err != nil {
		return nil, err
	}

	return &c, nil
}

// Init initializes the minimal configuration required to create an authority. This
// is mainly used on embedded authorities.
func (c *Config) Init() {
	if c.DNSNames == nil {
		c.DNSNames = []string{"localhost", "127.0.0.1", "::1"}
	}
	if c.TLS == nil {
		c.TLS = &DefaultTLSOptions
	}
	if c.AuthorityConfig == nil {
		c.AuthorityConfig = &AuthConfig{}
	}
	if c.CommonName == "" {
		c.CommonName = "Step Online CA"
	}
	if c.CRL != nil && c.CRL.Enabled && c.CRL.CacheDuration == nil {
		c.CRL.CacheDuration = DefaultCRLCacheDuration
	}
	c.AuthorityConfig.init()
}

// Save saves the configuration to the given filename.
func (c *Config) Save(filename string) error {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetIndent("", "\t")
	if err := enc.Encode(c); err != nil { //nolint:gosec // config struct contains password field by design
		return fmt.Errorf("error encoding configuration: %w", err)
	}
	if b.Len() > MaxConfigurationFileSize {
		return ErrConfigurationTooLarge
	}
	if err := os.WriteFile(filename, b.Bytes(), 0600); err != nil {
		return fmt.Errorf("error writing %q: %w", filename, err)
	}
	return nil
}

// Commit saves the current configuration to the same
// file it was initially loaded from.
//
// TODO(hs): rename Save() to WriteTo() and replace this
// with Save()? Or is Commit clear enough.
func (c *Config) Commit() error {
	if !c.WasLoadedFromFile() {
		return errors.New("cannot commit configuration if not loaded from file")
	}
	return c.Save(c.loadedFromFilepath)
}

// WasLoadedFromFile returns whether or not the Config was
// loaded from a file.
func (c *Config) WasLoadedFromFile() bool {
	return c.loadedFromFilepath != ""
}

// Filepath returns the path to the file the Config was
// loaded from.
func (c *Config) Filepath() string {
	return c.loadedFromFilepath
}

// Validate validates the configuration.
func (c *Config) Validate() error {
	if err := c.CheckRecoverySuspension(); err != nil {
		return err
	}
	if err := c.ValidateExclusiveSQLAdmin(); err != nil {
		return err
	}
	if _, err := c.ResolveListenerTLS(); err != nil {
		return err
	}
	if err := c.ValidateX509Profile(); err != nil {
		return err
	}
	switch {
	case c.SkipValidation:
		return nil
	case c.Address == "":
		return errors.New("address cannot be empty")
	case c.ACMEAddress == "":
		return errors.New("acmeAddress cannot be empty")
	case c.ACMEPublicURL == "":
		return errors.New("acmePublicURL cannot be empty")
	case len(c.DNSNames) == 0:
		return errors.New("dnsNames cannot be empty")
	case c.AuthorityConfig == nil:
		return errors.New("authority cannot be nil")
	}
	if err := c.ValidateListenerAddresses(); err != nil {
		return err
	}
	if err := c.validateCAAResolver(); err != nil {
		return err
	}
	if err := c.ACMEOrderLimits.Validate(); err != nil {
		return err
	}

	// Options holds the RA/CAS configuration.
	ra := c.AuthorityConfig.Options
	// The default RA/CAS requires root, crt and key.
	if ra.Is(cas.SoftCAS) {
		switch {
		case c.Root.HasEmpties():
			return errors.New("root cannot be empty")
		case !c.HasIssuerPlan() && c.IntermediateCert == "":
			return errors.New("crt cannot be empty")
		case !c.HasIssuerPlan() && c.IntermediateKey == "":
			return errors.New("key cannot be empty")
		}
	}

	// Validate address (a port is required)
	if _, _, err := net.SplitHostPort(c.Address); err != nil {
		return errors.Errorf("invalid address %s", c.Address)
	}

	if addr := c.MetricsAddress; addr != "" {
		if _, _, err := net.SplitHostPort(addr); err != nil {
			return errors.Errorf("invalid metrics address %q", c.Address)
		}
	}

	if c.TLS == nil {
		c.TLS = &DefaultTLSOptions
	} else {
		if len(c.TLS.CipherSuites) == 0 {
			c.TLS.CipherSuites = DefaultTLSOptions.CipherSuites
		}
		if c.TLS.MaxVersion == 0 {
			c.TLS.MaxVersion = DefaultTLSOptions.MaxVersion
		}
		if c.TLS.MinVersion == 0 {
			c.TLS.MinVersion = DefaultTLSOptions.MinVersion
		}
		if c.TLS.MinVersion > c.TLS.MaxVersion {
			return errors.New("tls minVersion cannot exceed tls maxVersion")
		}
		c.TLS.Renegotiation = c.TLS.Renegotiation || DefaultTLSOptions.Renegotiation
	}

	// Validate KMS options, nil is ok.
	if err := c.KMS.Validate(); err != nil {
		return err
	}

	// Validate RA/CAS options, nil is ok.
	if err := ra.Validate(); err != nil {
		return err
	}

	// Validate ssh: nil is ok
	if err := c.SSH.Validate(); err != nil {
		return err
	}

	// Validate templates: nil is ok
	if err := c.Templates.Validate(); err != nil {
		return err
	}

	// Validate crl config: nil is ok
	if err := c.CRL.Validate(); err != nil {
		return err
	}

	return c.AuthorityConfig.Validate(c.GetAudiences())
}

// ValidateX509Profile prevents an unavailable profile from reaching key,
// database, or network initialization, including when SkipValidation is set.
func (c *Config) ValidateX509Profile() error {
	if err := c.ValidateMTCAuthorityID(); err != nil {
		return err
	}
	if c.HasIssuerPlan() {
		if _, err := c.ConfiguredIssuerPlan(); err != nil {
			return err
		}
	}
	if err := c.ValidateRAOperations(); err != nil {
		return err
	}
	if c.AuthorityConfig == nil {
		return nil
	}
	if err := c.AuthorityConfig.Provisioners.ValidateIdentities(); err != nil {
		return err
	}
	settings := provisioner.Config{
		X509Profile:    c.AuthorityConfig.X509Profile,
		SLHProofActive: c.SLHProofActive(),
		Claims:         c.AuthorityConfig.RenewalClaims(),
	}
	for _, prov := range c.AuthorityConfig.Provisioners {
		if c.HasIssuerPlan() {
			// The exact per-issuer settings were checked by ConfiguredIssuerPlan.
			continue
		}
		if err := settings.ValidateAdapterSettings(prov); err != nil {
			return err
		}
		if selected, ok := prov.(*provisioner.ACME); ok {
			if err := selected.ValidateProfileSettings(capability.IsComposite(c.AuthorityConfig.X509Profile)); err != nil {
				return err
			}
		}
	}
	if digest := c.AuthorityConfig.RevocationOnlyIssuerSHA256; digest != "" {
		binary, err := hex.DecodeString(digest)
		if err != nil || len(binary) != 32 || hex.EncodeToString(binary) != digest || !capability.IsComposite(c.AuthorityConfig.X509Profile) || !c.CRL.IsEnabled() || c.DB == nil || c.MTC != nil || c.RAOperations != nil {
			return errors.New("revocation-only mode requires a pinned composite issuer, persistent database and enabled CRL")
		}
	}
	if err := c.ACMEPoP.Validate(); err != nil {
		return err
	}
	if c.ACMEPoP != nil && c.DB == nil {
		return errors.New("acmePoP requires a database")
	}
	if err := c.MTC.ValidateForDatabase(c.Address, c.DB); err != nil {
		return err
	}
	if c.MTC != nil && c.DB != nil {
		if err := ValidateMTCDatabaseType(c.DB.Type); err != nil {
			return err
		}
	}
	if err := c.ValidateSLHProofOptions(); err != nil {
		return err
	}
	if limit := c.AuthorityConfig.CompositeRequestLimitBytes; limit != nil && *limit <= 0 {
		return errors.New("authority.compositeRequestLimitBytes must be greater than 0")
	}
	if limit := c.AuthorityConfig.SLHRequestLimitBytes; limit != nil && *limit <= 0 {
		return errors.New("authority.slhRequestLimitBytes must be greater than 0")
	}
	if limit := c.AuthorityConfig.CompositeLifecycleLimitBytes; limit != nil && *limit <= 0 {
		return errors.New("authority.compositeLifecycleLimitBytes must be greater than 0")
	}
	if _, err := sshpop.MaxTokenBytes(c.MaxSSHCompositeCertificateBytes()); err != nil {
		return fmt.Errorf("authority.sshCompositeCertificateLimitBytes: %w", err)
	}
	profile := c.AuthorityConfig.X509Profile
	if profile == "" || profile == "classic" {
		return nil
	}
	provider := "softkms"
	if c.KMS != nil {
		typ, err := c.KMS.GetType()
		if err != nil {
			return &capability.Error{Code: capability.ProviderUnknownCode,
				Reason: capability.KeyProviderReason}
		}
		provider = string(typ)
	}
	if err := capability.CheckX509Profile(profile, provider); err != nil {
		return err
	}
	if capability.IsComposite(profile) {
		if err := softkms.ValidateCompositeSelection(c.KMS, c.IntermediateKey); err != nil {
			// The selection validator returns only static, public diagnostics.
			return &capability.Error{Code: capability.ProviderUnknownCode, Reason: err.Error()}
		}
	}
	if !c.AuthorityConfig.Options.Is(cas.SoftCAS) {
		return &capability.Error{
			Code: capability.ProviderUnknownCode, Reason: capability.KeyProviderReason,
		}
	}
	return nil
}

// GetAudiences returns the legacy and possible urls without the ports that will
// be used as the default provisioner audiences. The CA might have proxies in
// front so we cannot rely on the port.
func (c *Config) GetAudiences() provisioner.Audiences {
	audiences := provisioner.Audiences{
		Sign:      []string{legacyAuthority},
		Revoke:    []string{legacyAuthority},
		SSHSign:   []string{},
		SSHRevoke: []string{},
		SSHRenew:  []string{},
	}

	for _, name := range c.DNSNames {
		hostname := toHostname(name)
		audiences.Sign = append(audiences.Sign,
			fmt.Sprintf("https://%s/1.0/sign", hostname),
			fmt.Sprintf("https://%s/sign", hostname),
			fmt.Sprintf("https://%s/1.0/ssh/sign", hostname),
			fmt.Sprintf("https://%s/ssh/sign", hostname))
		audiences.Renew = append(audiences.Renew,
			fmt.Sprintf("https://%s/1.0/renew", hostname),
			fmt.Sprintf("https://%s/renew", hostname))
		audiences.Revoke = append(audiences.Revoke,
			fmt.Sprintf("https://%s/1.0/revoke", hostname),
			fmt.Sprintf("https://%s/revoke", hostname))
		audiences.SSHSign = append(audiences.SSHSign,
			fmt.Sprintf("https://%s/1.0/ssh/sign", hostname),
			fmt.Sprintf("https://%s/ssh/sign", hostname),
			fmt.Sprintf("https://%s/1.0/sign", hostname),
			fmt.Sprintf("https://%s/sign", hostname))
		audiences.SSHRevoke = append(audiences.SSHRevoke,
			fmt.Sprintf("https://%s/1.0/ssh/revoke", hostname),
			fmt.Sprintf("https://%s/ssh/revoke", hostname))
		audiences.SSHRenew = append(audiences.SSHRenew,
			fmt.Sprintf("https://%s/1.0/ssh/renew", hostname),
			fmt.Sprintf("https://%s/ssh/renew", hostname))
		audiences.SSHRekey = append(audiences.SSHRekey,
			fmt.Sprintf("https://%s/1.0/ssh/rekey", hostname),
			fmt.Sprintf("https://%s/ssh/rekey", hostname))
	}

	return audiences
}

// Audience returns the list of audiences for a given path.
func (c *Config) Audience(path string) []string {
	audiences := make([]string, len(c.DNSNames)+1)
	for i, name := range c.DNSNames {
		hostname := toHostname(name)
		audiences[i] = "https://" + hostname + path
	}
	// For backward compatibility
	audiences[len(c.DNSNames)] = path
	return audiences
}

func toHostname(name string) string {
	// ensure an IPv6 address is represented with square brackets when used as hostname
	if ip := net.ParseIP(name); ip != nil && ip.To4() == nil {
		name = "[" + name + "]"
	}
	return name
}

// RenewalClaims returns the effective authority renewal flag for offline checks
// that must run before provider initialization or any other side effect.
func (a *AuthConfig) RenewalClaims() provisioner.Claims {
	return provisioner.Claims{DisableRenewal: new(a.Claims.RenewalDisabled(GlobalProvisionerClaims))}
}
