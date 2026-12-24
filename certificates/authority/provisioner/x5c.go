package provisioner

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"time"

	"github.com/pkg/errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/sshutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
	"github.com/smallstep/linkedca"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/cast"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/webhook"
)

// x5cPayload extends jwt.Claims with step attributes.
type x5cPayload struct {
	jose.Claims
	SANs         []string     `json:"sans,omitempty"`
	Step         *stepPayload `json:"step,omitempty"`
	Confirmation *cnfPayload  `json:"cnf,omitempty"`
	chains       [][]*x509.Certificate
}

// X5C is the default provisioner, an entity that can sign tokens necessary for
// signature requests.
type X5C struct {
	SignaturePolicy *SignaturePolicy `json:"signaturePolicy,omitempty"`
	PolicyRevision  string           `json:"policyRevision,omitempty"`
	*base
	ID            string   `json:"-"`
	Type          string   `json:"type"`
	Name          string   `json:"name"`
	Roots         []byte   `json:"roots"`
	Claims        *Claims  `json:"claims,omitempty"`
	Options       *Options `json:"options,omitempty"`
	ctl           *Controller
	rootPool      *x509.CertPool
	rootDER       [][]byte
	slhTokenLimit int64
}

// GetID returns the provisioner unique identifier. The name and credential id
// should uniquely identify any X5C provisioner.
func (p *X5C) GetID() string {
	if p.ID != "" {
		return p.ID
	}
	return p.GetIDForToken()
}

// GetIDForToken returns an identifier that will be used to load the provisioner
// from a token.
func (p *X5C) GetIDForToken() string {
	return "x5c/" + p.Name
}

// ProofRootsDER returns copies of the configured public X.509 trust anchors
// for a v1 proof. It does not validate a path or authorize an operation.
func (p *X5C) ProofRootsDER() [][]byte {
	if p == nil {
		return nil
	}
	roots := make([][]byte, len(p.rootDER))
	for index, root := range p.rootDER {
		roots[index] = bytes.Clone(root)
	}
	return roots
}

// GetTokenID returns the identifier of the token.
func (p *X5C) GetTokenID(ott string) (string, error) {
	if jose.SelectSLHX5cToken(ott, p.slhTokenLimit) {
		return "", errors.New("SLH X5C routes require proof v1")
	}
	token, err := jose.ParseSigned(ott)
	if err != nil {
		return "", errors.Wrap(err, "error parsing token")
	}

	// Get claims w/out verification. We need to look up the provisioner
	// key in order to verify the claims and we need the issuer from the claims
	// before we can look up the provisioner.
	var claims jose.Claims
	if err = token.UnsafeClaimsWithoutVerification(&claims); err != nil {
		return "", errors.Wrap(err, "error verifying claims")
	}
	return claims.ID, nil
}

func (p *X5C) unsafeClaimsForTemplate(token string) (map[string]any, error) {
	return unsafeParseSigned(token)
}

// GetName returns the name of the provisioner.
func (p *X5C) GetName() string {
	return p.Name
}

// GetType returns the type of provisioner.
func (p *X5C) GetType() Type {
	return TypeX5C
}

// GetEncryptedKey returns the base provisioner encrypted key if it's defined.
func (p *X5C) GetEncryptedKey() (string, string, bool) {
	return "", "", false
}

// Init initializes and validates the fields of a X5C type.
func (p *X5C) Init(config Config) (err error) {
	if err := ValidateAdapterSettings(p, config.X509Profile, config.SLHProofActive); err != nil {
		return err
	}
	switch {
	case p.Type == "":
		return errors.New("provisioner type cannot be empty")
	case p.Name == "":
		return errors.New("provisioner name cannot be empty")
	case len(p.Roots) == 0:
		return errors.New("provisioner root(s) cannot be empty")
	}

	p.rootPool = x509.NewCertPool()
	p.rootDER = nil
	p.slhTokenLimit = config.SLHX5cLimitBytes
	if p.slhTokenLimit < 0 {
		return errors.New("SLH x5c token limit must be non-negative")
	}
	if p.slhTokenLimit == 0 {
		p.slhTokenLimit = jose.DefaultSLHX5cTokenLimitBytes
	}

	var (
		block *pem.Block
		rest  = p.Roots
		count int
	)
	for rest != nil {
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return errors.Wrap(err, "error parsing x509 certificate from PEM block")
		}
		count++
		p.rootPool.AddCert(cert)
		p.rootDER = append(p.rootDER, bytes.Clone(block.Bytes))
	}

	// Verify that at least one root was found.
	if count == 0 {
		return errors.Errorf("no x509 certificates found in roots attribute for provisioner '%s'", p.GetName())
	}

	config.Audiences = config.Audiences.WithFragment(p.GetIDForToken())
	p.ctl, err = NewController(p, p.Claims, config, p.Options)
	return
}

// authorizeToken performs common jwt authorization actions and returns the
// claims for case specific downstream parsing.
// e.g. a Sign request will auth/validate different fields than a Revoke request.
func (p *X5C) authorizeToken(token string, audiences []string) (*x5cPayload, error) {
	var claims x5cPayload
	if jose.SelectSLHX5cToken(token, p.slhTokenLimit) {
		return nil, errs.Unauthorized("SLH X5C routes require proof v1")
	}
	jwt, err := jose.ParseSigned(token)
	if err != nil {
		return nil, errs.Wrap(http.StatusUnauthorized, err, "x5c.authorizeToken; error parsing x5c token")
	}
	verifiedChains, err := jwt.Headers[0].Certificates(x509.VerifyOptions{
		Roots:     p.rootPool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		return nil, errs.Wrap(http.StatusUnauthorized, err,
			"x5c.authorizeToken; error verifying x5c certificate chain in token")
	}
	leaf := verifiedChains[0][0]

	if leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, errs.Unauthorized("x5c.authorizeToken; certificate used to sign x5c token cannot be used for digital signature")
	}
	if err := jwt.Claims(leaf.PublicKey, &claims); err != nil {
		return nil, errs.Wrap(http.StatusUnauthorized, err,
			"x5c.authorizeToken; error parsing x5c claims")
	}

	// Using the leaf certificate's key to validate the claims accomplishes two
	// things:
	//   1. Asserts that the private key used to sign the token corresponds
	//      to the public certificate in the `x5c` header of the token.
	//   2. Asserts that the claims are valid - have not been tampered with.

	// According to "rfc7519 JSON Web Token" acceptable skew should be no
	// more than a few minutes.
	if err = claims.ValidateWithLeeway(jose.Expected{
		Issuer: p.Name,
		Time:   time.Now().UTC(),
	}, time.Minute); err != nil {
		return nil, errs.Wrapf(http.StatusUnauthorized, err, "x5c.authorizeToken; invalid x5c claims")
	}

	// validate audiences with the defaults
	if !matchesAudience(claims.Audience, audiences) {
		return nil, errs.Unauthorized("x5c.authorizeToken; x5c token has invalid audience "+
			"claim (aud); expected %s, but got %s", audiences, claims.Audience)
	}

	if claims.Subject == "" {
		return nil, errs.Unauthorized("x5c.authorizeToken; x5c token subject cannot be empty")
	}

	// Save the verified chains on the x5c payload object.
	claims.chains = verifiedChains
	return &claims, nil
}

// AuthorizeRevoke returns an error if the provisioner does not have rights to
// revoke the certificate with serial number in the `sub` property.
func (p *X5C) AuthorizeRevoke(_ context.Context, token string) error {
	if !p.SignaturePolicy.AllowsOperation(RevokeX509) {
		return errs.Forbidden("revocation disabled by provisioner policy")
	}
	_, err := p.authorizeToken(token, p.ctl.Audiences.Revoke)
	return errs.Wrap(http.StatusInternalServerError, err, "x5c.AuthorizeRevoke")
}

// AuthorizeSign validates the given token.
func (p *X5C) AuthorizeSign(ctx context.Context, token string) ([]SignOption, error) {
	claims, err := p.authorizeToken(token, p.ctl.Audiences.Sign)
	if err != nil {
		return nil, errs.Wrap(http.StatusInternalServerError, err, "x5c.AuthorizeSign")
	}
	var templateClaims map[string]any
	if decoded, err := p.unsafeClaimsForTemplate(token); err == nil {
		templateClaims = decoded
	}
	return p.authorizeSignWithVerifiedClaims(ctx, claims, templateClaims)
}

// X5CVerifiedSignData contains data from a separately verified v1 proof and
// currently trusted X5C leaf. The authority owns proof, chain, replay and
// request validation before calling AuthorizeSignWithVerifiedCertificate.
// TokenData is exposed to templates as a signed claim map; the caller retains
// ownership of all referenced data. No legacy x5cInsecure token is required.
type X5CVerifiedSignData struct {
	Leaf                    *x509.Certificate
	Subject                 string
	SANs                    []string
	ConfirmationFingerprint string
	RA                      *RAInfo
	TokenData               map[string]any
}

// AuthorizeSignWithVerifiedCertificate applies the same X5C SignOptions as
// AuthorizeSign after the authority has verified a v1 proof and path. It
// refuses a missing leaf, subject, controller or digital-signature usage.
func (p *X5C) AuthorizeSignWithVerifiedCertificate(ctx context.Context,
	input X5CVerifiedSignData,
) ([]SignOption, error) {
	if p == nil || p.ctl == nil || input.Leaf == nil ||
		input.Leaf.PublicKey == nil || input.Subject == "" ||
		input.Leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, errs.Unauthorized("x5c.Sign proof context is invalid")
	}
	claims := &x5cPayload{
		Claims: jose.Claims{Subject: input.Subject},
		SANs:   input.SANs,
		chains: [][]*x509.Certificate{{input.Leaf}},
	}
	if input.ConfirmationFingerprint != "" {
		claims.Confirmation = &cnfPayload{Fingerprint: input.ConfirmationFingerprint}
	}
	if input.RA != nil {
		claims.Step = &stepPayload{RA: input.RA}
	}
	return p.authorizeSignWithVerifiedClaims(ctx, claims, input.TokenData)
}

func (p *X5C) authorizeSignWithVerifiedClaims(ctx context.Context,
	claims *x5cPayload, templateClaims map[string]any,
) ([]SignOption, error) {

	// NOTE: This is for backwards compatibility with older versions of cli
	// and certificates. Older versions added the token subject as the only SAN
	// in a CSR by default.
	if len(claims.SANs) == 0 {
		claims.SANs = []string{claims.Subject}
	}

	// Certificate templates
	data := x509util.CreateTemplateData(claims.Subject, claims.SANs)
	if templateClaims != nil {
		data.SetToken(templateClaims)
	}

	// The X509 certificate will be available using the template variable
	// AuthorizationCrt. For example {{ .AuthorizationCrt.DNSNames }} can be
	// used to get all the domains.
	x5cLeaf := claims.chains[0][0]
	data.SetAuthorizationCertificate(x5cLeaf)

	templateOptions, err := TemplateOptions(p.Options, data)
	if err != nil {
		return nil, errs.Wrap(http.StatusInternalServerError, err, "jwk.AuthorizeSign")
	}

	// Wrap provisioner if the token is an RA token.
	var self Interface = p
	if claims.Step != nil && claims.Step.RA != nil {
		self = &raProvisioner{
			Interface: p,
			raInfo:    claims.Step.RA,
		}
	}

	// Check the fingerprint of the certificate request if given.
	var fingerprint string
	if claims.Confirmation != nil {
		fingerprint = claims.Confirmation.Fingerprint
	}

	return []SignOption{
		self,
		templateOptions,
		// modifiers / withOptions
		newProvisionerExtensionOption(TypeX5C, p.Name, "").WithControllerOptions(p.ctl),
		profileLimitDuration{
			p.ctl.Claimer.DefaultTLSCertDuration(),
			x5cLeaf.NotBefore, x5cLeaf.NotAfter,
		},
		// validators
		csrFingerprintValidator(fingerprint),
		commonNameValidator(claims.Subject),
		newDefaultSANsValidator(ctx, claims.SANs),
		defaultPublicKeyValidator{},
		newValidityValidator(p.ctl.Claimer.MinTLSCertDuration(), p.ctl.Claimer.MaxTLSCertDuration()),
		newX509NamePolicyValidator(p.ctl.getPolicy().getX509()),
		p.ctl.newWebhookController(
			data,
			linkedca.Webhook_X509,
			webhook.WithX5CCertificate(x5cLeaf),
			webhook.WithAuthorizationPrincipal(x5cLeaf.Subject.CommonName),
		),
	}, nil
}

// AuthorizeRenew returns an error if the renewal is disabled.
func (p *X5C) AuthorizeRenew(ctx context.Context, cert *x509.Certificate) error {
	return p.ctl.AuthorizeRenew(ctx, cert)
}

// AuthorizeSSHSign returns the list of SignOption for a SignSSH request.
func (p *X5C) AuthorizeSSHSign(_ context.Context, token string) ([]SignOption, error) {
	if !p.ctl.Claimer.IsSSHCAEnabled() {
		return nil, errs.Unauthorized("x5c.AuthorizeSSHSign; sshCA is disabled for x5c provisioner '%s'", p.GetName())
	}

	claims, err := p.authorizeToken(token, p.ctl.Audiences.SSHSign)
	if err != nil {
		return nil, errs.Wrap(http.StatusInternalServerError, err, "x5c.AuthorizeSSHSign")
	}
	var templateClaims map[string]any
	if decoded, err := p.unsafeClaimsForTemplate(token); err == nil {
		templateClaims = decoded
	}
	return p.authorizeSSHSignWithVerifiedClaims(claims, templateClaims)
}

// X5CVerifiedSSHSignData contains a leaf and SSH constraints from a v1
// proof already validated by the authority. The caller owns the data.
type X5CVerifiedSSHSignData struct {
	Leaf      *x509.Certificate
	Subject   string
	SSH       *SignSSHOptions
	TokenData map[string]any
}

// AuthorizeSSHSignWithVerifiedCertificate applies the inherited X5C SSH
// constraints after the authority has verified a v1 proof and current path.
func (p *X5C) AuthorizeSSHSignWithVerifiedCertificate(
	input X5CVerifiedSSHSignData,
) ([]SignOption, error) {
	if p == nil || p.ctl == nil || input.Leaf == nil ||
		input.Leaf.PublicKey == nil || input.Subject == "" || input.SSH == nil ||
		input.Leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		!p.ctl.Claimer.IsSSHCAEnabled() {
		return nil, errs.Unauthorized("X5C SSH proof context is invalid")
	}
	claims := &x5cPayload{
		Claims: jose.Claims{Subject: input.Subject},
		Step:   &stepPayload{SSH: input.SSH},
		chains: [][]*x509.Certificate{{input.Leaf}},
	}
	return p.authorizeSSHSignWithVerifiedClaims(claims, input.TokenData)
}

func (p *X5C) authorizeSSHSignWithVerifiedClaims(claims *x5cPayload,
	templateClaims map[string]any,
) ([]SignOption, error) {

	if claims.Step == nil || claims.Step.SSH == nil {
		return nil, errs.Unauthorized("x5c.AuthorizeSSHSign; x5c token must be an SSH provisioning token")
	}

	opts := claims.Step.SSH
	signOptions := []SignOption{
		// validates user's SSHOptions with the ones in the token
		sshCertOptionsValidator(*opts),
		// validate users's KeyID is the token subject.
		sshCertOptionsValidator(SignSSHOptions{KeyID: claims.Subject}),
	}

	// Default template attributes.
	certType := sshutil.UserCert
	var err error
	keyID := claims.Subject
	principals := []string{claims.Subject}

	// Use options in the token.
	if opts.CertType != "" {
		if certType, err = sshutil.CertTypeFromString(opts.CertType); err != nil {
			return nil, errs.BadRequestErr(err, "%s", err.Error())
		}
	}
	if opts.KeyID != "" {
		keyID = opts.KeyID
	}
	if len(opts.Principals) > 0 {
		principals = opts.Principals
	}

	// Certificate templates.
	data := sshutil.CreateTemplateData(certType, keyID, principals)
	if templateClaims != nil {
		data.SetToken(templateClaims)
	}

	// The X509 certificate will be available using the template variable
	// AuthorizationCrt. For example {{ .AuthorizationCrt.DNSNames }} can be
	// used to get all the domains.
	x5cLeaf := claims.chains[0][0]
	data.SetAuthorizationCertificate(x5cLeaf)

	templateOptions, err := TemplateSSHOptions(p.Options, data)
	if err != nil {
		return nil, errs.Wrap(http.StatusInternalServerError, err, "x5c.AuthorizeSSHSign")
	}
	signOptions = append(signOptions, templateOptions)

	// Add modifiers from custom claims
	t := now()
	if !opts.ValidAfter.IsZero() {
		signOptions = append(signOptions, sshCertValidAfterModifier(cast.Uint64(opts.ValidAfter.RelativeTime(t).Unix())))
	}
	if !opts.ValidBefore.IsZero() {
		signOptions = append(signOptions, sshCertValidBeforeModifier(cast.Uint64(opts.ValidBefore.RelativeTime(t).Unix())))
	}

	return append(signOptions,
		p,
		// Checks the validity bounds, and set the validity if has not been set.
		&sshLimitDuration{p.ctl.Claimer, x5cLeaf.NotAfter},
		// Validate public key.
		&sshDefaultPublicKeyValidator{},
		// Validate the validity period.
		&sshCertValidityValidator{p.ctl.Claimer},
		// Require all the fields in the SSH certificate
		&sshCertDefaultValidator{},
		// Ensure that all principal names are allowed
		newSSHNamePolicyValidator(p.ctl.getPolicy().getSSHHost(), p.ctl.getPolicy().getSSHUser()),
		// Call webhooks
		p.ctl.newWebhookController(
			data,
			linkedca.Webhook_SSH,
			webhook.WithX5CCertificate(x5cLeaf),
			webhook.WithAuthorizationPrincipal(x5cLeaf.Subject.CommonName),
		),
	), nil
}
