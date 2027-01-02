package cautils

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"maps"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/pkg/errors"
	"github.com/urfave/cli"
	"golang.org/x/crypto/ssh"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/pki"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/sshpop"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/token"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
)

// CertificateFlow manages the flow to retrieve a new certificate.
type CertificateFlow struct {
	offlineCA *OfflineCA
	offline   bool
	csr       *x509.CertificateRequest
}

type flowContext struct {
	DisableCustomSANs       bool
	SSHPublicKey            ssh.PublicKey
	CertificateRequest      *x509.CertificateRequest
	ConfirmationFingerprint string
	CustomAttributes        map[string]any
}

// sharedContext is used to share information between commands.
var sharedContext flowContext

type funcFlowOption struct {
	f func(fo *flowContext)
}

func (ffo *funcFlowOption) apply(fo *flowContext) {
	ffo.f(fo)
}

func newFuncFlowOption(f func(fo *flowContext)) *funcFlowOption {
	return &funcFlowOption{
		f: f,
	}
}

type Option interface {
	apply(fo *flowContext)
}

// WithSSHPublicKey sets the SSH public key used in the request.
func WithSSHPublicKey(key ssh.PublicKey) Option {
	return newFuncFlowOption(func(fo *flowContext) {
		fo.SSHPublicKey = key
	})
}

// WithCertificateRequest sets the X509 certificate request used in the request.
func WithCertificateRequest(cr *x509.CertificateRequest) Option {
	return newFuncFlowOption(func(fo *flowContext) {
		fo.CertificateRequest = cr
	})
}

// WithConfirmationFingerprint sets the confirmation fingerprint used in the
// request.
func WithConfirmationFingerprint(fp string) Option {
	return newFuncFlowOption(func(fo *flowContext) {
		fo.ConfirmationFingerprint = fp
	})
}

// WithCustomAttributes adds custom attributes to be set in the "user" claim.
func WithCustomAttributes(v map[string]any) Option {
	return newFuncFlowOption(func(fo *flowContext) {
		if fo.CustomAttributes == nil {
			fo.CustomAttributes = make(map[string]any)
		}
		maps.Copy(fo.CustomAttributes, v)
	})
}

// NewCertificateFlow initializes a cli flow to get a new certificate.
func NewCertificateFlow(ctx *cli.Context, opts ...Option) (*CertificateFlow, error) {
	var err error
	var offlineClient *OfflineCA
	var current flowContext

	// Add options to the shared context
	for _, opt := range opts {
		opt.apply(&sharedContext)
		opt.apply(&current)
	}

	offline := ctx.Bool("offline")
	if offline {
		caConfig := ctx.String("ca-config")
		if caConfig == "" {
			return nil, errs.InvalidFlagValue(ctx, "ca-config", "", "")
		}
		offlineClient, err = NewOfflineCA(ctx, caConfig)
		if err != nil {
			return nil, err
		}
	}

	return &CertificateFlow{
		offlineCA: offlineClient,
		offline:   offline,
		csr:       current.CertificateRequest,
	}, nil
}

// GetClient returns the client used to send requests to the CA.
func (f *CertificateFlow) GetClient(ctx *cli.Context, tok string, options ...ca.ClientOption) (CaClient, error) {
	if f.offline {
		return f.offlineCA, nil
	}

	// Create online client
	root := ctx.String("root")
	caURL, err := flags.ParseCaURLIfExists(ctx)
	if err != nil {
		return nil, err
	}
	sshCompositeLimit := ctx.Int64("ssh-composite-certificate-limit")
	if sshCompositeLimit == 0 {
		sshCompositeLimit = sshpop.DefaultCertificateLimit
	}
	if sshpop.IsComposite(tok, sshCompositeLimit) {
		if caURL == "" {
			return nil, errs.RequiredFlag(ctx, "ca-url")
		}
		if root == "" {
			root = pki.GetRootCAPath()
		}
		if _, err := os.Stat(root); err != nil {
			return nil, errs.RequiredFlag(ctx, "root")
		}
		ui.PrintSelected("CA", caURL)
		return NewOnlineClient(ctx, caURL, append(options, ca.WithRootFile(root))...)
	}

	jwt, err := token.ParseInsecure(tok)
	if err != nil {
		return nil, errors.Wrap(err, "error parsing flag '--token'")
	}
	// Prepare client for bootstrap or provisioning tokens
	if jwt.Payload.SHA != "" && len(jwt.Payload.Audience) > 0 && strings.HasPrefix(strings.ToLower(jwt.Payload.Audience[0]), "http") {
		if caURL == "" {
			caURL = jwt.Payload.Audience[0]
		}
		_, pair, err := TransportIdentity(ctx)
		if err != nil {
			return nil, err
		}
		if pair == nil {
			options = append(options, ca.WithRootSHA256(jwt.Payload.SHA))
		} else {
			// A token is not an authority for disclosing the TLS identity.
			// Check its pin against an already trusted local root.
			if root == "" {
				root = pki.GetRootCAPath()
			}
			certs, err := pemutil.ReadCertificateBundle(root)
			if err != nil {
				return nil, err
			}
			var pinned bool
			for _, crt := range certs {
				sum := sha256.Sum256(crt.Raw)
				if strings.EqualFold(fmt.Sprintf("%x", sum), strings.ReplaceAll(jwt.Payload.SHA, "-", "")) {
					pinned = true
					break
				}
			}
			if !pinned {
				return nil, errors.New("token root fingerprint does not match the selected service trust")
			}
			options = append(options, ca.WithRootFile(root))
		}
	} else {
		if caURL == "" {
			return nil, errs.RequiredFlag(ctx, "ca-url")
		}
		if root == "" {
			root = pki.GetRootCAPath()
			if _, err := os.Stat(root); err != nil {
				return nil, errs.RequiredFlag(ctx, "root")
			}
		}
		options = append(options, ca.WithRootFile(root))
	}

	ui.PrintSelected("CA", caURL)
	return NewOnlineClient(ctx, caURL, options...)
}

// GenerateToken generates a token for immediate use (therefore only default
// validity values will be used). The token is generated either with the offline
// token flow or the online mode.
func (f *CertificateFlow) GenerateToken(ctx *cli.Context, subject string, sans []string) (string, error) {
	if f.offline {
		return f.offlineCA.GenerateToken(ctx, SignType, subject, sans, time.Time{}, time.Time{}, provisioner.TimeDuration{}, provisioner.TimeDuration{})
	}

	// Use online CA to get the provisioners and generate the token
	caURL, err := flags.ParseCaURLIfExists(ctx)
	if err != nil {
		return "", err
	} else if caURL == "" {
		return "", errs.RequiredUnlessFlag(ctx, "ca-url", "token")
	}

	root := ctx.String("root")
	if root == "" {
		root = pki.GetRootCAPath()
		if _, err := os.Stat(root); err != nil {
			return "", errs.RequiredUnlessFlag(ctx, "root", "token")
		}
	}

	if subject == "" {
		subject, err = ui.Prompt("What DNS names or IP addresses would you like to use? (e.g. internal.example.invalid)", ui.WithValidateNotEmpty())
		if err != nil {
			return "", err
		}
	}

	var options []Option
	if f.csr != nil {
		options = append(options, WithCertificateRequest(f.csr))
	}
	return NewTokenFlow(ctx, SignType, subject, sans, caURL, root, time.Time{}, time.Time{}, provisioner.TimeDuration{}, provisioner.TimeDuration{}, options...)
}

// GenerateSSHToken generates a token used to authorize the sign of an SSH
// certificate.
func (f *CertificateFlow) GenerateSSHToken(ctx *cli.Context, subject string, typ int, principals []string, validAfter, validBefore provisioner.TimeDuration) (string, error) {
	if f.offline {
		return f.offlineCA.GenerateToken(ctx, typ, subject, principals, time.Time{}, time.Time{}, validAfter, validBefore)
	}

	// Use online CA to get the provisioners and generate the token
	caURL, err := flags.ParseCaURLIfExists(ctx)
	if err != nil {
		return "", err
	} else if caURL == "" {
		return "", errs.RequiredUnlessFlag(ctx, "ca-url", "token")
	}

	root := ctx.String("root")
	if root == "" {
		root = pki.GetRootCAPath()
		if _, err := os.Stat(root); err != nil {
			return "", errs.RequiredUnlessFlag(ctx, "root", "token")
		}
	}

	return NewTokenFlow(ctx, typ, subject, principals, caURL, root, time.Time{}, time.Time{}, validAfter, validBefore)
}

// GenerateIdentityToken generates a token using only an OIDC provisioner.
func (f *CertificateFlow) GenerateIdentityToken(ctx *cli.Context) (string, error) {
	caURL, err := flags.ParseCaURL(ctx)
	if err != nil {
		return "", err
	}
	root := ctx.String("root")
	if root == "" {
		root = pki.GetRootCAPath()
		if _, err := os.Stat(root); err != nil {
			return "", errs.RequiredFlag(ctx, "root")
		}
	}
	return NewIdentityTokenFlow(ctx, caURL, root)
}

// Sign signs the CSR using the online or the offline certificate authority.
// It stores the certificate and reports the received issuance reference.
func (f *CertificateFlow) Sign(ctx *cli.Context, tok string, csr api.CertificateRequest, crtFile string) error {
	response, err := f.SignWithResult(ctx, tok, csr, crtFile)
	return ReportIssuanceResult(ctx.App.Writer, response, err)
}

// SignWithResult signs and stores the certificate without reporting its result.
// Callers that also own a new private key must persist that key before reporting.
// Once received, the response accompanies local validation or storage errors;
// its reference grants no authority to resubmit. Earlier errors have no response.
func (f *CertificateFlow) SignWithResult(ctx *cli.Context, tok string, csr api.CertificateRequest, crtFile string) (*api.SignResponse, error) {
	selected, group, err := flags.ParseIssuerSelection(ctx)
	if err != nil {
		return nil, err
	}
	client, err := f.GetClient(ctx, tok)
	if err != nil {
		return nil, err
	}

	// parse times or durations
	notBefore, notAfter, err := flags.ParseTimeDuration(ctx)
	if err != nil {
		return nil, err
	}

	// parse template data
	templateData, err := flags.ParseTemplateData(ctx)
	if err != nil {
		return nil, err
	}

	req := &api.SignRequest{
		IssuerGeneration: selected,
		Population:       group,
		CsrPEM:           csr,
		OTT:              tok,
		NotBefore:        notBefore,
		NotAfter:         notAfter,
		TemplateData:     templateData,
	}

	roots := client.GetRootCAs()
	if offline, ok := client.(*OfflineCA); ok {
		roots, err = x509util.ReadCertPool(offline.Root())
		if err != nil {
			return nil, err
		}
	}
	if roots == nil {
		return nil, errors.New("signing root unavailable, provide --ca-root")
	}
	if csr.CertificateRequest == nil || csr.CheckSignature() != nil {
		return nil, errors.New("invalid CSR signature")
	}
	if err := utils.CheckCSRUsages(ctx, csr.CertificateRequest); err != nil {
		return nil, err
	}
	resp, err := client.Sign(req)
	if err != nil {
		return nil, err
	}

	if resp == nil {
		return resp, errors.New("missing certificate response")
	}
	if len(resp.CertChainPEM) == 0 {
		resp.CertChainPEM = []api.Certificate{resp.ServerPEM, resp.CaPEM}
	}
	if len(resp.CertChainPEM) > composite.MaxTransportCertificates {
		return resp, errors.New("issued certificate chain exceeds limit")
	}
	chain := make([]*x509.Certificate, len(resp.CertChainPEM))
	for i, item := range resp.CertChainPEM {
		chain[i] = item.Certificate
	}
	if err := verifyClassicIssuance(ctx, csr.CertificateRequest, chain, roots); err != nil {
		return resp, err
	}
	var data []byte
	for _, certPEM := range resp.CertChainPEM {
		if err := checkNativeTransportCertificate(certPEM.Certificate); err != nil {
			return resp, err
		}
		pemblk, err := pemutil.Serialize(certPEM.Certificate)
		if err != nil {
			return resp, errors.Wrap(err, "error serializing from bigfoot-ca API response")
		}
		data = append(data, pem.EncodeToMemory(pemblk)...)
	}
	return resp, fileutil.WriteFile(crtFile, data, 0o600)
}

// The unpinned native flow cannot authenticate mixed certificate paths.
// Refuse the response before writing any PEM and do not resubmit the CSR.
func checkNativeTransportCertificate(cert *x509.Certificate) error {
	if cert == nil || len(cert.Raw) == 0 {
		return errors.New("missing certificate")
	}
	if utils.MixedMLDSA(cert) || composite.HasRFC10073CertificateSignature(cert.Raw) || utils.SLHCertificateOID(cert.Raw) ||
		cert.SignatureAlgorithm == x509.UnknownSignatureAlgorithm || cert.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm {
		return errors.New("received a mixed or unsupported certificate without a verified path; use --ca-root for mixed issuance")
	}
	return nil
}

// CreateSignRequest is a helper function that given an x509 OTT returns a
// simple but secure sign request as well as the private key used.
func (f *CertificateFlow) CreateSignRequest(ctx *cli.Context, tok, subject string, sans []string) (*api.SignRequest, crypto.PrivateKey, error) {
	template, err := f.CreateSignTemplate(tok, subject, sans)
	if err != nil {
		return nil, nil, err
	}
	return createSignRequest(ctx, template, tok)
}

func createSignRequest(ctx *cli.Context, template *x509.CertificateRequest, tok string) (*api.SignRequest, crypto.PrivateKey, error) {
	kty, crv, size, err := utils.GetKeyDetailsFromCLI(ctx, false, "kty", "curve", "size")
	if err != nil {
		return nil, nil, err
	}
	pk, err := keyutil.GenerateKey(kty, crv, size)
	if err != nil {
		return nil, nil, err
	}

	csr, err := x509.CreateCertificateRequest(rand.Reader, template, pk)
	if err != nil {
		return nil, nil, errors.Wrap(err, "error creating certificate request")
	}
	cr, err := x509.ParseCertificateRequest(csr)
	if err != nil {
		return nil, nil, errors.Wrap(err, "error parsing certificate request")
	}
	if err := cr.CheckSignature(); err != nil {
		return nil, nil, errors.Wrap(err, "error signing certificate request")
	}
	return &api.SignRequest{
		CsrPEM: api.CertificateRequest{CertificateRequest: cr},
		OTT:    tok,
	}, pk, nil
}

// CreateSignTemplate preserves the existing token and SAN rules while the
// caller selects a classical or composite key and CSR encoder.
func (f *CertificateFlow) CreateSignTemplate(tok, subject string, sans []string) (*x509.CertificateRequest, error) {
	jwt, err := token.ParseInsecure(tok)
	if err != nil {
		return nil, err
	}
	dnsNames, ips, emails, uris := splitSANs(sans, jwt.Payload.SANs)
	switch jwt.Payload.Type() {
	case token.AWS:
		doc := jwt.Payload.Amazon.InstanceIdentityDocument
		if len(ips) == 0 && len(dnsNames) == 0 {
			defaultSANs := []string{
				doc.PrivateIP,
				fmt.Sprintf("ip-%s.%s.compute.internal", strings.ReplaceAll(doc.PrivateIP, ".", "-"), doc.Region),
			}
			if !sharedContext.DisableCustomSANs {
				defaultSANs = append(defaultSANs, subject)
			}
			dnsNames, ips, emails, uris = splitSANs(defaultSANs)
		}
	case token.GCP:
		ce := jwt.Payload.Google.ComputeEngine
		if len(ips) == 0 && len(dnsNames) == 0 {
			defaultSANs := []string{
				fmt.Sprintf("%s.c.%s.internal", ce.InstanceName, ce.ProjectID),
				fmt.Sprintf("%s.%s.c.%s.internal", ce.InstanceName, ce.Zone, ce.ProjectID),
			}
			if !sharedContext.DisableCustomSANs {
				defaultSANs = append(defaultSANs, subject)
			}
			dnsNames, ips, emails, uris = splitSANs(defaultSANs)
		}
	case token.Azure:
		if len(ips) == 0 && len(dnsNames) == 0 {
			defaultSANs := []string{
				jwt.Payload.Azure.ResourceName,
			}
			if !sharedContext.DisableCustomSANs {
				defaultSANs = append(defaultSANs, subject)
			}
			dnsNames, ips, emails, uris = splitSANs(defaultSANs)
		}
	case token.OIDC:
		// If no sans are given using the --san flag, and the subject argument
		// matches the email then CN=token.sub SANs=email, token.iss#token.sub
		//
		// If no sans are given and the subject argument does not match the
		// email then CN=subject SANs=splitSANs(subject)
		//
		// If sans are provided CN=subject SANs=splitSANs(sans)
		//
		// Note that with the way token types are identified, an OIDC token with
		// `sans` claim will never reach this code. We will leave the condition
		// as it is in case we want it to support it later.
		if len(sans) == 0 && len(jwt.Payload.SANs) == 0 {
			if jwt.Payload.Email != "" && strings.EqualFold(subject, jwt.Payload.Email) {
				subject = jwt.Payload.Subject
				emails = append(emails, jwt.Payload.Email)
				if iss, err := url.Parse(jwt.Payload.Issuer); err == nil && iss.Scheme != "" {
					iss.Fragment = jwt.Payload.Subject
					uris = append(uris, iss)
				}
			} else {
				dnsNames, ips, emails, uris = splitSANs([]string{subject})
			}
		}
	case token.K8sSA:
		// Use subject from command line. K8sSA tokens are multi-use so the
		// subject of the token is not necessarily related to the requested
		// resource.
	default: // Use common name in the token
		subject = jwt.Payload.Subject
	}

	template := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName: subject,
		},
		DNSNames:       dnsNames,
		IPAddresses:    ips,
		EmailAddresses: emails,
		URIs:           uris,
	}

	return template, nil
}

// splitSANs unifies the SAN collections passed as arguments and returns a list
// of DNS names, a list of IP addresses, and a list of emails.
func splitSANs(args ...[]string) (dnsNames []string, ipAddresses []net.IP, email []string, uris []*url.URL) {
	m := make(map[string]bool)
	var unique []string
	for _, sans := range args {
		for _, san := range sans {
			if ok := m[san]; !ok && san != "" {
				m[san] = true
				unique = append(unique, san)
			}
		}
	}
	return x509util.SplitSANs(unique)
}
