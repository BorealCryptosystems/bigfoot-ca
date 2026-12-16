package ca

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/pkg/errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeAPI "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
	mtccert "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
)

// ACMEClient implements an HTTP client to an ACME API.
type ACMEClient struct {
	client *http.Client
	dirLoc string
	dir    *acmeAPI.Directory
	acc    *acme.Account
	Key    *jose.JSONWebKey
	kid    string
}

// NewACMEClient initializes a new ACMEClient.
func NewACMEClient(endpoint string, contact []string, opts ...ClientOption) (*ACMEClient, error) {
	return NewACMEClientWithAccountAlgorithm(endpoint, contact, jose.ES256, opts...)
}

// NewACMEClientWithAccountAlgorithm creates a fresh account using ES256 or an
// RFC 9964 ML-DSA signature algorithm. The account key is separate from any
// certificate key submitted in a CSR. ML-DSA requires Go 1.27 or later.
func NewACMEClientWithAccountAlgorithm(endpoint string, contact []string, algorithm string, opts ...ClientOption) (*ACMEClient, error) {
	accountKey, err := newACMEAccountKey(algorithm)
	if err != nil {
		return nil, err
	}
	return NewACMEClientWithAccountKey(endpoint, contact, accountKey, opts...)
}

// NewACMEClientWithAccountKey registers or reuses an account using a private
// key supplied by the caller. It can create a different account if that key
// is no longer registered; use OpenACMEClientWithAccountKey to resume an
// account by URL without that side effect. The caller retains and protects
// the key and must not mutate it while the client is using it. Invalid keys,
// transport failures and ACME problem responses are returned as errors.
func NewACMEClientWithAccountKey(endpoint string, contact []string, accountKey *jose.JSONWebKey, opts ...ClientOption) (*ACMEClient, error) {
	ac, err := newACMEClientWithKey(endpoint, accountKey, opts...)
	if err != nil {
		return nil, err
	}
	nar := &acmeAPI.NewAccountRequest{
		Contact:              contact,
		TermsOfServiceAgreed: true,
	}
	payload, err := json.Marshal(nar)
	if err != nil {
		return nil, errors.Wrap(err, "error marshaling new account request")
	}

	resp, err := ac.post(payload, ac.dir.NewAccount, withJWK(ac))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, readACMEError(resp.Body)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, errors.Errorf("unexpected ACME account status %d", resp.StatusCode)
	}
	var acc acme.Account
	if err := readJSON(resp.Body, &acc); err != nil {
		return nil, errors.Wrapf(err, "error reading %s", ac.dir.NewAccount)
	}
	ac.acc = &acc
	ac.kid = resp.Header.Get("Location")
	if ac.kid == "" {
		return nil, errors.New("ACME account response did not provide a Location")
	}

	return ac, nil
}

// OpenACMEClientWithAccountKey opens an existing account by signed
// POST-as-GET without creating another one. The account URL must be an HTTPS
// URL on the directory's origin. The caller retains and protects the private
// key and must not mutate it. Invalid URLs and keys, transport failures and
// ACME problem responses are returned as errors.
func OpenACMEClientWithAccountKey(endpoint, accountURL string, accountKey *jose.JSONWebKey, opts ...ClientOption) (*ACMEClient, error) {
	ac, err := newACMEClientWithKey(endpoint, accountKey, opts...)
	if err != nil {
		return nil, err
	}
	accountLocation, accountErr := url.Parse(accountURL)
	directoryLocation, directoryErr := url.Parse(ac.dir.NewAccount)
	if accountErr != nil || directoryErr != nil || accountLocation.Scheme != "https" ||
		accountLocation.Host != directoryLocation.Host || accountLocation.User != nil ||
		accountLocation.RawQuery != "" || accountLocation.Fragment != "" || accountLocation.Path == "" {
		return nil, errors.New("ACME account URL is outside the directory origin")
	}
	ac.kid = accountURL
	// A signed POST-as-GET binds accountURL in its protected header. A 307/308
	// must not replay that JWS at a redirect destination.
	resp, err := ac.postWithAccept(nil, accountURL, "application/json", withKid(ac))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, readACMEError(resp.Body)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, errors.Errorf("unexpected ACME account status %d", resp.StatusCode)
	}
	if location := resp.Header.Get("Location"); location != "" && location != accountURL {
		return nil, errors.New("ACME account response identifies a different account")
	}
	var acc acme.Account
	if err := readJSON(resp.Body, &acc); err != nil {
		return nil, errors.Wrap(err, "error reading ACME account")
	}
	ac.acc = &acc
	return ac, nil
}

// AccountURL returns the server-assigned URL of the selected account, or an
// empty string before account selection.
func (c *ACMEClient) AccountURL() string {
	if c == nil {
		return ""
	}
	return c.kid
}

func newACMEClientWithKey(endpoint string, accountKey *jose.JSONWebKey, opts ...ClientOption) (*ACMEClient, error) {
	if err := validateACMEAccountPrivateKey(accountKey); err != nil {
		return nil, err
	}
	// Retrieve transport from options.
	o := defaultClientOptions()
	if err := o.apply(opts); err != nil {
		return nil, err
	}
	tr, err := o.getTransport(endpoint)
	if err != nil {
		return nil, err
	}
	ac := &ACMEClient{
		client: &http.Client{
			Transport: tr,
		},
		dirLoc: endpoint,
		Key:    accountKey,
	}
	req, err := http.NewRequest("GET", endpoint, http.NoBody)
	if err != nil {
		return nil, errors.Wrapf(err, "creating GET request %s failed", endpoint)
	}
	req.Header.Set("User-Agent", UserAgent)
	enforceRequestID(req)
	resp, err := ac.client.Do(req)
	if err != nil {
		return nil, errors.Wrapf(err, "client GET %s failed", endpoint)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, readACMEError(resp.Body)
	}
	var dir acmeAPI.Directory
	if err := readJSON(resp.Body, &dir); err != nil {
		return nil, errors.Wrapf(err, "error reading %s", endpoint)
	}

	ac.dir = &dir
	return ac, nil
}

func newACMEAccountKey(algorithm string) (*jose.JSONWebKey, error) {
	switch algorithm {
	case jose.ES256:
		return jose.GenerateJWK("EC", "P-256", jose.ES256, "sig", "", 0)
	case jose.MLDSA44, jose.MLDSA65, jose.MLDSA87:
		return jose.GenerateJWK(jose.AKP, algorithm, algorithm, "sig", "", 0)
	default:
		return nil, errors.Errorf("unsupported ACME account algorithm %q", algorithm)
	}
}

func validateACMEAccountPrivateKey(key *jose.JSONWebKey) error {
	if key == nil || !key.Valid() || key.IsPublic() {
		return errors.New("ACME account requires a valid private key")
	}
	switch key.Algorithm {
	case jose.ES256, jose.MLDSA44, jose.MLDSA65, jose.MLDSA87:
	default:
		return errors.Errorf("unsupported ACME account algorithm %q", key.Algorithm)
	}
	_, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.SignatureAlgorithm(key.Algorithm),
		Key:       key.Key,
	}, nil)
	if err != nil {
		return errors.Wrap(err, "ACME account private key cannot sign")
	}
	return nil
}

// RotateAccountKey requests an RFC 8555 account key rollover. It returns the
// newly generated private key even when the outcome is uncertain; callers must
// retain it until they have established which key the server now accepts.
// The existing key remains selected locally until the server confirms the
// change.
func (c *ACMEClient) RotateAccountKey(algorithm string) (*jose.JSONWebKey, error) {
	if c == nil || c.Key == nil || c.kid == "" || c.dir == nil || c.dir.KeyChange == "" {
		return nil, errors.New("ACME account is not initialized for key rollover")
	}
	newKey, err := newACMEAccountKey(algorithm)
	if err != nil {
		return nil, err
	}
	return newKey, c.RotateAccountKeyWithKey(newKey)
}

// RotateAccountKeyWithKey uses a caller-supplied private key so it can be
// retained before the network request. The caller owns and protects the
// key and must not mutate it while this client uses it. An error can occur
// after the server changes the active key; open the account by URL with each
// retained key before discarding either. No key is persisted by this client.
func (c *ACMEClient) RotateAccountKeyWithKey(newKey *jose.JSONWebKey) error {
	if c == nil || c.Key == nil || c.kid == "" || c.dir == nil || c.dir.KeyChange == "" {
		return errors.New("ACME account is not initialized for key rollover")
	}
	if err := validateACMEAccountPrivateKey(newKey); err != nil {
		return err
	}
	oldPublic := c.Key.Public()
	innerPayload, err := json.Marshal(struct {
		Account string          `json:"account"`
		OldKey  jose.JSONWebKey `json:"oldKey"`
	}{Account: c.kid, OldKey: oldPublic})
	if err != nil {
		return errors.Wrap(err, "error encoding key-change request")
	}
	options := new(jose.SignerOptions)
	options.WithHeader("jwk", newKey.Public())
	options.WithHeader("url", c.dir.KeyChange)
	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.SignatureAlgorithm(newKey.Algorithm),
		Key:       newKey.Key,
	}, options)
	if err != nil {
		return errors.Wrap(err, "error creating new account signer")
	}
	inner, err := signer.Sign(innerPayload)
	if err != nil {
		return errors.Wrap(err, "error signing key-change request")
	}
	response, err := c.post([]byte(inner.FullSerialize()), c.dir.KeyChange, withKid(c))
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode >= 400 {
		return readACMEError(response.Body)
	}
	if response.StatusCode != http.StatusOK || response.Header.Get("Location") != c.kid {
		return errors.New("ACME key-change response did not confirm the account")
	}
	c.Key = newKey
	return nil
}

// GetDirectory makes a directory request to the ACME api and returns an
// ACME directory object.
func (c *ACMEClient) GetDirectory() (*acmeAPI.Directory, error) {
	return c.dir, nil
}

// GetNonce makes a nonce request to the ACME api and returns an
// ACME directory object.
func (c *ACMEClient) GetNonce() (string, error) {
	req, err := http.NewRequest("GET", c.dir.NewNonce, http.NoBody)
	if err != nil {
		return "", errors.Wrapf(err, "creating GET request %s failed", c.dir.NewNonce)
	}
	req.Header.Set("User-Agent", UserAgent)
	enforceRequestID(req)
	resp, err := c.client.Do(req)
	if err != nil {
		return "", errors.Wrapf(err, "client GET %s failed", c.dir.NewNonce)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return "", readACMEError(resp.Body)
	}
	return resp.Header.Get("Replay-Nonce"), nil
}

type withHeaderOption func(so *jose.SignerOptions)

func withJWK(c *ACMEClient) withHeaderOption {
	return func(so *jose.SignerOptions) {
		so.WithHeader("jwk", c.Key.Public())
	}
}

func withKid(c *ACMEClient) withHeaderOption {
	return func(so *jose.SignerOptions) {
		so.WithHeader("kid", c.kid)
	}
}

// serialize serializes a json web signature and doesn't omit empty fields.
func serialize(obj *jose.JSONWebSignature) (string, error) {
	raw, err := obj.CompactSerialize()
	if err != nil {
		return "", errors.Wrap(err, "error serializing JWS")
	}
	parts := strings.Split(raw, ".")
	msg := struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}{Protected: parts[0], Payload: parts[1], Signature: parts[2]}
	b, err := json.Marshal(msg)
	if err != nil {
		return "", errors.Wrap(err, "error marshaling jws message")
	}
	return string(b), nil
}

func (c *ACMEClient) post(payload []byte, url string, headerOps ...withHeaderOption) (*http.Response, error) {
	return c.postWithAccept(payload, url, "", headerOps...)
}

func (c *ACMEClient) postWithAccept(payload []byte, url, accept string, headerOps ...withHeaderOption) (*http.Response, error) {
	if c.Key == nil {
		return nil, errors.New("acme client not configured with account")
	}
	nonce, err := c.GetNonce()
	if err != nil {
		return nil, err
	}
	so := new(jose.SignerOptions)
	so.WithHeader("nonce", nonce)
	so.WithHeader("url", url)
	for _, hop := range headerOps {
		hop(so)
	}
	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.SignatureAlgorithm(c.Key.Algorithm),
		Key:       c.Key.Key,
	}, so)
	if err != nil {
		return nil, errors.Wrap(err, "error creating JWS signer")
	}
	signed, err := signer.Sign(payload)
	if err != nil {
		return nil, errors.Errorf("error signing payload: %s", jose.TrimPrefix(err))
	}
	raw, err := serialize(signed)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest("POST", url, strings.NewReader(raw))
	if err != nil {
		return nil, errors.Wrapf(err, "creating POST request %s failed", url)
	}
	req.Header.Set("Content-Type", "application/jose+json")
	req.Header.Set("User-Agent", UserAgent)
	if accept != "" {
		req.Header.Set("Accept", accept)
		req.Header.Set("Accept-Encoding", "identity")
	}
	enforceRequestID(req)
	client := c.client
	if accept != "" {
		// The JWS binds the exact URL. Following a 307/308 could replay that
		// signed request at a different endpoint.
		copy := *c.client
		copy.CheckRedirect = rejectMTCACMERedirect
		client = &copy
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.Wrapf(err, "client POST %s failed", c.dir.NewOrder)
	}
	return resp, nil
}

// NewOrder creates and returns the information for a new ACME order.
func (c *ACMEClient) NewOrder(payload []byte) (*acme.Order, error) {
	resp, err := c.post(payload, c.dir.NewOrder, withKid(c))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, readACMEError(resp.Body)
	}

	var o acme.Order
	if err := readJSON(resp.Body, &o); err != nil {
		return nil, errors.Wrapf(err, "error reading %s", c.dir.NewOrder)
	}
	o.ID = resp.Header.Get("Location")
	return &o, nil
}

// GetChallenge returns the Challenge at the given path.
// With the validate parameter set to True this method will attempt to validate the
// challenge before returning it.
func (c *ACMEClient) GetChallenge(url string) (*acme.Challenge, error) {
	resp, err := c.post(nil, url, withKid(c))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, readACMEError(resp.Body)
	}

	var ch acme.Challenge
	if err := readJSON(resp.Body, &ch); err != nil {
		return nil, errors.Wrapf(err, "error reading %s", url)
	}
	return &ch, nil
}

// ValidateChallenge returns the Challenge at the given path.
// With the validate parameter set to True this method will attempt to validate the
// challenge before returning it.
func (c *ACMEClient) ValidateChallenge(url string) error {
	resp, err := c.post([]byte("{}"), url, withKid(c))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return readACMEError(resp.Body)
	}
	return nil
}

// ValidateWithPayload will attempt to validate the challenge at the given url
// with the given attestation payload.
func (c *ACMEClient) ValidateWithPayload(url string, payload []byte) error {
	resp, err := c.post(payload, url, withKid(c))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return readACMEError(resp.Body)
	}
	return nil
}

// GetAuthz returns the Authz at the given path.
func (c *ACMEClient) GetAuthz(url string) (*acme.Authorization, error) {
	resp, err := c.post(nil, url, withKid(c))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, readACMEError(resp.Body)
	}

	var az acme.Authorization
	if err := readJSON(resp.Body, &az); err != nil {
		return nil, errors.Wrapf(err, "error reading %s", url)
	}
	return &az, nil
}

// GetOrder returns the Order at the given path.
func (c *ACMEClient) GetOrder(url string) (*acme.Order, error) {
	resp, err := c.post(nil, url, withKid(c))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, readACMEError(resp.Body)
	}

	var o acme.Order
	if err := readJSON(resp.Body, &o); err != nil {
		return nil, errors.Wrapf(err, "error reading %s", url)
	}
	return &o, nil
}

// FinalizeOrder makes a finalize request to the ACME api.
func (c *ACMEClient) FinalizeOrder(url string, csr *x509.CertificateRequest) error {
	payload, err := json.Marshal(acmeAPI.FinalizeRequest{
		CSR: base64.RawURLEncoding.EncodeToString(csr.Raw),
	})
	if err != nil {
		return errors.Wrap(err, "error marshaling finalize request")
	}
	resp, err := c.post(payload, url, withKid(c))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return readACMEError(resp.Body)
	}
	return nil
}

// FinalizePoPOrder finalizes an ML-KEM order after its PoP and identifier
// authorizations have succeeded. ML-KEM cannot sign an X.509 CSR.
func (c *ACMEClient) FinalizePoPOrder(url string) error {
	if c == nil || url == "" {
		return errors.New("ML-KEM PoP finalize URL is missing")
	}
	resp, err := c.post([]byte(`{"pop":true}`), url, withKid(c))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return readACMEError(resp.Body)
	}
	return nil
}

// GetCertificate retrieves the certificate along with all intermediates.
func (c *ACMEClient) GetCertificate(url string) (*x509.Certificate, []*x509.Certificate, error) {
	resp, err := c.post(nil, url, withKid(c))
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, nil, readACMEError(resp.Body)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, nil, errors.Wrap(err, "error reading GET certificate response")
	}
	return parseACMECertificatePEM(bodyBytes)
}

func parseACMECertificatePEM(bodyBytes []byte) (*x509.Certificate, []*x509.Certificate, error) {
	var certs []*x509.Certificate

	block, rest := pem.Decode(bodyBytes)
	if block == nil {
		return nil, nil, errors.New("failed to parse any certificates from response")
	}
	for block != nil {
		if mtccert.HasMTCProofAlgorithm(block.Bytes) {
			return nil, nil, errors.New("MTC certificate requires an independent MTC trust policy")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, errors.Wrap(err, "error parsing certificate pem response")
		}
		certs = append(certs, cert)
		block, rest = pem.Decode(rest)
	}

	return certs[0], certs[1:], nil
}

// RevokeCertificate requests revocation using the authenticated ACME account.
// A nil reason requests the server default; a non-nil reason is an RFC 5280
// revocation reason code validated by the server.
func (c *ACMEClient) RevokeCertificate(cert *x509.Certificate, reason *int) error {
	if c == nil || c.dir == nil || c.dir.RevokeCert == "" || cert == nil || len(cert.Raw) == 0 {
		return errors.New("certificate or ACME revocation endpoint is missing")
	}
	payload, err := json.Marshal(struct {
		Certificate string `json:"certificate"`
		Reason      *int   `json:"reason,omitempty"`
	}{
		Certificate: base64.RawURLEncoding.EncodeToString(cert.Raw),
		Reason:      reason,
	})
	if err != nil {
		return errors.Wrap(err, "error encoding ACME revocation request")
	}
	response, err := c.post(payload, c.dir.RevokeCert, withKid(c))
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode >= 400 {
		return readACMEError(response.Body)
	}
	if response.StatusCode != http.StatusOK {
		return errors.Errorf("unexpected ACME revocation status %d", response.StatusCode)
	}
	return nil
}

// GetAccountOrders retrieves the orders belonging to the given account.
func (c *ACMEClient) GetAccountOrders() ([]string, error) {
	if c.acc == nil {
		return nil, errors.New("acme client not configured with account")
	}
	resp, err := c.post(nil, c.acc.OrdersURL, withKid(c))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, readACMEError(resp.Body)
	}

	var orders []string
	if err := readJSON(resp.Body, &orders); err != nil {
		return nil, errors.Wrapf(err, "error reading %s", c.acc.OrdersURL)
	}

	return orders, nil
}

func readACMEError(r io.ReadCloser) error {
	defer r.Close()
	b, err := io.ReadAll(r)
	if err != nil {
		return errors.Wrap(err, "error reading from body")
	}
	ae := new(acme.Error)
	err = json.Unmarshal(b, &ae)
	// If we successfully marshaled to an ACMEError then return the ACMEError.
	if err != nil || ae.Error() == "" {
		fmt.Printf("b = %s\n", b)
		// Throw up our hands.
		return errors.Errorf("%s", b)
	}
	return ae
}
