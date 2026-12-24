package ca

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/pkg/errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeAPI "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
	mtccert "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
)

// ACMEClient implements an HTTP client to an ACME API.
type ACMEClient struct {
	client                    *http.Client
	dirLoc                    string
	dir                       *acmeAPI.Directory
	acc                       *acme.Account
	Key                       *jose.JSONWebKey
	kid                       string
	allowedOrigins            []string
	strictResources           bool
	allowMissingAccountOrders bool
	accountOperationMu        sync.Mutex
	registrationState         genericRegistrationState
	genericInactive           atomic.Bool
}

// NewACMEClient initializes a new ACMEClient.
func NewACMEClient(endpoint string, contact []string, opts ...ClientOption) (*ACMEClient, error) {
	return NewACMEClientWithAccountAlgorithm(endpoint, contact, jose.ES256, opts...)
}

// NewACMEClientWithAccountAlgorithm creates a fresh account using ES256 or an
// RFC 9964 ML-DSA signature algorithm. The account key is separate from any
// certificate key submitted in a CSR. ML-DSA requires Go 1.27 or later.
func NewACMEClientWithAccountAlgorithm(endpoint string, contact []string, algorithm string, opts ...ClientOption) (*ACMEClient, error) {
	return NewACMEClientWithAccountAlgorithmContext(context.Background(), endpoint, contact, algorithm, opts...)
}

// NewACMEClientWithAccountAlgorithmContext binds key selection and registration to one operation.
func NewACMEClientWithAccountAlgorithmContext(ctx context.Context, endpoint string, contact []string, algorithm string, opts ...ClientOption) (*ACMEClient, error) {
	if err := validateACMERequestContext(ctx); err != nil {
		return nil, err
	}
	accountKey, err := newACMEAccountKey(algorithm)
	if err != nil {
		return nil, err
	}
	return NewACMEClientWithAccountKeyContext(ctx, endpoint, contact, accountKey, opts...)
}

// NewACMEClientWithAccountKey registers or reuses an account using a private
// key supplied by the caller. It can create a different account if that key
// is no longer registered; use OpenACMEClientWithAccountKey to resume an
// account by URL without that side effect. The caller retains and protects
// the key and must not mutate it while the client is using it. Invalid keys,
// transport failures and ACME problem responses are returned as errors.
func NewACMEClientWithAccountKey(endpoint string, contact []string, accountKey *jose.JSONWebKey, opts ...ClientOption) (*ACMEClient, error) {
	return NewACMEClientWithAccountKeyContext(context.Background(), endpoint, contact, accountKey, opts...)
}

// NewACMEClientWithAccountKeyContext registers the supplied key with cancellation covering directory, nonce and registration.
func NewACMEClientWithAccountKeyContext(ctx context.Context, endpoint string, contact []string, accountKey *jose.JSONWebKey, opts ...ClientOption) (*ACMEClient, error) {
	ac, err := newACMEClientWithKeyModeContext(ctx, endpoint, accountKey, false, opts...)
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

	resp, err := ac.postMutationContext(ctx, payload, ac.dir.NewAccount, "", withJWK(ac))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, ac.readNativeMutationProblem(resp)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, &ACMEMutationOutcomeUncertainError{cause: errors.Errorf("unexpected ACME account status %d", resp.StatusCode)}
	}
	var acc acme.Account
	if err := readJSON(resp.Body, &acc); err != nil {
		return nil, &ACMEMutationOutcomeUncertainError{cause: err}
	}
	ac.acc = &acc
	ac.kid = resp.Header.Get("Location")
	if len(resp.Header.Values("Location")) != 1 || ac.validateAccountURL(ac.kid) != nil {
		return nil, &ACMEMutationOutcomeUncertainError{cause: errors.New("invalid ACME account Location")}
	}

	return ac, nil
}

// OpenACMEClientWithAccountKey opens an existing account by signed
// POST-as-GET without creating another one. The account URL must be an HTTPS
// URL on the directory's origin. The caller retains and protects the private
// key and must not mutate it. Invalid URLs and keys, transport failures and
// ACME problem responses are returned as errors.
func OpenACMEClientWithAccountKey(endpoint, accountURL string, accountKey *jose.JSONWebKey, opts ...ClientOption) (*ACMEClient, error) {
	return OpenACMEClientWithAccountKeyContext(context.Background(), endpoint, accountURL, accountKey, opts...)
}

// OpenACMEClientWithAccountKeyContext reads the named account without registering a new one.
func OpenACMEClientWithAccountKeyContext(ctx context.Context, endpoint, accountURL string, accountKey *jose.JSONWebKey, opts ...ClientOption) (*ACMEClient, error) {
	ac, err := newACMEClientWithKeyModeContext(ctx, endpoint, accountKey, false, opts...)
	if err != nil {
		return nil, err
	}
	accountLocation, accountErr := url.Parse(accountURL)
	if accountErr != nil || accountLocation.Scheme != "https" ||
		ac.validateAccountURL(accountURL) != nil {
		return nil, errors.New("ACME account URL is outside the directory origin")
	}
	ac.kid = accountURL
	// A signed POST-as-GET binds accountURL in its protected header. A 307/308
	// must not replay that JWS at a redirect destination.
	resp, err := ac.postWithAcceptContext(ctx, nil, accountURL, "application/json", withKid(ac))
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
	c.accountOperationMu.Lock()
	defer c.accountOperationMu.Unlock()
	return c.kid
}

func newACMEClientWithKey(endpoint string, accountKey *jose.JSONWebKey, opts ...ClientOption) (*ACMEClient, error) {
	return newACMEClientWithKeyMode(endpoint, accountKey, false, opts...)
}

func newACMEClientWithKeyMode(endpoint string, accountKey *jose.JSONWebKey,
	strictJSON bool, opts ...ClientOption,
) (*ACMEClient, error) {
	return newACMEClientWithKeyModeContext(context.Background(), endpoint, accountKey, strictJSON, opts...)
}

func newACMEClientWithKeyModeContext(ctx context.Context, endpoint string, accountKey *jose.JSONWebKey,
	strictJSON bool, opts ...ClientOption,
) (*ACMEClient, error) {
	return newACMEClientWithKeyModeContextAllowKeyless(ctx, endpoint, accountKey,
		strictJSON, false, opts...)
}

func newACMEClientWithKeyModeContextAllowKeyless(ctx context.Context, endpoint string,
	accountKey *jose.JSONWebKey, strictJSON, allowKeylessRevocation bool,
	opts ...ClientOption,
) (*ACMEClient, error) {
	if err := validateACMERequestContext(ctx); err != nil {
		return nil, err
	}
	if !allowKeylessRevocation {
		if err := validateACMEAccountPrivateKey(accountKey); err != nil {
			return nil, err
		}
	} else if accountKey != nil {
		return nil, errors.New("keyless revocation client cannot select an account key")
	}
	if err := validateACMEResourceURL(endpoint, endpoint); err != nil {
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
			Transport:     tr,
			Timeout:       o.timeout,
			CheckRedirect: rejectMTCACMERedirect,
		},
		dirLoc: endpoint,
		Key:    accountKey,
	}
	req, err := http.NewRequestWithContext(ctx, "GET", endpoint, http.NoBody)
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
		if strictJSON {
			return nil, ac.readGenericACMEProblem(resp)
		}
		return nil, readACMEError(resp.Body)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("unexpected ACME directory response status")
	}
	var dir acmeAPI.Directory
	if strictJSON {
		err = readStrictACMEJSON(resp, &dir)
	} else {
		err = readJSON(resp.Body, &dir)
	}
	if err != nil {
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
	return c.RotateAccountKeyWithKeyContext(context.Background(), newKey)
}

// RotateAccountKeyWithKeyContext requests a key rollover using the supplied
// key and the caller's deadline. A response can be lost after the server
// changes the key; callers must retain both keys until authenticated reads
// establish which one the account accepts.
func (c *ACMEClient) RotateAccountKeyWithKeyContext(ctx context.Context,
	newKey *jose.JSONWebKey,
) error {
	if err := validateACMERequestContext(ctx); err != nil {
		return keyChangeNotSent(err)
	}
	if c == nil {
		return keyChangeNotSent(errors.New("ACME account is not initialized for key rollover"))
	}
	if err := c.lockAccountOperationContext(ctx); err != nil {
		return keyChangeNotSent(err)
	}
	defer c.accountOperationMu.Unlock()
	if err := validateACMERequestContext(ctx); err != nil {
		return keyChangeNotSent(err)
	}
	if c == nil || c.Key == nil || c.kid == "" || c.dir == nil || c.dir.KeyChange == "" {
		return keyChangeNotSent(errors.New("ACME account is not initialized for key rollover"))
	}
	if c.strictResources {
		if !c.validMTCResourceURL(c.dir.KeyChange) {
			return keyChangeNotSent(errors.New("ACME key-change endpoint is outside the approved origins"))
		}
	} else if !sameACMEOrigin(c.dir.KeyChange, c.dir.NewAccount) {
		return keyChangeNotSent(errors.New("ACME key-change endpoint is outside the directory origin"))
	}
	if err := validateACMEAccountPrivateKey(newKey); err != nil {
		return keyChangeNotSent(err)
	}
	oldPublic := c.Key.Public()
	newPublic := newKey.Public()
	oldThumbprint, err := jose.Thumbprint(&oldPublic)
	if err != nil {
		return keyChangeNotSent(err)
	}
	newThumbprint, err := jose.Thumbprint(&newPublic)
	if err != nil || oldThumbprint == newThumbprint {
		return keyChangeNotSent(errors.New("ACME key-change candidate is invalid or unchanged"))
	}
	innerPayload, err := json.Marshal(struct {
		Account string          `json:"account"`
		OldKey  jose.JSONWebKey `json:"oldKey"`
	}{Account: c.kid, OldKey: oldPublic})
	if err != nil {
		return keyChangeNotSent(errors.Wrap(err, "error encoding key-change request"))
	}
	options := new(jose.SignerOptions)
	options.WithHeader("jwk", newPublic)
	options.WithHeader("url", c.dir.KeyChange)
	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.SignatureAlgorithm(newKey.Algorithm),
		Key:       newKey.Key,
	}, options)
	if err != nil {
		return keyChangeNotSent(errors.Wrap(err, "error creating new account signer"))
	}
	inner, err := signer.Sign(innerPayload)
	if err != nil {
		return keyChangeNotSent(errors.Wrap(err, "error signing key-change request"))
	}
	response, err := c.postMutationContext(ctx, []byte(inner.FullSerialize()),
		c.dir.KeyChange, "", withKid(c))
	if err != nil {
		var uncertain *ACMEMutationOutcomeUncertainError
		if errors.As(err, &uncertain) || !c.strictResources {
			return err
		}
		return keyChangeNotSent(err)
	}
	defer response.Body.Close()
	if err := ctx.Err(); err != nil {
		return &ACMEMutationOutcomeUncertainError{cause: err}
	}
	if response.StatusCode >= 400 {
		return c.readACMEMutationProblemResponse(response)
	}
	locations := response.Header.Values("Location")
	if response.StatusCode != http.StatusOK || len(locations) > 1 ||
		(len(locations) == 1 && locations[0] != c.kid) {
		if c.strictResources {
			return &ACMEMutationOutcomeUncertainError{}
		}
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

// GetNonce makes a nonce request to the ACME API.
func (c *ACMEClient) GetNonce() (string, error) {
	return c.GetNonceContext(context.Background())
}

// GetNonceContext retrieves an ACME replay nonce using the caller's context.
func (c *ACMEClient) GetNonceContext(ctx context.Context) (string, error) {
	if err := validateACMERequestContext(ctx); err != nil {
		return "", err
	}
	if c == nil || c.dir == nil || c.client == nil {
		return "", errors.New("ACME directory is unavailable")
	}
	if err := c.validateResourceURL(c.dir.NewNonce); err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, "GET", c.dir.NewNonce, http.NoBody)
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
		if c.strictResources {
			return "", c.readGenericACMEProblem(resp)
		}
		return "", readACMEError(resp.Body)
	}
	if c.strictResources && resp.StatusCode != http.StatusOK &&
		resp.StatusCode != http.StatusNoContent {
		return "", errors.New("unexpected ACME nonce status")
	}
	nonceValues := resp.Header.Values("Replay-Nonce")
	nonce := resp.Header.Get("Replay-Nonce")
	if c.strictResources {
		if len(nonceValues) != 1 || len(nonce) == 0 ||
			len(nonce) > maxGenericACMENonceBytes {
			return "", errors.New("ACME replay nonce size is invalid")
		}
		if _, err := base64.RawURLEncoding.DecodeString(nonce); err != nil {
			return "", errors.New("ACME replay nonce is not base64url")
		}
	}
	return nonce, nil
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
	return c.postWithAcceptContext(context.Background(), payload, url, accept, headerOps...)
}

// postMutationContext preserves uncertainty after dispatch even for callers
// using the original client without strict resource decoding.
func (c *ACMEClient) postMutationContext(ctx context.Context, payload []byte, url, accept string, headerOps ...withHeaderOption) (*http.Response, error) {
	if err := validateACMERequestContext(ctx); err != nil {
		return nil, err
	}
	if c == nil {
		return nil, errors.New("ACME client is not initialized")
	}
	return c.postSignedACMERequest(ctx, payload, url, accept, c.Key, true, headerOps...)
}

func (c *ACMEClient) postWithAcceptContext(ctx context.Context, payload []byte, url, accept string, headerOps ...withHeaderOption) (*http.Response, error) {
	if err := validateACMERequestContext(ctx); err != nil {
		return nil, err
	}
	if c == nil {
		return nil, errors.New("ACME client is not initialized")
	}
	return c.postWithSignerContext(ctx, payload, url, accept, c.Key, headerOps...)
}

func (c *ACMEClient) postWithSignerContext(ctx context.Context, payload []byte,
	url, accept string, signingKey *jose.JSONWebKey,
	headerOps ...withHeaderOption,
) (*http.Response, error) {
	return c.postSignedACMERequest(ctx, payload, url, accept, signingKey, false, headerOps...)
}

func (c *ACMEClient) postSignedACMERequest(ctx context.Context, payload []byte,
	url, accept string, signingKey *jose.JSONWebKey, track bool,
	headerOps ...withHeaderOption,
) (*http.Response, error) {
	if err := validateACMERequestContext(ctx); err != nil {
		return nil, err
	}
	if c == nil {
		return nil, errors.New("ACME client is not initialized")
	}
	if signingKey == nil {
		return nil, errors.New("ACME signing key is missing")
	}
	if c.dir == nil || c.client == nil {
		return nil, errors.New("ACME client is not initialized")
	}
	if err := c.validateResourceURL(url); err != nil {
		return nil, err
	}
	if c.strictResources && c.genericInactive.Load() &&
		!(url == c.kid && payload == nil) {
		return nil, errors.New("inactive ACME account cannot send a mutation")
	}
	nonce, err := c.GetNonceContext(ctx)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	so := new(jose.SignerOptions)
	so.WithHeader("nonce", nonce)
	so.WithHeader("url", url)
	for _, hop := range headerOps {
		hop(so)
	}
	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.SignatureAlgorithm(signingKey.Algorithm),
		Key:       signingKey.Key,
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
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", url, strings.NewReader(raw))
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
	resp, err := c.client.Do(req)
	if err != nil {
		if track || c.strictResources {
			return nil, &ACMEMutationOutcomeUncertainError{cause: err}
		}
		return nil, errors.Wrap(err, "ACME signed POST failed")
	}
	if resp.StatusCode >= http.StatusMultipleChoices &&
		resp.StatusCode < http.StatusBadRequest {
		_ = resp.Body.Close()
		if track || c.strictResources {
			return nil, &ACMEMutationOutcomeUncertainError{}
		}
		return nil, errors.New("ACME signed request redirect refused")
	}
	return resp, nil
}

func validateACMERequestContext(ctx context.Context) error {
	if ctx == nil {
		return errors.New("ACME request context is nil")
	}
	return ctx.Err()
}

// NewOrder creates and returns the information for a new ACME order.
func (c *ACMEClient) NewOrder(payload []byte) (*acme.Order, error) {
	return c.NewOrderContext(context.Background(), payload)
}

// NewOrderContext runs NewOrder with cancellation covering nonce acquisition and the signed request.
func (c *ACMEClient) NewOrderContext(ctx context.Context, payload []byte) (*acme.Order, error) {
	return c.newOrderContext(ctx, payload, false)
}

// NewTrackedOrderContext requires a validated Location and preserves it in
// ACMEOrderCreationUncertainError if the order response cannot be read.
// It does not change resource policy for other operations on the client.
func (c *ACMEClient) NewTrackedOrderContext(ctx context.Context, payload []byte) (*acme.Order, error) {
	return c.newOrderContext(ctx, payload, true)
}

func (c *ACMEClient) newOrderContext(ctx context.Context, payload []byte, track bool) (*acme.Order, error) {
	if err := validateACMERequestContext(ctx); err != nil {
		return nil, err
	}
	if c == nil || c.dir == nil {
		return nil, errors.New("ACME client is not initialized")
	}
	popRequest, err := c.checkPoPNewOrder(payload)
	if err != nil {
		return nil, err
	}
	trackOrder := track || c.strictResources || popRequest != nil
	resp, err := c.postSignedACMERequest(ctx, payload, c.dir.NewOrder, "", c.Key, trackOrder, withKid(c))
	if err != nil {
		var uncertain *ACMEMutationOutcomeUncertainError
		if trackOrder && errors.As(err, &uncertain) {
			return nil, &ACMEOrderCreationUncertainError{cause: err}
		}
		return nil, err
	}
	defer resp.Body.Close()
	knownOrderURL := ""
	if trackOrder && len(resp.Header.Values("Location")) == 1 {
		knownOrderURL, _ = c.resolveACMEResourceReference(c.dir.NewOrder,
			resp.Header.Get("Location"))
	}
	if resp.StatusCode >= http.StatusBadRequest {
		responseErr := c.readOrderMutationProblem(resp, trackOrder)
		var uncertain *ACMEMutationOutcomeUncertainError
		if trackOrder && errors.As(responseErr, &uncertain) {
			return nil, &ACMEOrderCreationUncertainError{
				OrderURL: knownOrderURL,
				cause:    responseErr,
			}
		}
		return nil, responseErr
	}

	var o acme.Order
	if popRequest != nil {
		err = readPoPOrderResponse(resp, http.StatusCreated, &o)
	} else if track {
		if resp.StatusCode != http.StatusCreated {
			return nil, &ACMEOrderCreationUncertainError{OrderURL: knownOrderURL}
		}
		err = readStrictACMEJSON(resp, &o)
	} else {
		err = c.readACMESuccessJSON(resp, http.StatusCreated, &o)
	}
	if err != nil {
		if trackOrder {
			return nil, &ACMEOrderCreationUncertainError{
				OrderURL: knownOrderURL,
				cause:    err,
			}
		}
		return nil, errors.Wrapf(err, "error reading %s", c.dir.NewOrder)
	}
	if popRequest != nil && !matchesPoPNewOrder(popRequest, &o) {
		return nil, &ACMEOrderCreationUncertainError{OrderURL: knownOrderURL,
			cause: errors.New("ACME order did not retain the requested PoP key or identifiers")}
	}
	if (track || c.strictResources) && !validACMENewOrderResponse(&o) {
		return nil, &ACMEOrderCreationUncertainError{OrderURL: knownOrderURL}
	}
	o.ID = resp.Header.Get("Location")
	if trackOrder {
		if knownOrderURL == "" {
			return nil, &ACMEOrderCreationUncertainError{}
		}
		o.ID = knownOrderURL
	}
	return &o, nil
}

// GetChallenge reads the challenge at the given URL.
func (c *ACMEClient) GetChallenge(url string) (*acme.Challenge, error) {
	return c.GetChallengeContext(context.Background(), url)
}

// GetChallengeContext reads a challenge without initiating validation.
func (c *ACMEClient) GetChallengeContext(ctx context.Context, url string) (*acme.Challenge, error) {
	resp, err := c.postWithAcceptContext(ctx, nil, url, "", withKid(c))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, c.readACMEProblemResponse(resp)
	}

	var ch acme.Challenge
	if err := c.readACMESuccessJSON(resp, http.StatusOK, &ch); err != nil {
		if c.strictResources {
			return nil, errors.Wrap(err, "error reading ACME challenge response")
		}
		return nil, errors.Wrapf(err, "error reading %s", url)
	}
	if c.strictResources && (!validACMEChallengeResponse(&ch) || ch.URL != url) {
		return nil, errors.New("invalid ACME challenge response")
	}
	return &ch, nil
}

// ValidateChallenge requests validation of an existing challenge.
func (c *ACMEClient) ValidateChallenge(url string) error {
	return c.ValidateChallengeContext(context.Background(), url)
}

// ValidateChallengeContext requests validation without retrying on interruption.
func (c *ACMEClient) ValidateChallengeContext(ctx context.Context, url string) error {
	return c.ValidateWithPayloadContext(ctx, url, []byte("{}"))
}

// ValidateWithPayload will attempt to validate the challenge at the given url
// with the given attestation payload.
func (c *ACMEClient) ValidateWithPayload(url string, payload []byte) error {
	return c.ValidateWithPayloadContext(context.Background(), url, payload)
}

// ValidateWithPayloadContext submits one challenge response under the caller deadline.
func (c *ACMEClient) ValidateWithPayloadContext(ctx context.Context, url string, payload []byte) error {
	resp, err := c.postMutationContext(ctx, payload, url, "", withKid(c))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return c.readACMEMutationProblemResponse(resp)
	}
	if c.strictResources {
		var challenge acme.Challenge
		if err := c.readACMESuccessJSON(resp, http.StatusOK, &challenge); err != nil {
			return &ACMEMutationOutcomeUncertainError{cause: err}
		}
		if !validACMEChallengeResponse(&challenge) || challenge.URL != url {
			return &ACMEMutationOutcomeUncertainError{}
		}
	}
	return nil
}

// GetAuthz returns the Authz at the given path.
func (c *ACMEClient) GetAuthz(url string) (*acme.Authorization, error) {
	return c.GetAuthzContext(context.Background(), url)
}

// GetAuthzContext reads an authorization under the caller deadline.
func (c *ACMEClient) GetAuthzContext(ctx context.Context, url string) (*acme.Authorization, error) {
	resp, err := c.postWithAcceptContext(ctx, nil, url, "", withKid(c))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, c.readACMEProblemResponse(resp)
	}

	var az acme.Authorization
	if err := c.readACMESuccessJSON(resp, http.StatusOK, &az); err != nil {
		if c.strictResources {
			return nil, errors.Wrap(err, "error reading ACME authorization response")
		}
		return nil, errors.Wrapf(err, "error reading %s", url)
	}
	if c.strictResources && !validACMEAuthorizationResponse(&az) {
		return nil, errors.New("invalid ACME authorization response")
	}
	return &az, nil
}

// GetOrder returns the Order at the given path.
func (c *ACMEClient) GetOrder(url string) (*acme.Order, error) {
	return c.GetOrderContext(context.Background(), url)
}

// GetOrderContext runs GetOrder with cancellation covering nonce acquisition and the signed request.
func (c *ACMEClient) GetOrderContext(ctx context.Context, url string) (*acme.Order, error) {
	if err := validateACMERequestContext(ctx); err != nil {
		return nil, err
	}
	resp, err := c.postWithAcceptContext(ctx, nil, url, "", withKid(c))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, c.readACMEProblemResponse(resp)
	}

	var o acme.Order
	if err := c.readACMESuccessJSON(resp, http.StatusOK, &o); err != nil {
		if c.strictResources {
			return nil, errors.Wrap(err, "error reading ACME order response")
		}
		return nil, errors.Wrapf(err, "error reading %s", url)
	}
	if c.strictResources && !validACMEOrderSnapshot(&o) {
		return nil, errors.New("invalid ACME order response")
	}
	if c.strictResources {
		o.ID = url
	}
	return &o, nil
}

// FinalizeOrder makes a finalize request to the ACME api.
func (c *ACMEClient) FinalizeOrder(url string, csr *x509.CertificateRequest) error {
	return c.FinalizeOrderContext(context.Background(), url, csr)
}

// FinalizeOrderContext submits one signed CSR and never retries a lost response.
func (c *ACMEClient) FinalizeOrderContext(ctx context.Context, url string, csr *x509.CertificateRequest) error {
	if err := validateACMERequestContext(ctx); err != nil {
		return err
	}
	if csr == nil || len(csr.Raw) == 0 {
		return errors.New("missing ACME certificate signing request")
	}
	payload, err := json.Marshal(acmeAPI.FinalizeRequest{
		CSR: base64.RawURLEncoding.EncodeToString(csr.Raw),
	})
	if err != nil {
		return errors.Wrap(err, "error marshaling finalize request")
	}
	resp, err := c.postMutationContext(ctx, payload, url, "", withKid(c))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return c.readACMEMutationProblemResponse(resp)
	}
	if c.strictResources {
		var order acme.Order
		if err := c.readACMESuccessJSON(resp, http.StatusOK, &order); err != nil {
			return &ACMEMutationOutcomeUncertainError{cause: err}
		}
		if !validACMEOrderSnapshot(&order) {
			return &ACMEMutationOutcomeUncertainError{}
		}
	}
	return nil
}

// FinalizePoPOrder finalizes an ML-KEM order after its PoP and identifier
// authorizations have succeeded. ML-KEM cannot sign an X.509 CSR.
func (c *ACMEClient) FinalizePoPOrder(url string) error {
	return c.FinalizePoPOrderContext(context.Background(), url)
}

// FinalizePoPOrderContext runs FinalizePoPOrder with cancellation covering nonce acquisition and the signed request.
func (c *ACMEClient) FinalizePoPOrderContext(ctx context.Context, url string) error {
	if err := validateACMERequestContext(ctx); err != nil {
		return err
	}
	if c == nil || url == "" {
		return errors.New("ML-KEM PoP finalize URL is missing")
	}
	if !c.supportsPoP() {
		return errors.New("ACME directory does not advertise PoP-01")
	}
	resp, err := c.postMutationContext(ctx, []byte(`{}`), url, "", withKid(c))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return c.readACMEMutationProblemResponse(resp)
	}
	var order acme.Order
	if err := readPoPOrderResponse(resp, http.StatusOK, &order); err != nil {
		return &ACMEMutationOutcomeUncertainError{cause: err}
	}
	if !validACMEOrderSnapshot(&order) || order.PopKey == "" {
		return &ACMEMutationOutcomeUncertainError{}
	}
	if order.Status == acme.StatusInvalid {
		return errors.New("ACME PoP order is invalid")
	}
	return nil
}

// GetCertificate retrieves the certificate along with all intermediates.
func (c *ACMEClient) GetCertificate(url string) (*x509.Certificate, []*x509.Certificate, error) {
	return c.GetCertificateContext(context.Background(), url)
}

// GetCertificateContext runs GetCertificate with cancellation covering nonce acquisition and the signed request.
func (c *ACMEClient) GetCertificateContext(ctx context.Context, url string) (*x509.Certificate, []*x509.Certificate, error) {
	if err := validateACMERequestContext(ctx); err != nil {
		return nil, nil, err
	}
	resp, err := c.postWithAcceptContext(ctx, nil, url, "", withKid(c))
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, nil, c.readACMEProblemResponse(resp)
	}
	if c.strictResources && !validACMECertificateResponse(resp) {
		return nil, nil, errors.New("invalid ACME certificate response")
	}
	bodyBytes, err := readLimitedClientBody(resp.Body, maxClientResponseBytes)
	if err != nil {
		return nil, nil, errors.Wrap(err, "error reading GET certificate response")
	}
	return parseACMECertificatePEM(bodyBytes)
}

func parseACMECertificatePEM(bodyBytes []byte) (*x509.Certificate, []*x509.Certificate, error) {
	chain, err := decodeSLHACMEChain(bodyBytes)
	if err != nil {
		return nil, nil, errors.Wrap(err, "failed to parse any certificates from response")
	}
	return parseACMECertificateDER(chain)
}

// Metadata for non-native algorithms is useful only together with the original
// signed bytes. Never reconstruct a certificate from the parsed public key.
func parseACMECertificateDER(chain [][]byte) (*x509.Certificate, []*x509.Certificate, error) {
	if len(chain) == 0 {
		return nil, nil, errors.New("empty ACME certificate chain")
	}
	certs := make([]*x509.Certificate, len(chain))
	for i, der := range chain {
		if mtccert.HasMTCProofAlgorithm(der) {
			return nil, nil, errors.New("MTC certificate requires an independent MTC trust policy")
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, nil, errors.Wrap(err, "error parsing certificate DER")
		}
		if !bytes.Equal(cert.Raw, der) || len(cert.RawSubjectPublicKeyInfo) == 0 || len(cert.RawTBSCertificate) == 0 {
			return nil, nil, errors.New("ACME certificate cannot be represented without loss")
		}
		certs[i] = cert
	}
	return certs[0], certs[1:], nil
}

// RevokeCertificate requests revocation using the authenticated ACME account.
// A nil reason requests the server default; a non-nil reason must be an RFC
// 5280 reason code supported by ACME. The server applies its own policy.
func (c *ACMEClient) RevokeCertificate(cert *x509.Certificate, reason *int) error {
	return c.RevokeCertificateWithAccountKeyContext(context.Background(), cert, reason)
}

// GetAccountOrders retrieves the bounded, paginated set of order URLs
// reported by the server for the selected account. The server may omit orders.
func (c *ACMEClient) GetAccountOrders() ([]string, error) {
	return c.GetAccountOrdersContext(context.Background())
}

// GetAccountOrdersContext applies one deadline to the complete paginated
// traversal, including every signed POST-as-GET and response read.
func (c *ACMEClient) GetAccountOrdersContext(ctx context.Context) ([]string, error) {
	if c == nil {
		return nil, errors.New("acme client not configured with account")
	}
	if err := c.lockAccountOperationContext(ctx); err != nil {
		return nil, err
	}
	defer c.accountOperationMu.Unlock()
	return c.getAccountOrdersPaginated(ctx)
}

func readACMEError(r io.ReadCloser) error {
	defer r.Close()
	b, err := readLimitedClientBody(r, 64<<10)
	if err != nil {
		return errors.Wrap(err, "error reading ACME problem response")
	}
	ae := new(acme.Error)
	err = json.Unmarshal(b, &ae)
	if err != nil || ae.Error() == "" {
		return errors.New("ACME server returned an invalid problem response")
	}
	return ae
}
