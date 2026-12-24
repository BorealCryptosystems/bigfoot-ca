package ca

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/pkg/errors"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/token"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/token/provision"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/randutil"
	"github.com/smallstep/linkedca"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin"
	adminAPI "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
)

const (
	adminURLPrefix = "admin"
	adminIssuer    = "step-admin-client/1.0"
)

// AdminClient implements an HTTP client for the CA server.
type AdminClient struct {
	client        *uaClient
	endpoint      *url.URL
	retryFunc     RetryFunc
	opts          []ClientOption
	x5cJWK        *jose.JSONWebKey
	x5cCertFile   string
	x5cCertStrs   []string
	x5cCert       *x509.Certificate
	x5cSubject    string
	slhAdminProof bool
}

var ErrAdminAPINotImplemented = errors.New("admin API not implemented")
var ErrAdminAPINotAuthorized = errors.New("admin API not authorized")

// AdminClientError is the client side representation of an
// AdminError returned by the CA.
type AdminClientError struct {
	Conflict *admin.PolicyDiagnostic `json:"conflict,omitempty"`
	Type     string                  `json:"type"`
	Detail   string                  `json:"detail"`
	Message  string                  `json:"message"`
}

// Error returns the AdminClientError message as the error message
func (e *AdminClientError) Error() string {
	return e.Message
}

// defaultClientOptions returns a new [clientOptions] with a
// default timeout set.
func defaultClientOptions() clientOptions {
	return clientOptions{
		timeout: defaultRequestTimeout,
	}
}

// NewAdminClient creates a new AdminClient with the given endpoint and options.
func NewAdminClient(endpoint string, opts ...ClientOption) (*AdminClient, error) {
	u, err := parseEndpoint(endpoint)
	if err != nil {
		return nil, err
	}

	// Retrieve transport from options.
	o := defaultClientOptions()
	if err := o.apply(opts); err != nil {
		return nil, err
	}
	if o.slhAdminProof && (o.x5cJWK != nil || o.retryFunc != nil ||
		len(o.certificate.Certificate) != 0 || o.getClientCertificate != nil) {
		return nil, errors.New("SLH admin proof cannot be combined with X5C, mTLS or automatic retry")
	}
	tr, err := o.getTransport(endpoint)
	if err != nil {
		return nil, err
	}

	client := newClient(tr, o.timeout)
	// Administrative proofs bind the original URL. Repeating a mutation
	// after a redirect can also duplicate an effect with a lost response.
	client.Client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("administrative redirect refused")
	}
	return &AdminClient{
		client:        client,
		endpoint:      u,
		retryFunc:     o.retryFunc,
		opts:          opts,
		x5cJWK:        o.x5cJWK,
		x5cCertFile:   o.x5cCertFile,
		x5cCertStrs:   o.x5cCertStrs,
		x5cCert:       o.x5cCert,
		x5cSubject:    o.x5cSubject,
		slhAdminProof: o.slhAdminProof,
	}, nil
}

func (c *AdminClient) generateAdminToken(aud *url.URL) (string, error) {
	if c.slhAdminProof {
		return "", nil
	}
	if c.x5cJWK == nil {
		return "", errors.New("an administrative signing credential is required")
	}
	// A random jwt id will be used to identify duplicated tokens
	jwtID, err := randutil.Hex(64) // 256 bits
	if err != nil {
		return "", err
	}

	// Drop any query string parameter from the token audience
	aud = &url.URL{
		Scheme: aud.Scheme,
		Host:   aud.Host,
		Path:   aud.Path,
	}

	now := time.Now()
	tokOptions := []token.Options{
		token.WithJWTID(jwtID),
		token.WithKid(c.x5cJWK.KeyID),
		token.WithIssuer(adminIssuer),
		token.WithAudience(aud.String()),
		token.WithValidity(now, now.Add(token.DefaultValidity)),
		token.WithX5CCerts(c.x5cCertStrs),
	}

	tok, err := provision.New(c.x5cSubject, tokOptions...)
	if err != nil {
		return "", err
	}

	return tok.SignedString(c.x5cJWK.Algorithm, c.x5cJWK.Key)
}

func (c *AdminClient) retryOnError(r *http.Response) bool {
	if c.retryFunc != nil {
		if c.retryFunc(r.StatusCode) {
			o := defaultClientOptions()
			if err := o.apply(c.opts); err != nil {
				return false
			}
			tr, err := o.getTransport(c.endpoint.String())
			if err != nil {
				return false
			}
			r.Body.Close()
			c.client.SetTransport(tr)
			return true
		}
	}
	return false
}

// IsEnabled checks if the admin API is enabled.
func (c *AdminClient) IsEnabled() error {
	return c.IsEnabledWithContext(context.Background())
}

// IsEnabledWithContext performs IsEnabled with cancellation throughout the request.
func (c *AdminClient) IsEnabledWithContext(ctx context.Context) error {
	if err := adminRequestContext(ctx); err != nil {
		return err
	}

	u := c.endpoint.ResolveReference(&url.URL{Path: path.Join(adminURLPrefix, "admins")})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), http.NoBody)
	if err != nil {
		return err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return clientError(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices {
		return nil
	}
	switch resp.StatusCode {
	case http.StatusNotFound, http.StatusNotImplemented:
		return ErrAdminAPINotImplemented
	case http.StatusUnauthorized:
		return ErrAdminAPINotAuthorized
	default:
		return errors.Errorf("unexpected status code when performing is-enabled check for Admin API: %d", resp.StatusCode)
	}
}

// GetAdmin retrieves one administrator from GET /admin/admins/{id}.
func (c *AdminClient) GetAdmin(id string) (*linkedca.Admin, error) {
	return c.GetAdminWithContext(context.Background(), id)
}

// GetAdminWithContext returns the exact administrator selected by id.
// Cancellation also applies to authentication retries.
func (c *AdminClient) GetAdminWithContext(ctx context.Context, id string) (*linkedca.Admin, error) {
	if err := adminRequestContext(ctx); err != nil {
		return nil, err
	}
	if id == "" || id == "." || id == ".." || strings.ContainsAny(id, "/\\%") || url.PathEscape(id) != id {
		return nil, errors.New("invalid administrator ID")
	}
	var retried bool
	u := c.endpoint.ResolveReference(&url.URL{Path: path.Join(adminURLPrefix, "admins", id)})
retry:
	// Mint a fresh X5C token on each attempt. The SLH transport performs
	// its own proof exchange for this bodyless GET.
	tok, err := c.generateAdminToken(u)
	if err != nil {
		return nil, errors.Wrap(err, "error generating admin token")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), http.NoBody)
	if err != nil {
		return nil, errors.Wrap(err, "create administrator request")
	}
	if tok != "" {
		req.Header.Set("Authorization", tok)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, clientError(err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		if resp.StatusCode >= http.StatusBadRequest && ctx.Err() == nil && !retried && c.retryOnError(resp) {
			retried = true
			goto retry
		}
		return nil, readAdminError(resp.Body)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, errors.New("unexpected administrator read status")
	}
	var adm = new(linkedca.Admin)
	if err := readProtoJSON(resp.Body, adm); err != nil {
		return nil, errors.Wrapf(err, "error reading %s", u)
	}
	if adm.Id != id {
		return nil, errors.New("administrator response ID mismatch")
	}
	return adm, nil
}

// AdminOption is the type of options passed to the Admin method.
type AdminOption func(o *adminOptions) error

type adminOptions struct {
	cursor string
	limit  int
}

func (o *adminOptions) apply(opts []AdminOption) (err error) {
	for _, fn := range opts {
		if fn == nil {
			return errors.New("missing admin option")
		}
		if err = fn(o); err != nil {
			return
		}
	}
	return
}

func (o *adminOptions) rawQuery() string {
	v := url.Values{}
	if o.cursor != "" {
		v.Set("cursor", o.cursor)
	}
	if o.limit > 0 {
		v.Set("limit", strconv.Itoa(o.limit))
	}
	return v.Encode()
}

// WithAdminCursor starts enumeration at the supplied opaque cursor.
func WithAdminCursor(cursor string) AdminOption {
	return func(o *adminOptions) error {
		o.cursor = cursor
		return nil
	}
}

// WithAdminLimit limits the total for GetAdmins and GetProvisioners or the
// page size for a paginated method. Zero uses the method default.
func WithAdminLimit(limit int) AdminOption {
	return func(o *adminOptions) error {
		if limit < 0 {
			return errors.New("negative administrative list limit")
		}
		o.limit = limit
		return nil
	}
}

// GetAdminsPaginate returns a page from the GET /admin/admins request to the CA.
func (c *AdminClient) GetAdminsPaginate(opts ...AdminOption) (*adminAPI.GetAdminsResponse, error) {
	return c.GetAdminsPaginateWithContext(context.Background(), opts...)
}

// GetAdminsPaginateWithContext performs GetAdminsPaginate with cancellation throughout the request.
func (c *AdminClient) GetAdminsPaginateWithContext(ctx context.Context, opts ...AdminOption) (*adminAPI.GetAdminsResponse, error) {
	if err := adminRequestContext(ctx); err != nil {
		return nil, err
	}

	var retried bool
	o := new(adminOptions)
	if err := o.apply(opts); err != nil {
		return nil, err
	}
	u := c.endpoint.ResolveReference(&url.URL{
		Path:     "/admin/admins",
		RawQuery: o.rawQuery(),
	})

retry:
	tok, err := c.generateAdminToken(u)
	if err != nil {
		return nil, errors.Wrapf(err, "error generating admin token")
	}
	req, err := http.NewRequestWithContext(ctx, "GET", u.String(), http.NoBody)
	if err != nil {
		return nil, errors.Wrapf(err, "create GET %s request failed", u)
	}
	req.Header.Add("Authorization", tok)
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, clientError(err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		if resp.StatusCode >= http.StatusBadRequest && ctx.Err() == nil && !retried && c.retryOnError(resp) {
			retried = true
			goto retry
		}
		return nil, readAdminError(resp.Body)
	}
	var body = new(adminAPI.GetAdminsResponse)
	if err := readJSON(resp.Body, body); err != nil {
		return nil, errors.Wrapf(err, "error reading %s", u)
	}
	return body, nil
}

// GetAdmins follows GET /admin/admins from the initial cursor until all
// administrators have been read or a positive total limit is reached.
func (c *AdminClient) GetAdmins(opts ...AdminOption) ([]*linkedca.Admin, error) {
	return c.GetAdminsWithContext(context.Background(), opts...)
}

// GetAdminsWithContext performs GetAdmins with cancellation throughout the request.
func (c *AdminClient) GetAdminsWithContext(ctx context.Context, opts ...AdminOption) ([]*linkedca.Admin, error) {
	if err := adminRequestContext(ctx); err != nil {
		return nil, err
	}

	return collectAdminPages(opts, func(cursor string, limit int) ([]*linkedca.Admin, string, error) {
		page, err := c.GetAdminsPaginateWithContext(ctx, WithAdminCursor(cursor), WithAdminLimit(limit))
		if err != nil {
			return nil, "", err
		}
		return page.Admins, page.NextCursor, nil
	})
}

// CreateAdmin performs the POST /admin/admins request to the CA.
func (c *AdminClient) CreateAdmin(createAdminRequest *adminAPI.CreateAdminRequest) (*linkedca.Admin, error) {
	return c.CreateAdminWithContext(context.Background(), createAdminRequest)
}

// CreateAdminWithContext performs CreateAdmin with cancellation throughout the request.
func (c *AdminClient) CreateAdminWithContext(ctx context.Context, createAdminRequest *adminAPI.CreateAdminRequest) (*linkedca.Admin, error) {
	if err := adminRequestContext(ctx); err != nil {
		return nil, err
	}
	if createAdminRequest == nil {
		return nil, errors.New("invalid administrator request parameters")
	}

	body, err := json.Marshal(createAdminRequest)
	if err != nil {
		return nil, errs.Wrap(http.StatusInternalServerError, err, "error marshaling request")
	}
	u := c.endpoint.ResolveReference(&url.URL{Path: "/admin/admins"})
	tok, err := c.generateAdminToken(u)
	if err != nil {
		return nil, errors.Wrapf(err, "error generating admin token")
	}
	req, err := http.NewRequestWithContext(ctx, "POST", u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, errors.Wrapf(err, "create GET %s request failed", u)
	}
	req.Header.Add("Authorization", tok)
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, clientError(err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, readAdminError(resp.Body)
	}
	var adm = new(linkedca.Admin)
	if err := readProtoJSON(resp.Body, adm); err != nil {
		return nil, errors.Wrapf(err, "error reading %s", u)
	}
	if adm.Id == "" || adm.Subject != createAdminRequest.Subject || adm.Type != createAdminRequest.Type {
		return nil, errors.New("unexpected administrator response")
	}
	return adm, nil
}

// RemoveAdmin performs the DELETE /admin/admins/{id} request to the CA.
func (c *AdminClient) RemoveAdmin(id string) error {
	return c.RemoveAdminWithContext(context.Background(), id)
}

// RemoveAdminWithContext performs RemoveAdmin with cancellation throughout the request.
func (c *AdminClient) RemoveAdminWithContext(ctx context.Context, id string) error {
	if err := adminRequestContext(ctx); err != nil {
		return err
	}
	if !validAdminSegment(id) {
		return errors.New("invalid administrator request parameters")
	}

	u := c.endpoint.ResolveReference(&url.URL{Path: path.Join(adminURLPrefix, "admins", id)})
	tok, err := c.generateAdminToken(u)
	if err != nil {
		return errors.Wrapf(err, "error generating admin token")
	}
	req, err := http.NewRequestWithContext(ctx, "DELETE", u.String(), http.NoBody)
	if err != nil {
		return errors.Wrapf(err, "create DELETE %s request failed", u)
	}
	req.Header.Add("Authorization", tok)
	resp, err := c.client.Do(req)
	if err != nil {
		return clientError(err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return readAdminError(resp.Body)
	}
	return resp.Body.Close()
}

// UpdateAdmin performs the PATCH /admin/admins/{id} request to the CA.
func (c *AdminClient) UpdateAdmin(id string, uar *adminAPI.UpdateAdminRequest) (*linkedca.Admin, error) {
	return c.UpdateAdminWithContext(context.Background(), id, uar)
}

// UpdateAdminWithContext performs UpdateAdmin with cancellation throughout the request.
func (c *AdminClient) UpdateAdminWithContext(ctx context.Context, id string, uar *adminAPI.UpdateAdminRequest) (*linkedca.Admin, error) {
	if err := adminRequestContext(ctx); err != nil {
		return nil, err
	}
	if !validAdminSegment(id) || uar == nil {
		return nil, errors.New("invalid administrator request parameters")
	}

	body, err := json.Marshal(uar)
	if err != nil {
		return nil, errs.Wrap(http.StatusInternalServerError, err, "error marshaling request")
	}
	u := c.endpoint.ResolveReference(&url.URL{Path: path.Join(adminURLPrefix, "admins", id)})
	tok, err := c.generateAdminToken(u)
	if err != nil {
		return nil, errors.Wrapf(err, "error generating admin token")
	}
	req, err := http.NewRequestWithContext(ctx, "PATCH", u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, errors.Wrapf(err, "create PATCH %s request failed", u)
	}
	req.Header.Add("Authorization", tok)
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, clientError(err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, readAdminError(resp.Body)
	}
	var adm = new(linkedca.Admin)
	if err := readProtoJSON(resp.Body, adm); err != nil {
		return nil, errors.Wrapf(err, "error reading %s", u)
	}
	if adm.Id != id || adm.Type != uar.Type {
		return nil, errors.New("unexpected administrator response")
	}
	return adm, nil
}

// GetProvisioner performs the GET /admin/provisioners/{name} request to the CA.
func (c *AdminClient) GetProvisioner(opts ...ProvisionerOption) (*linkedca.Provisioner, error) {
	return c.GetProvisionerWithContext(context.Background(), opts...)
}

// GetProvisionerWithContext performs GetProvisioner with cancellation throughout the request.
func (c *AdminClient) GetProvisionerWithContext(ctx context.Context, opts ...ProvisionerOption) (*linkedca.Provisioner, error) {
	if err := adminRequestContext(ctx); err != nil {
		return nil, err
	}

	var retried bool
	o := new(ProvisionerOptions)
	if err := o.Apply(opts); err != nil {
		return nil, err
	}
	var u *url.URL
	switch {
	case o.ID != "":
		u = c.endpoint.ResolveReference(&url.URL{
			Path:     "/admin/provisioners/id",
			RawQuery: o.rawQuery(),
		})
	case o.Name != "":
		if !validAdminSegment(o.Name) {
			return nil, errors.New("invalid provisioner name")
		}
		u = c.endpoint.ResolveReference(&url.URL{Path: path.Join(adminURLPrefix, "provisioners", o.Name)})
	default:
		return nil, errors.New("must set either name or id in method options")
	}

retry:
	tok, err := c.generateAdminToken(u)
	if err != nil {
		return nil, errors.Wrapf(err, "error generating admin token")
	}
	req, err := http.NewRequestWithContext(ctx, "GET", u.String(), http.NoBody)
	if err != nil {
		return nil, errors.Wrapf(err, "create GET %s request failed", u)
	}
	req.Header.Add("Authorization", tok)
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, clientError(err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		if resp.StatusCode >= http.StatusBadRequest && ctx.Err() == nil && !retried && c.retryOnError(resp) {
			retried = true
			goto retry
		}
		return nil, readAdminError(resp.Body)
	}
	var prov = new(linkedca.Provisioner)
	if err := readProtoJSON(resp.Body, prov); err != nil {
		return nil, errors.Wrapf(err, "error reading %s", u)
	}
	if prov.Id == "" || o.ID != "" && prov.Id != o.ID || o.ID == "" && prov.Name != o.Name {
		return nil, errors.New("unexpected provisioner response")
	}
	return prov, nil
}

// GetProvisionersPaginate performs the GET /admin/provisioners request to the CA.
func (c *AdminClient) GetProvisionersPaginate(opts ...ProvisionerOption) (*adminAPI.GetProvisionersResponse, error) {
	return c.GetProvisionersPaginateWithContext(context.Background(), opts...)
}

// GetProvisionersPaginateWithContext performs GetProvisionersPaginate with cancellation throughout the request.
func (c *AdminClient) GetProvisionersPaginateWithContext(ctx context.Context, opts ...ProvisionerOption) (*adminAPI.GetProvisionersResponse, error) {
	if err := adminRequestContext(ctx); err != nil {
		return nil, err
	}

	var retried bool
	o := new(ProvisionerOptions)
	if err := o.Apply(opts); err != nil {
		return nil, err
	}
	u := c.endpoint.ResolveReference(&url.URL{
		Path:     "/admin/provisioners",
		RawQuery: o.rawQuery(),
	})

retry:
	tok, err := c.generateAdminToken(u)
	if err != nil {
		return nil, errors.Wrapf(err, "error generating admin token")
	}
	req, err := http.NewRequestWithContext(ctx, "GET", u.String(), http.NoBody)
	if err != nil {
		return nil, errors.Wrapf(err, "create GET %s request failed", u)
	}
	req.Header.Add("Authorization", tok)
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, clientError(err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		if resp.StatusCode >= http.StatusBadRequest && ctx.Err() == nil && !retried && c.retryOnError(resp) {
			retried = true
			goto retry
		}
		return nil, readAdminError(resp.Body)
	}
	var body = new(adminAPI.GetProvisionersResponse)
	if err := readJSON(resp.Body, body); err != nil {
		return nil, errors.Wrapf(err, "error reading %s", u)
	}
	return body, nil
}

// GetProvisioners follows GET /admin/provisioners from the initial cursor
// until all provisioners have been read or a positive total limit is reached.
func (c *AdminClient) GetProvisioners(opts ...AdminOption) (provisioner.List, error) {
	return c.GetProvisionersWithContext(context.Background(), opts...)
}

// GetProvisionersWithContext performs GetProvisioners with cancellation throughout the request.
func (c *AdminClient) GetProvisionersWithContext(ctx context.Context, opts ...AdminOption) (provisioner.List, error) {
	if err := adminRequestContext(ctx); err != nil {
		return nil, err
	}

	return collectAdminPages(opts, func(cursor string, limit int) ([]provisioner.Interface, string, error) {
		page, err := c.GetProvisionersPaginateWithContext(ctx, WithProvisionerCursor(cursor), WithProvisionerLimit(limit))
		if err != nil {
			return nil, "", err
		}
		return page.Provisioners, page.NextCursor, nil
	})
}

func collectAdminPages[T any](opts []AdminOption, fetch func(string, int) ([]T, string, error)) ([]T, error) {
	var o adminOptions
	if err := o.apply(opts); err != nil {
		return nil, err
	}
	const pageSize = 100
	seen := make(map[string]bool)
	results := []T{}
	for {
		if seen[o.cursor] {
			return nil, errors.New("repeated administrative list cursor")
		}
		seen[o.cursor] = true
		limit := pageSize
		if o.limit > 0 {
			limit = min(limit, o.limit-len(results))
		}
		items, next, err := fetch(o.cursor, limit)
		if err != nil {
			return nil, err
		}
		if len(items) > limit || (next != "" && len(items) == 0) {
			return nil, errors.New("invalid administrative list page")
		}
		results = append(results, items...)
		if next == "" || (o.limit > 0 && len(results) == o.limit) {
			return results, nil
		}
		o.cursor = next
	}
}

// RemoveProvisioner performs the DELETE /admin/provisioners/{name} request to the CA.
func (c *AdminClient) RemoveProvisioner(opts ...ProvisionerOption) error {
	return c.RemoveProvisionerWithContext(context.Background(), opts...)
}

// RemoveProvisionerWithContext performs RemoveProvisioner with cancellation throughout the request.
func (c *AdminClient) RemoveProvisionerWithContext(ctx context.Context, opts ...ProvisionerOption) error {
	if err := adminRequestContext(ctx); err != nil {
		return err
	}

	var u *url.URL

	o := new(ProvisionerOptions)
	if err := o.Apply(opts); err != nil {
		return err
	}

	switch {
	case o.ID != "":
		u = c.endpoint.ResolveReference(&url.URL{
			Path:     path.Join(adminURLPrefix, "provisioners/id"),
			RawQuery: o.rawQuery(),
		})
	case o.Name != "":
		if !validAdminSegment(o.Name) {
			return errors.New("invalid provisioner name")
		}
		u = c.endpoint.ResolveReference(&url.URL{Path: path.Join(adminURLPrefix, "provisioners", o.Name)})
	default:
		return errors.New("must set either name or id in method options")
	}
	tok, err := c.generateAdminToken(u)
	if err != nil {
		return errors.Wrapf(err, "error generating admin token")
	}
	req, err := http.NewRequestWithContext(ctx, "DELETE", u.String(), http.NoBody)
	if err != nil {
		return errors.Wrapf(err, "create DELETE %s request failed", u)
	}
	req.Header.Add("Authorization", tok)
	if o.ProfileRevision != "" {
		req.Header.Set("If-Match", strconv.Quote(o.ProfileRevision))
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return clientError(err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return readAdminError(resp.Body)
	}
	return resp.Body.Close()
}

// CreateProvisioner performs the POST /admin/provisioners request to the CA.
func (c *AdminClient) CreateProvisioner(prov *linkedca.Provisioner) (*linkedca.Provisioner, error) {
	return c.CreateProvisionerWithContext(context.Background(), prov)
}

// CreateProvisionerWithContext performs CreateProvisioner with cancellation throughout the request.
func (c *AdminClient) CreateProvisionerWithContext(ctx context.Context, prov *linkedca.Provisioner) (*linkedca.Provisioner, error) {
	if err := adminRequestContext(ctx); err != nil {
		return nil, err
	}
	if prov == nil {
		return nil, errors.New("invalid administrator request parameters")
	}

	body, err := protojson.Marshal(prov)
	if err != nil {
		return nil, errs.Wrap(http.StatusInternalServerError, err, "error marshaling request")
	}
	u := c.endpoint.ResolveReference(&url.URL{Path: path.Join(adminURLPrefix, "provisioners")})
	tok, err := c.generateAdminToken(u)
	if err != nil {
		return nil, errors.Wrapf(err, "error generating admin token")
	}
	req, err := http.NewRequestWithContext(ctx, "POST", u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, errors.Wrapf(err, "create POST %s request failed", u)
	}
	req.Header.Add("Authorization", tok)
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, clientError(err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, readAdminError(resp.Body)
	}
	var nuProv = new(linkedca.Provisioner)
	if err := readProtoJSON(resp.Body, nuProv); err != nil {
		return nil, errors.Wrapf(err, "error reading %s", u)
	}
	if err := verifyProfileResponse(prov, nuProv); err != nil {
		return nil, err
	}
	return nuProv, nil
}

// UpdateProvisioner performs the PUT /admin/provisioners/{name} request to the CA.
func (c *AdminClient) UpdateProvisioner(name string, prov *linkedca.Provisioner) error {
	return c.UpdateProvisionerWithContext(context.Background(), name, prov)
}

// UpdateProvisionerWithContext performs UpdateProvisioner with cancellation throughout the request.
func (c *AdminClient) UpdateProvisionerWithContext(ctx context.Context, name string, prov *linkedca.Provisioner) error {
	if err := adminRequestContext(ctx); err != nil {
		return err
	}
	if !validAdminSegment(name) || prov == nil {
		return errors.New("invalid administrator request parameters")
	}

	body, err := protojson.Marshal(prov)
	if err != nil {
		return errs.Wrap(http.StatusInternalServerError, err, "error marshaling request")
	}
	u := c.endpoint.ResolveReference(&url.URL{Path: path.Join(adminURLPrefix, "provisioners", name)})
	tok, err := c.generateAdminToken(u)
	if err != nil {
		return errors.Wrapf(err, "error generating admin token")
	}
	req, err := http.NewRequestWithContext(ctx, "PUT", u.String(), bytes.NewReader(body))
	if err != nil {
		return errors.Wrapf(err, "create PUT %s request failed", u)
	}
	req.Header.Add("Authorization", tok)
	resp, err := c.client.Do(req)
	if err != nil {
		return clientError(err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return readAdminError(resp.Body)
	}
	updated := new(linkedca.Provisioner)
	if err := readProtoJSON(resp.Body, updated); err != nil {
		return errors.Wrap(err, "cannot verify profile policy response")
	}
	if err := verifyProfileResponse(prov, updated); err != nil {
		return err
	}
	prov.Details = updated.Details
	return nil
}

// GetExternalAccountKeysPaginate returns a page from the GET /admin/acme/eab request to the CA.
func (c *AdminClient) GetExternalAccountKeysPaginate(provisionerName, reference string, opts ...AdminOption) (*adminAPI.GetExternalAccountKeysResponse, error) {
	return c.GetExternalAccountKeysPaginateWithContext(context.Background(), provisionerName, reference, opts...)
}

// MaxExternalAccountKeyPageSize matches the administrative EAB API.
const MaxExternalAccountKeyPageSize = 32

// GetExternalAccountKeysPaginateWithContext performs GetExternalAccountKeysPaginate with cancellation throughout the request.
func (c *AdminClient) GetExternalAccountKeysPaginateWithContext(ctx context.Context, provisionerName, reference string, opts ...AdminOption) (*adminAPI.GetExternalAccountKeysResponse, error) {
	if err := adminRequestContext(ctx); err != nil {
		return nil, err
	}
	if !validAdminSegment(provisionerName) || reference != "" && !validAdminSegment(reference) {
		return nil, errors.New("invalid administrator request parameters")
	}

	var retried bool
	o := new(adminOptions)
	if err := o.apply(opts); err != nil {
		return nil, err
	}
	if o.limit > MaxExternalAccountKeyPageSize || len(o.cursor) > 255 {
		return nil, errors.New("invalid external account page bounds")
	}
	p := path.Join(adminURLPrefix, "acme/eab", provisionerName)
	if reference != "" {
		p = path.Join(p, "/", reference)
	}
	u := c.endpoint.ResolveReference(&url.URL{
		Path:     p,
		RawQuery: o.rawQuery(),
	})

retry:
	tok, err := c.generateAdminToken(u)
	if err != nil {
		return nil, errors.Wrapf(err, "error generating admin token")
	}
	req, err := http.NewRequestWithContext(ctx, "GET", u.String(), http.NoBody)
	if err != nil {
		return nil, errors.Wrapf(err, "create GET %s request failed", u)
	}
	req.Header.Add("Authorization", tok)
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, clientError(err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		if resp.StatusCode >= http.StatusBadRequest && ctx.Err() == nil && !retried && c.retryOnError(resp) {
			retried = true
			goto retry
		}
		return nil, readAdminError(resp.Body)
	}
	if reference != "" {
		key := new(linkedca.EABKey)
		if err := readProtoJSON(resp.Body, key); err != nil {
			return nil, errors.Wrapf(err, "error reading %s", u)
		}
		if key.Reference != reference || key.Id == "" || len(key.HmacKey) != 0 {
			return nil, errors.New("unexpected external account key response")
		}
		return &adminAPI.GetExternalAccountKeysResponse{
			EAKs: []*linkedca.EABKey{key},
		}, nil
	}
	var body = new(adminAPI.GetExternalAccountKeysResponse)
	if err := readJSON(resp.Body, body); err != nil {
		return nil, errors.Wrapf(err, "error reading %s", u)
	}
	if len(body.EAKs) > MaxExternalAccountKeyPageSize || o.limit > 0 && len(body.EAKs) > o.limit || len(body.NextCursor) > 255 || body.NextCursor != "" && (body.NextCursor == o.cursor || len(body.EAKs) == 0) {
		return nil, errors.New("invalid external account page")
	}
	for _, key := range body.EAKs {
		if key == nil || key.Id == "" || len(key.HmacKey) != 0 {
			return nil, errors.New("invalid external account listing")
		}
	}
	return body, nil
}

// CreateExternalAccountKey performs the POST /admin/acme/eab request to the CA.
func (c *AdminClient) CreateExternalAccountKey(provisionerName string, eakRequest *adminAPI.CreateExternalAccountKeyRequest) (*linkedca.EABKey, error) {
	return c.CreateExternalAccountKeyWithContext(context.Background(), provisionerName, eakRequest)
}

// CreateExternalAccountKeyWithContext performs CreateExternalAccountKey with cancellation throughout the request.
func (c *AdminClient) CreateExternalAccountKeyWithContext(ctx context.Context, provisionerName string, eakRequest *adminAPI.CreateExternalAccountKeyRequest) (*linkedca.EABKey, error) {
	if err := adminRequestContext(ctx); err != nil {
		return nil, err
	}
	if !validAdminSegment(provisionerName) || eakRequest == nil {
		return nil, errors.New("invalid administrator request parameters")
	}

	body, err := json.Marshal(eakRequest)
	if err != nil {
		return nil, errs.Wrap(http.StatusInternalServerError, err, "error marshaling request")
	}
	u := c.endpoint.ResolveReference(&url.URL{Path: path.Join(adminURLPrefix, "acme/eab/", provisionerName)})
	tok, err := c.generateAdminToken(u)
	if err != nil {
		return nil, errors.Wrapf(err, "error generating admin token")
	}
	req, err := http.NewRequestWithContext(ctx, "POST", u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, errors.Wrapf(err, "create POST %s request failed", u)
	}
	req.Header.Add("Authorization", tok)
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, clientError(err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, readAdminError(resp.Body)
	}
	var eabKey = new(linkedca.EABKey)
	if err := readProtoJSON(resp.Body, eabKey); err != nil {
		return nil, errors.Wrapf(err, "error reading %s", u)
	}
	return eabKey, nil
}

// RemoveExternalAccountKey performs the DELETE /admin/acme/eab/{prov}/{key_id} request to the CA.
func (c *AdminClient) RemoveExternalAccountKey(provisionerName, keyID string) error {
	return c.RemoveExternalAccountKeyWithContext(context.Background(), provisionerName, keyID)
}

// RemoveExternalAccountKeyWithContext performs RemoveExternalAccountKey with cancellation throughout the request.
func (c *AdminClient) RemoveExternalAccountKeyWithContext(ctx context.Context, provisionerName, keyID string) error {
	if err := adminRequestContext(ctx); err != nil {
		return err
	}
	if !validAdminSegment(provisionerName) || !validAdminSegment(keyID) {
		return errors.New("invalid administrator request parameters")
	}

	u := c.endpoint.ResolveReference(&url.URL{Path: path.Join(adminURLPrefix, "acme/eab", provisionerName, "/", keyID)})
	tok, err := c.generateAdminToken(u)
	if err != nil {
		return errors.Wrapf(err, "error generating admin token")
	}
	req, err := http.NewRequestWithContext(ctx, "DELETE", u.String(), http.NoBody)
	if err != nil {
		return errors.Wrapf(err, "create DELETE %s request failed", u)
	}
	req.Header.Add("Authorization", tok)
	resp, err := c.client.Do(req)
	if err != nil {
		return clientError(err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return readAdminError(resp.Body)
	}
	return resp.Body.Close()
}

func (c *AdminClient) GetAuthorityPolicy() (*linkedca.Policy, error) {
	return c.GetAuthorityPolicyWithContext(context.Background())
}

// GetAuthorityPolicyWithContext performs GetAuthorityPolicy with cancellation throughout the request.
func (c *AdminClient) GetAuthorityPolicyWithContext(ctx context.Context) (*linkedca.Policy, error) {
	if err := adminRequestContext(ctx); err != nil {
		return nil, err
	}

	var retried bool
	u := c.endpoint.ResolveReference(&url.URL{Path: path.Join(adminURLPrefix, "policy")})

retry:
	tok, err := c.generateAdminToken(u)
	if err != nil {
		return nil, fmt.Errorf("error generating admin token: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("creating GET %s request failed: %w", u, err)
	}
	req.Header.Add("Authorization", tok)
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, clientError(err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		if resp.StatusCode >= http.StatusBadRequest && ctx.Err() == nil && !retried && c.retryOnError(resp) {
			retried = true
			goto retry
		}
		return nil, readAdminError(resp.Body)
	}
	var policy = new(linkedca.Policy)
	if err := readProtoJSON(resp.Body, policy); err != nil {
		return nil, fmt.Errorf("error reading %s: %w", u, err)
	}
	return policy, nil
}

func (c *AdminClient) CreateAuthorityPolicy(p *linkedca.Policy) (*linkedca.Policy, error) {
	return c.CreateAuthorityPolicyWithContext(context.Background(), p)
}

// CreateAuthorityPolicyWithContext performs CreateAuthorityPolicy with cancellation throughout the request.
func (c *AdminClient) CreateAuthorityPolicyWithContext(ctx context.Context, p *linkedca.Policy) (*linkedca.Policy, error) {
	if err := adminRequestContext(ctx); err != nil {
		return nil, err
	}
	if p == nil {
		return nil, errors.New("invalid administrator request parameters")
	}

	body, err := protojson.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("error marshaling request: %w", err)
	}
	u := c.endpoint.ResolveReference(&url.URL{Path: path.Join(adminURLPrefix, "policy")})
	tok, err := c.generateAdminToken(u)
	if err != nil {
		return nil, fmt.Errorf("error generating admin token: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("creating POST %s request failed: %w", u, err)
	}
	req.Header.Add("Authorization", tok)
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, clientError(err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, readAdminError(resp.Body)
	}
	var policy = new(linkedca.Policy)
	if err := readProtoJSON(resp.Body, policy); err != nil {
		return nil, fmt.Errorf("error reading %s: %w", u, err)
	}
	return policy, nil
}

func (c *AdminClient) UpdateAuthorityPolicy(p *linkedca.Policy) (*linkedca.Policy, error) {
	return c.UpdateAuthorityPolicyWithContext(context.Background(), p)
}

// UpdateAuthorityPolicyWithContext performs UpdateAuthorityPolicy with cancellation throughout the request.
func (c *AdminClient) UpdateAuthorityPolicyWithContext(ctx context.Context, p *linkedca.Policy) (*linkedca.Policy, error) {
	if err := adminRequestContext(ctx); err != nil {
		return nil, err
	}
	if p == nil {
		return nil, errors.New("invalid administrator request parameters")
	}

	body, err := protojson.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("error marshaling request: %w", err)
	}
	u := c.endpoint.ResolveReference(&url.URL{Path: path.Join(adminURLPrefix, "policy")})
	tok, err := c.generateAdminToken(u)
	if err != nil {
		return nil, fmt.Errorf("error generating admin token: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("creating PUT %s request failed: %w", u, err)
	}
	req.Header.Add("Authorization", tok)
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, clientError(err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, readAdminError(resp.Body)
	}
	var policy = new(linkedca.Policy)
	if err := readProtoJSON(resp.Body, policy); err != nil {
		return nil, fmt.Errorf("error reading %s: %w", u, err)
	}
	return policy, nil
}

func (c *AdminClient) RemoveAuthorityPolicy() error {
	return c.RemoveAuthorityPolicyWithContext(context.Background())
}

// RemoveAuthorityPolicyWithContext performs RemoveAuthorityPolicy with cancellation throughout the request.
func (c *AdminClient) RemoveAuthorityPolicyWithContext(ctx context.Context) error {
	if err := adminRequestContext(ctx); err != nil {
		return err
	}

	u := c.endpoint.ResolveReference(&url.URL{Path: path.Join(adminURLPrefix, "policy")})
	tok, err := c.generateAdminToken(u)
	if err != nil {
		return fmt.Errorf("error generating admin token: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, u.String(), http.NoBody)
	if err != nil {
		return fmt.Errorf("creating DELETE %s request failed: %w", u, err)
	}
	req.Header.Add("Authorization", tok)
	resp, err := c.client.Do(req)
	if err != nil {
		return clientError(err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return readAdminError(resp.Body)
	}
	return resp.Body.Close()
}

func (c *AdminClient) GetProvisionerPolicy(provisionerName string) (*linkedca.Policy, error) {
	return c.GetProvisionerPolicyWithContext(context.Background(), provisionerName)
}

// GetProvisionerPolicyWithContext performs GetProvisionerPolicy with cancellation throughout the request.
func (c *AdminClient) GetProvisionerPolicyWithContext(ctx context.Context, provisionerName string) (*linkedca.Policy, error) {
	if err := adminRequestContext(ctx); err != nil {
		return nil, err
	}
	if !validAdminSegment(provisionerName) {
		return nil, errors.New("invalid administrator request parameters")
	}

	var retried bool
	u := c.endpoint.ResolveReference(&url.URL{Path: path.Join(adminURLPrefix, "provisioners", provisionerName, "policy")})

retry:
	tok, err := c.generateAdminToken(u)
	if err != nil {
		return nil, fmt.Errorf("error generating admin token: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("creating GET %s request failed: %w", u, err)
	}
	req.Header.Add("Authorization", tok)
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, clientError(err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		if resp.StatusCode >= http.StatusBadRequest && ctx.Err() == nil && !retried && c.retryOnError(resp) {
			retried = true
			goto retry
		}
		return nil, readAdminError(resp.Body)
	}
	var policy = new(linkedca.Policy)
	if err := readProtoJSON(resp.Body, policy); err != nil {
		return nil, fmt.Errorf("error reading %s: %w", u, err)
	}
	return policy, nil
}

func (c *AdminClient) CreateProvisionerPolicy(provisionerName string, p *linkedca.Policy) (*linkedca.Policy, error) {
	return c.CreateProvisionerPolicyWithContext(context.Background(), provisionerName, p)
}

// CreateProvisionerPolicyWithContext performs CreateProvisionerPolicy with cancellation throughout the request.
func (c *AdminClient) CreateProvisionerPolicyWithContext(ctx context.Context, provisionerName string, p *linkedca.Policy) (*linkedca.Policy, error) {
	if err := adminRequestContext(ctx); err != nil {
		return nil, err
	}
	if !validAdminSegment(provisionerName) || p == nil {
		return nil, errors.New("invalid administrator request parameters")
	}

	body, err := protojson.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("error marshaling request: %w", err)
	}
	u := c.endpoint.ResolveReference(&url.URL{Path: path.Join(adminURLPrefix, "provisioners", provisionerName, "policy")})
	tok, err := c.generateAdminToken(u)
	if err != nil {
		return nil, fmt.Errorf("error generating admin token: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("creating POST %s request failed: %w", u, err)
	}
	req.Header.Add("Authorization", tok)
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, clientError(err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, readAdminError(resp.Body)
	}
	var policy = new(linkedca.Policy)
	if err := readProtoJSON(resp.Body, policy); err != nil {
		return nil, fmt.Errorf("error reading %s: %w", u, err)
	}
	return policy, nil
}

func (c *AdminClient) UpdateProvisionerPolicy(provisionerName string, p *linkedca.Policy) (*linkedca.Policy, error) {
	return c.UpdateProvisionerPolicyWithContext(context.Background(), provisionerName, p)
}

// UpdateProvisionerPolicyWithContext performs UpdateProvisionerPolicy with cancellation throughout the request.
func (c *AdminClient) UpdateProvisionerPolicyWithContext(ctx context.Context, provisionerName string, p *linkedca.Policy) (*linkedca.Policy, error) {
	if err := adminRequestContext(ctx); err != nil {
		return nil, err
	}
	if !validAdminSegment(provisionerName) || p == nil {
		return nil, errors.New("invalid administrator request parameters")
	}

	body, err := protojson.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("error marshaling request: %w", err)
	}
	u := c.endpoint.ResolveReference(&url.URL{Path: path.Join(adminURLPrefix, "provisioners", provisionerName, "policy")})
	tok, err := c.generateAdminToken(u)
	if err != nil {
		return nil, fmt.Errorf("error generating admin token: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("creating PUT %s request failed: %w", u, err)
	}
	req.Header.Add("Authorization", tok)
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, clientError(err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, readAdminError(resp.Body)
	}
	var policy = new(linkedca.Policy)
	if err := readProtoJSON(resp.Body, policy); err != nil {
		return nil, fmt.Errorf("error reading %s: %w", u, err)
	}
	return policy, nil
}

func (c *AdminClient) RemoveProvisionerPolicy(provisionerName string) error {
	return c.RemoveProvisionerPolicyWithContext(context.Background(), provisionerName)
}

// RemoveProvisionerPolicyWithContext performs RemoveProvisionerPolicy with cancellation throughout the request.
func (c *AdminClient) RemoveProvisionerPolicyWithContext(ctx context.Context, provisionerName string) error {
	if err := adminRequestContext(ctx); err != nil {
		return err
	}
	if !validAdminSegment(provisionerName) {
		return errors.New("invalid administrator request parameters")
	}

	u := c.endpoint.ResolveReference(&url.URL{Path: path.Join(adminURLPrefix, "provisioners", provisionerName, "policy")})
	tok, err := c.generateAdminToken(u)
	if err != nil {
		return fmt.Errorf("error generating admin token: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, u.String(), http.NoBody)
	if err != nil {
		return fmt.Errorf("creating DELETE %s request failed: %w", u, err)
	}
	req.Header.Add("Authorization", tok)
	resp, err := c.client.Do(req)
	if err != nil {
		return clientError(err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return readAdminError(resp.Body)
	}
	return resp.Body.Close()
}

func (c *AdminClient) GetACMEPolicy(provisionerName, reference, keyID string) (*linkedca.Policy, error) {
	return c.GetACMEPolicyWithContext(context.Background(), provisionerName, reference, keyID)
}

// GetACMEPolicyWithContext performs GetACMEPolicy with cancellation throughout the request.
func (c *AdminClient) GetACMEPolicyWithContext(ctx context.Context, provisionerName, reference, keyID string) (*linkedca.Policy, error) {
	if err := adminRequestContext(ctx); err != nil {
		return nil, err
	}
	if !validAdminSegment(provisionerName) || reference != "" && !validAdminSegment(reference) || keyID != "" && !validAdminSegment(keyID) {
		return nil, errors.New("invalid administrator request parameters")
	}

	var retried bool
	if (reference == "") == (keyID == "") {
		return nil, errors.New("select exactly one EAB key ID or reference")
	}
	var urlPath string
	switch {
	case keyID != "":
		urlPath = path.Join(adminURLPrefix, "acme", "policy", provisionerName, "key", keyID)
	default:
		urlPath = path.Join(adminURLPrefix, "acme", "policy", provisionerName, "reference", reference)
	}
	u := c.endpoint.ResolveReference(&url.URL{Path: urlPath})

retry:
	tok, err := c.generateAdminToken(u)
	if err != nil {
		return nil, fmt.Errorf("error generating admin token: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("creating GET %s request failed: %w", u, err)
	}
	req.Header.Add("Authorization", tok)
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, clientError(err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		if resp.StatusCode >= http.StatusBadRequest && ctx.Err() == nil && !retried && c.retryOnError(resp) {
			retried = true
			goto retry
		}
		return nil, readAdminError(resp.Body)
	}
	var policy = new(linkedca.Policy)
	if err := readProtoJSON(resp.Body, policy); err != nil {
		return nil, fmt.Errorf("error reading %s: %w", u, err)
	}
	return policy, nil
}

func (c *AdminClient) CreateACMEPolicy(provisionerName, reference, keyID string, p *linkedca.Policy) (*linkedca.Policy, error) {
	return c.CreateACMEPolicyWithContext(context.Background(), provisionerName, reference, keyID, p)
}

// CreateACMEPolicyWithContext performs CreateACMEPolicy with cancellation throughout the request.
func (c *AdminClient) CreateACMEPolicyWithContext(ctx context.Context, provisionerName, reference, keyID string, p *linkedca.Policy) (*linkedca.Policy, error) {
	if err := adminRequestContext(ctx); err != nil {
		return nil, err
	}
	if !validAdminSegment(provisionerName) || reference != "" && !validAdminSegment(reference) || keyID != "" && !validAdminSegment(keyID) || p == nil {
		return nil, errors.New("invalid administrator request parameters")
	}

	body, err := protojson.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("error marshaling request: %w", err)
	}
	if (reference == "") == (keyID == "") {
		return nil, errors.New("select exactly one EAB key ID or reference")
	}
	var urlPath string
	switch {
	case keyID != "":
		urlPath = path.Join(adminURLPrefix, "acme", "policy", provisionerName, "key", keyID)
	default:
		urlPath = path.Join(adminURLPrefix, "acme", "policy", provisionerName, "reference", reference)
	}
	u := c.endpoint.ResolveReference(&url.URL{Path: urlPath})
	tok, err := c.generateAdminToken(u)
	if err != nil {
		return nil, fmt.Errorf("error generating admin token: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("creating POST %s request failed: %w", u, err)
	}
	req.Header.Add("Authorization", tok)
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, clientError(err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, readAdminError(resp.Body)
	}
	var policy = new(linkedca.Policy)
	if err := readProtoJSON(resp.Body, policy); err != nil {
		return nil, fmt.Errorf("error reading %s: %w", u, err)
	}
	return policy, nil
}

func (c *AdminClient) UpdateACMEPolicy(provisionerName, reference, keyID string, p *linkedca.Policy) (*linkedca.Policy, error) {
	return c.UpdateACMEPolicyWithContext(context.Background(), provisionerName, reference, keyID, p)
}

// UpdateACMEPolicyWithContext performs UpdateACMEPolicy with cancellation throughout the request.
func (c *AdminClient) UpdateACMEPolicyWithContext(ctx context.Context, provisionerName, reference, keyID string, p *linkedca.Policy) (*linkedca.Policy, error) {
	if err := adminRequestContext(ctx); err != nil {
		return nil, err
	}
	if !validAdminSegment(provisionerName) || reference != "" && !validAdminSegment(reference) || keyID != "" && !validAdminSegment(keyID) || p == nil {
		return nil, errors.New("invalid administrator request parameters")
	}

	body, err := protojson.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("error marshaling request: %w", err)
	}
	if (reference == "") == (keyID == "") {
		return nil, errors.New("select exactly one EAB key ID or reference")
	}
	var urlPath string
	switch {
	case keyID != "":
		urlPath = path.Join(adminURLPrefix, "acme", "policy", provisionerName, "key", keyID)
	default:
		urlPath = path.Join(adminURLPrefix, "acme", "policy", provisionerName, "reference", reference)
	}
	u := c.endpoint.ResolveReference(&url.URL{Path: urlPath})
	tok, err := c.generateAdminToken(u)
	if err != nil {
		return nil, fmt.Errorf("error generating admin token: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("creating PUT %s request failed: %w", u, err)
	}
	req.Header.Add("Authorization", tok)
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, clientError(err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, readAdminError(resp.Body)
	}
	var policy = new(linkedca.Policy)
	if err := readProtoJSON(resp.Body, policy); err != nil {
		return nil, fmt.Errorf("error reading %s: %w", u, err)
	}
	return policy, nil
}

func (c *AdminClient) RemoveACMEPolicy(provisionerName, reference, keyID string) error {
	return c.RemoveACMEPolicyWithContext(context.Background(), provisionerName, reference, keyID)
}

// RemoveACMEPolicyWithContext performs RemoveACMEPolicy with cancellation throughout the request.
func (c *AdminClient) RemoveACMEPolicyWithContext(ctx context.Context, provisionerName, reference, keyID string) error {
	if err := adminRequestContext(ctx); err != nil {
		return err
	}
	if !validAdminSegment(provisionerName) || reference != "" && !validAdminSegment(reference) || keyID != "" && !validAdminSegment(keyID) {
		return errors.New("invalid administrator request parameters")
	}

	if (reference == "") == (keyID == "") {
		return errors.New("select exactly one EAB key ID or reference")
	}
	var urlPath string
	switch {
	case keyID != "":
		urlPath = path.Join(adminURLPrefix, "acme", "policy", provisionerName, "key", keyID)
	default:
		urlPath = path.Join(adminURLPrefix, "acme", "policy", provisionerName, "reference", reference)
	}
	u := c.endpoint.ResolveReference(&url.URL{Path: urlPath})
	tok, err := c.generateAdminToken(u)
	if err != nil {
		return fmt.Errorf("error generating admin token: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, u.String(), http.NoBody)
	if err != nil {
		return fmt.Errorf("creating DELETE %s request failed: %w", u, err)
	}
	req.Header.Add("Authorization", tok)
	resp, err := c.client.Do(req)
	if err != nil {
		return clientError(err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return readAdminError(resp.Body)
	}
	return resp.Body.Close()
}

func (c *AdminClient) CreateProvisionerWebhook(provisionerName string, wh *linkedca.Webhook) (*linkedca.Webhook, error) {
	return c.CreateProvisionerWebhookWithContext(context.Background(), provisionerName, wh)
}

// CreateProvisionerWebhookWithContext performs CreateProvisionerWebhook with cancellation throughout the request.
func (c *AdminClient) CreateProvisionerWebhookWithContext(ctx context.Context, provisionerName string, wh *linkedca.Webhook) (*linkedca.Webhook, error) {
	if err := adminRequestContext(ctx); err != nil {
		return nil, err
	}
	if !validAdminSegment(provisionerName) || wh == nil || !validAdminSegment(wh.Name) {
		return nil, errors.New("invalid administrator request parameters")
	}

	body, err := protojson.Marshal(wh)
	if err != nil {
		return nil, fmt.Errorf("error marshaling request: %w", err)
	}
	u := c.endpoint.ResolveReference(&url.URL{Path: path.Join(adminURLPrefix, "provisioners", provisionerName, "webhooks")})
	tok, err := c.generateAdminToken(u)
	if err != nil {
		return nil, fmt.Errorf("error generating admin token: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("creating POST %s request failed: %w", u, err)
	}
	req.Header.Add("Authorization", tok)
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, clientError(err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, readAdminError(resp.Body)
	}
	var webhook = new(linkedca.Webhook)
	if err := readProtoJSON(resp.Body, webhook); err != nil {
		return nil, fmt.Errorf("error reading %s: %w", u, err)
	}
	if webhook.Name != wh.Name {
		return nil, errors.New("unexpected webhook response")
	}
	return webhook, nil
}

func (c *AdminClient) UpdateProvisionerWebhook(provisionerName string, wh *linkedca.Webhook) (*linkedca.Webhook, error) {
	return c.UpdateProvisionerWebhookWithContext(context.Background(), provisionerName, wh)
}

// UpdateProvisionerWebhookWithContext performs UpdateProvisionerWebhook with cancellation throughout the request.
func (c *AdminClient) UpdateProvisionerWebhookWithContext(ctx context.Context, provisionerName string, wh *linkedca.Webhook) (*linkedca.Webhook, error) {
	if err := adminRequestContext(ctx); err != nil {
		return nil, err
	}
	if !validAdminSegment(provisionerName) || wh == nil || !validAdminSegment(wh.Name) {
		return nil, errors.New("invalid administrator request parameters")
	}

	body, err := protojson.Marshal(wh)
	if err != nil {
		return nil, fmt.Errorf("error marshaling request: %w", err)
	}
	u := c.endpoint.ResolveReference(&url.URL{Path: path.Join(adminURLPrefix, "provisioners", provisionerName, "webhooks", wh.Name)})
	tok, err := c.generateAdminToken(u)
	if err != nil {
		return nil, fmt.Errorf("error generating admin token: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("creating PUT %s request failed: %w", u, err)
	}
	req.Header.Add("Authorization", tok)
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, clientError(err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, readAdminError(resp.Body)
	}
	var webhook = new(linkedca.Webhook)
	if err := readProtoJSON(resp.Body, webhook); err != nil {
		return nil, fmt.Errorf("error reading %s: %w", u, err)
	}
	if webhook.Name != wh.Name {
		return nil, errors.New("unexpected webhook response")
	}
	return webhook, nil
}

func (c *AdminClient) DeleteProvisionerWebhook(provisionerName, webhookName string) error {
	return c.DeleteProvisionerWebhookWithContext(context.Background(), provisionerName, webhookName)
}

// DeleteProvisionerWebhookWithContext performs DeleteProvisionerWebhook with cancellation throughout the request.
func (c *AdminClient) DeleteProvisionerWebhookWithContext(ctx context.Context, provisionerName, webhookName string) error {
	if err := adminRequestContext(ctx); err != nil {
		return err
	}
	if !validAdminSegment(provisionerName) || !validAdminSegment(webhookName) {
		return errors.New("invalid administrator request parameters")
	}

	u := c.endpoint.ResolveReference(&url.URL{Path: path.Join(adminURLPrefix, "provisioners", provisionerName, "webhooks", webhookName)})
	tok, err := c.generateAdminToken(u)
	if err != nil {
		return fmt.Errorf("error generating admin token: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, u.String(), http.NoBody)
	if err != nil {
		return fmt.Errorf("creating DELETE %s request failed: %w", u, err)
	}
	req.Header.Add("Authorization", tok)
	resp, err := c.client.Do(req)
	if err != nil {
		return clientError(err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return readAdminError(resp.Body)
	}
	return resp.Body.Close()
}

func readAdminError(r io.ReadCloser) error {
	// TODO: not all errors can be read (i.e. 404); seems to be a bigger issue
	defer r.Close()
	adminErr := new(AdminClientError)
	if err := json.NewDecoder(r).Decode(adminErr); err != nil {
		return err
	}
	return adminErr
}

func adminRequestContext(ctx context.Context) error {
	if ctx == nil {
		return errors.New("missing administrator request context")
	}
	return ctx.Err()
}

// The SDK accepts a single path component, never a path or a pre-escaped
// reference. Keep query-only identifiers under url.Values instead.
func validAdminSegment(value string) bool {
	return value != "" && value != "." && value != ".." && !strings.ContainsAny(value, "/\\%") && strings.IndexFunc(value, unicode.IsControl) < 0
}
