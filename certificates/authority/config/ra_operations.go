// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	cas "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/rajson"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/google/uuid"
	"github.com/smallstep/nosql"
)

// RAOperationsConfig is opt-in and applies only to the dedicated API routes.
// This JWK is never installed in the ordinary provisioner collection.
type RAOperationsConfig struct {
	Origin               string      `json:"origin"`
	Witness              string      `json:"witness"`
	Provisioner          string      `json:"provisioner"`
	Key                  RAPublicKey `json:"key"`
	MaxOperations        int         `json:"maxOperations"`
	MaxConcurrent        int         `json:"maxConcurrent"`
	MaxTokenSeconds      int         `json:"maxTokenSeconds"`
	MaxClockSkewSeconds  int         `json:"maxClockSkewSeconds"`
	Grants               []RAGrant   `json:"grants"`
	AuthorizationWebhook *RAWebhook  `json:"authorizationWebhook,omitempty"`
}

// RAWebhook is an optional, single-attempt authorization gate. The only
// trusted server root is the public DER configured here, in base64url.
type RAWebhook struct {
	URL            string `json:"url"`
	Root           string `json:"rootDER"`
	TimeoutSeconds int    `json:"timeoutSeconds"`
}

func (w *RAWebhook) TrustRoot() (*x509.Certificate, error) {
	if w == nil || w.TimeoutSeconds < 1 || w.TimeoutSeconds > 60 || len(w.URL) > 2048 || len(w.Root) > 64<<10 {
		return nil, errRAConfig
	}
	u, e := url.Parse(w.URL)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path == "" || u.RawPath != "" ||
		path.Clean(u.Path) != u.Path || strings.ContainsAny(w.URL, "%?#\\") || strings.Contains(u.Path, "//") ||
		w.URL != "https://"+u.Host+u.Path {
		return nil, errRAConfig
	}
	if strings.HasSuffix(u.Host, ":") {
		return nil, errRAConfig
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 || strconv.FormatUint(n, 10) != port {
			return nil, errRAConfig
		}
	}
	raw, e := base64.RawURLEncoding.Strict().DecodeString(w.Root)
	if e != nil || base64.RawURLEncoding.EncodeToString(raw) != w.Root {
		return nil, errRAConfig
	}
	root, e := x509.ParseCertificate(raw)
	if e != nil || !root.IsCA || !root.BasicConstraintsValid || root.CheckSignatureFrom(root) != nil {
		return nil, errRAConfig
	}
	return root, nil
}

// RAPublicKey accepts public verification coordinates only.
type RAPublicKey struct {
	Type      string `json:"kty"`
	ID        string `json:"kid"`
	Algorithm string `json:"alg"`
	Use       string `json:"use,omitempty"`
	Curve     string `json:"crv,omitempty"`
	X         string `json:"x,omitempty"`
	Y         string `json:"y,omitempty"`
	N         string `json:"n,omitempty"`
	E         string `json:"e,omitempty"`
}

type RAGrant struct {
	Peer    string   `json:"peerSHA256"`
	Owner   string   `json:"owner"`
	Module  string   `json:"module"`
	Actions []string `json:"actions"`
}

func (r *RAOperationsConfig) UnmarshalJSON(data []byte) error {
	type plain RAOperationsConfig
	var v plain
	if err := rajson.Decode(data, &v); err != nil {
		return err
	}
	*r = RAOperationsConfig(v)
	return nil
}

var raName = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
var errRAConfig = errors.New("invalid or unsupported RA operations configuration")

func (r *RAOperationsConfig) VerificationKey() (*jose.JSONWebKey, error) {
	if r == nil {
		return nil, errRAConfig
	}
	raw, err := json.Marshal(r.Key)
	var k jose.JSONWebKey
	if err != nil || json.Unmarshal(raw, &k) != nil || !k.Valid() || !k.IsPublic() || !raName.MatchString(k.KeyID) ||
		(k.Use != "" && k.Use != "sig") {
		return nil, errRAConfig
	}
	// Re-encode the accepted key to reject unused coordinates, alternate
	// encodings and ignored fields from a different JWK family.
	canonical, err := json.Marshal(k)
	var public RAPublicKey
	if err != nil || json.Unmarshal(canonical, &public) != nil || public != r.Key {
		return nil, errRAConfig
	}
	switch r.Key.Type {
	case "EC":
		if r.Key.Algorithm != "ES256" || r.Key.Curve != "P-256" {
			return nil, errRAConfig
		}
	case "OKP":
		if r.Key.Algorithm != "EdDSA" || r.Key.Curve != "Ed25519" {
			return nil, errRAConfig
		}
	case "RSA":
		n, e := base64.RawURLEncoding.Strict().DecodeString(r.Key.N)
		if e != nil || len(n) < 256 || len(n) > 1024 || n[0] < 128 || r.Key.Algorithm != "RS256" {
			return nil, errRAConfig
		}
	default:
		return nil, errRAConfig
	}
	return &k, nil
}

func (c *Config) ValidateRAOperations() error {
	r := c.RAOperations
	if r == nil {
		return nil
	}
	a := c.AuthorityConfig
	if a == nil || c.MTC != nil || c.KMS != nil || c.ServiceTLS != nil || c.DB == nil ||
		!a.Options.Is(cas.SoftCAS) || a.EnableAdmin || a.SLHProof != nil ||
		(a.DeploymentType != "" && a.DeploymentType != "standalone") ||
		(a.X509Profile != "" && a.X509Profile != "classic") {
		return errRAConfig
	}
	driver, driverErr := nosql.CanonicalDriver(c.DB.Type)
	if driverErr != nil || driver != c.DB.Type {
		return errRAConfig
	}
	if _, err := nosql.ClockedDriverScope(driver); err != nil {
		return errRAConfig
	}
	id, e := uuid.Parse(a.AuthorityID)
	u, err := url.Parse(r.Origin)
	if e != nil || id == uuid.Nil || id.String() != a.AuthorityID || err != nil || u.Scheme != "https" ||
		u.Hostname() == "" || u.User != nil || r.Origin != "https://"+u.Host || strings.Contains(u.Host, "%") ||
		!filepath.IsAbs(r.Witness) || filepath.Clean(r.Witness) != r.Witness || r.Witness == c.DB.DataSource ||
		!raName.MatchString(r.Provisioner) || len(r.Grants) == 0 || len(r.Grants) > 4096 ||
		r.MaxOperations < 1 || r.MaxOperations > 10000000 || r.MaxConcurrent < 1 || r.MaxConcurrent > 256 ||
		r.MaxTokenSeconds < 1 || r.MaxTokenSeconds > 3600 ||
		r.MaxClockSkewSeconds < 1 || r.MaxClockSkewSeconds > r.MaxTokenSeconds {
		return errRAConfig
	}
	if r.AuthorizationWebhook != nil {
		if _, e := r.AuthorizationWebhook.TrustRoot(); e != nil {
			return e
		}
	}
	key, err := r.VerificationKey()
	if err != nil {
		return err
	}
	thumb, err := jose.Thumbprint(key)
	if err != nil {
		return errRAConfig
	}
	for _, p := range a.Provisioners {
		if p == nil || reflect.ValueOf(p).Kind() == reflect.Pointer && reflect.ValueOf(p).IsNil() {
			return errRAConfig
		}
		if jwk, ok := p.(*provisioner.JWK); ok {
			if jwk == nil || jwk.Key == nil {
				return errRAConfig
			}
			other, err := jose.Thumbprint(jwk.Key)
			if err != nil || other == thumb {
				return errRAConfig
			}
		}
		if p.GetName() == r.Provisioner || p.GetID() == r.Provisioner {
			return errRAConfig
		}
	}
	owners := map[string]string{}
	seen := map[[2]string]bool{}
	for _, g := range r.Grants {
		der, err := base64.RawURLEncoding.Strict().DecodeString(g.Peer)
		pair := [2]string{g.Peer, g.Module}
		if err != nil || len(der) != 32 || len(g.Peer) != 43 || !raName.MatchString(g.Owner) || !raName.MatchString(g.Module) ||
			len(g.Actions) == 0 || seen[pair] || owners[g.Peer] != "" && owners[g.Peer] != g.Owner {
			return errRAConfig
		}
		seen[pair] = true
		owners[g.Peer] = g.Owner
		for i, action := range g.Actions {
			if !slices.Contains([]string{"READ", "ISSUE", "REPLACE", "REKEY", "REVOKE"}, action) || slices.Contains(g.Actions[:i], action) {
				return errRAConfig
			}
		}
	}
	return nil
}
