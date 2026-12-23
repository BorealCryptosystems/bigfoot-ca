package acme

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/wire"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	wireprovisioner "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/wire"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_wireDPOP01Validate(t *testing.T) {
	fakeKey := `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA5c+4NKZSNQcR1T8qN6SjwgdPZQ0Ge12Ylx/YeGAJ35k=
-----END PUBLIC KEY-----`
	type test struct {
		ch          *Challenge
		jwk         *jose.JSONWebKey
		db          WireDB
		payload     []byte
		ctx         context.Context
		expectedErr *Error
	}
	tests := map[string]func(t *testing.T) test{
		"fail/no-provisioner": func(t *testing.T) test {
			return test{
				ctx: context.Background(),
				db:  &MockWireDB{},
				expectedErr: &Error{
					Type:   "urn:ietf:params:acme:error:serverInternal",
					Detail: "The server experienced an internal error",
					Status: 500,
					Err:    errors.New("missing provisioner"),
				},
			}
		},
		"fail/no-linker": func(t *testing.T) test {
			ctx := NewProvisionerContext(context.Background(), newWireProvisionerWithOptions(t, &provisioner.Options{
				Wire: &wireprovisioner.Options{
					OIDC: &wireprovisioner.OIDCOptions{
						Provider: &wireprovisioner.Provider{
							IssuerURL:  "https://issuer.example.com",
							Algorithms: []string{"ES256"},
						},
						Config: &wireprovisioner.Config{
							ClientID:            "test",
							SignatureAlgorithms: []string{"ES256"},
							Now:                 time.Now,
						},
						TransformTemplate: "",
					},
					DPOP: &wireprovisioner.DPOPOptions{
						SigningKey: []byte(fakeKey),
					},
				},
			}))
			return test{
				ctx: ctx,
				db:  &MockWireDB{},
				expectedErr: &Error{
					Type:   "urn:ietf:params:acme:error:serverInternal",
					Detail: "The server experienced an internal error",
					Status: 500,
					Err:    errors.New("missing linker"),
				},
			}
		},
		"fail/unmarshal": func(t *testing.T) test {
			ctx := NewProvisionerContext(context.Background(), newWireProvisionerWithOptions(t, &provisioner.Options{
				Wire: &wireprovisioner.Options{
					OIDC: &wireprovisioner.OIDCOptions{
						Provider: &wireprovisioner.Provider{
							IssuerURL:  "https://issuer.example.com",
							Algorithms: []string{"ES256"},
						},
						Config: &wireprovisioner.Config{
							ClientID:            "test",
							SignatureAlgorithms: []string{"ES256"},
							Now:                 time.Now,
						},
						TransformTemplate: "",
					},
					DPOP: &wireprovisioner.DPOPOptions{
						SigningKey: []byte(fakeKey),
					},
				},
			}))
			ctx = NewLinkerContext(ctx, NewLinker("ca.example.com", "acme"))
			return test{
				ctx:     ctx,
				payload: []byte("?!"),
				ch: &Challenge{
					ID:              "chID",
					AuthorizationID: "azID",
					AccountID:       "accID",
					Token:           "token",
					Type:            "wire-dpop-01",
					Status:          StatusPending,
					Value:           "1234",
				},
				db: &MockWireDB{},
				expectedErr: &Error{
					Type:   "urn:ietf:params:acme:error:malformed",
					Detail: "The request message was malformed",
					Status: 400,
					Err:    errors.New(`error unmarshalling Wire DPoP challenge payload: invalid character '?' looking for beginning of value`),
				},
			}
		},
		"fail/wire-parse-id": func(t *testing.T) test {
			ctx := NewProvisionerContext(context.Background(), newWireProvisionerWithOptions(t, &provisioner.Options{
				Wire: &wireprovisioner.Options{
					OIDC: &wireprovisioner.OIDCOptions{
						Provider: &wireprovisioner.Provider{
							IssuerURL:  "https://issuer.example.com",
							Algorithms: []string{"ES256"},
						},
						Config: &wireprovisioner.Config{
							ClientID:            "test",
							SignatureAlgorithms: []string{"ES256"},
							Now:                 time.Now,
						},
						TransformTemplate: "",
					},
					DPOP: &wireprovisioner.DPOPOptions{
						SigningKey: []byte(fakeKey),
					},
				},
			}))
			ctx = NewLinkerContext(ctx, NewLinker("ca.example.com", "acme"))
			return test{
				ctx:     ctx,
				payload: []byte("{}"),
				ch: &Challenge{
					ID:              "chID",
					AuthorizationID: "azID",
					AccountID:       "accID",
					Token:           "token",
					Type:            "wire-dpop-01",
					Status:          StatusPending,
					Value:           "1234",
				},
				db: &MockWireDB{},
				expectedErr: &Error{
					Type:   "urn:ietf:params:acme:error:serverInternal",
					Detail: "The server experienced an internal error",
					Status: 500,
					Err:    errors.New(`error unmarshalling challenge data: json: cannot unmarshal number into Go value of type wire.DeviceID`),
				},
			}
		},
		"fail/wire-parse-client-id": func(t *testing.T) test {
			ctx := NewProvisionerContext(context.Background(), newWireProvisionerWithOptions(t, &provisioner.Options{
				Wire: &wireprovisioner.Options{
					OIDC: &wireprovisioner.OIDCOptions{
						Provider: &wireprovisioner.Provider{
							IssuerURL:  "https://issuer.example.com",
							Algorithms: []string{"ES256"},
						},
						Config: &wireprovisioner.Config{
							ClientID:            "test",
							SignatureAlgorithms: []string{"ES256"},
							Now:                 time.Now,
						},
						TransformTemplate: "",
					},
					DPOP: &wireprovisioner.DPOPOptions{
						SigningKey: []byte(fakeKey),
					},
				},
			}))
			ctx = NewLinkerContext(ctx, NewLinker("ca.example.com", "acme"))
			valueBytes, err := json.Marshal(struct {
				Name     string `json:"name,omitempty"`
				Domain   string `json:"domain,omitempty"`
				ClientID string `json:"client-id,omitempty"`
				Handle   string `json:"handle,omitempty"`
			}{
				Name:     "Alice Smith",
				Domain:   "wire.com",
				ClientID: "wireapp://594930e9d50bb175@wire.com",
				Handle:   "wireapp://%40alice_wire@wire.com",
			})
			require.NoError(t, err)
			return test{
				ctx:     ctx,
				payload: []byte("{}"),
				ch: &Challenge{
					ID:              "chID",
					AuthorizationID: "azID",
					AccountID:       "accID",
					Token:           "token",
					Type:            "wire-dpop-01",
					Status:          StatusPending,
					Value:           string(valueBytes),
				},
				db: &MockWireDB{},
				expectedErr: &Error{
					Type:   "urn:ietf:params:acme:error:serverInternal",
					Detail: "The server experienced an internal error",
					Status: 500,
					Err:    errors.New(`error parsing device id: invalid Wire client ID username "594930e9d50bb175"`),
				},
			}
		},
		"fail/parse-and-verify": func(t *testing.T) test {
			ctx := NewProvisionerContext(context.Background(), newWireProvisionerWithOptions(t, &provisioner.Options{
				Wire: &wireprovisioner.Options{
					OIDC: &wireprovisioner.OIDCOptions{
						Provider: &wireprovisioner.Provider{
							IssuerURL:  "http://issuer.example.com",
							Algorithms: []string{"ES256"},
						},
						Config: &wireprovisioner.Config{
							ClientID:            "test",
							SignatureAlgorithms: []string{"ES256"},
							Now:                 time.Now,
						},
						TransformTemplate: "",
					},
					DPOP: &wireprovisioner.DPOPOptions{
						Target:     "{{ .DeviceID }}",
						SigningKey: []byte(fakeKey),
					},
				},
			}))
			ctx = NewLinkerContext(ctx, NewLinker("ca.example.com", "acme"))
			valueBytes, err := json.Marshal(struct {
				Name     string `json:"name,omitempty"`
				Domain   string `json:"domain,omitempty"`
				ClientID string `json:"client-id,omitempty"`
				Handle   string `json:"handle,omitempty"`
			}{
				Name:     "Alice Smith",
				Domain:   "wire.com",
				ClientID: "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				Handle:   "wireapp://%40alice_wire@wire.com",
			})
			require.NoError(t, err)
			jwk, _ := mustAccountAndKeyAuthorization(t, "token")
			return test{
				ctx:     ctx,
				payload: []byte("{}"),
				jwk:     jwk,
				ch: &Challenge{
					ID:              "chID",
					AuthorizationID: "azID",
					AccountID:       "accID",
					Token:           "token",
					Type:            "wire-dpop-01",
					Status:          StatusPending,
					Value:           string(valueBytes),
				},
				db: &MockWireDB{
					MockDB: MockDB{
						MockUpdateChallenge: func(ctx context.Context, ch *Challenge) error {
							assert.Equal(t, "chID", ch.ID)
							assert.Equal(t, "azID", ch.AuthorizationID)
							assert.Equal(t, "accID", ch.AccountID)
							assert.Equal(t, "token", ch.Token)
							assert.Equal(t, ChallengeType("wire-dpop-01"), ch.Type)
							assert.Equal(t, StatusInvalid, ch.Status)
							assert.Equal(t, string(valueBytes), ch.Value)
							if assert.NotNil(t, ch.Error) {
								if k, ok := errors.AsType[*Error](ch.Error); ok {
									assert.Equal(t, "urn:ietf:params:acme:error:rejectedIdentifier", k.Type)
									assert.Equal(t, "The server will not issue certificates for the identifier", k.Detail)
									assert.Equal(t, 400, k.Status)
									assert.Equal(t, `failed validating Wire access token: failed parsing token: go-jose/go-jose: empty input`, k.Err.Error())
								}
							}
							return nil
						},
					},
				},
			}
		},
		"fail/no-WireChallengeCompleter": func(t *testing.T) test {
			jwk, keyAuth := mustAccountAndKeyAuthorization(t, "token")
			_ = keyAuth // TODO(hs): keyAuth (not) required for DPoP? Or needs to be added to validation?
			dpopSigner, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(jwk.Algorithm),
				Key:       jwk,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			signerJWK, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
			require.NoError(t, err)
			signer, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(signerJWK.Algorithm),
				Key:       signerJWK,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			signerPEMBlock, err := pemutil.Serialize(signerJWK.Public().Key)
			require.NoError(t, err)
			signerPEMBytes := pem.EncodeToMemory(signerPEMBlock)
			dpopBytes, err := json.Marshal(struct {
				jose.Claims
				Challenge string `json:"chal,omitempty"`
				Handle    string `json:"handle,omitempty"`
				Nonce     string `json:"nonce,omitempty"`
				HTU       string `json:"htu,omitempty"`
				Name      string `json:"name,omitempty"`
			}{
				Claims: jose.Claims{
					Subject:  "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
					Audience: jose.Audience{"https://ca.example.com/acme/wire/challenge/azID/chID"},
				},
				Challenge: "token",
				Handle:    "wireapp://%40alice_wire@wire.com",
				Nonce:     "nonce",
				HTU:       "http://issuer.example.com",
				Name:      "Alice Smith",
			})
			require.NoError(t, err)
			dpop, err := dpopSigner.Sign(dpopBytes)
			require.NoError(t, err)
			proof, err := dpop.CompactSerialize()
			require.NoError(t, err)
			tokenBytes, err := json.Marshal(struct {
				jose.Claims
				Challenge string `json:"chal,omitempty"`
				Nonce     string `json:"nonce,omitempty"`
				Cnf       struct {
					Kid string `json:"kid,omitempty"`
				} `json:"cnf"`
				Proof      string `json:"proof,omitempty"`
				ClientID   string `json:"client_id"`
				APIVersion int    `json:"api_version"`
				Scope      string `json:"scope"`
			}{
				Claims: jose.Claims{
					Issuer:   "http://issuer.example.com",
					Audience: jose.Audience{"https://ca.example.com/acme/wire/challenge/azID/chID"},
					Expiry:   jose.NewNumericDate(time.Now().Add(1 * time.Minute)),
				},
				Challenge: "token",
				Nonce:     "nonce",
				Cnf: struct {
					Kid string `json:"kid,omitempty"`
				}{
					Kid: jwk.KeyID,
				},
				Proof:      proof,
				ClientID:   "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				APIVersion: 5,
				Scope:      "wire_client_id",
			})

			require.NoError(t, err)
			signed, err := signer.Sign(tokenBytes)
			require.NoError(t, err)
			accessToken, err := signed.CompactSerialize()
			require.NoError(t, err)
			payload, err := json.Marshal(struct {
				AccessToken string `json:"access_token"`
			}{
				AccessToken: accessToken,
			})
			require.NoError(t, err)
			valueBytes, err := json.Marshal(struct {
				Name     string `json:"name,omitempty"`
				Domain   string `json:"domain,omitempty"`
				ClientID string `json:"client-id,omitempty"`
				Handle   string `json:"handle,omitempty"`
			}{
				Name:     "Alice Smith",
				Domain:   "wire.com",
				ClientID: "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				Handle:   "wireapp://%40alice_wire@wire.com",
			})
			require.NoError(t, err)
			ctx := NewProvisionerContext(context.Background(), newWireProvisionerWithOptions(t, &provisioner.Options{
				Wire: &wireprovisioner.Options{
					OIDC: &wireprovisioner.OIDCOptions{
						Provider: &wireprovisioner.Provider{
							IssuerURL:  "http://issuer.example.com",
							Algorithms: []string{"ES256"},
						},
						Config: &wireprovisioner.Config{
							ClientID:            "test",
							SignatureAlgorithms: []string{"ES256"},
							Now:                 time.Now,
						},
						TransformTemplate: "",
					},
					DPOP: &wireprovisioner.DPOPOptions{
						Target:     "http://issuer.example.com",
						SigningKey: signerPEMBytes,
					},
				},
			}))
			ctx = NewLinkerContext(ctx, NewLinker("ca.example.com", "acme"))
			return test{
				ch: &Challenge{
					ID:              "chID",
					AuthorizationID: "azID",
					AccountID:       "accID",
					Token:           "token",
					Type:            "wire-dpop-01",
					Status:          StatusPending,
					Value:           string(valueBytes),
				},
				payload: payload,
				ctx:     ctx,
				jwk:     jwk,
				db: &MockWireDB{
					MockResolveOrderByAuthorization: func(context.Context, string, string, string, string) (string, error) {
						return "orderID", nil
					},
				},
				expectedErr: &Error{
					Type:   "urn:ietf:params:acme:error:serverInternal",
					Detail: "The server experienced an internal error",
					Status: 500,
					Err:    errors.New(`Wire challenge completion is unavailable`),
				},
			}
		},
		"fail/db.GetAllOrdersByAccountID": func(t *testing.T) test {
			jwk, keyAuth := mustAccountAndKeyAuthorization(t, "token")
			_ = keyAuth // TODO(hs): keyAuth (not) required for DPoP? Or needs to be added to validation?
			dpopSigner, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(jwk.Algorithm),
				Key:       jwk,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			signerJWK, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
			require.NoError(t, err)
			signer, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(signerJWK.Algorithm),
				Key:       signerJWK,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			signerPEMBlock, err := pemutil.Serialize(signerJWK.Public().Key)
			require.NoError(t, err)
			signerPEMBytes := pem.EncodeToMemory(signerPEMBlock)
			dpopBytes, err := json.Marshal(struct {
				jose.Claims
				Challenge string `json:"chal,omitempty"`
				Handle    string `json:"handle,omitempty"`
				Nonce     string `json:"nonce,omitempty"`
				HTU       string `json:"htu,omitempty"`
				Name      string `json:"name,omitempty"`
			}{
				Claims: jose.Claims{
					Subject:  "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
					Audience: jose.Audience{"https://ca.example.com/acme/wire/challenge/azID/chID"},
				},
				Challenge: "token",
				Handle:    "wireapp://%40alice_wire@wire.com",
				Nonce:     "nonce",
				HTU:       "http://issuer.example.com",
				Name:      "Alice Smith",
			})
			require.NoError(t, err)
			dpop, err := dpopSigner.Sign(dpopBytes)
			require.NoError(t, err)
			proof, err := dpop.CompactSerialize()
			require.NoError(t, err)
			tokenBytes, err := json.Marshal(struct {
				jose.Claims
				Challenge string `json:"chal,omitempty"`
				Nonce     string `json:"nonce,omitempty"`
				Cnf       struct {
					Kid string `json:"kid,omitempty"`
				} `json:"cnf"`
				Proof      string `json:"proof,omitempty"`
				ClientID   string `json:"client_id"`
				APIVersion int    `json:"api_version"`
				Scope      string `json:"scope"`
			}{
				Claims: jose.Claims{
					Issuer:   "http://issuer.example.com",
					Audience: jose.Audience{"https://ca.example.com/acme/wire/challenge/azID/chID"},
					Expiry:   jose.NewNumericDate(time.Now().Add(1 * time.Minute)),
				},
				Challenge: "token",
				Nonce:     "nonce",
				Cnf: struct {
					Kid string `json:"kid,omitempty"`
				}{
					Kid: jwk.KeyID,
				},
				Proof:      proof,
				ClientID:   "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				APIVersion: 5,
				Scope:      "wire_client_id",
			})

			require.NoError(t, err)
			signed, err := signer.Sign(tokenBytes)
			require.NoError(t, err)
			accessToken, err := signed.CompactSerialize()
			require.NoError(t, err)
			payload, err := json.Marshal(struct {
				AccessToken string `json:"access_token"`
			}{
				AccessToken: accessToken,
			})
			require.NoError(t, err)
			valueBytes, err := json.Marshal(struct {
				Name     string `json:"name,omitempty"`
				Domain   string `json:"domain,omitempty"`
				ClientID string `json:"client-id,omitempty"`
				Handle   string `json:"handle,omitempty"`
			}{
				Name:     "Alice Smith",
				Domain:   "wire.com",
				ClientID: "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				Handle:   "wireapp://%40alice_wire@wire.com",
			})
			require.NoError(t, err)
			ctx := NewProvisionerContext(context.Background(), newWireProvisionerWithOptions(t, &provisioner.Options{
				Wire: &wireprovisioner.Options{
					OIDC: &wireprovisioner.OIDCOptions{
						Provider: &wireprovisioner.Provider{
							IssuerURL:  "http://issuer.example.com",
							Algorithms: []string{"ES256"},
						},
						Config: &wireprovisioner.Config{
							ClientID:            "test",
							SignatureAlgorithms: []string{"ES256"},
							Now:                 time.Now,
						},
						TransformTemplate: "",
					},
					DPOP: &wireprovisioner.DPOPOptions{
						Target:     "http://issuer.example.com",
						SigningKey: signerPEMBytes,
					},
				},
			}))
			ctx = NewLinkerContext(ctx, NewLinker("ca.example.com", "acme"))
			return test{
				ch: &Challenge{
					ID:              "chID",
					AuthorizationID: "azID",
					AccountID:       "accID",
					Token:           "token",
					Type:            "wire-dpop-01",
					Status:          StatusPending,
					Value:           string(valueBytes),
				},
				payload: payload,
				ctx:     ctx,
				jwk:     jwk,
				db: &MockWireDB{
					MockDB: MockDB{
						MockUpdateChallenge: func(ctx context.Context, updch *Challenge) error {
							assert.Equal(t, "chID", updch.ID)
							assert.Equal(t, "token", updch.Token)
							assert.Equal(t, StatusValid, updch.Status)
							assert.Equal(t, ChallengeType("wire-dpop-01"), updch.Type)
							assert.Equal(t, string(valueBytes), updch.Value)
							return nil
						},
					},
					MockResolveOrderByAuthorization: func(ctx context.Context, authzID, challengeID, accountID, provisionerID string) (string, error) {
						assert.Equal(t, "accID", accountID)
						return "", errors.New("fail")
					},
				},
				expectedErr: &Error{
					Type:   "urn:ietf:params:acme:error:serverInternal",
					Detail: "The server experienced an internal error",
					Status: 500,
					Err:    errors.New(`could not resolve Wire challenge order: fail`),
				},
			}
		},
		"fail/db.GetAllOrdersByAccountID-zero": func(t *testing.T) test {
			jwk, keyAuth := mustAccountAndKeyAuthorization(t, "token")
			_ = keyAuth // TODO(hs): keyAuth (not) required for DPoP? Or needs to be added to validation?
			dpopSigner, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(jwk.Algorithm),
				Key:       jwk,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			signerJWK, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
			require.NoError(t, err)
			signer, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(signerJWK.Algorithm),
				Key:       signerJWK,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			signerPEMBlock, err := pemutil.Serialize(signerJWK.Public().Key)
			require.NoError(t, err)
			signerPEMBytes := pem.EncodeToMemory(signerPEMBlock)
			dpopBytes, err := json.Marshal(struct {
				jose.Claims
				Challenge string `json:"chal,omitempty"`
				Handle    string `json:"handle,omitempty"`
				Nonce     string `json:"nonce,omitempty"`
				HTU       string `json:"htu,omitempty"`
				Name      string `json:"name,omitempty"`
			}{
				Claims: jose.Claims{
					Subject:  "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
					Audience: jose.Audience{"https://ca.example.com/acme/wire/challenge/azID/chID"},
				},
				Challenge: "token",
				Handle:    "wireapp://%40alice_wire@wire.com",
				Nonce:     "nonce",
				HTU:       "http://issuer.example.com",
				Name:      "Alice Smith",
			})
			require.NoError(t, err)
			dpop, err := dpopSigner.Sign(dpopBytes)
			require.NoError(t, err)
			proof, err := dpop.CompactSerialize()
			require.NoError(t, err)
			tokenBytes, err := json.Marshal(struct {
				jose.Claims
				Challenge string `json:"chal,omitempty"`
				Nonce     string `json:"nonce,omitempty"`
				Cnf       struct {
					Kid string `json:"kid,omitempty"`
				} `json:"cnf"`
				Proof      string `json:"proof,omitempty"`
				ClientID   string `json:"client_id"`
				APIVersion int    `json:"api_version"`
				Scope      string `json:"scope"`
			}{
				Claims: jose.Claims{
					Issuer:   "http://issuer.example.com",
					Audience: jose.Audience{"https://ca.example.com/acme/wire/challenge/azID/chID"},
					Expiry:   jose.NewNumericDate(time.Now().Add(1 * time.Minute)),
				},
				Challenge: "token",
				Nonce:     "nonce",
				Cnf: struct {
					Kid string `json:"kid,omitempty"`
				}{
					Kid: jwk.KeyID,
				},
				Proof:      proof,
				ClientID:   "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				APIVersion: 5,
				Scope:      "wire_client_id",
			})

			require.NoError(t, err)
			signed, err := signer.Sign(tokenBytes)
			require.NoError(t, err)
			accessToken, err := signed.CompactSerialize()
			require.NoError(t, err)
			payload, err := json.Marshal(struct {
				AccessToken string `json:"access_token"`
			}{
				AccessToken: accessToken,
			})
			require.NoError(t, err)
			valueBytes, err := json.Marshal(struct {
				Name     string `json:"name,omitempty"`
				Domain   string `json:"domain,omitempty"`
				ClientID string `json:"client-id,omitempty"`
				Handle   string `json:"handle,omitempty"`
			}{
				Name:     "Alice Smith",
				Domain:   "wire.com",
				ClientID: "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				Handle:   "wireapp://%40alice_wire@wire.com",
			})
			require.NoError(t, err)
			ctx := NewProvisionerContext(context.Background(), newWireProvisionerWithOptions(t, &provisioner.Options{
				Wire: &wireprovisioner.Options{
					OIDC: &wireprovisioner.OIDCOptions{
						Provider: &wireprovisioner.Provider{
							IssuerURL:  "http://issuer.example.com",
							Algorithms: []string{"ES256"},
						},
						Config: &wireprovisioner.Config{
							ClientID:            "test",
							SignatureAlgorithms: []string{"ES256"},
							Now:                 time.Now,
						},
						TransformTemplate: "",
					},
					DPOP: &wireprovisioner.DPOPOptions{
						Target:     "http://issuer.example.com",
						SigningKey: signerPEMBytes,
					},
				},
			}))
			ctx = NewLinkerContext(ctx, NewLinker("ca.example.com", "acme"))
			return test{
				ch: &Challenge{
					ID:              "chID",
					AuthorizationID: "azID",
					AccountID:       "accID",
					Token:           "token",
					Type:            "wire-dpop-01",
					Status:          StatusPending,
					Value:           string(valueBytes),
				},
				payload: payload,
				ctx:     ctx,
				jwk:     jwk,
				db: &MockWireDB{
					MockDB: MockDB{
						MockUpdateChallenge: func(ctx context.Context, updch *Challenge) error {
							assert.Equal(t, "chID", updch.ID)
							assert.Equal(t, "token", updch.Token)
							assert.Equal(t, StatusValid, updch.Status)
							assert.Equal(t, ChallengeType("wire-dpop-01"), updch.Type)
							assert.Equal(t, string(valueBytes), updch.Value)
							return nil
						},
					},
					MockResolveOrderByAuthorization: func(ctx context.Context, authzID, challengeID, accountID, provisionerID string) (string, error) {
						assert.Equal(t, "accID", accountID)
						return "", nil
					},
				},
				expectedErr: &Error{
					Type:   "urn:ietf:params:acme:error:serverInternal",
					Detail: "The server experienced an internal error",
					Status: 500,
					Err:    errors.New(`Wire challenge has no bound order`),
				},
			}
		},
		"fail/db.CompleteWireChallenge": func(t *testing.T) test {
			jwk, keyAuth := mustAccountAndKeyAuthorization(t, "token")
			_ = keyAuth // TODO(hs): keyAuth (not) required for DPoP? Or needs to be added to validation?
			dpopSigner, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(jwk.Algorithm),
				Key:       jwk,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			signerJWK, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
			require.NoError(t, err)
			signer, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(signerJWK.Algorithm),
				Key:       signerJWK,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			signerPEMBlock, err := pemutil.Serialize(signerJWK.Public().Key)
			require.NoError(t, err)
			signerPEMBytes := pem.EncodeToMemory(signerPEMBlock)
			dpopBytes, err := json.Marshal(struct {
				jose.Claims
				Challenge string `json:"chal,omitempty"`
				Handle    string `json:"handle,omitempty"`
				Nonce     string `json:"nonce,omitempty"`
				HTU       string `json:"htu,omitempty"`
				Name      string `json:"name,omitempty"`
			}{
				Claims: jose.Claims{
					Subject:  "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
					Audience: jose.Audience{"https://ca.example.com/acme/wire/challenge/azID/chID"},
				},
				Challenge: "token",
				Handle:    "wireapp://%40alice_wire@wire.com",
				Nonce:     "nonce",
				HTU:       "http://issuer.example.com",
				Name:      "Alice Smith",
			})
			require.NoError(t, err)
			dpop, err := dpopSigner.Sign(dpopBytes)
			require.NoError(t, err)
			proof, err := dpop.CompactSerialize()
			require.NoError(t, err)
			tokenBytes, err := json.Marshal(struct {
				jose.Claims
				Challenge string `json:"chal,omitempty"`
				Nonce     string `json:"nonce,omitempty"`
				Cnf       struct {
					Kid string `json:"kid,omitempty"`
				} `json:"cnf"`
				Proof      string `json:"proof,omitempty"`
				ClientID   string `json:"client_id"`
				APIVersion int    `json:"api_version"`
				Scope      string `json:"scope"`
			}{
				Claims: jose.Claims{
					Issuer:   "http://issuer.example.com",
					Audience: jose.Audience{"https://ca.example.com/acme/wire/challenge/azID/chID"},
					Expiry:   jose.NewNumericDate(time.Now().Add(1 * time.Minute)),
				},
				Challenge: "token",
				Nonce:     "nonce",
				Cnf: struct {
					Kid string `json:"kid,omitempty"`
				}{
					Kid: jwk.KeyID,
				},
				Proof:      proof,
				ClientID:   "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				APIVersion: 5,
				Scope:      "wire_client_id",
			})

			require.NoError(t, err)
			signed, err := signer.Sign(tokenBytes)
			require.NoError(t, err)
			accessToken, err := signed.CompactSerialize()
			require.NoError(t, err)
			payload, err := json.Marshal(struct {
				AccessToken string `json:"access_token"`
			}{
				AccessToken: accessToken,
			})
			require.NoError(t, err)
			valueBytes, err := json.Marshal(struct {
				Name     string `json:"name,omitempty"`
				Domain   string `json:"domain,omitempty"`
				ClientID string `json:"client-id,omitempty"`
				Handle   string `json:"handle,omitempty"`
			}{
				Name:     "Alice Smith",
				Domain:   "wire.com",
				ClientID: "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				Handle:   "wireapp://%40alice_wire@wire.com",
			})
			require.NoError(t, err)
			ctx := NewProvisionerContext(context.Background(), newWireProvisionerWithOptions(t, &provisioner.Options{
				Wire: &wireprovisioner.Options{
					OIDC: &wireprovisioner.OIDCOptions{
						Provider: &wireprovisioner.Provider{
							IssuerURL:  "http://issuer.example.com",
							Algorithms: []string{"ES256"},
						},
						Config: &wireprovisioner.Config{
							ClientID:            "test",
							SignatureAlgorithms: []string{"ES256"},
							Now:                 time.Now,
						},
						TransformTemplate: "",
					},
					DPOP: &wireprovisioner.DPOPOptions{
						Target:     "http://issuer.example.com",
						SigningKey: signerPEMBytes,
					},
				},
			}))
			ctx = NewLinkerContext(ctx, NewLinker("ca.example.com", "acme"))
			return test{
				ch: &Challenge{
					ID:              "chID",
					AuthorizationID: "azID",
					AccountID:       "accID",
					Token:           "token",
					Type:            "wire-dpop-01",
					Status:          StatusPending,
					Value:           string(valueBytes),
				},
				payload: payload,
				ctx:     ctx,
				jwk:     jwk,
				db: &wireCompletionFixture{
					MockWireDB: &MockWireDB{
						MockResolveOrderByAuthorization: func(ctx context.Context, authzID, challengeID, accountID, provisionerID string) (string, error) {
							assert.Equal(t, "accID", accountID)
							return "orderID", nil
						},
					},
					complete: func(ctx context.Context, ch *Challenge, provisionerID, orderID string, dpop map[string]any) error {
						assert.Equal(t, StatusValid, ch.Status)
						assert.Equal(t, "chID", ch.ID)
						assert.NotEmpty(t, ch.ValidatedAt)
						assert.NotEmpty(t, provisionerID)
						assert.Equal(t, "orderID", orderID)
						assert.Equal(t, "token", dpop["chal"].(string))
						assert.Equal(t, "wireapp://%40alice_wire@wire.com", dpop["handle"].(string))
						assert.Equal(t, "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com", dpop["sub"].(string))
						return errors.New("fail")
					},
				},
				expectedErr: &Error{
					Type:   "urn:ietf:params:acme:error:serverInternal",
					Detail: "The server experienced an internal error",
					Status: 500,
					Err:    errors.New(`failed completing Wire DPoP challenge: fail`),
				},
			}
		},
		"fail/audience-mismatch-dpop": func(t *testing.T) test {
			jwk, _ := mustAccountAndKeyAuthorization(t, "token")
			dpopSigner, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(jwk.Algorithm),
				Key:       jwk,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			signerJWK, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
			require.NoError(t, err)
			signer, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(signerJWK.Algorithm),
				Key:       signerJWK,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			signerPEMBlock, err := pemutil.Serialize(signerJWK.Public().Key)
			require.NoError(t, err)
			signerPEMBytes := pem.EncodeToMemory(signerPEMBlock)
			dpopBytes, err := json.Marshal(struct {
				jose.Claims
				Challenge string `json:"chal,omitempty"`
				Handle    string `json:"handle,omitempty"`
				Nonce     string `json:"nonce,omitempty"`
				HTU       string `json:"htu,omitempty"`
				Name      string `json:"name,omitempty"`
			}{
				Claims: jose.Claims{
					Subject:  "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
					Audience: jose.Audience{"https://ca.example.com/acme/wire/challenge/azID/invalid-audience"},
				},
				Challenge: "token",
				Handle:    "wireapp://%40alice_wire@wire.com",
				Nonce:     "nonce",
				HTU:       "http://issuer.example.com",
				Name:      "Alice Smith",
			})
			require.NoError(t, err)
			dpop, err := dpopSigner.Sign(dpopBytes)
			require.NoError(t, err)
			proof, err := dpop.CompactSerialize()
			require.NoError(t, err)
			tokenBytes, err := json.Marshal(struct {
				jose.Claims
				Challenge string `json:"chal,omitempty"`
				Nonce     string `json:"nonce,omitempty"`
				Cnf       struct {
					Kid string `json:"kid,omitempty"`
				} `json:"cnf"`
				Proof      string `json:"proof,omitempty"`
				ClientID   string `json:"client_id"`
				APIVersion int    `json:"api_version"`
				Scope      string `json:"scope"`
			}{
				Claims: jose.Claims{
					Issuer:   "http://issuer.example.com",
					Audience: jose.Audience{"https://ca.example.com/acme/wire/challenge/azID/chID"},
					Expiry:   jose.NewNumericDate(time.Now().Add(1 * time.Minute)),
				},
				Challenge: "token",
				Nonce:     "nonce",
				Cnf: struct {
					Kid string `json:"kid,omitempty"`
				}{
					Kid: jwk.KeyID,
				},
				Proof:      proof,
				ClientID:   "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				APIVersion: 5,
				Scope:      "wire_client_id",
			})
			require.NoError(t, err)
			signed, err := signer.Sign(tokenBytes)
			require.NoError(t, err)
			accessToken, err := signed.CompactSerialize()
			require.NoError(t, err)
			payload, err := json.Marshal(struct {
				AccessToken string `json:"access_token"`
			}{
				AccessToken: accessToken,
			})
			require.NoError(t, err)
			valueBytes, err := json.Marshal(struct {
				Name     string `json:"name,omitempty"`
				Domain   string `json:"domain,omitempty"`
				ClientID string `json:"client-id,omitempty"`
				Handle   string `json:"handle,omitempty"`
			}{
				Name:     "Alice Smith",
				Domain:   "wire.com",
				ClientID: "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				Handle:   "wireapp://%40alice_wire@wire.com",
			})
			require.NoError(t, err)
			ctx := NewProvisionerContext(context.Background(), newWireProvisionerWithOptions(t, &provisioner.Options{
				Wire: &wireprovisioner.Options{
					OIDC: &wireprovisioner.OIDCOptions{
						Provider: &wireprovisioner.Provider{
							IssuerURL:  "http://issuer.example.com",
							Algorithms: []string{"ES256"},
						},
						Config: &wireprovisioner.Config{
							ClientID:            "test",
							SignatureAlgorithms: []string{"ES256"},
							Now:                 time.Now,
						},
						TransformTemplate: "",
					},
					DPOP: &wireprovisioner.DPOPOptions{
						Target:     "http://issuer.example.com",
						SigningKey: signerPEMBytes,
					},
				},
			}))
			ctx = NewLinkerContext(ctx, NewLinker("ca.example.com", "acme"))
			return test{
				ch: &Challenge{
					ID:              "chID",
					AuthorizationID: "azID",
					AccountID:       "accID",
					Token:           "token",
					Type:            "wire-dpop-01",
					Status:          StatusPending,
					Value:           string(valueBytes),
				},
				payload: payload,
				ctx:     ctx,
				jwk:     jwk,
				db: &MockWireDB{
					MockDB: MockDB{
						MockUpdateChallenge: func(ctx context.Context, updch *Challenge) error {
							assert.Equal(t, "chID", updch.ID)
							assert.Equal(t, "token", updch.Token)
							assert.Equal(t, StatusInvalid, updch.Status)
							assert.Equal(t, ChallengeType("wire-dpop-01"), updch.Type)
							assert.Equal(t, string(valueBytes), updch.Value)
							assert.Equal(t, "urn:ietf:params:acme:error:rejectedIdentifier", updch.Error.Type)
							assert.Equal(t, "The server will not issue certificates for the identifier", updch.Error.Detail)
							assert.Equal(t, 400, updch.Error.Status)
							assert.Contains(t, updch.Error.Err.Error(), "failed DPoP validation")
							assert.Contains(t, updch.Error.Err.Error(), "invalid audience claim")
							return nil
						},
					},
				},
			}
		},
		"fail/name-mismatch": func(t *testing.T) test {
			jwk, _ := mustAccountAndKeyAuthorization(t, "token")
			dpopSigner, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(jwk.Algorithm),
				Key:       jwk,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			signerJWK, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
			require.NoError(t, err)
			signer, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(signerJWK.Algorithm),
				Key:       signerJWK,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			signerPEMBlock, err := pemutil.Serialize(signerJWK.Public().Key)
			require.NoError(t, err)
			signerPEMBytes := pem.EncodeToMemory(signerPEMBlock)
			dpopBytes, err := json.Marshal(struct {
				jose.Claims
				Challenge string `json:"chal,omitempty"`
				Handle    string `json:"handle,omitempty"`
				Nonce     string `json:"nonce,omitempty"`
				HTU       string `json:"htu,omitempty"`
				Name      string `json:"name,omitempty"`
			}{
				Claims: jose.Claims{
					Subject:  "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
					Audience: jose.Audience{"https://ca.example.com/acme/wire/challenge/azID/chID"},
				},
				Challenge: "token",
				Handle:    "wireapp://%40alice_wire@wire.com",
				Nonce:     "nonce",
				HTU:       "http://issuer.example.com",
				Name:      "Mallory Smith",
			})
			require.NoError(t, err)
			dpop, err := dpopSigner.Sign(dpopBytes)
			require.NoError(t, err)
			proof, err := dpop.CompactSerialize()
			require.NoError(t, err)
			tokenBytes, err := json.Marshal(struct {
				jose.Claims
				Challenge string `json:"chal,omitempty"`
				Nonce     string `json:"nonce,omitempty"`
				Cnf       struct {
					Kid string `json:"kid,omitempty"`
				} `json:"cnf"`
				Proof      string `json:"proof,omitempty"`
				ClientID   string `json:"client_id"`
				APIVersion int    `json:"api_version"`
				Scope      string `json:"scope"`
			}{
				Claims: jose.Claims{
					Issuer:   "http://issuer.example.com",
					Audience: jose.Audience{"https://ca.example.com/acme/wire/challenge/azID/chID"},
					Expiry:   jose.NewNumericDate(time.Now().Add(1 * time.Minute)),
				},
				Challenge: "token",
				Nonce:     "nonce",
				Cnf: struct {
					Kid string `json:"kid,omitempty"`
				}{
					Kid: jwk.KeyID,
				},
				Proof:      proof,
				ClientID:   "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				APIVersion: 5,
				Scope:      "wire_client_id",
			})
			require.NoError(t, err)
			signed, err := signer.Sign(tokenBytes)
			require.NoError(t, err)
			accessToken, err := signed.CompactSerialize()
			require.NoError(t, err)
			payload, err := json.Marshal(struct {
				AccessToken string `json:"access_token"`
			}{
				AccessToken: accessToken,
			})
			require.NoError(t, err)
			valueBytes, err := json.Marshal(struct {
				Name     string `json:"name,omitempty"`
				Domain   string `json:"domain,omitempty"`
				ClientID string `json:"client-id,omitempty"`
				Handle   string `json:"handle,omitempty"`
			}{
				Name:     "Alice Smith",
				Domain:   "wire.com",
				ClientID: "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				Handle:   "wireapp://%40alice_wire@wire.com",
			})
			require.NoError(t, err)
			ctx := NewProvisionerContext(context.Background(), newWireProvisionerWithOptions(t, &provisioner.Options{
				Wire: &wireprovisioner.Options{
					OIDC: &wireprovisioner.OIDCOptions{
						Provider: &wireprovisioner.Provider{
							IssuerURL:  "http://issuer.example.com",
							Algorithms: []string{"ES256"},
						},
						Config: &wireprovisioner.Config{
							ClientID:            "test",
							SignatureAlgorithms: []string{"ES256"},
							Now:                 time.Now,
						},
						TransformTemplate: "",
					},
					DPOP: &wireprovisioner.DPOPOptions{
						Target:     "http://issuer.example.com",
						SigningKey: signerPEMBytes,
					},
				},
			}))
			ctx = NewLinkerContext(ctx, NewLinker("ca.example.com", "acme"))
			return test{
				ch: &Challenge{
					ID:              "chID",
					AuthorizationID: "azID",
					AccountID:       "accID",
					Token:           "token",
					Type:            "wire-dpop-01",
					Status:          StatusPending,
					Value:           string(valueBytes),
				},
				payload: payload,
				ctx:     ctx,
				jwk:     jwk,
				db: &MockWireDB{
					MockDB: MockDB{
						MockUpdateChallenge: func(ctx context.Context, updch *Challenge) error {
							assert.Equal(t, "chID", updch.ID)
							assert.Equal(t, "token", updch.Token)
							assert.Equal(t, StatusInvalid, updch.Status)
							assert.Equal(t, ChallengeType("wire-dpop-01"), updch.Type)
							assert.Equal(t, string(valueBytes), updch.Value)
							assert.Equal(t, "urn:ietf:params:acme:error:rejectedIdentifier", updch.Error.Type)
							assert.Equal(t, "The server will not issue certificates for the identifier", updch.Error.Detail)
							assert.Equal(t, 400, updch.Error.Status)
							assert.Contains(t, updch.Error.Err.Error(), "failed validating Wire access token")
							assert.Contains(t, updch.Error.Err.Error(), "invalid Wire client display 'name' \"Mallory Smith\"")
							return nil
						},
					},
				},
			}
		},
		"fail/handle-mismatch": func(t *testing.T) test {
			jwk, _ := mustAccountAndKeyAuthorization(t, "token")
			dpopSigner, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(jwk.Algorithm),
				Key:       jwk,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			signerJWK, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
			require.NoError(t, err)
			signer, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(signerJWK.Algorithm),
				Key:       signerJWK,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			signerPEMBlock, err := pemutil.Serialize(signerJWK.Public().Key)
			require.NoError(t, err)
			signerPEMBytes := pem.EncodeToMemory(signerPEMBlock)
			dpopBytes, err := json.Marshal(struct {
				jose.Claims
				Challenge string `json:"chal,omitempty"`
				Handle    string `json:"handle,omitempty"`
				Nonce     string `json:"nonce,omitempty"`
				HTU       string `json:"htu,omitempty"`
				Name      string `json:"name,omitempty"`
			}{
				Claims: jose.Claims{
					Subject:  "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
					Audience: jose.Audience{"https://ca.example.com/acme/wire/challenge/azID/chID"},
				},
				Challenge: "token",
				Handle:    "wireapp://%40mallory_wire@wire.com",
				Nonce:     "nonce",
				HTU:       "http://issuer.example.com",
				Name:      "Alice Smith",
			})
			require.NoError(t, err)
			dpop, err := dpopSigner.Sign(dpopBytes)
			require.NoError(t, err)
			proof, err := dpop.CompactSerialize()
			require.NoError(t, err)
			tokenBytes, err := json.Marshal(struct {
				jose.Claims
				Challenge string `json:"chal,omitempty"`
				Nonce     string `json:"nonce,omitempty"`
				Cnf       struct {
					Kid string `json:"kid,omitempty"`
				} `json:"cnf"`
				Proof      string `json:"proof,omitempty"`
				ClientID   string `json:"client_id"`
				APIVersion int    `json:"api_version"`
				Scope      string `json:"scope"`
			}{
				Claims: jose.Claims{
					Issuer:   "http://issuer.example.com",
					Audience: jose.Audience{"https://ca.example.com/acme/wire/challenge/azID/chID"},
					Expiry:   jose.NewNumericDate(time.Now().Add(1 * time.Minute)),
				},
				Challenge: "token",
				Nonce:     "nonce",
				Cnf: struct {
					Kid string `json:"kid,omitempty"`
				}{
					Kid: jwk.KeyID,
				},
				Proof:      proof,
				ClientID:   "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				APIVersion: 5,
				Scope:      "wire_client_id",
			})
			require.NoError(t, err)
			signed, err := signer.Sign(tokenBytes)
			require.NoError(t, err)
			accessToken, err := signed.CompactSerialize()
			require.NoError(t, err)
			payload, err := json.Marshal(struct {
				AccessToken string `json:"access_token"`
			}{
				AccessToken: accessToken,
			})
			require.NoError(t, err)
			valueBytes, err := json.Marshal(struct {
				Name     string `json:"name,omitempty"`
				Domain   string `json:"domain,omitempty"`
				ClientID string `json:"client-id,omitempty"`
				Handle   string `json:"handle,omitempty"`
			}{
				Name:     "Alice Smith",
				Domain:   "wire.com",
				ClientID: "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				Handle:   "wireapp://%40alice_wire@wire.com",
			})
			require.NoError(t, err)
			ctx := NewProvisionerContext(context.Background(), newWireProvisionerWithOptions(t, &provisioner.Options{
				Wire: &wireprovisioner.Options{
					OIDC: &wireprovisioner.OIDCOptions{
						Provider: &wireprovisioner.Provider{
							IssuerURL:  "http://issuer.example.com",
							Algorithms: []string{"ES256"},
						},
						Config: &wireprovisioner.Config{
							ClientID:            "test",
							SignatureAlgorithms: []string{"ES256"},
							Now:                 time.Now,
						},
						TransformTemplate: "",
					},
					DPOP: &wireprovisioner.DPOPOptions{
						Target:     "http://issuer.example.com",
						SigningKey: signerPEMBytes,
					},
				},
			}))
			ctx = NewLinkerContext(ctx, NewLinker("ca.example.com", "acme"))
			return test{
				ch: &Challenge{
					ID:              "chID",
					AuthorizationID: "azID",
					AccountID:       "accID",
					Token:           "token",
					Type:            "wire-dpop-01",
					Status:          StatusPending,
					Value:           string(valueBytes),
				},
				payload: payload,
				ctx:     ctx,
				jwk:     jwk,
				db: &MockWireDB{
					MockDB: MockDB{
						MockUpdateChallenge: func(ctx context.Context, updch *Challenge) error {
							assert.Equal(t, "chID", updch.ID)
							assert.Equal(t, "token", updch.Token)
							assert.Equal(t, StatusInvalid, updch.Status)
							assert.Equal(t, ChallengeType("wire-dpop-01"), updch.Type)
							assert.Equal(t, string(valueBytes), updch.Value)
							assert.Equal(t, "urn:ietf:params:acme:error:rejectedIdentifier", updch.Error.Type)
							assert.Equal(t, "The server will not issue certificates for the identifier", updch.Error.Detail)
							assert.Equal(t, 400, updch.Error.Status)
							assert.Contains(t, updch.Error.Err.Error(), "failed validating Wire access token")
							assert.Contains(t, updch.Error.Err.Error(), "invalid Wire client 'handle' \"wireapp://%40mallory_wire@wire.com\"")
							return nil
						},
					},
				},
			}
		},
		"fail/key-id-mismatch": func(t *testing.T) test {
			jwk, _ := mustAccountAndKeyAuthorization(t, "token")
			maliciousJwk, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
			require.NoError(t, err)
			maliciousDpopSigner, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(jwk.Algorithm),
				Key:       maliciousJwk,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			signerJWK, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
			require.NoError(t, err)
			signer, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(signerJWK.Algorithm),
				Key:       signerJWK,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			signerPEMBlock, err := pemutil.Serialize(signerJWK.Public().Key)
			require.NoError(t, err)
			signerPEMBytes := pem.EncodeToMemory(signerPEMBlock)
			dpopBytes, err := json.Marshal(struct {
				jose.Claims
				Challenge string `json:"chal,omitempty"`
				Handle    string `json:"handle,omitempty"`
				Nonce     string `json:"nonce,omitempty"`
				HTU       string `json:"htu,omitempty"`
				Name      string `json:"name,omitempty"`
			}{
				Claims: jose.Claims{
					Subject:  "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
					Audience: jose.Audience{"https://ca.example.com/acme/wire/challenge/azID/chID"},
				},
				Challenge: "token",
				Handle:    "wireapp://%40alice_wire@wire.com",
				Nonce:     "nonce",
				HTU:       "http://issuer.example.com",
				Name:      "Alice Smith",
			})
			require.NoError(t, err)
			maliciousDpop, err := maliciousDpopSigner.Sign(dpopBytes)
			require.NoError(t, err)
			proof, err := maliciousDpop.CompactSerialize()
			require.NoError(t, err)
			tokenBytes, err := json.Marshal(struct {
				jose.Claims
				Challenge string `json:"chal,omitempty"`
				Nonce     string `json:"nonce,omitempty"`
				Cnf       struct {
					Kid string `json:"kid,omitempty"`
				} `json:"cnf"`
				Proof      string `json:"proof,omitempty"`
				ClientID   string `json:"client_id"`
				APIVersion int    `json:"api_version"`
				Scope      string `json:"scope"`
			}{
				Claims: jose.Claims{
					Issuer:   "http://issuer.example.com",
					Audience: jose.Audience{"https://ca.example.com/acme/wire/challenge/azID/chID"},
					Expiry:   jose.NewNumericDate(time.Now().Add(1 * time.Minute)),
				},
				Challenge: "token",
				Nonce:     "nonce",
				Cnf: struct {
					Kid string `json:"kid,omitempty"`
				}{
					Kid: maliciousJwk.KeyID,
				},
				Proof:      proof,
				ClientID:   "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				APIVersion: 5,
				Scope:      "wire_client_id",
			})
			require.NoError(t, err)
			signed, err := signer.Sign(tokenBytes)
			require.NoError(t, err)
			accessToken, err := signed.CompactSerialize()
			require.NoError(t, err)
			payload, err := json.Marshal(struct {
				AccessToken string `json:"access_token"`
			}{
				AccessToken: accessToken,
			})
			require.NoError(t, err)
			valueBytes, err := json.Marshal(struct {
				Name     string `json:"name,omitempty"`
				Domain   string `json:"domain,omitempty"`
				ClientID string `json:"client-id,omitempty"`
				Handle   string `json:"handle,omitempty"`
			}{
				Name:     "Alice Smith",
				Domain:   "wire.com",
				ClientID: "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				Handle:   "wireapp://%40alice_wire@wire.com",
			})
			require.NoError(t, err)
			ctx := NewProvisionerContext(context.Background(), newWireProvisionerWithOptions(t, &provisioner.Options{
				Wire: &wireprovisioner.Options{
					OIDC: &wireprovisioner.OIDCOptions{
						Provider: &wireprovisioner.Provider{
							IssuerURL:  "http://issuer.example.com",
							Algorithms: []string{"ES256"},
						},
						Config: &wireprovisioner.Config{
							ClientID:            "test",
							SignatureAlgorithms: []string{"ES256"},
							Now:                 time.Now,
						},
						TransformTemplate: "",
					},
					DPOP: &wireprovisioner.DPOPOptions{
						Target:     "http://issuer.example.com",
						SigningKey: signerPEMBytes,
					},
				},
			}))
			ctx = NewLinkerContext(ctx, NewLinker("ca.example.com", "acme"))
			return test{
				ch: &Challenge{
					ID:              "chID",
					AuthorizationID: "azID",
					AccountID:       "accID",
					Token:           "token",
					Type:            "wire-dpop-01",
					Status:          StatusPending,
					Value:           string(valueBytes),
				},
				payload: payload,
				ctx:     ctx,
				// This doesn't match maliciousJwk
				jwk: jwk,
				db: &MockWireDB{
					MockDB: MockDB{
						MockUpdateChallenge: func(ctx context.Context, updch *Challenge) error {
							assert.Equal(t, "chID", updch.ID)
							assert.Equal(t, "token", updch.Token)
							assert.Equal(t, StatusInvalid, updch.Status)
							assert.Equal(t, ChallengeType("wire-dpop-01"), updch.Type)
							assert.Equal(t, string(valueBytes), updch.Value)
							assert.Equal(t, "urn:ietf:params:acme:error:rejectedIdentifier", updch.Error.Type)
							assert.Equal(t, "The server will not issue certificates for the identifier", updch.Error.Detail)
							assert.Equal(t, 400, updch.Error.Status)
							assert.Contains(t, updch.Error.Err.Error(), "failed validating Wire access token")
							assert.Contains(t, updch.Error.Err.Error(), fmt.Sprintf("expected 'kid' %q; got %q", jwk.KeyID, maliciousJwk.KeyID))
							return nil
						},
					},
				},
			}
		},
		"fail/sign-key-mismatch": func(t *testing.T) test {
			jwk, _ := mustAccountAndKeyAuthorization(t, "token")
			maliciousJwk, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
			require.NoError(t, err)
			maliciousDpopSigner, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(jwk.Algorithm),
				Key:       maliciousJwk,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			signerJWK, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
			require.NoError(t, err)
			signer, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(signerJWK.Algorithm),
				Key:       signerJWK,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			signerPEMBlock, err := pemutil.Serialize(signerJWK.Public().Key)
			require.NoError(t, err)
			signerPEMBytes := pem.EncodeToMemory(signerPEMBlock)
			dpopBytes, err := json.Marshal(struct {
				jose.Claims
				Challenge string `json:"chal,omitempty"`
				Handle    string `json:"handle,omitempty"`
				Nonce     string `json:"nonce,omitempty"`
				HTU       string `json:"htu,omitempty"`
				Name      string `json:"name,omitempty"`
			}{
				Claims: jose.Claims{
					Subject:  "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
					Audience: jose.Audience{"https://ca.example.com/acme/wire/challenge/azID/chID"},
				},
				Challenge: "token",
				Handle:    "wireapp://%40alice_wire@wire.com",
				Nonce:     "nonce",
				HTU:       "http://issuer.example.com",
				Name:      "Alice Smith",
			})
			require.NoError(t, err)
			maliciousDpop, err := maliciousDpopSigner.Sign(dpopBytes)
			require.NoError(t, err)
			proof, err := maliciousDpop.CompactSerialize()
			require.NoError(t, err)
			tokenBytes, err := json.Marshal(struct {
				jose.Claims
				Challenge string `json:"chal,omitempty"`
				Nonce     string `json:"nonce,omitempty"`
				Cnf       struct {
					Kid string `json:"kid,omitempty"`
				} `json:"cnf"`
				Proof      string `json:"proof,omitempty"`
				ClientID   string `json:"client_id"`
				APIVersion int    `json:"api_version"`
				Scope      string `json:"scope"`
			}{
				Claims: jose.Claims{
					Issuer:   "http://issuer.example.com",
					Audience: jose.Audience{"https://ca.example.com/acme/wire/challenge/azID/chID"},
					Expiry:   jose.NewNumericDate(time.Now().Add(1 * time.Minute)),
				},
				Challenge: "token",
				Nonce:     "nonce",
				Cnf: struct {
					Kid string `json:"kid,omitempty"`
				}{
					Kid: jwk.KeyID,
				},
				Proof:      proof,
				ClientID:   "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				APIVersion: 5,
				Scope:      "wire_client_id",
			})
			require.NoError(t, err)
			signed, err := signer.Sign(tokenBytes)
			require.NoError(t, err)
			accessToken, err := signed.CompactSerialize()
			require.NoError(t, err)
			payload, err := json.Marshal(struct {
				AccessToken string `json:"access_token"`
			}{
				AccessToken: accessToken,
			})
			require.NoError(t, err)
			valueBytes, err := json.Marshal(struct {
				Name     string `json:"name,omitempty"`
				Domain   string `json:"domain,omitempty"`
				ClientID string `json:"client-id,omitempty"`
				Handle   string `json:"handle,omitempty"`
			}{
				Name:     "Alice Smith",
				Domain:   "wire.com",
				ClientID: "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				Handle:   "wireapp://%40alice_wire@wire.com",
			})
			require.NoError(t, err)
			ctx := NewProvisionerContext(context.Background(), newWireProvisionerWithOptions(t, &provisioner.Options{
				Wire: &wireprovisioner.Options{
					OIDC: &wireprovisioner.OIDCOptions{
						Provider: &wireprovisioner.Provider{
							IssuerURL:  "http://issuer.example.com",
							Algorithms: []string{"ES256"},
						},
						Config: &wireprovisioner.Config{
							ClientID:            "test",
							SignatureAlgorithms: []string{"ES256"},
							Now:                 time.Now,
						},
						TransformTemplate: "",
					},
					DPOP: &wireprovisioner.DPOPOptions{
						Target:     "http://issuer.example.com",
						SigningKey: signerPEMBytes,
					},
				},
			}))
			ctx = NewLinkerContext(ctx, NewLinker("ca.example.com", "acme"))
			return test{
				ch: &Challenge{
					ID:              "chID",
					AuthorizationID: "azID",
					AccountID:       "accID",
					Token:           "token",
					Type:            "wire-dpop-01",
					Status:          StatusPending,
					Value:           string(valueBytes),
				},
				payload: payload,
				ctx:     ctx,
				// This doesn't match maliciousJwk
				jwk: jwk,
				db: &MockWireDB{
					MockDB: MockDB{
						MockUpdateChallenge: func(ctx context.Context, updch *Challenge) error {
							assert.Equal(t, "chID", updch.ID)
							assert.Equal(t, "token", updch.Token)
							assert.Equal(t, StatusInvalid, updch.Status)
							assert.Equal(t, ChallengeType("wire-dpop-01"), updch.Type)
							assert.Equal(t, string(valueBytes), updch.Value)
							assert.Equal(t, "urn:ietf:params:acme:error:rejectedIdentifier", updch.Error.Type)
							assert.Equal(t, "The server will not issue certificates for the identifier", updch.Error.Detail)
							assert.Equal(t, 400, updch.Error.Status)
							assert.Contains(t, updch.Error.Err.Error(), "failed validating Wire access token")
							assert.Contains(t, updch.Error.Err.Error(), fmt.Sprintf("invalid DPoP token key ID %q", maliciousJwk.KeyID))
							return nil
						},
					},
				},
			}
		},
		"fail/device-id-mismatch": func(t *testing.T) test {
			jwk, _ := mustAccountAndKeyAuthorization(t, "token")
			dpopSigner, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(jwk.Algorithm),
				Key:       jwk,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			signerJWK, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
			require.NoError(t, err)
			signer, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(signerJWK.Algorithm),
				Key:       signerJWK,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			signerPEMBlock, err := pemutil.Serialize(signerJWK.Public().Key)
			require.NoError(t, err)
			signerPEMBytes := pem.EncodeToMemory(signerPEMBlock)
			dpopBytes, err := json.Marshal(struct {
				jose.Claims
				Challenge string `json:"chal,omitempty"`
				Handle    string `json:"handle,omitempty"`
				Nonce     string `json:"nonce,omitempty"`
				HTU       string `json:"htu,omitempty"`
				Name      string `json:"name,omitempty"`
			}{
				Claims: jose.Claims{
					Subject:  "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
					Audience: jose.Audience{"https://ca.example.com/acme/wire/challenge/azID/chID"},
				},
				Challenge: "token",
				Handle:    "wireapp://%40alice_wire@wire.com",
				Nonce:     "nonce",
				HTU:       "http://issuer.example.com",
				Name:      "Alice Smith",
			})
			require.NoError(t, err)
			dpop, err := dpopSigner.Sign(dpopBytes)
			require.NoError(t, err)
			proof, err := dpop.CompactSerialize()
			require.NoError(t, err)
			tokenBytes, err := json.Marshal(struct {
				jose.Claims
				Challenge string `json:"chal,omitempty"`
				Nonce     string `json:"nonce,omitempty"`
				Cnf       struct {
					Kid string `json:"kid,omitempty"`
				} `json:"cnf"`
				Proof      string `json:"proof,omitempty"`
				ClientID   string `json:"client_id"`
				APIVersion int    `json:"api_version"`
				Scope      string `json:"scope"`
			}{
				Claims: jose.Claims{
					Issuer:   "http://issuer.example.com",
					Audience: jose.Audience{"https://ca.example.com/acme/wire/challenge/azID/chID"},
					Expiry:   jose.NewNumericDate(time.Now().Add(1 * time.Minute)),
				},
				Challenge: "token",
				Nonce:     "nonce",
				Cnf: struct {
					Kid string `json:"kid,omitempty"`
				}{
					Kid: jwk.KeyID,
				},
				Proof:      proof,
				ClientID:   "wireapp://incorrect!device@wire.com",
				APIVersion: 5,
				Scope:      "wire_client_id",
			})
			require.NoError(t, err)
			signed, err := signer.Sign(tokenBytes)
			require.NoError(t, err)
			accessToken, err := signed.CompactSerialize()
			require.NoError(t, err)
			payload, err := json.Marshal(struct {
				AccessToken string `json:"access_token"`
			}{
				AccessToken: accessToken,
			})
			require.NoError(t, err)
			valueBytes, err := json.Marshal(struct {
				Name     string `json:"name,omitempty"`
				Domain   string `json:"domain,omitempty"`
				ClientID string `json:"client-id,omitempty"`
				Handle   string `json:"handle,omitempty"`
			}{
				Name:     "Alice Smith",
				Domain:   "wire.com",
				ClientID: "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				Handle:   "wireapp://%40alice_wire@wire.com",
			})
			require.NoError(t, err)
			ctx := NewProvisionerContext(context.Background(), newWireProvisionerWithOptions(t, &provisioner.Options{
				Wire: &wireprovisioner.Options{
					OIDC: &wireprovisioner.OIDCOptions{
						Provider: &wireprovisioner.Provider{
							IssuerURL:  "http://issuer.example.com",
							Algorithms: []string{"ES256"},
						},
						Config: &wireprovisioner.Config{
							ClientID:            "test",
							SignatureAlgorithms: []string{"ES256"},
							Now:                 time.Now,
						},
						TransformTemplate: "",
					},
					DPOP: &wireprovisioner.DPOPOptions{
						Target:     "http://issuer.example.com",
						SigningKey: signerPEMBytes,
					},
				},
			}))
			ctx = NewLinkerContext(ctx, NewLinker("ca.example.com", "acme"))
			return test{
				ch: &Challenge{
					ID:              "chID",
					AuthorizationID: "azID",
					AccountID:       "accID",
					Token:           "token",
					Type:            "wire-dpop-01",
					Status:          StatusPending,
					Value:           string(valueBytes),
				},
				payload: payload,
				ctx:     ctx,
				jwk:     jwk,
				db: &MockWireDB{
					MockDB: MockDB{
						MockUpdateChallenge: func(ctx context.Context, updch *Challenge) error {
							assert.Equal(t, "chID", updch.ID)
							assert.Equal(t, "token", updch.Token)
							assert.Equal(t, StatusInvalid, updch.Status)
							assert.Equal(t, ChallengeType("wire-dpop-01"), updch.Type)
							assert.Equal(t, string(valueBytes), updch.Value)
							assert.Equal(t, "urn:ietf:params:acme:error:rejectedIdentifier", updch.Error.Type)
							assert.Equal(t, "The server will not issue certificates for the identifier", updch.Error.Detail)
							assert.Equal(t, 400, updch.Error.Status)
							assert.Contains(t, updch.Error.Err.Error(), "failed validating Wire access token")
							assert.Contains(t, updch.Error.Err.Error(), "invalid Wire 'client_id' \"wireapp://incorrect!device@wire.com\"")
							return nil
						},
					},
				},
			}
		},
		"fail/issuer-mismatch": func(t *testing.T) test {
			jwk, _ := mustAccountAndKeyAuthorization(t, "token")
			dpopSigner, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(jwk.Algorithm),
				Key:       jwk,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			signerJWK, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
			require.NoError(t, err)
			signer, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(signerJWK.Algorithm),
				Key:       signerJWK,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			signerPEMBlock, err := pemutil.Serialize(signerJWK.Public().Key)
			require.NoError(t, err)
			signerPEMBytes := pem.EncodeToMemory(signerPEMBlock)
			dpopBytes, err := json.Marshal(struct {
				jose.Claims
				Challenge string `json:"chal,omitempty"`
				Handle    string `json:"handle,omitempty"`
				Nonce     string `json:"nonce,omitempty"`
				HTU       string `json:"htu,omitempty"`
				Name      string `json:"name,omitempty"`
			}{
				Claims: jose.Claims{
					Subject:  "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
					Audience: jose.Audience{"https://ca.example.com/acme/wire/challenge/azID/chID"},
				},
				Challenge: "token",
				Handle:    "wireapp://%40alice_wire@wire.com",
				Nonce:     "nonce",
				HTU:       "http://issuer.example.com",
				Name:      "Alice Smith",
			})
			require.NoError(t, err)
			dpop, err := dpopSigner.Sign(dpopBytes)
			require.NoError(t, err)
			proof, err := dpop.CompactSerialize()
			require.NoError(t, err)
			tokenBytes, err := json.Marshal(struct {
				jose.Claims
				Challenge string `json:"chal,omitempty"`
				Nonce     string `json:"nonce,omitempty"`
				Cnf       struct {
					Kid string `json:"kid,omitempty"`
				} `json:"cnf"`
				Proof      string `json:"proof,omitempty"`
				ClientID   string `json:"client_id"`
				APIVersion int    `json:"api_version"`
				Scope      string `json:"scope"`
			}{
				Claims: jose.Claims{
					Issuer:   "http://unknown-issuer.example.com",
					Audience: jose.Audience{"https://ca.example.com/acme/wire/challenge/azID/chID"},
					Expiry:   jose.NewNumericDate(time.Now().Add(1 * time.Minute)),
				},
				Challenge: "token",
				Nonce:     "nonce",
				Cnf: struct {
					Kid string `json:"kid,omitempty"`
				}{
					Kid: jwk.KeyID,
				},
				Proof:      proof,
				ClientID:   "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				APIVersion: 5,
				Scope:      "wire_client_id",
			})
			require.NoError(t, err)
			signed, err := signer.Sign(tokenBytes)
			require.NoError(t, err)
			accessToken, err := signed.CompactSerialize()
			require.NoError(t, err)
			payload, err := json.Marshal(struct {
				AccessToken string `json:"access_token"`
			}{
				AccessToken: accessToken,
			})
			require.NoError(t, err)
			valueBytes, err := json.Marshal(struct {
				Name     string `json:"name,omitempty"`
				Domain   string `json:"domain,omitempty"`
				ClientID string `json:"client-id,omitempty"`
				Handle   string `json:"handle,omitempty"`
			}{
				Name:     "Alice Smith",
				Domain:   "wire.com",
				ClientID: "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				Handle:   "wireapp://%40alice_wire@wire.com",
			})
			require.NoError(t, err)
			ctx := NewProvisionerContext(context.Background(), newWireProvisionerWithOptions(t, &provisioner.Options{
				Wire: &wireprovisioner.Options{
					OIDC: &wireprovisioner.OIDCOptions{
						Provider: &wireprovisioner.Provider{
							IssuerURL:  "http://issuer.example.com",
							Algorithms: []string{"ES256"},
						},
						Config: &wireprovisioner.Config{
							ClientID:            "test",
							SignatureAlgorithms: []string{"ES256"},
							Now:                 time.Now,
						},
						TransformTemplate: "",
					},
					DPOP: &wireprovisioner.DPOPOptions{
						Target:     "http://issuer.example.com",
						SigningKey: signerPEMBytes,
					},
				},
			}))
			ctx = NewLinkerContext(ctx, NewLinker("ca.example.com", "acme"))
			return test{
				ch: &Challenge{
					ID:              "chID",
					AuthorizationID: "azID",
					AccountID:       "accID",
					Token:           "token",
					Type:            "wire-dpop-01",
					Status:          StatusPending,
					Value:           string(valueBytes),
				},
				payload: payload,
				ctx:     ctx,
				jwk:     jwk,
				db: &MockWireDB{
					MockDB: MockDB{
						MockUpdateChallenge: func(ctx context.Context, updch *Challenge) error {
							assert.Equal(t, "chID", updch.ID)
							assert.Equal(t, "token", updch.Token)
							assert.Equal(t, StatusInvalid, updch.Status)
							assert.Equal(t, ChallengeType("wire-dpop-01"), updch.Type)
							assert.Equal(t, string(valueBytes), updch.Value)
							assert.Equal(t, "urn:ietf:params:acme:error:rejectedIdentifier", updch.Error.Type)
							assert.Equal(t, "The server will not issue certificates for the identifier", updch.Error.Detail)
							assert.Equal(t, 400, updch.Error.Status)
							assert.Contains(t, updch.Error.Err.Error(), "failed validating Wire access token")
							assert.Contains(t, updch.Error.Err.Error(), "failed validation: go-jose/go-jose/jwt: validation failed, invalid issuer claim (iss)")
							return nil
						},
					},
				},
			}
		},
		"fail/htu-claim-mismatch": func(t *testing.T) test {
			jwk, _ := mustAccountAndKeyAuthorization(t, "token")
			dpopSigner, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(jwk.Algorithm),
				Key:       jwk,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			signerJWK, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
			require.NoError(t, err)
			signer, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(signerJWK.Algorithm),
				Key:       signerJWK,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			signerPEMBlock, err := pemutil.Serialize(signerJWK.Public().Key)
			require.NoError(t, err)
			signerPEMBytes := pem.EncodeToMemory(signerPEMBlock)
			dpopBytes, err := json.Marshal(struct {
				jose.Claims
				Challenge string `json:"chal,omitempty"`
				Handle    string `json:"handle,omitempty"`
				Nonce     string `json:"nonce,omitempty"`
				HTU       string `json:"htu,omitempty"`
				Name      string `json:"name,omitempty"`
			}{
				Claims: jose.Claims{
					Subject:  "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
					Audience: jose.Audience{"https://ca.example.com/acme/wire/challenge/azID/chID"},
				},
				Challenge: "token",
				Handle:    "wireapp://%40alice_wire@wire.com",
				Nonce:     "nonce",
				HTU:       "http://unknown-issuer.example.com",
				Name:      "Alice Smith",
			})
			require.NoError(t, err)
			dpop, err := dpopSigner.Sign(dpopBytes)
			require.NoError(t, err)
			proof, err := dpop.CompactSerialize()
			require.NoError(t, err)
			tokenBytes, err := json.Marshal(struct {
				jose.Claims
				Challenge string `json:"chal,omitempty"`
				Nonce     string `json:"nonce,omitempty"`
				Cnf       struct {
					Kid string `json:"kid,omitempty"`
				} `json:"cnf"`
				Proof      string `json:"proof,omitempty"`
				ClientID   string `json:"client_id"`
				APIVersion int    `json:"api_version"`
				Scope      string `json:"scope"`
			}{
				Claims: jose.Claims{
					Issuer:   "http://issuer.example.com",
					Audience: jose.Audience{"https://ca.example.com/acme/wire/challenge/azID/chID"},
					Expiry:   jose.NewNumericDate(time.Now().Add(1 * time.Minute)),
				},
				Challenge: "token",
				Nonce:     "nonce",
				Cnf: struct {
					Kid string `json:"kid,omitempty"`
				}{
					Kid: jwk.KeyID,
				},
				Proof:      proof,
				ClientID:   "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				APIVersion: 5,
				Scope:      "wire_client_id",
			})
			require.NoError(t, err)
			signed, err := signer.Sign(tokenBytes)
			require.NoError(t, err)
			accessToken, err := signed.CompactSerialize()
			require.NoError(t, err)
			payload, err := json.Marshal(struct {
				AccessToken string `json:"access_token"`
			}{
				AccessToken: accessToken,
			})
			require.NoError(t, err)
			valueBytes, err := json.Marshal(struct {
				Name     string `json:"name,omitempty"`
				Domain   string `json:"domain,omitempty"`
				ClientID string `json:"client-id,omitempty"`
				Handle   string `json:"handle,omitempty"`
			}{
				Name:     "Alice Smith",
				Domain:   "wire.com",
				ClientID: "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				Handle:   "wireapp://%40alice_wire@wire.com",
			})
			require.NoError(t, err)
			ctx := NewProvisionerContext(context.Background(), newWireProvisionerWithOptions(t, &provisioner.Options{
				Wire: &wireprovisioner.Options{
					OIDC: &wireprovisioner.OIDCOptions{
						Provider: &wireprovisioner.Provider{
							IssuerURL:  "http://issuer.example.com",
							Algorithms: []string{"ES256"},
						},
						Config: &wireprovisioner.Config{
							ClientID:            "test",
							SignatureAlgorithms: []string{"ES256"},
							Now:                 time.Now,
						},
						TransformTemplate: "",
					},
					DPOP: &wireprovisioner.DPOPOptions{
						Target:     "http://issuer.example.com",
						SigningKey: signerPEMBytes,
					},
				},
			}))
			ctx = NewLinkerContext(ctx, NewLinker("ca.example.com", "acme"))
			return test{
				ch: &Challenge{
					ID:              "chID",
					AuthorizationID: "azID",
					AccountID:       "accID",
					Token:           "token",
					Type:            "wire-dpop-01",
					Status:          StatusPending,
					Value:           string(valueBytes),
				},
				payload: payload,
				ctx:     ctx,
				jwk:     jwk,
				db: &MockWireDB{
					MockDB: MockDB{
						MockUpdateChallenge: func(ctx context.Context, updch *Challenge) error {
							assert.Equal(t, "chID", updch.ID)
							assert.Equal(t, "token", updch.Token)
							assert.Equal(t, StatusInvalid, updch.Status)
							assert.Equal(t, ChallengeType("wire-dpop-01"), updch.Type)
							assert.Equal(t, string(valueBytes), updch.Value)
							assert.Equal(t, "urn:ietf:params:acme:error:rejectedIdentifier", updch.Error.Type)
							assert.Equal(t, "The server will not issue certificates for the identifier", updch.Error.Detail)
							assert.Equal(t, 400, updch.Error.Status)
							assert.Contains(t, updch.Error.Err.Error(), "failed validating Wire access token")
							assert.Contains(t, updch.Error.Err.Error(), "DPoP contains invalid issuer 'htu' \"http://unknown-issuer.example.com\"")
							return nil
						},
					},
				},
			}
		},
		"fail/token-mismatch": func(t *testing.T) test {
			jwk, _ := mustAccountAndKeyAuthorization(t, "token")
			dpopSigner, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(jwk.Algorithm),
				Key:       jwk,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			signerJWK, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
			require.NoError(t, err)
			signer, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(signerJWK.Algorithm),
				Key:       signerJWK,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			signerPEMBlock, err := pemutil.Serialize(signerJWK.Public().Key)
			require.NoError(t, err)
			signerPEMBytes := pem.EncodeToMemory(signerPEMBlock)
			dpopBytes, err := json.Marshal(struct {
				jose.Claims
				Challenge string `json:"chal,omitempty"`
				Handle    string `json:"handle,omitempty"`
				Nonce     string `json:"nonce,omitempty"`
				HTU       string `json:"htu,omitempty"`
				Name      string `json:"name,omitempty"`
			}{
				Claims: jose.Claims{
					Subject:  "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
					Audience: jose.Audience{"https://ca.example.com/acme/wire/challenge/azID/chID"},
				},
				Challenge: "not-the-correct-token",
				Handle:    "wireapp://%40alice_wire@wire.com",
				Nonce:     "nonce",
				HTU:       "http://issuer.example.com",
				Name:      "Alice Smith",
			})
			require.NoError(t, err)
			dpop, err := dpopSigner.Sign(dpopBytes)
			require.NoError(t, err)
			proof, err := dpop.CompactSerialize()
			require.NoError(t, err)
			tokenBytes, err := json.Marshal(struct {
				jose.Claims
				Challenge string `json:"chal,omitempty"`
				Nonce     string `json:"nonce,omitempty"`
				Cnf       struct {
					Kid string `json:"kid,omitempty"`
				} `json:"cnf"`
				Proof      string `json:"proof,omitempty"`
				ClientID   string `json:"client_id"`
				APIVersion int    `json:"api_version"`
				Scope      string `json:"scope"`
			}{
				Claims: jose.Claims{
					Issuer:   "http://issuer.example.com",
					Audience: jose.Audience{"https://ca.example.com/acme/wire/challenge/azID/chID"},
					Expiry:   jose.NewNumericDate(time.Now().Add(1 * time.Minute)),
				},
				Challenge: "token",
				Nonce:     "nonce",
				Cnf: struct {
					Kid string `json:"kid,omitempty"`
				}{
					Kid: jwk.KeyID,
				},
				Proof:      proof,
				ClientID:   "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				APIVersion: 5,
				Scope:      "wire_client_id",
			})
			require.NoError(t, err)
			signed, err := signer.Sign(tokenBytes)
			require.NoError(t, err)
			accessToken, err := signed.CompactSerialize()
			require.NoError(t, err)
			payload, err := json.Marshal(struct {
				AccessToken string `json:"access_token"`
			}{
				AccessToken: accessToken,
			})
			require.NoError(t, err)
			valueBytes, err := json.Marshal(struct {
				Name     string `json:"name,omitempty"`
				Domain   string `json:"domain,omitempty"`
				ClientID string `json:"client-id,omitempty"`
				Handle   string `json:"handle,omitempty"`
			}{
				Name:     "Alice Smith",
				Domain:   "wire.com",
				ClientID: "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				Handle:   "wireapp://%40alice_wire@wire.com",
			})
			require.NoError(t, err)
			ctx := NewProvisionerContext(context.Background(), newWireProvisionerWithOptions(t, &provisioner.Options{
				Wire: &wireprovisioner.Options{
					OIDC: &wireprovisioner.OIDCOptions{
						Provider: &wireprovisioner.Provider{
							IssuerURL:  "http://issuer.example.com",
							Algorithms: []string{"ES256"},
						},
						Config: &wireprovisioner.Config{
							ClientID:            "test",
							SignatureAlgorithms: []string{"ES256"},
							Now:                 time.Now,
						},
						TransformTemplate: "",
					},
					DPOP: &wireprovisioner.DPOPOptions{
						Target:     "http://issuer.example.com",
						SigningKey: signerPEMBytes,
					},
				},
			}))
			ctx = NewLinkerContext(ctx, NewLinker("ca.example.com", "acme"))
			return test{
				ch: &Challenge{
					ID:              "chID",
					AuthorizationID: "azID",
					AccountID:       "accID",
					Token:           "token",
					Type:            "wire-dpop-01",
					Status:          StatusPending,
					Value:           string(valueBytes),
				},
				payload: payload,
				ctx:     ctx,
				jwk:     jwk,
				db: &MockWireDB{
					MockDB: MockDB{
						MockUpdateChallenge: func(ctx context.Context, updch *Challenge) error {
							assert.Equal(t, "chID", updch.ID)
							assert.Equal(t, "token", updch.Token)
							assert.Equal(t, StatusInvalid, updch.Status)
							assert.Equal(t, ChallengeType("wire-dpop-01"), updch.Type)
							assert.Equal(t, string(valueBytes), updch.Value)
							assert.Equal(t, "urn:ietf:params:acme:error:rejectedIdentifier", updch.Error.Type)
							assert.Equal(t, "The server will not issue certificates for the identifier", updch.Error.Detail)
							assert.Equal(t, 400, updch.Error.Status)
							assert.Contains(t, updch.Error.Err.Error(), "failed validating Wire access token")
							assert.Contains(t, updch.Error.Err.Error(), "DPoP contains invalid challenge 'chal' \"not-the-correct-token\"")
							return nil
						},
					},
				},
			}
		},
		"fail/token-invalid-signature": func(t *testing.T) test {
			jwk, _ := mustAccountAndKeyAuthorization(t, "token")
			dpopSigner, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(jwk.Algorithm),
				Key:       jwk,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			signerJWK, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
			require.NoError(t, err)
			maliciousSignerJWK, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
			require.NoError(t, err)
			maliciousSigner, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(signerJWK.Algorithm),
				Key:       maliciousSignerJWK,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			signerPEMBlock, err := pemutil.Serialize(signerJWK.Public().Key)
			require.NoError(t, err)
			signerPEMBytes := pem.EncodeToMemory(signerPEMBlock)
			dpopBytes, err := json.Marshal(struct {
				jose.Claims
				Challenge string `json:"chal,omitempty"`
				Handle    string `json:"handle,omitempty"`
				Nonce     string `json:"nonce,omitempty"`
				HTU       string `json:"htu,omitempty"`
				Name      string `json:"name,omitempty"`
			}{
				Claims: jose.Claims{
					Subject:  "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
					Audience: jose.Audience{"https://ca.example.com/acme/wire/challenge/azID/chID"},
				},
				Challenge: "token",
				Handle:    "wireapp://%40alice_wire@wire.com",
				Nonce:     "nonce",
				HTU:       "http://issuer.example.com",
				Name:      "Alice Smith",
			})
			require.NoError(t, err)
			dpop, err := dpopSigner.Sign(dpopBytes)
			require.NoError(t, err)
			proof, err := dpop.CompactSerialize()
			require.NoError(t, err)
			tokenBytes, err := json.Marshal(struct {
				jose.Claims
				Challenge string `json:"chal,omitempty"`
				Nonce     string `json:"nonce,omitempty"`
				Cnf       struct {
					Kid string `json:"kid,omitempty"`
				} `json:"cnf"`
				Proof      string `json:"proof,omitempty"`
				ClientID   string `json:"client_id"`
				APIVersion int    `json:"api_version"`
				Scope      string `json:"scope"`
			}{
				Claims: jose.Claims{
					Issuer:   "http://issuer.example.com",
					Audience: jose.Audience{"https://ca.example.com/acme/wire/challenge/azID/chID"},
					Expiry:   jose.NewNumericDate(time.Now().Add(1 * time.Minute)),
				},
				Challenge: "token",
				Nonce:     "nonce",
				Cnf: struct {
					Kid string `json:"kid,omitempty"`
				}{
					Kid: jwk.KeyID,
				},
				Proof:      proof,
				ClientID:   "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				APIVersion: 5,
				Scope:      "wire_client_id",
			})
			require.NoError(t, err)
			signed, err := maliciousSigner.Sign(tokenBytes)
			require.NoError(t, err)
			accessToken, err := signed.CompactSerialize()
			require.NoError(t, err)
			payload, err := json.Marshal(struct {
				AccessToken string `json:"access_token"`
			}{
				AccessToken: accessToken,
			})
			require.NoError(t, err)
			valueBytes, err := json.Marshal(struct {
				Name     string `json:"name,omitempty"`
				Domain   string `json:"domain,omitempty"`
				ClientID string `json:"client-id,omitempty"`
				Handle   string `json:"handle,omitempty"`
			}{
				Name:     "Alice Smith",
				Domain:   "wire.com",
				ClientID: "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				Handle:   "wireapp://%40alice_wire@wire.com",
			})
			require.NoError(t, err)
			ctx := NewProvisionerContext(context.Background(), newWireProvisionerWithOptions(t, &provisioner.Options{
				Wire: &wireprovisioner.Options{
					OIDC: &wireprovisioner.OIDCOptions{
						Provider: &wireprovisioner.Provider{
							IssuerURL:  "http://issuer.example.com",
							Algorithms: []string{"ES256"},
						},
						Config: &wireprovisioner.Config{
							ClientID:            "test",
							SignatureAlgorithms: []string{"ES256"},
							Now:                 time.Now,
						},
						TransformTemplate: "",
					},
					DPOP: &wireprovisioner.DPOPOptions{
						Target:     "http://issuer.example.com",
						SigningKey: signerPEMBytes,
					},
				},
			}))
			ctx = NewLinkerContext(ctx, NewLinker("ca.example.com", "acme"))
			return test{
				ch: &Challenge{
					ID:              "chID",
					AuthorizationID: "azID",
					AccountID:       "accID",
					Token:           "token",
					Type:            "wire-dpop-01",
					Status:          StatusPending,
					Value:           string(valueBytes),
				},
				payload: payload,
				ctx:     ctx,
				jwk:     jwk,
				db: &MockWireDB{
					MockDB: MockDB{
						MockUpdateChallenge: func(ctx context.Context, updch *Challenge) error {
							assert.Equal(t, "chID", updch.ID)
							assert.Equal(t, "token", updch.Token)
							assert.Equal(t, StatusInvalid, updch.Status)
							assert.Equal(t, ChallengeType("wire-dpop-01"), updch.Type)
							assert.Equal(t, string(valueBytes), updch.Value)
							assert.Equal(t, "urn:ietf:params:acme:error:rejectedIdentifier", updch.Error.Type)
							assert.Equal(t, "The server will not issue certificates for the identifier", updch.Error.Detail)
							assert.Equal(t, 400, updch.Error.Status)
							assert.Contains(t, updch.Error.Err.Error(), "failed validating Wire access token")
							assert.Contains(t, updch.Error.Err.Error(), fmt.Sprintf("invalid token key ID %q", maliciousSignerJWK.KeyID))
							return nil
						},
					},
				},
			}
		},
		"fail/nonce-mismatch": func(t *testing.T) test {
			jwk, _ := mustAccountAndKeyAuthorization(t, "token")
			dpopSigner, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(jwk.Algorithm),
				Key:       jwk,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			signerJWK, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
			require.NoError(t, err)
			signer, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(signerJWK.Algorithm),
				Key:       signerJWK,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			signerPEMBlock, err := pemutil.Serialize(signerJWK.Public().Key)
			require.NoError(t, err)
			signerPEMBytes := pem.EncodeToMemory(signerPEMBlock)
			dpopBytes, err := json.Marshal(struct {
				jose.Claims
				Challenge string `json:"chal,omitempty"`
				Handle    string `json:"handle,omitempty"`
				Nonce     string `json:"nonce,omitempty"`
				HTU       string `json:"htu,omitempty"`
				Name      string `json:"name,omitempty"`
			}{
				Claims: jose.Claims{
					Subject:  "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
					Audience: jose.Audience{"https://ca.example.com/acme/wire/challenge/azID/chID"},
				},
				Challenge: "token",
				Handle:    "wireapp://%40alice_wire@wire.com",
				Nonce:     "nonce-from-dpop",
				HTU:       "http://issuer.example.com",
				Name:      "Alice Smith",
			})
			require.NoError(t, err)
			dpop, err := dpopSigner.Sign(dpopBytes)
			require.NoError(t, err)
			proof, err := dpop.CompactSerialize()
			require.NoError(t, err)
			tokenBytes, err := json.Marshal(struct {
				jose.Claims
				Challenge string `json:"chal,omitempty"`
				Nonce     string `json:"nonce,omitempty"`
				Cnf       struct {
					Kid string `json:"kid,omitempty"`
				} `json:"cnf"`
				Proof      string `json:"proof,omitempty"`
				ClientID   string `json:"client_id"`
				APIVersion int    `json:"api_version"`
				Scope      string `json:"scope"`
			}{
				Claims: jose.Claims{
					Issuer:   "http://issuer.example.com",
					Audience: jose.Audience{"https://ca.example.com/acme/wire/challenge/azID/chID"},
					Expiry:   jose.NewNumericDate(time.Now().Add(1 * time.Minute)),
				},
				Challenge: "token",
				Nonce:     "nonce-from-access-token",
				Cnf: struct {
					Kid string `json:"kid,omitempty"`
				}{
					Kid: jwk.KeyID,
				},
				Proof:      proof,
				ClientID:   "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				APIVersion: 5,
				Scope:      "wire_client_id",
			})
			require.NoError(t, err)
			signed, err := signer.Sign(tokenBytes)
			require.NoError(t, err)
			accessToken, err := signed.CompactSerialize()
			require.NoError(t, err)
			payload, err := json.Marshal(struct {
				AccessToken string `json:"access_token"`
			}{
				AccessToken: accessToken,
			})
			require.NoError(t, err)
			valueBytes, err := json.Marshal(struct {
				Name     string `json:"name,omitempty"`
				Domain   string `json:"domain,omitempty"`
				ClientID string `json:"client-id,omitempty"`
				Handle   string `json:"handle,omitempty"`
			}{
				Name:     "Alice Smith",
				Domain:   "wire.com",
				ClientID: "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				Handle:   "wireapp://%40alice_wire@wire.com",
			})
			require.NoError(t, err)
			ctx := NewProvisionerContext(context.Background(), newWireProvisionerWithOptions(t, &provisioner.Options{
				Wire: &wireprovisioner.Options{
					OIDC: &wireprovisioner.OIDCOptions{
						Provider: &wireprovisioner.Provider{
							IssuerURL:  "http://issuer.example.com",
							Algorithms: []string{"ES256"},
						},
						Config: &wireprovisioner.Config{
							ClientID:            "test",
							SignatureAlgorithms: []string{"ES256"},
							Now:                 time.Now,
						},
						TransformTemplate: "",
					},
					DPOP: &wireprovisioner.DPOPOptions{
						Target:     "http://issuer.example.com",
						SigningKey: signerPEMBytes,
					},
				},
			}))
			ctx = NewLinkerContext(ctx, NewLinker("ca.example.com", "acme"))
			return test{
				ch: &Challenge{
					ID:              "chID",
					AuthorizationID: "azID",
					AccountID:       "accID",
					Token:           "token",
					Type:            "wire-dpop-01",
					Status:          StatusPending,
					Value:           string(valueBytes),
				},
				payload: payload,
				ctx:     ctx,
				jwk:     jwk,
				db: &MockWireDB{
					MockDB: MockDB{
						MockUpdateChallenge: func(ctx context.Context, updch *Challenge) error {
							assert.Equal(t, "chID", updch.ID)
							assert.Equal(t, "token", updch.Token)
							assert.Equal(t, StatusInvalid, updch.Status)
							assert.Equal(t, ChallengeType("wire-dpop-01"), updch.Type)
							assert.Equal(t, string(valueBytes), updch.Value)
							assert.Equal(t, "urn:ietf:params:acme:error:rejectedIdentifier", updch.Error.Type)
							assert.Equal(t, "The server will not issue certificates for the identifier", updch.Error.Detail)
							assert.Equal(t, 400, updch.Error.Status)
							assert.Contains(t, updch.Error.Err.Error(), "failed validating Wire access token")
							assert.Contains(t, updch.Error.Err.Error(), "DPoP contains invalid 'nonce' \"nonce-from-dpop\"")
							return nil
						},
					},
				},
			}
		},
		"ok": func(t *testing.T) test {
			jwk, keyAuth := mustAccountAndKeyAuthorization(t, "token")
			_ = keyAuth // TODO(hs): keyAuth (not) required for DPoP? Or needs to be added to validation?
			dpopSigner, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(jwk.Algorithm),
				Key:       jwk,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			signerJWK, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
			require.NoError(t, err)
			signer, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(signerJWK.Algorithm),
				Key:       signerJWK,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			signerPEMBlock, err := pemutil.Serialize(signerJWK.Public().Key)
			require.NoError(t, err)
			signerPEMBytes := pem.EncodeToMemory(signerPEMBlock)
			dpopBytes, err := json.Marshal(struct {
				jose.Claims
				Challenge string `json:"chal,omitempty"`
				Handle    string `json:"handle,omitempty"`
				Nonce     string `json:"nonce,omitempty"`
				HTU       string `json:"htu,omitempty"`
				Name      string `json:"name,omitempty"`
			}{
				Claims: jose.Claims{
					Subject:  "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
					Audience: jose.Audience{"https://ca.example.com/acme/wire/challenge/azID/chID"},
				},
				Challenge: "token",
				Handle:    "wireapp://%40alice_wire@wire.com",
				Nonce:     "nonce",
				HTU:       "http://issuer.example.com",
				Name:      "Alice Smith",
			})
			require.NoError(t, err)
			dpop, err := dpopSigner.Sign(dpopBytes)
			require.NoError(t, err)
			proof, err := dpop.CompactSerialize()
			require.NoError(t, err)
			tokenBytes, err := json.Marshal(struct {
				jose.Claims
				Challenge string `json:"chal,omitempty"`
				Nonce     string `json:"nonce,omitempty"`
				Cnf       struct {
					Kid string `json:"kid,omitempty"`
				} `json:"cnf"`
				Proof      string `json:"proof,omitempty"`
				ClientID   string `json:"client_id"`
				APIVersion int    `json:"api_version"`
				Scope      string `json:"scope"`
			}{
				Claims: jose.Claims{
					Issuer:   "http://issuer.example.com",
					Audience: jose.Audience{"https://ca.example.com/acme/wire/challenge/azID/chID"},
					Expiry:   jose.NewNumericDate(time.Now().Add(1 * time.Minute)),
				},
				Challenge: "token",
				Nonce:     "nonce",
				Cnf: struct {
					Kid string `json:"kid,omitempty"`
				}{
					Kid: jwk.KeyID,
				},
				Proof:      proof,
				ClientID:   "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				APIVersion: 5,
				Scope:      "wire_client_id",
			})
			require.NoError(t, err)
			signed, err := signer.Sign(tokenBytes)
			require.NoError(t, err)
			accessToken, err := signed.CompactSerialize()
			require.NoError(t, err)
			payload, err := json.Marshal(struct {
				AccessToken string `json:"access_token"`
			}{
				AccessToken: accessToken,
			})
			require.NoError(t, err)
			valueBytes, err := json.Marshal(struct {
				Name     string `json:"name,omitempty"`
				Domain   string `json:"domain,omitempty"`
				ClientID string `json:"client-id,omitempty"`
				Handle   string `json:"handle,omitempty"`
			}{
				Name:     "Alice Smith",
				Domain:   "wire.com",
				ClientID: "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				Handle:   "wireapp://%40alice_wire@wire.com",
			})
			require.NoError(t, err)
			ctx := NewProvisionerContext(context.Background(), newWireProvisionerWithOptions(t, &provisioner.Options{
				Wire: &wireprovisioner.Options{
					OIDC: &wireprovisioner.OIDCOptions{
						Provider: &wireprovisioner.Provider{
							IssuerURL:  "http://issuer.example.com",
							Algorithms: []string{"ES256"},
						},
						Config: &wireprovisioner.Config{
							ClientID:            "test",
							SignatureAlgorithms: []string{"ES256"},
							Now:                 time.Now,
						},
						TransformTemplate: "",
					},
					DPOP: &wireprovisioner.DPOPOptions{
						Target:     "http://issuer.example.com",
						SigningKey: signerPEMBytes,
					},
				},
			}))
			ctx = NewLinkerContext(ctx, NewLinker("ca.example.com", "acme"))
			return test{
				ch: &Challenge{
					ID:              "chID",
					AuthorizationID: "azID",
					AccountID:       "accID",
					Token:           "token",
					Type:            "wire-dpop-01",
					Status:          StatusPending,
					Value:           string(valueBytes),
				},
				payload: payload,
				ctx:     ctx,
				jwk:     jwk,
				db: &wireCompletionFixture{
					MockWireDB: &MockWireDB{
						MockResolveOrderByAuthorization: func(ctx context.Context, authzID, challengeID, accountID, provisionerID string) (string, error) {
							assert.Equal(t, "accID", accountID)
							return "orderID", nil
						},
					},
					complete: func(ctx context.Context, ch *Challenge, provisionerID, orderID string, dpop map[string]any) error {
						assert.Equal(t, "chID", ch.ID)
						assert.Equal(t, "token", ch.Token)
						assert.Equal(t, StatusValid, ch.Status)
						assert.Equal(t, ChallengeType("wire-dpop-01"), ch.Type)
						assert.Equal(t, string(valueBytes), ch.Value)
						assert.NotEmpty(t, ch.ValidatedAt)
						assert.NotEmpty(t, provisionerID)
						assert.Equal(t, "orderID", orderID)
						assert.Equal(t, "token", dpop["chal"].(string))
						assert.Equal(t, "wireapp://%40alice_wire@wire.com", dpop["handle"].(string))
						assert.Equal(t, "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com", dpop["sub"].(string))
						return nil
					},
				},
			}
		},
	}
	for name, run := range tests {
		t.Run(name, func(t *testing.T) {
			tc := run(t)
			err := wireDPOP01Validate(tc.ctx, tc.ch, tc.db, tc.jwk, tc.payload)
			if tc.expectedErr != nil {
				if k, ok := errors.AsType[*Error](err); ok {
					assert.Equal(t, tc.expectedErr.Type, k.Type)
					assert.Equal(t, tc.expectedErr.Detail, k.Detail)
					assert.Equal(t, tc.expectedErr.Status, k.Status)
					assert.Equal(t, tc.expectedErr.Err.Error(), k.Err.Error())
				} else {
					assert.Fail(t, "unexpected error type")
				}
				return
			}

			assert.NoError(t, err)
		})
	}
}

func Test_wireOIDC01Validate(t *testing.T) {
	fakeKey := `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA5c+4NKZSNQcR1T8qN6SjwgdPZQ0Ge12Ylx/YeGAJ35k=
-----END PUBLIC KEY-----`
	type test struct {
		ch          *Challenge
		jwk         *jose.JSONWebKey
		db          WireDB
		payload     []byte
		srv         *httptest.Server
		ctx         context.Context
		expectedErr *Error
	}
	tests := map[string]func(t *testing.T) test{
		"fail/no-provisioner": func(t *testing.T) test {
			return test{
				ctx: context.Background(),
				db:  &MockWireDB{},
				expectedErr: &Error{
					Type:   "urn:ietf:params:acme:error:serverInternal",
					Detail: "The server experienced an internal error",
					Status: 500,
					Err:    errors.New("missing provisioner"),
				},
			}
		},
		"fail/no-linker": func(t *testing.T) test {
			ctx := NewProvisionerContext(context.Background(), newWireProvisionerWithOptions(t, &provisioner.Options{
				Wire: &wireprovisioner.Options{
					OIDC: &wireprovisioner.OIDCOptions{
						Provider: &wireprovisioner.Provider{
							IssuerURL:  "https://issuer.example.com",
							Algorithms: []string{"ES256"},
						},
						Config: &wireprovisioner.Config{
							ClientID:            "test",
							SignatureAlgorithms: []string{"ES256"},
							Now:                 time.Now,
						},
						TransformTemplate: "",
					},
					DPOP: &wireprovisioner.DPOPOptions{
						SigningKey: []byte(fakeKey),
					},
				},
			}))
			return test{
				ctx: ctx,
				db:  &MockWireDB{},
				expectedErr: &Error{
					Type:   "urn:ietf:params:acme:error:serverInternal",
					Detail: "The server experienced an internal error",
					Status: 500,
					Err:    errors.New("missing linker"),
				},
			}
		},
		"fail/unmarshal": func(t *testing.T) test {
			ctx := NewProvisionerContext(context.Background(), newWireProvisionerWithOptions(t, &provisioner.Options{
				Wire: &wireprovisioner.Options{
					OIDC: &wireprovisioner.OIDCOptions{
						Provider: &wireprovisioner.Provider{
							IssuerURL:  "https://issuer.example.com",
							Algorithms: []string{"ES256"},
						},
						Config: &wireprovisioner.Config{
							ClientID:            "test",
							SignatureAlgorithms: []string{"ES256"},
							Now:                 time.Now,
						},
						TransformTemplate: "",
					},
					DPOP: &wireprovisioner.DPOPOptions{
						SigningKey: []byte(fakeKey),
					},
				},
			}))
			ctx = NewLinkerContext(ctx, NewLinker("ca.example.com", "acme"))
			return test{
				ctx:     ctx,
				payload: []byte("?!"),
				ch: &Challenge{
					ID:              "chID",
					AuthorizationID: "azID",
					AccountID:       "accID",
					Token:           "token",
					Type:            "wire-oidc-01",
					Status:          StatusPending,
					Value:           "1234",
				},
				db: &MockWireDB{
					MockDB: MockDB{
						MockUpdateChallenge: func(ctx context.Context, ch *Challenge) error {
							assert.Equal(t, "chID", ch.ID)
							return nil
						},
					},
				},
				expectedErr: &Error{
					Type:   "urn:ietf:params:acme:error:malformed",
					Detail: "The request message was malformed",
					Status: 400,
					Err:    errors.New(`error unmarshalling Wire OIDC challenge payload: invalid character '?' looking for beginning of value`),
				},
			}
		},
		"fail/wire-parse-id": func(t *testing.T) test {
			ctx := NewProvisionerContext(context.Background(), newWireProvisionerWithOptions(t, &provisioner.Options{
				Wire: &wireprovisioner.Options{
					OIDC: &wireprovisioner.OIDCOptions{
						Provider: &wireprovisioner.Provider{
							IssuerURL:  "https://issuer.example.com",
							Algorithms: []string{"ES256"},
						},
						Config: &wireprovisioner.Config{
							ClientID:            "test",
							SignatureAlgorithms: []string{"ES256"},
							Now:                 time.Now,
						},
						TransformTemplate: "",
					},
					DPOP: &wireprovisioner.DPOPOptions{
						SigningKey: []byte(fakeKey),
					},
				},
			}))
			ctx = NewLinkerContext(ctx, NewLinker("ca.example.com", "acme"))
			return test{
				ctx:     ctx,
				payload: []byte("{}"),
				ch: &Challenge{
					ID:              "chID",
					AuthorizationID: "azID",
					AccountID:       "accID",
					Token:           "token",
					Type:            "wire-oidc-01",
					Status:          StatusPending,
					Value:           "1234",
				},
				db: &MockWireDB{},
				expectedErr: &Error{
					Type:   "urn:ietf:params:acme:error:serverInternal",
					Detail: "The server experienced an internal error",
					Status: 500,
					Err:    errors.New(`error unmarshalling challenge data: json: cannot unmarshal number into Go value of type wire.UserID`),
				},
			}
		},
		"fail/verify": func(t *testing.T) test {
			jwk, keyAuth := mustAccountAndKeyAuthorization(t, "token")
			signerJWK, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
			require.NoError(t, err)
			signer, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(signerJWK.Algorithm),
				Key:       signerJWK,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			anotherSignerJWK, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
			require.NoError(t, err)
			srv := mustJWKServer(t, anotherSignerJWK.Public())
			tokenBytes, err := json.Marshal(struct {
				jose.Claims
				Name              string `json:"name,omitempty"`
				PreferredUsername string `json:"preferred_username,omitempty"`
				KeyAuth           string `json:"keyauth"`
				ACMEAudience      string `json:"acme_aud"`
			}{
				Claims: jose.Claims{
					Issuer:   srv.URL,
					Audience: []string{"test"},
					Expiry:   jose.NewNumericDate(time.Now().Add(1 * time.Minute)),
				},
				Name:              "Alice Smith",
				PreferredUsername: "wireapp://%40alice_wire@wire.com",
				KeyAuth:           keyAuth,
				ACMEAudience:      "https://ca.example.com/acme/wire/challenge/azID/chID",
			})
			require.NoError(t, err)
			signed, err := signer.Sign(tokenBytes)
			require.NoError(t, err)
			idToken, err := signed.CompactSerialize()
			require.NoError(t, err)
			payload, err := json.Marshal(struct {
				IDToken string `json:"id_token"`
			}{
				IDToken: idToken,
			})
			require.NoError(t, err)
			valueBytes, err := json.Marshal(struct {
				Name     string `json:"name,omitempty"`
				Domain   string `json:"domain,omitempty"`
				ClientID string `json:"client-id,omitempty"`
				Handle   string `json:"handle,omitempty"`
			}{
				Name:     "Alice Smith",
				Domain:   "wire.com",
				ClientID: "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				Handle:   "wireapp://%40alice_wire@wire.com",
			})
			require.NoError(t, err)
			ctx := NewProvisionerContext(context.Background(), newWireProvisionerWithOptions(t, &provisioner.Options{
				Wire: &wireprovisioner.Options{
					OIDC: &wireprovisioner.OIDCOptions{
						Provider: &wireprovisioner.Provider{
							IssuerURL:  srv.URL,
							JWKSURL:    srv.URL + "/keys",
							Algorithms: []string{"ES256"},
						},
						Config: &wireprovisioner.Config{
							ClientID:            "test",
							SignatureAlgorithms: []string{"ES256"},
							Now:                 time.Now,
						},
						TransformTemplate: "",
					},
					DPOP: &wireprovisioner.DPOPOptions{
						SigningKey: []byte(fakeKey),
					},
				},
			}))
			ctx = NewLinkerContext(ctx, NewLinker("ca.example.com", "acme"))
			return test{
				ch: &Challenge{
					ID:              "chID",
					AuthorizationID: "azID",
					AccountID:       "accID",
					Token:           "token",
					Type:            "wire-oidc-01",
					Status:          StatusPending,
					Value:           string(valueBytes),
				},
				srv:     srv,
				payload: payload,
				ctx:     ctx,
				jwk:     jwk,
				db: &MockWireDB{
					MockDB: MockDB{
						MockUpdateChallenge: func(ctx context.Context, updch *Challenge) error {
							assert.Equal(t, "chID", updch.ID)
							assert.Equal(t, "token", updch.Token)
							assert.Equal(t, StatusInvalid, updch.Status)
							assert.Equal(t, ChallengeType("wire-oidc-01"), updch.Type)
							assert.Equal(t, string(valueBytes), updch.Value)
							if assert.NotNil(t, updch.Error) {
								if k, ok := errors.AsType[*Error](updch.Error); ok {
									assert.Equal(t, "urn:ietf:params:acme:error:rejectedIdentifier", k.Type)
									assert.Equal(t, "The server will not issue certificates for the identifier", k.Detail)
									assert.Equal(t, 400, k.Status)
									assert.Equal(t, `error verifying ID token signature: failed to verify signature: failed to verify id token signature`, k.Err.Error())
								}
							}
							return nil
						},
					},
				},
			}
		},
		"fail/keyauth-mismatch": func(t *testing.T) test {
			jwk, _ := mustAccountAndKeyAuthorization(t, "token")
			signerJWK, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
			require.NoError(t, err)
			signer, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(signerJWK.Algorithm),
				Key:       signerJWK,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			srv := mustJWKServer(t, signerJWK.Public())
			tokenBytes, err := json.Marshal(struct {
				jose.Claims
				Name              string `json:"name,omitempty"`
				PreferredUsername string `json:"preferred_username,omitempty"`
				KeyAuth           string `json:"keyauth"`
				ACMEAudience      string `json:"acme_aud"`
			}{
				Claims: jose.Claims{
					Issuer:   srv.URL,
					Audience: []string{"test"},
					Expiry:   jose.NewNumericDate(time.Now().Add(1 * time.Minute)),
				},
				Name:              "Alice Smith",
				PreferredUsername: "wireapp://%40alice_wire@wire.com",
				KeyAuth:           "wrong-keyauth",
				ACMEAudience:      "https://ca.example.com/acme/wire/challenge/azID/chID",
			})
			require.NoError(t, err)
			signed, err := signer.Sign(tokenBytes)
			require.NoError(t, err)
			idToken, err := signed.CompactSerialize()
			require.NoError(t, err)
			payload, err := json.Marshal(struct {
				IDToken string `json:"id_token"`
			}{
				IDToken: idToken,
			})
			require.NoError(t, err)
			valueBytes, err := json.Marshal(struct {
				Name     string `json:"name,omitempty"`
				Domain   string `json:"domain,omitempty"`
				ClientID string `json:"client-id,omitempty"`
				Handle   string `json:"handle,omitempty"`
			}{
				Name:     "Alice Smith",
				Domain:   "wire.com",
				ClientID: "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				Handle:   "wireapp://%40alice_wire@wire.com",
			})
			require.NoError(t, err)
			ctx := NewProvisionerContext(context.Background(), newWireProvisionerWithOptions(t, &provisioner.Options{
				Wire: &wireprovisioner.Options{
					OIDC: &wireprovisioner.OIDCOptions{
						Provider: &wireprovisioner.Provider{
							IssuerURL:  srv.URL,
							JWKSURL:    srv.URL + "/keys",
							Algorithms: []string{"ES256"},
						},
						Config: &wireprovisioner.Config{
							ClientID:            "test",
							SignatureAlgorithms: []string{"ES256"},
							Now:                 time.Now,
						},
						TransformTemplate: "",
					},
					DPOP: &wireprovisioner.DPOPOptions{
						SigningKey: []byte(fakeKey),
					},
				},
			}))
			ctx = NewLinkerContext(ctx, NewLinker("ca.example.com", "acme"))
			return test{
				ch: &Challenge{
					ID:              "chID",
					AuthorizationID: "azID",
					AccountID:       "accID",
					Token:           "token",
					Type:            "wire-oidc-01",
					Status:          StatusPending,
					Value:           string(valueBytes),
				},
				srv:     srv,
				payload: payload,
				ctx:     ctx,
				jwk:     jwk,
				db: &MockWireDB{
					MockDB: MockDB{
						MockUpdateChallenge: func(ctx context.Context, updch *Challenge) error {
							assert.Equal(t, "chID", updch.ID)
							assert.Equal(t, "token", updch.Token)
							assert.Equal(t, StatusInvalid, updch.Status)
							assert.Equal(t, ChallengeType("wire-oidc-01"), updch.Type)
							assert.Equal(t, string(valueBytes), updch.Value)
							if assert.NotNil(t, updch.Error) {
								if k, ok := errors.AsType[*Error](updch.Error); ok {
									assert.Equal(t, "urn:ietf:params:acme:error:rejectedIdentifier", k.Type)
									assert.Equal(t, "The server will not issue certificates for the identifier", k.Detail)
									assert.Equal(t, 400, k.Status)
									assert.Contains(t, k.Err.Error(), "keyAuthorization does not match")
								}
							}
							return nil
						},
					},
				},
			}
		},
		"fail/audience-mismatch-oidc": func(t *testing.T) test {
			jwk, keyAuth := mustAccountAndKeyAuthorization(t, "token")
			signerJWK, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
			require.NoError(t, err)
			signer, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(signerJWK.Algorithm),
				Key:       signerJWK,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			srv := mustJWKServer(t, signerJWK.Public())
			tokenBytes, err := json.Marshal(struct {
				jose.Claims
				Name              string `json:"name,omitempty"`
				PreferredUsername string `json:"preferred_username,omitempty"`
				KeyAuth           string `json:"keyauth"`
				ACMEAudience      string `json:"acme_aud"`
			}{
				Claims: jose.Claims{
					Issuer:   srv.URL,
					Audience: []string{"test"},
					Expiry:   jose.NewNumericDate(time.Now().Add(1 * time.Minute)),
				},
				Name:              "Alice Smith",
				PreferredUsername: "wireapp://%40alice_wire@wire.com",
				KeyAuth:           keyAuth,
				ACMEAudience:      "https://ca.example.com/acme/wire/challenge/azID/invalid-audience",
			})
			require.NoError(t, err)
			signed, err := signer.Sign(tokenBytes)
			require.NoError(t, err)
			idToken, err := signed.CompactSerialize()
			require.NoError(t, err)
			payload, err := json.Marshal(struct {
				IDToken string `json:"id_token"`
			}{
				IDToken: idToken,
			})
			require.NoError(t, err)
			valueBytes, err := json.Marshal(struct {
				Name     string `json:"name,omitempty"`
				Domain   string `json:"domain,omitempty"`
				ClientID string `json:"client-id,omitempty"`
				Handle   string `json:"handle,omitempty"`
			}{
				Name:     "Alice Smith",
				Domain:   "wire.com",
				ClientID: "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				Handle:   "wireapp://%40alice_wire@wire.com",
			})
			require.NoError(t, err)
			ctx := NewProvisionerContext(context.Background(), newWireProvisionerWithOptions(t, &provisioner.Options{
				Wire: &wireprovisioner.Options{
					OIDC: &wireprovisioner.OIDCOptions{
						Provider: &wireprovisioner.Provider{
							IssuerURL:  srv.URL,
							JWKSURL:    srv.URL + "/keys",
							Algorithms: []string{"ES256"},
						},
						Config: &wireprovisioner.Config{
							ClientID:            "test",
							SignatureAlgorithms: []string{"ES256"},
							Now:                 time.Now,
						},
						TransformTemplate: "",
					},
					DPOP: &wireprovisioner.DPOPOptions{
						SigningKey: []byte(fakeKey),
					},
				},
			}))
			ctx = NewLinkerContext(ctx, NewLinker("ca.example.com", "acme"))
			return test{
				ch: &Challenge{
					ID:              "chID",
					AuthorizationID: "azID",
					AccountID:       "accID",
					Token:           "token",
					Type:            "wire-oidc-01",
					Status:          StatusPending,
					Value:           string(valueBytes),
				},
				srv:     srv,
				payload: payload,
				ctx:     ctx,
				jwk:     jwk,
				db: &MockWireDB{
					MockDB: MockDB{
						MockUpdateChallenge: func(ctx context.Context, updch *Challenge) error {
							assert.Equal(t, "chID", updch.ID)
							assert.Equal(t, "token", updch.Token)
							assert.Equal(t, StatusInvalid, updch.Status)
							assert.Equal(t, ChallengeType("wire-oidc-01"), updch.Type)
							assert.Equal(t, string(valueBytes), updch.Value)
							assert.Equal(t, "urn:ietf:params:acme:error:rejectedIdentifier", updch.Error.Type)
							assert.Equal(t, "The server will not issue certificates for the identifier", updch.Error.Detail)
							assert.Equal(t, 400, updch.Error.Status)
							assert.Equal(t, `invalid 'acme_aud' "https://ca.example.com/acme/wire/challenge/azID/invalid-audience"`, updch.Error.Err.Error())
							return nil
						},
					},
				},
			}
		},
		"fail/validateWireOIDCClaims": func(t *testing.T) test {
			jwk, keyAuth := mustAccountAndKeyAuthorization(t, "token")
			signerJWK, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
			require.NoError(t, err)
			signer, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(signerJWK.Algorithm),
				Key:       signerJWK,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			srv := mustJWKServer(t, signerJWK.Public())
			tokenBytes, err := json.Marshal(struct {
				jose.Claims
				Name              string `json:"name,omitempty"`
				PreferredUsername string `json:"preferred_username,omitempty"`
				KeyAuth           string `json:"keyauth"`
				ACMEAudience      string `json:"acme_aud"`
			}{
				Claims: jose.Claims{
					Issuer:   srv.URL,
					Audience: []string{"test"},
					Expiry:   jose.NewNumericDate(time.Now().Add(1 * time.Minute)),
				},
				Name:              "Alice Smith",
				PreferredUsername: "wireapp://%40bob@wire.com",
				KeyAuth:           keyAuth,
				ACMEAudience:      "https://ca.example.com/acme/wire/challenge/azID/chID",
			})
			require.NoError(t, err)
			signed, err := signer.Sign(tokenBytes)
			require.NoError(t, err)
			idToken, err := signed.CompactSerialize()
			require.NoError(t, err)
			payload, err := json.Marshal(struct {
				IDToken string `json:"id_token"`
			}{
				IDToken: idToken,
			})
			require.NoError(t, err)
			valueBytes, err := json.Marshal(struct {
				Name     string `json:"name,omitempty"`
				Domain   string `json:"domain,omitempty"`
				ClientID string `json:"client-id,omitempty"`
				Handle   string `json:"handle,omitempty"`
			}{
				Name:     "Alice Smith",
				Domain:   "wire.com",
				ClientID: "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				Handle:   "wireapp://%40alice_wire@wire.com",
			})
			require.NoError(t, err)
			ctx := NewProvisionerContext(context.Background(), newWireProvisionerWithOptions(t, &provisioner.Options{
				Wire: &wireprovisioner.Options{
					OIDC: &wireprovisioner.OIDCOptions{
						Provider: &wireprovisioner.Provider{
							IssuerURL:  srv.URL,
							JWKSURL:    srv.URL + "/keys",
							Algorithms: []string{"ES256"},
						},
						Config: &wireprovisioner.Config{
							ClientID:            "test",
							SignatureAlgorithms: []string{"ES256"},
							Now:                 time.Now,
						},
						TransformTemplate: "",
					},
					DPOP: &wireprovisioner.DPOPOptions{
						SigningKey: []byte(fakeKey),
					},
				},
			}))
			ctx = NewLinkerContext(ctx, NewLinker("ca.example.com", "acme"))
			return test{
				ch: &Challenge{
					ID:              "chID",
					AuthorizationID: "azID",
					AccountID:       "accID",
					Token:           "token",
					Type:            "wire-oidc-01",
					Status:          StatusPending,
					Value:           string(valueBytes),
				},
				srv:     srv,
				payload: payload,
				ctx:     ctx,
				jwk:     jwk,
				db: &MockWireDB{
					MockDB: MockDB{
						MockUpdateChallenge: func(ctx context.Context, updch *Challenge) error {
							assert.Equal(t, "chID", updch.ID)
							assert.Equal(t, "token", updch.Token)
							assert.Equal(t, StatusInvalid, updch.Status)
							assert.Equal(t, ChallengeType("wire-oidc-01"), updch.Type)
							assert.Equal(t, string(valueBytes), updch.Value)
							if assert.NotNil(t, updch.Error) {
								if k, ok := errors.AsType[*Error](updch.Error); ok {
									assert.Equal(t, "urn:ietf:params:acme:error:rejectedIdentifier", k.Type)
									assert.Equal(t, "The server will not issue certificates for the identifier", k.Detail)
									assert.Equal(t, 400, k.Status)
									assert.Equal(t, `claims in OIDC ID token don't match: invalid 'preferred_username' "wireapp://%40bob@wire.com" after transformation`, k.Err.Error())
								}
							}
							return nil
						},
					},
				},
			}
		},
		"fail/no-WireChallengeCompleter": func(t *testing.T) test {
			jwk, keyAuth := mustAccountAndKeyAuthorization(t, "token")
			signerJWK, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
			require.NoError(t, err)
			signer, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(signerJWK.Algorithm),
				Key:       signerJWK,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			srv := mustJWKServer(t, signerJWK.Public())
			tokenBytes, err := json.Marshal(struct {
				jose.Claims
				Name              string `json:"name,omitempty"`
				PreferredUsername string `json:"preferred_username,omitempty"`
				KeyAuth           string `json:"keyauth"`
				ACMEAudience      string `json:"acme_aud"`
			}{
				Claims: jose.Claims{
					Issuer:   srv.URL,
					Audience: []string{"test"},
					Expiry:   jose.NewNumericDate(time.Now().Add(1 * time.Minute)),
				},
				Name:              "Alice Smith",
				PreferredUsername: "wireapp://%40alice_wire@wire.com",
				KeyAuth:           keyAuth,
				ACMEAudience:      "https://ca.example.com/acme/wire/challenge/azID/chID",
			})
			require.NoError(t, err)
			signed, err := signer.Sign(tokenBytes)
			require.NoError(t, err)
			idToken, err := signed.CompactSerialize()
			require.NoError(t, err)
			payload, err := json.Marshal(struct {
				IDToken string `json:"id_token"`
			}{
				IDToken: idToken,
			})
			require.NoError(t, err)
			valueBytes, err := json.Marshal(struct {
				Name     string `json:"name,omitempty"`
				Domain   string `json:"domain,omitempty"`
				ClientID string `json:"client-id,omitempty"`
				Handle   string `json:"handle,omitempty"`
			}{
				Name:     "Alice Smith",
				Domain:   "wire.com",
				ClientID: "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				Handle:   "wireapp://%40alice_wire@wire.com",
			})
			require.NoError(t, err)
			ctx := NewProvisionerContext(context.Background(), newWireProvisionerWithOptions(t, &provisioner.Options{
				Wire: &wireprovisioner.Options{
					OIDC: &wireprovisioner.OIDCOptions{
						Provider: &wireprovisioner.Provider{
							IssuerURL:  srv.URL,
							JWKSURL:    srv.URL + "/keys",
							Algorithms: []string{"ES256"},
						},
						Config: &wireprovisioner.Config{
							ClientID:            "test",
							SignatureAlgorithms: []string{"ES256"},
							Now:                 time.Now,
						},
						TransformTemplate: "",
					},
					DPOP: &wireprovisioner.DPOPOptions{
						SigningKey: []byte(fakeKey),
					},
				},
			}))
			ctx = NewLinkerContext(ctx, NewLinker("ca.example.com", "acme"))
			return test{
				ch: &Challenge{
					ID:              "chID",
					AuthorizationID: "azID",
					AccountID:       "accID",
					Token:           "token",
					Type:            "wire-oidc-01",
					Status:          StatusPending,
					Value:           string(valueBytes),
				},
				srv:     srv,
				payload: payload,
				ctx:     ctx,
				jwk:     jwk,
				db: &MockWireDB{
					MockResolveOrderByAuthorization: func(context.Context, string, string, string, string) (string, error) {
						return "orderID", nil
					},
				},
				expectedErr: &Error{
					Type:   "urn:ietf:params:acme:error:serverInternal",
					Detail: "The server experienced an internal error",
					Status: 500,
					Err:    errors.New(`Wire challenge completion is unavailable`),
				},
			}
		},
		"fail/db.GetAllOrdersByAccountID": func(t *testing.T) test {
			jwk, keyAuth := mustAccountAndKeyAuthorization(t, "token")
			signerJWK, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
			require.NoError(t, err)
			signer, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(signerJWK.Algorithm),
				Key:       signerJWK,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			srv := mustJWKServer(t, signerJWK.Public())
			tokenBytes, err := json.Marshal(struct {
				jose.Claims
				Name              string `json:"name,omitempty"`
				PreferredUsername string `json:"preferred_username,omitempty"`
				KeyAuth           string `json:"keyauth"`
				ACMEAudience      string `json:"acme_aud"`
			}{
				Claims: jose.Claims{
					Issuer:   srv.URL,
					Audience: []string{"test"},
					Expiry:   jose.NewNumericDate(time.Now().Add(1 * time.Minute)),
				},
				Name:              "Alice Smith",
				PreferredUsername: "wireapp://%40alice_wire@wire.com",
				KeyAuth:           keyAuth,
				ACMEAudience:      "https://ca.example.com/acme/wire/challenge/azID/chID",
			})
			require.NoError(t, err)
			signed, err := signer.Sign(tokenBytes)
			require.NoError(t, err)
			idToken, err := signed.CompactSerialize()
			require.NoError(t, err)
			payload, err := json.Marshal(struct {
				IDToken string `json:"id_token"`
			}{
				IDToken: idToken,
			})
			require.NoError(t, err)
			valueBytes, err := json.Marshal(struct {
				Name     string `json:"name,omitempty"`
				Domain   string `json:"domain,omitempty"`
				ClientID string `json:"client-id,omitempty"`
				Handle   string `json:"handle,omitempty"`
			}{
				Name:     "Alice Smith",
				Domain:   "wire.com",
				ClientID: "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				Handle:   "wireapp://%40alice_wire@wire.com",
			})
			require.NoError(t, err)
			ctx := NewProvisionerContext(context.Background(), newWireProvisionerWithOptions(t, &provisioner.Options{
				Wire: &wireprovisioner.Options{
					OIDC: &wireprovisioner.OIDCOptions{
						Provider: &wireprovisioner.Provider{
							IssuerURL:  srv.URL,
							JWKSURL:    srv.URL + "/keys",
							Algorithms: []string{"ES256"},
						},
						Config: &wireprovisioner.Config{
							ClientID:            "test",
							SignatureAlgorithms: []string{"ES256"},
							Now:                 time.Now,
						},
						TransformTemplate: "",
					},
					DPOP: &wireprovisioner.DPOPOptions{
						SigningKey: []byte(fakeKey),
					},
				},
			}))
			ctx = NewLinkerContext(ctx, NewLinker("ca.example.com", "acme"))
			return test{
				ch: &Challenge{
					ID:              "chID",
					AuthorizationID: "azID",
					AccountID:       "accID",
					Token:           "token",
					Type:            "wire-oidc-01",
					Status:          StatusPending,
					Value:           string(valueBytes),
				},
				srv:     srv,
				payload: payload,
				ctx:     ctx,
				jwk:     jwk,
				db: &MockWireDB{
					MockDB: MockDB{
						MockUpdateChallenge: func(ctx context.Context, updch *Challenge) error {
							assert.Equal(t, "chID", updch.ID)
							assert.Equal(t, "token", updch.Token)
							assert.Equal(t, StatusValid, updch.Status)
							assert.Equal(t, ChallengeType("wire-oidc-01"), updch.Type)
							assert.Equal(t, string(valueBytes), updch.Value)
							return nil
						},
					},
					MockResolveOrderByAuthorization: func(ctx context.Context, authzID, challengeID, accountID, provisionerID string) (string, error) {
						assert.Equal(t, "accID", accountID)
						return "", errors.New("fail")
					},
				},
				expectedErr: &Error{
					Type:   "urn:ietf:params:acme:error:serverInternal",
					Detail: "The server experienced an internal error",
					Status: 500,
					Err:    errors.New(`could not resolve Wire challenge order: fail`),
				},
			}
		},
		"fail/db.GetAllOrdersByAccountID-zero": func(t *testing.T) test {
			jwk, keyAuth := mustAccountAndKeyAuthorization(t, "token")
			signerJWK, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
			require.NoError(t, err)
			signer, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(signerJWK.Algorithm),
				Key:       signerJWK,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			srv := mustJWKServer(t, signerJWK.Public())
			tokenBytes, err := json.Marshal(struct {
				jose.Claims
				Name              string `json:"name,omitempty"`
				PreferredUsername string `json:"preferred_username,omitempty"`
				KeyAuth           string `json:"keyauth"`
				ACMEAudience      string `json:"acme_aud"`
			}{
				Claims: jose.Claims{
					Issuer:   srv.URL,
					Audience: []string{"test"},
					Expiry:   jose.NewNumericDate(time.Now().Add(1 * time.Minute)),
				},
				Name:              "Alice Smith",
				PreferredUsername: "wireapp://%40alice_wire@wire.com",
				KeyAuth:           keyAuth,
				ACMEAudience:      "https://ca.example.com/acme/wire/challenge/azID/chID",
			})
			require.NoError(t, err)
			signed, err := signer.Sign(tokenBytes)
			require.NoError(t, err)
			idToken, err := signed.CompactSerialize()
			require.NoError(t, err)
			payload, err := json.Marshal(struct {
				IDToken string `json:"id_token"`
			}{
				IDToken: idToken,
			})
			require.NoError(t, err)
			valueBytes, err := json.Marshal(struct {
				Name     string `json:"name,omitempty"`
				Domain   string `json:"domain,omitempty"`
				ClientID string `json:"client-id,omitempty"`
				Handle   string `json:"handle,omitempty"`
			}{
				Name:     "Alice Smith",
				Domain:   "wire.com",
				ClientID: "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				Handle:   "wireapp://%40alice_wire@wire.com",
			})
			require.NoError(t, err)
			ctx := NewProvisionerContext(context.Background(), newWireProvisionerWithOptions(t, &provisioner.Options{
				Wire: &wireprovisioner.Options{
					OIDC: &wireprovisioner.OIDCOptions{
						Provider: &wireprovisioner.Provider{
							IssuerURL:  srv.URL,
							JWKSURL:    srv.URL + "/keys",
							Algorithms: []string{"ES256"},
						},
						Config: &wireprovisioner.Config{
							ClientID:            "test",
							SignatureAlgorithms: []string{"ES256"},
							Now:                 time.Now,
						},
						TransformTemplate: "",
					},
					DPOP: &wireprovisioner.DPOPOptions{
						SigningKey: []byte(fakeKey),
					},
				},
			}))
			ctx = NewLinkerContext(ctx, NewLinker("ca.example.com", "acme"))
			return test{
				ch: &Challenge{
					ID:              "chID",
					AuthorizationID: "azID",
					AccountID:       "accID",
					Token:           "token",
					Type:            "wire-oidc-01",
					Status:          StatusPending,
					Value:           string(valueBytes),
				},
				srv:     srv,
				payload: payload,
				ctx:     ctx,
				jwk:     jwk,
				db: &MockWireDB{
					MockDB: MockDB{
						MockUpdateChallenge: func(ctx context.Context, updch *Challenge) error {
							assert.Equal(t, "chID", updch.ID)
							assert.Equal(t, "token", updch.Token)
							assert.Equal(t, StatusValid, updch.Status)
							assert.Equal(t, ChallengeType("wire-oidc-01"), updch.Type)
							assert.Equal(t, string(valueBytes), updch.Value)
							return nil
						},
					},
					MockResolveOrderByAuthorization: func(ctx context.Context, authzID, challengeID, accountID, provisionerID string) (string, error) {
						assert.Equal(t, "accID", accountID)
						return "", nil
					},
				},
				expectedErr: &Error{
					Type:   "urn:ietf:params:acme:error:serverInternal",
					Detail: "The server experienced an internal error",
					Status: 500,
					Err:    errors.New(`Wire challenge has no bound order`),
				},
			}
		},
		"fail/db.CompleteWireChallenge": func(t *testing.T) test {
			jwk, keyAuth := mustAccountAndKeyAuthorization(t, "token")
			signerJWK, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
			require.NoError(t, err)
			signer, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(signerJWK.Algorithm),
				Key:       signerJWK,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			srv := mustJWKServer(t, signerJWK.Public())
			tokenBytes, err := json.Marshal(struct {
				jose.Claims
				Name              string `json:"name,omitempty"`
				PreferredUsername string `json:"preferred_username,omitempty"`
				KeyAuth           string `json:"keyauth"`
				ACMEAudience      string `json:"acme_aud"`
			}{
				Claims: jose.Claims{
					Issuer:   srv.URL,
					Audience: []string{"test"},
					Expiry:   jose.NewNumericDate(time.Now().Add(1 * time.Minute)),
				},
				Name:              "Alice Smith",
				PreferredUsername: "wireapp://%40alice_wire@wire.com",
				KeyAuth:           keyAuth,
				ACMEAudience:      "https://ca.example.com/acme/wire/challenge/azID/chID",
			})
			require.NoError(t, err)
			signed, err := signer.Sign(tokenBytes)
			require.NoError(t, err)
			idToken, err := signed.CompactSerialize()
			require.NoError(t, err)
			payload, err := json.Marshal(struct {
				IDToken string `json:"id_token"`
			}{
				IDToken: idToken,
			})
			require.NoError(t, err)
			valueBytes, err := json.Marshal(struct {
				Name     string `json:"name,omitempty"`
				Domain   string `json:"domain,omitempty"`
				ClientID string `json:"client-id,omitempty"`
				Handle   string `json:"handle,omitempty"`
			}{
				Name:     "Alice Smith",
				Domain:   "wire.com",
				ClientID: "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				Handle:   "wireapp://%40alice_wire@wire.com",
			})
			require.NoError(t, err)
			ctx := NewProvisionerContext(context.Background(), newWireProvisionerWithOptions(t, &provisioner.Options{
				Wire: &wireprovisioner.Options{
					OIDC: &wireprovisioner.OIDCOptions{
						Provider: &wireprovisioner.Provider{
							IssuerURL:  srv.URL,
							JWKSURL:    srv.URL + "/keys",
							Algorithms: []string{"ES256"},
						},
						Config: &wireprovisioner.Config{
							ClientID:            "test",
							SignatureAlgorithms: []string{"ES256"},
							Now:                 time.Now,
						},
						TransformTemplate: "",
					},
					DPOP: &wireprovisioner.DPOPOptions{
						SigningKey: []byte(fakeKey),
					},
				},
			}))
			ctx = NewLinkerContext(ctx, NewLinker("ca.example.com", "acme"))
			return test{
				ch: &Challenge{
					ID:              "chID",
					AuthorizationID: "azID",
					AccountID:       "accID",
					Token:           "token",
					Type:            "wire-oidc-01",
					Status:          StatusPending,
					Value:           string(valueBytes),
				},
				srv:     srv,
				payload: payload,
				ctx:     ctx,
				jwk:     jwk,
				db: &wireCompletionFixture{
					MockWireDB: &MockWireDB{
						MockResolveOrderByAuthorization: func(ctx context.Context, authzID, challengeID, accountID, provisionerID string) (string, error) {
							assert.Equal(t, "accID", accountID)
							return "orderID", nil
						},
					},
					complete: func(ctx context.Context, ch *Challenge, provisionerID, orderID string, idToken map[string]any) error {
						assert.Equal(t, StatusValid, ch.Status)
						assert.Equal(t, "chID", ch.ID)
						assert.NotEmpty(t, ch.ValidatedAt)
						assert.NotEmpty(t, provisionerID)
						assert.Equal(t, "orderID", orderID)
						assert.Equal(t, "Alice Smith", idToken["name"].(string))
						assert.Equal(t, "wireapp://%40alice_wire@wire.com", idToken["preferred_username"].(string))
						return errors.New("fail")
					},
				},
				expectedErr: &Error{
					Type:   "urn:ietf:params:acme:error:serverInternal",
					Detail: "The server experienced an internal error",
					Status: 500,
					Err:    errors.New(`failed completing Wire OIDC challenge: fail`),
				},
			}
		},
		"fail/sign-key-mismatch-oidc": func(t *testing.T) test {
			jwk, keyAuth := mustAccountAndKeyAuthorization(t, "token")
			signerJWK, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
			require.NoError(t, err)
			maliciousJwk, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
			require.NoError(t, err)
			maliciousSigner, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(jwk.Algorithm),
				Key:       maliciousJwk,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			srv := mustJWKServer(t, signerJWK.Public())
			tokenBytes, err := json.Marshal(struct {
				jose.Claims
				Name              string `json:"name,omitempty"`
				PreferredUsername string `json:"preferred_username,omitempty"`
				KeyAuth           string `json:"keyauth"`
				ACMEAudience      string `json:"acme_aud"`
			}{
				Claims: jose.Claims{
					Issuer:   srv.URL,
					Audience: []string{"test"},
					Expiry:   jose.NewNumericDate(time.Now().Add(1 * time.Minute)),
				},
				Name:              "Alice Smith",
				PreferredUsername: "wireapp://%40alice_wire@wire.com",
				KeyAuth:           keyAuth,
				ACMEAudience:      "https://ca.example.com/acme/wire/challenge/azID/chID",
			})
			require.NoError(t, err)
			signed, err := maliciousSigner.Sign(tokenBytes)
			require.NoError(t, err)
			idToken, err := signed.CompactSerialize()
			require.NoError(t, err)
			payload, err := json.Marshal(struct {
				IDToken string `json:"id_token"`
			}{
				IDToken: idToken,
			})
			require.NoError(t, err)
			valueBytes, err := json.Marshal(struct {
				Name     string `json:"name,omitempty"`
				Domain   string `json:"domain,omitempty"`
				ClientID string `json:"client-id,omitempty"`
				Handle   string `json:"handle,omitempty"`
			}{
				Name:     "Alice Smith",
				Domain:   "wire.com",
				ClientID: "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				Handle:   "wireapp://%40alice_wire@wire.com",
			})
			require.NoError(t, err)
			ctx := NewProvisionerContext(context.Background(), newWireProvisionerWithOptions(t, &provisioner.Options{
				Wire: &wireprovisioner.Options{
					OIDC: &wireprovisioner.OIDCOptions{
						Provider: &wireprovisioner.Provider{
							IssuerURL:  srv.URL,
							JWKSURL:    srv.URL + "/keys",
							Algorithms: []string{"ES256"},
						},
						Config: &wireprovisioner.Config{
							ClientID:            "test",
							SignatureAlgorithms: []string{"ES256"},
							Now:                 time.Now,
						},
						TransformTemplate: "",
					},
					DPOP: &wireprovisioner.DPOPOptions{
						SigningKey: []byte(fakeKey),
					},
				},
			}))
			ctx = NewLinkerContext(ctx, NewLinker("ca.example.com", "acme"))
			return test{
				ch: &Challenge{
					ID:              "chID",
					AuthorizationID: "azID",
					AccountID:       "accID",
					Token:           "token",
					Type:            "wire-oidc-01",
					Status:          StatusPending,
					Value:           string(valueBytes),
				},
				srv:     srv,
				payload: payload,
				ctx:     ctx,
				jwk:     jwk,
				db: &MockWireDB{
					MockDB: MockDB{
						MockUpdateChallenge: func(ctx context.Context, updch *Challenge) error {
							assert.Equal(t, "chID", updch.ID)
							assert.Equal(t, "token", updch.Token)
							assert.Equal(t, StatusInvalid, updch.Status)
							assert.Equal(t, ChallengeType("wire-oidc-01"), updch.Type)
							assert.Equal(t, string(valueBytes), updch.Value)
							assert.Equal(t, "urn:ietf:params:acme:error:rejectedIdentifier", updch.Error.Type)
							assert.Equal(t, "The server will not issue certificates for the identifier", updch.Error.Detail)
							assert.Equal(t, 400, updch.Error.Status)
							assert.Equal(t, `error verifying ID token signature: failed to verify signature: failed to verify id token signature`, updch.Error.Err.Error())
							return nil
						},
					},
				},
			}
		},
		"ok/wire-oidc-01": func(t *testing.T) test {
			jwk, keyAuth := mustAccountAndKeyAuthorization(t, "token")
			signerJWK, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
			require.NoError(t, err)
			signer, err := jose.NewSigner(jose.SigningKey{
				Algorithm: jose.SignatureAlgorithm(signerJWK.Algorithm),
				Key:       signerJWK,
			}, new(jose.SignerOptions))
			require.NoError(t, err)
			srv := mustJWKServer(t, signerJWK.Public())
			tokenBytes, err := json.Marshal(struct {
				jose.Claims
				Name              string `json:"name,omitempty"`
				PreferredUsername string `json:"preferred_username,omitempty"`
				KeyAuth           string `json:"keyauth"`
				ACMEAudience      string `json:"acme_aud"`
			}{
				Claims: jose.Claims{
					Issuer:   srv.URL,
					Audience: []string{"test"},
					Expiry:   jose.NewNumericDate(time.Now().Add(1 * time.Minute)),
				},
				Name:              "Alice Smith",
				PreferredUsername: "wireapp://%40alice_wire@wire.com",
				KeyAuth:           keyAuth,
				ACMEAudience:      "https://ca.example.com/acme/wire/challenge/azID/chID",
			})
			require.NoError(t, err)
			signed, err := signer.Sign(tokenBytes)
			require.NoError(t, err)
			idToken, err := signed.CompactSerialize()
			require.NoError(t, err)
			payload, err := json.Marshal(struct {
				IDToken string `json:"id_token"`
			}{
				IDToken: idToken,
			})
			require.NoError(t, err)
			valueBytes, err := json.Marshal(struct {
				Name     string `json:"name,omitempty"`
				Domain   string `json:"domain,omitempty"`
				ClientID string `json:"client-id,omitempty"`
				Handle   string `json:"handle,omitempty"`
			}{
				Name:     "Alice Smith",
				Domain:   "wire.com",
				ClientID: "wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com",
				Handle:   "wireapp://%40alice_wire@wire.com",
			})
			require.NoError(t, err)
			ctx := NewProvisionerContext(context.Background(), newWireProvisionerWithOptions(t, &provisioner.Options{
				Wire: &wireprovisioner.Options{
					OIDC: &wireprovisioner.OIDCOptions{
						Provider: &wireprovisioner.Provider{
							IssuerURL:  srv.URL,
							JWKSURL:    srv.URL + "/keys",
							Algorithms: []string{"ES256"},
						},
						Config: &wireprovisioner.Config{
							ClientID:            "test",
							SignatureAlgorithms: []string{"ES256"},
							Now:                 time.Now,
						},
						TransformTemplate: "",
					},
					DPOP: &wireprovisioner.DPOPOptions{
						SigningKey: []byte(fakeKey),
					},
				},
			}))
			ctx = NewLinkerContext(ctx, NewLinker("ca.example.com", "acme"))
			return test{
				ch: &Challenge{
					ID:              "chID",
					AuthorizationID: "azID",
					AccountID:       "accID",
					Token:           "token",
					Type:            "wire-oidc-01",
					Status:          StatusPending,
					Value:           string(valueBytes),
				},
				srv:     srv,
				payload: payload,
				ctx:     ctx,
				jwk:     jwk,
				db: &wireCompletionFixture{
					MockWireDB: &MockWireDB{
						MockResolveOrderByAuthorization: func(ctx context.Context, authzID, challengeID, accountID, provisionerID string) (string, error) {
							assert.Equal(t, "accID", accountID)
							return "orderID", nil
						},
					},
					complete: func(ctx context.Context, ch *Challenge, provisionerID, orderID string, idToken map[string]any) error {
						assert.Equal(t, "chID", ch.ID)
						assert.Equal(t, "token", ch.Token)
						assert.Equal(t, StatusValid, ch.Status)
						assert.Equal(t, ChallengeType("wire-oidc-01"), ch.Type)
						assert.Equal(t, string(valueBytes), ch.Value)
						assert.NotEmpty(t, ch.ValidatedAt)
						assert.NotEmpty(t, provisionerID)
						assert.Equal(t, "orderID", orderID)
						assert.Equal(t, "Alice Smith", idToken["name"].(string))
						assert.Equal(t, "wireapp://%40alice_wire@wire.com", idToken["preferred_username"].(string))
						return nil
					},
				},
			}
		},
	}
	for name, run := range tests {
		t.Run(name, func(t *testing.T) {
			tc := run(t)
			if tc.srv != nil {
				defer tc.srv.Close()
			}
			err := wireOIDC01Validate(tc.ctx, tc.ch, tc.db, tc.jwk, tc.payload)
			if tc.expectedErr != nil {
				if k, ok := errors.AsType[*Error](err); ok {
					assert.Equal(t, tc.expectedErr.Type, k.Type)
					assert.Equal(t, tc.expectedErr.Detail, k.Detail)
					assert.Equal(t, tc.expectedErr.Status, k.Status)
					assert.Equal(t, tc.expectedErr.Err.Error(), k.Err.Error())
				} else {
					assert.Fail(t, "unexpected error type")
				}
				return
			}

			assert.NoError(t, err)
		})
	}
}

func Test_parseAndVerifyWireAccessToken(t *testing.T) {
	// The Wire issuer signs the access token. The ACME account signs the
	// nested proof using a distinct key. Both headers carry public JWKs.
	issuerKey, issuerPrivate, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	accountKey, accountPrivate, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	account := jose.JSONWebKey{Key: accountKey}
	thumbprint, err := account.Thumbprint(crypto.SHA256)
	require.NoError(t, err)
	account.KeyID = base64.RawURLEncoding.EncodeToString(thumbprint)

	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	params := wireVerifyParams{
		tokenKey:  issuerKey,
		dpopKey:   account.Public(),
		dpopKeyID: account.KeyID,
		issuer:    "https://wire.example/clients/7a41cf5b79683410/access-token",
		audience:  "https://ca.example/acme/wire/challenge/authz/challenge",
		wireID: wire.DeviceID{
			ClientID: "wireapp://guVX5xeFS3eTatmXBIyA4A!7a41cf5b79683410@wire.example",
			Handle:   "wireapp://%40alice_wire@wire.example",
			Name:     "Alice Smith",
		},
		chToken: "challenge",
		t:       now,
	}
	sign := func(t *testing.T, key ed25519.PrivateKey, opts *jose.SignerOptions, claims map[string]any) string {
		t.Helper()
		signer, err := jose.NewSigner(jose.SigningKey{
			Algorithm: jose.EdDSA,
			Key:       key,
		}, opts)
		require.NoError(t, err)
		payload, err := json.Marshal(claims)
		require.NoError(t, err)
		signed, err := signer.Sign(payload)
		require.NoError(t, err)
		compact, err := signed.CompactSerialize()
		require.NoError(t, err)
		return compact
	}
	proof := sign(t, accountPrivate, (&jose.SignerOptions{EmbedJWK: true}).WithType("dpop+jwt"), map[string]any{
		"iat":    now.Add(-time.Minute).Unix(),
		"exp":    now.Add(5 * time.Minute).Unix(),
		"sub":    params.wireID.ClientID,
		"aud":    params.audience,
		"jti":    "proof-id",
		"chal":   params.chToken,
		"handle": params.wireID.Handle,
		"name":   params.wireID.Name,
		"htm":    "POST",
		"htu":    params.issuer,
		"nonce":  "proof-nonce",
		"team":   "wire",
	})
	issue := func(t *testing.T, nestedProof string) string {
		t.Helper()
		return sign(t, issuerPrivate, (&jose.SignerOptions{EmbedJWK: true}).WithType("at+jwt"), map[string]any{
			"iat":         now.Add(-time.Minute).Unix(),
			"exp":         now.Add(5 * time.Minute).Unix(),
			"iss":         params.issuer,
			"sub":         params.wireID.ClientID,
			"aud":         params.audience,
			"jti":         "access-id",
			"chal":        params.chToken,
			"client_id":   params.wireID.ClientID,
			"api_version": 5,
			"scope":       "wire_client_id",
			"cnf":         map[string]string{"kid": account.KeyID},
			"nonce":       "proof-nonce",
			"proof":       nestedProof,
		})
	}
	params.token = issue(t, proof)
	at, dpop, err := parseAndVerifyWireAccessToken(params)
	require.NoError(t, err)
	require.NotNil(t, at)
	require.NotNil(t, dpop)
	assert.Equal(t, "access-id", at.ID)
	assert.Equal(t, params.issuer, at.Issuer)
	assert.Equal(t, params.wireID.ClientID, at.Subject)
	assert.Contains(t, at.Audience, params.audience)
	assert.Equal(t, params.chToken, at.Challenge)
	assert.Equal(t, params.wireID.ClientID, at.ClientID)
	assert.Equal(t, 5, at.APIVersion)
	assert.Equal(t, "wire_client_id", at.Scope)
	assert.Equal(t, account.KeyID, at.Cnf.Kid)
	assert.Equal(t, params.chToken, (*dpop)["chal"])
	assert.Equal(t, params.wireID.Handle, (*dpop)["handle"])
	assert.Equal(t, params.wireID.Name, (*dpop)["name"])
	assert.Equal(t, "POST", (*dpop)["htm"])
	assert.Equal(t, params.issuer, (*dpop)["htu"])
	assert.Equal(t, "proof-id", (*dpop)["jti"])
	assert.Equal(t, "proof-nonce", (*dpop)["nonce"])
	assert.Equal(t, params.wireID.ClientID, (*dpop)["sub"])
	assert.Equal(t, "wire", (*dpop)["team"])

	corruptSignature := func(t *testing.T, compact string) string {
		t.Helper()
		parts := strings.Split(compact, ".")
		require.Len(t, parts, 3)
		signature, err := base64.RawURLEncoding.DecodeString(parts[2])
		require.NoError(t, err)
		require.Len(t, signature, ed25519.SignatureSize)
		signature[0] ^= 1
		parts[2] = base64.RawURLEncoding.EncodeToString(signature)
		return strings.Join(parts, ".")
	}
	reject := func(t *testing.T, invalid wireVerifyParams, reason string) {
		t.Helper()
		access, claims, err := parseAndVerifyWireAccessToken(invalid)
		require.ErrorContains(t, err, reason)
		if access != nil || claims != nil {
			t.Fatal("rejected Wire verification returned claims")
		}
	}
	t.Run("issuer-signature", func(t *testing.T) {
		invalid := params
		invalid.token = corruptSignature(t, params.token)
		reject(t, invalid, "failed validating Wire DPoP token claims")
	})
	t.Run("account-signature", func(t *testing.T) {
		// Re-sign the outer token so only the proof signature is invalid.
		invalid := params
		invalid.token = issue(t, corruptSignature(t, proof))
		reject(t, invalid, "failed validating Wire DPoP token claims")
	})
	t.Run("different-challenge", func(t *testing.T) {
		invalid := params
		invalid.chToken = "other-challenge"
		reject(t, invalid, "invalid Wire DPoP challenge")
	})
	t.Run("different-audience", func(t *testing.T) {
		invalid := params
		invalid.audience += "/other"
		reject(t, invalid, "failed validation:")
	})
	t.Run("expired", func(t *testing.T) {
		invalid := params
		invalid.t = now.Add(7 * time.Minute)
		reject(t, invalid, "failed validation:")
	})
}

func Test_validateWireOIDCClaims(t *testing.T) {
	fakeKey := `
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA5c+4NKZSNQcR1T8qN6SjwgdPZQ0Ge12Ylx/YeGAJ35k=
-----END PUBLIC KEY-----`
	opts := &wireprovisioner.Options{
		OIDC: &wireprovisioner.OIDCOptions{
			Provider: &wireprovisioner.Provider{
				IssuerURL:  "http://dex:15818/dex",
				Algorithms: []string{"ES256"},
			},
			Config: &wireprovisioner.Config{
				ClientID:            "wireapp",
				SignatureAlgorithms: []string{"RS256"},
				Now: func() time.Time {
					return time.Date(2024, 1, 12, 18, 32, 41, 0, time.UTC) // (Token Expiry: 2024-01-12 21:32:42 +0100 CET)
				},
				InsecureSkipSignatureCheck: true, // skipping signature check for this specific test
			},
			TransformTemplate: `{"name": "{{ .preferred_username }}", "preferred_username": "{{ .name }}"}`,
		},
		DPOP: &wireprovisioner.DPOPOptions{
			SigningKey: []byte(fakeKey),
		},
	}

	err := opts.Validate()
	require.NoError(t, err)

	idTokenString := `eyJhbGciOiJSUzI1NiIsImtpZCI6IjZhNDZlYzQ3YTQzYWI1ZTc4NzU3MzM5NWY1MGY4ZGQ5MWI2OTM5MzcifQ.eyJpc3MiOiJodHRwOi8vZGV4OjE1ODE4L2RleCIsInN1YiI6IkNqcDNhWEpsWVhCd09pOHZTMmh0VjBOTFpFTlRXakoyT1dWTWFHRk9XVlp6WnlFeU5UZzFNVEpoT0RRek5qTXhaV1V6UUhkcGNtVXVZMjl0RWdSc1pHRnciLCJhdWQiOiJ3aXJlYXBwIiwiZXhwIjoxNzA1MDkxNTYyLCJpYXQiOjE3MDUwMDUxNjIsIm5vbmNlIjoib0VjUzBRQUNXLVIyZWkxS09wUmZ2QSIsImF0X2hhc2giOiJoYzk0NmFwS25FeEV5TDVlSzJZMzdRIiwiY19oYXNoIjoidmRubFp2V1d1bVd1Z2NYR1JpOU5FUSIsIm5hbWUiOiJ3aXJlYXBwOi8vJTQwYWxpY2Vfd2lyZUB3aXJlLmNvbSIsInByZWZlcnJlZF91c2VybmFtZSI6IkFsaWNlIFNtaXRoIn0.aEBhWJugBJ9J_0L_4odUCg8SR8HMXVjd__X8uZRo42BSJQQO7-wdpy0jU3S4FOX9fQKr68wD61gS_QsnhfiT7w9U36mLpxaYlNVDCYfpa-gklVFit_0mjUOukXajTLK6H527TGiSss8z22utc40ckS1SbZa2BzKu3yOcqnFHUQwQc5sLYfpRABTB6WBoYFtnWDzdpyWJDaOzz7lfKYv2JBnf9vV8u8SYm-6gNKgtiQ3UUnjhIVUjdfHet2BMvmV2ooZ8V441RULCzKKG_sWZba-D_k_TOnSholGobtUOcKHlmVlmfUe8v7kuyBdhbPcembfgViaNldLQGKZjZfgvLg`
	ctx := context.Background()
	o := opts.GetOIDCOptions()
	verifier, err := o.GetVerifier(ctx)
	require.NoError(t, err)
	idToken, err := verifier.Verify(ctx, idTokenString)
	require.NoError(t, err)

	wireID := wire.UserID{
		Name:   "Alice Smith",
		Handle: "wireapp://%40alice_wire@wire.com",
	}

	got, err := validateWireOIDCClaims(o, idToken, wireID)
	assert.NoError(t, err)

	assert.Equal(t, "wireapp://%40alice_wire@wire.com", got["preferred_username"].(string))
	assert.Equal(t, "Alice Smith", got["name"].(string))
	assert.Equal(t, "http://dex:15818/dex", got["iss"].(string))
}

func createWireOptions(t *testing.T, transformTemplate string) *wireprovisioner.Options {
	t.Helper()
	fakeKey := `
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA5c+4NKZSNQcR1T8qN6SjwgdPZQ0Ge12Ylx/YeGAJ35k=
-----END PUBLIC KEY-----`
	opts := &wireprovisioner.Options{
		OIDC: &wireprovisioner.OIDCOptions{
			Provider: &wireprovisioner.Provider{
				IssuerURL:  "https://issuer.example.com",
				Algorithms: []string{"ES256"},
			},
			Config: &wireprovisioner.Config{
				ClientID:            "unit test",
				SignatureAlgorithms: []string{"ES256"},
				Now:                 time.Now,
			},
			TransformTemplate: transformTemplate,
		},
		DPOP: &wireprovisioner.DPOPOptions{
			SigningKey: []byte(fakeKey),
		},
	}

	err := opts.Validate()
	require.NoError(t, err)

	return opts
}

func Test_idTokenTransformation(t *testing.T) {
	// {"name": "wireapp://%40alice_wire@wire.com", "preferred_username": "Alice Smith", "iss": "http://dex:15818/dex", ...}
	idTokenString := `eyJhbGciOiJSUzI1NiIsImtpZCI6IjZhNDZlYzQ3YTQzYWI1ZTc4NzU3MzM5NWY1MGY4ZGQ5MWI2OTM5MzcifQ.eyJpc3MiOiJodHRwOi8vZGV4OjE1ODE4L2RleCIsInN1YiI6IkNqcDNhWEpsWVhCd09pOHZTMmh0VjBOTFpFTlRXakoyT1dWTWFHRk9XVlp6WnlFeU5UZzFNVEpoT0RRek5qTXhaV1V6UUhkcGNtVXVZMjl0RWdSc1pHRnciLCJhdWQiOiJ3aXJlYXBwIiwiZXhwIjoxNzA1MDkxNTYyLCJpYXQiOjE3MDUwMDUxNjIsIm5vbmNlIjoib0VjUzBRQUNXLVIyZWkxS09wUmZ2QSIsImF0X2hhc2giOiJoYzk0NmFwS25FeEV5TDVlSzJZMzdRIiwiY19oYXNoIjoidmRubFp2V1d1bVd1Z2NYR1JpOU5FUSIsIm5hbWUiOiJ3aXJlYXBwOi8vJTQwYWxpY2Vfd2lyZUB3aXJlLmNvbSIsInByZWZlcnJlZF91c2VybmFtZSI6IkFsaWNlIFNtaXRoIn0.aEBhWJugBJ9J_0L_4odUCg8SR8HMXVjd__X8uZRo42BSJQQO7-wdpy0jU3S4FOX9fQKr68wD61gS_QsnhfiT7w9U36mLpxaYlNVDCYfpa-gklVFit_0mjUOukXajTLK6H527TGiSss8z22utc40ckS1SbZa2BzKu3yOcqnFHUQwQc5sLYfpRABTB6WBoYFtnWDzdpyWJDaOzz7lfKYv2JBnf9vV8u8SYm-6gNKgtiQ3UUnjhIVUjdfHet2BMvmV2ooZ8V441RULCzKKG_sWZba-D_k_TOnSholGobtUOcKHlmVlmfUe8v7kuyBdhbPcembfgViaNldLQGKZjZfgvLg`
	var claims struct {
		Name   string `json:"name,omitempty"`
		Handle string `json:"preferred_username,omitempty"`
		Issuer string `json:"iss,omitempty"`
	}

	idToken, err := jose.ParseSigned(idTokenString)
	require.NoError(t, err)
	err = idToken.UnsafeClaimsWithoutVerification(&claims)
	require.NoError(t, err)

	// original token contains "Alice Smith" as handle, and name as "wireapp://%40alice_wire@wire.com"
	assert.Equal(t, "Alice Smith", claims.Handle)
	assert.Equal(t, "wireapp://%40alice_wire@wire.com", claims.Name)
	assert.Equal(t, "http://dex:15818/dex", claims.Issuer)

	var m map[string]any
	err = idToken.UnsafeClaimsWithoutVerification(&m)
	require.NoError(t, err)

	opts := createWireOptions(t, "") // uses default transformation template
	result, err := opts.GetOIDCOptions().Transform(m)
	require.NoError(t, err)

	// default transformation sets preferred username to handle; name as name
	assert.Equal(t, "Alice Smith", result["preferred_username"].(string))
	assert.Equal(t, "wireapp://%40alice_wire@wire.com", result["name"].(string))
	assert.Equal(t, "http://dex:15818/dex", result["iss"].(string))

	// swap the preferred_name and the name
	swap := `{"name": "{{ .preferred_username }}", "preferred_username": "{{ .name }}"}`
	opts = createWireOptions(t, swap)
	result, err = opts.GetOIDCOptions().Transform(m)
	require.NoError(t, err)

	// with the transformation, handle now contains wireapp://%40alice_wire@wire.com, name contains Alice Smith
	assert.Equal(t, "wireapp://%40alice_wire@wire.com", result["preferred_username"].(string))
	assert.Equal(t, "Alice Smith", result["name"].(string))
	assert.Equal(t, "http://dex:15818/dex", result["iss"].(string))
}
