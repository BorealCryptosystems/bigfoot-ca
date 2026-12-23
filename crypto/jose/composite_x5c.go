package jose

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	gojose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// CompositeSignatureAlgorithm is restricted to Bigfoot x5c renewal proofs.
// Five names come from draft-ietf-jose-pq-composite-sigs, Table 4. Other
// profiles use the RFC 10073 OID as a collision-resistant URI (RFC 7515,
// section 4.1.1). Those URI names are a private Bigfoot protocol convention,
// not registered JOSE algorithms. None enter the general JWS allowlist.
func CompositeSignatureAlgorithm(profile composite.Profile) (SignatureAlgorithm, error) {
	switch profile {
	case composite.MLDSA44Ed25519:
		return "ML-DSA-44-Ed25519", nil
	case composite.MLDSA44P256:
		return "ML-DSA-44-ES256", nil
	case composite.MLDSA65P384:
		return "ML-DSA-65-ES384", nil
	case composite.MLDSA65P256:
		return "ML-DSA-65-ES256", nil
	case composite.MLDSA87P384:
		return "ML-DSA-87-ES384", nil
	default:
		oid, err := profile.OID()
		if err != nil {
			return "", errors.New("unsupported composite JOSE profile")
		}
		return SignatureAlgorithm("urn:oid:" + oid.String()), nil
	}
}

type compositeTokenVerifier struct {
	key *composite.PublicKey
	alg SignatureAlgorithm
}

// A compact JWS is carried in the HTTP Authorization header. Go's default
// server header limit is one MiB; keep the verifier independently bounded
// when it is called without HTTP.
const MaxCompositeX5cTokenSize = composite.GoHTTPHeaderBytes

func (v compositeTokenVerifier) Public() *gojose.JSONWebKey { return nil }
func (v compositeTokenVerifier) Algs() []gojose.SignatureAlgorithm {
	return []gojose.SignatureAlgorithm{v.alg}
}
func (v compositeTokenVerifier) VerifyPayload(payload, signature []byte, alg gojose.SignatureAlgorithm) error {
	if alg != v.alg {
		return errors.New("composite token algorithm does not match profile")
	}
	return composite.Verify(v.key, payload, signature, nil)
}

// ParseCompositeX5cInsecure verifies one compact JWS, its certificate chain
// and both signature components. The profile parameter is the required
// direct issuer signature. The JWS algorithm must match the verified leaf
// subject key independently. Revocation is deliberately
// left to the caller's Step-CA certificate database check.
func ParseCompositeX5cInsecure(
	token string,
	profile composite.Profile,
	rootsDER [][]byte,
	options composite.ChainOptions,
	claims any,
) (*composite.Certificate, error) {
	return ParseCompositeX5cInsecureWithLimit(token, profile, rootsDER,
		options, claims, MaxCompositeX5cTokenSize)
}

// ParseCompositeX5cInsecureWithLimit applies an authority-specific token
// limit when the proof is carried in a bounded JSON request body. The legacy
// helper retains its one MiB limit for callers using HTTP headers.
func ParseCompositeX5cInsecureWithLimit(
	token string,
	profile composite.Profile,
	rootsDER [][]byte,
	options composite.ChainOptions,
	claims any,
	maxTokenBytes int64,
) (*composite.Certificate, error) {
	if !profile.Available() {
		return nil, errors.New("composite issuer profile unavailable")
	}
	return parseSubjectProof(token, profile, rootsDER, options, claims, maxTokenBytes)
}

// ParseMixedSubjectProof requires a composite subject issued by a non-composite
// CA. The caller must bind that issuer to its configured signing identity.
func ParseMixedSubjectProof(token string, rootsDER [][]byte, options composite.ChainOptions, claims any, maxTokenBytes int64) (*composite.Certificate, error) {
	return parseSubjectProof(token, 0, rootsDER, options, claims, maxTokenBytes)
}

func parseSubjectProof(token string, profile composite.Profile, rootsDER [][]byte, options composite.ChainOptions, claims any, maxTokenBytes int64) (*composite.Certificate, error) {
	if claims == nil || len(rootsDER) == 0 ||
		options.DERLimits.MaxBytes <= 0 || options.MaxCertificates < 2 ||
		maxTokenBytes <= 0 {
		return nil, errors.New("composite renewal token is invalid")
	}
	if int64(len(token)) > maxTokenBytes {
		return nil, errors.New("composite renewal token is too large")
	}
	maxDER := uint64(options.DERLimits.MaxBytes)
	maxCertificates := uint64(options.MaxCertificates)
	if maxDER > (^uint64(0)/2)/maxCertificates ||
		uint64(len(token)) > maxDER*maxCertificates*2 {
		return nil, errors.New("composite renewal token is too large")
	}
	var algorithms []gojose.SignatureAlgorithm
	for _, subject := range composite.Profiles() {
		if !subject.Available() {
			continue
		}
		alg, err := CompositeSignatureAlgorithm(subject)
		if err != nil {
			return nil, err
		}
		algorithms = append(algorithms, alg)
	}
	parsed, err := jwt.ParseSigned(token, algorithms)
	if err != nil || len(parsed.Headers) != 1 {
		return nil, errors.New("composite renewal token header is invalid")
	}
	header, ok := parsed.Headers[0].ExtraHeaders[gojose.HeaderKey(X5cInsecureKey)].([]any)
	if !ok || len(header) == 0 || len(header) > options.MaxCertificates {
		return nil, errors.New("composite renewal token chain is invalid")
	}
	chain := make([][]byte, 0, len(header))
	for _, value := range header {
		encoded, ok := value.(string)
		if !ok || base64.StdEncoding.DecodedLen(len(encoded)) > options.DERLimits.MaxBytes {
			return nil, errors.New("composite renewal token certificate is invalid")
		}
		der, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if err != nil {
			return nil, errors.New("composite renewal token certificate is invalid")
		}
		chain = append(chain, der)
	}
	if err := composite.CheckTransportChain(chain); err != nil {
		return nil, errors.New("composite renewal token chain exceeds the transport limit")
	}
	leaf, err := composite.ParseCompositeSubject(chain[0], options.DERLimits)
	if err != nil || leaf.Profile() != profile {
		return nil, errors.New("composite renewal token leaf profile is invalid")
	}
	algorithm, err := CompositeSignatureAlgorithm(leaf.SubjectPublicKey().Profile())
	if err != nil || parsed.Headers[0].Algorithm != string(algorithm) {
		return nil, errors.New("composite renewal token algorithm differs from subject key")
	}
	metadata, err := leaf.Metadata()
	if err != nil || metadata.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, errors.New("composite renewal token leaf cannot sign")
	}
	options.Time = metadata.NotAfter.Add(-1 * time.Minute)
	options.Purpose = x509.ExtKeyUsageClientAuth
	verified := false
	for _, root := range rootsDER {
		path := append([][]byte(nil), chain...)
		if bytes.Equal(path[len(path)-1], root) {
			path = path[:len(path)-1]
		}
		if len(path) == 0 {
			continue
		}
		for left, right := 0, len(path)-1; left < right; left, right = left+1, right-1 {
			path[left], path[right] = path[right], path[left]
		}
		if _, err := composite.VerifyMixedChainWithoutRevocation(root, path, options); err == nil {
			verified = true
			break
		}
	}
	if !verified {
		return nil, errors.New("composite renewal token chain is invalid")
	}
	if err := parsed.Claims(compositeTokenVerifier{key: leaf.SubjectPublicKey(), alg: algorithm}, claims); err != nil {
		return nil, errors.New("composite renewal token signature is invalid")
	}
	return leaf, nil
}
