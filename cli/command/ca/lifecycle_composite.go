package ca

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"time"

	gojose "github.com/go-jose/go-jose/v4"
	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

type compositeProofSigner struct {
	profile composite.Profile
	sign    func([]byte) ([]byte, error)
	alg     gojose.SignatureAlgorithm
}

func (compositeProofSigner) Public() *gojose.JSONWebKey { return nil }

func (signer compositeProofSigner) Algs() []gojose.SignatureAlgorithm {
	return []gojose.SignatureAlgorithm{signer.alg}
}

func (signer compositeProofSigner) SignPayload(payload []byte, algorithm gojose.SignatureAlgorithm) ([]byte, error) {
	if algorithm != signer.alg || signer.sign == nil {
		return nil, errors.New("composite JOSE algorithm does not match the key")
	}
	return signer.sign(payload)
}

type compositeLifecycleClaims struct {
	jose.Claims
	Operation string `json:"operation"`
	CSRHash   string `json:"csr_sha256,omitempty"`
}

// The CA can return one leaf plus its 32 configured issuer certificates.
const maxCompositeCLIChainCertificates = composite.MaxTransportCertificates

func compositeInput(certPath string) ([][]byte, composite.Profile, bool, error) {
	return compositeInputWithLimit(certPath, utils.DefaultCompositeMaxBytes)
}

func compositeInputWithLimit(certPath string, maxBytes int64) ([][]byte, composite.Profile, bool, error) {
	// The classical path may use stdin or a named pipe. Leave those inputs to
	// the inherited loader without consuming them during composite dispatch.
	pathInfo, pathErr := os.Stat(certPath)
	if pathErr != nil || !pathInfo.Mode().IsRegular() {
		return nil, 0, false, nil
	}
	file, err := os.Open(certPath)
	if err != nil {
		return nil, 0, false, err
	}
	info, statErr := file.Stat()
	if statErr != nil || !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, 0, false, nil
	}
	oversized := info.Size() > maxBytes
	probeBytes := maxBytes
	if probeBytes < utils.CompositePEMProbeBytes {
		probeBytes = utils.CompositePEMProbeBytes
	}
	encoded, readErr := io.ReadAll(io.LimitReader(file, probeBytes+1))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil {
		return nil, 0, false, errors.Join(readErr, closeErr)
	}
	first, rest := pem.Decode(utils.StripBOMPrefix(encoded))
	if first == nil || first.Type != "CERTIFICATE" {
		return nil, 0, false, nil
	}
	certificate, err := x509.ParseCertificate(first.Bytes)
	if err != nil {
		return nil, 0, false, nil
	}
	var subjectKey struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	trailingSPKI, err := asn1.Unmarshal(certificate.RawSubjectPublicKeyInfo, &subjectKey)
	if err != nil || len(trailingSPKI) != 0 {
		return nil, 0, false, nil
	}
	profile, err := composite.ProfileFromOID(subjectKey.Algorithm.Algorithm)
	if err != nil {
		if composite.IsRFC10073OID(subjectKey.Algorithm.Algorithm) {
			return nil, 0, true, composite.ErrProfile
		}
		if composite.HasRFC10073CertificateSignature(certificate.Raw) {
			if oversized || int64(len(encoded)) > maxBytes {
				return nil, 0, true, composite.ErrProfile
			}
			mixed, err := composite.ParseMixedCertificate(first.Bytes, utils.CompositeDERLimits(maxBytes))
			if err != nil {
				return nil, 0, true, composite.ErrProfile
			}
			if _, ok := mixed.PublicKey.(*composite.PublicKey); ok {
				return nil, 0, true, composite.ErrProfile
			}
		}
		return nil, 0, false, nil
	}
	if oversized || int64(len(encoded)) > maxBytes {
		return nil, 0, true, errors.New("composite certificate bundle exceeds the configured input limit")
	}
	if !mldsa.Supported {
		return nil, 0, true, capability.ToolchainUnavailable()
	}
	leaf, err := composite.ParseCompositeSubject(first.Bytes, utils.CompositeDERLimits(maxBytes))
	if err != nil {
		return nil, 0, true, fmt.Errorf("invalid composite certificate: %w", err)
	}
	if leaf.SubjectPublicKey().Profile() != profile {
		return nil, 0, true, errors.New("composite certificate profile mismatch")
	}
	chain := [][]byte{first.Bytes}
	remaining := bytes.TrimSpace(rest)
	for len(remaining) > 0 {
		if len(chain) >= maxCompositeCLIChainCertificates {
			return nil, 0, true, errors.New("composite certificate chain exceeds 33 certificates")
		}
		block, next := pem.Decode(remaining)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, 0, true, errors.New("composite certificate bundle is invalid")
		}
		chain = append(chain, block.Bytes)
		remaining = bytes.TrimSpace(next)
	}
	if len(chain) < 2 {
		return nil, 0, true, errors.New("composite certificate bundle requires leaf and issuer")
	}
	if err := composite.CheckTransportChain(chain); err != nil {
		return nil, 0, true, err
	}
	return chain, leaf.SubjectPublicKey().Profile(), true, nil
}

func compositeLocalIdentity(ctx *cli.Context, certPath, keyPath string) (
	[][]byte, composite.Profile, *localkey.Signer, []byte, error,
) {
	maxBytes, err := utils.CompositeMaxBytes(ctx)
	if err != nil {
		return nil, 0, nil, nil, err
	}
	chain, profile, selected, err := compositeInputWithLimit(certPath, maxBytes)
	if err != nil {
		return nil, 0, nil, nil, err
	}
	if !selected {
		return nil, 0, nil, nil, errors.New("composite certificate bundle is unavailable")
	}
	passwordPath := ctx.String("password-file")
	if passwordPath == "" {
		return nil, 0, nil, nil, errors.New("composite certificate requires --password-file")
	}
	password, err := utils.ReadPasswordFromFile(passwordPath)
	if err != nil {
		return nil, 0, nil, nil, err
	}
	limits := utils.CompositeDERLimits(maxBytes)
	leaf, err := composite.ParseCompositeSubject(chain[0], limits)
	if err != nil {
		clear(password)
		return nil, 0, nil, nil, err
	}
	spki, err := composite.MarshalSubjectPublicKeyInfo(leaf.SubjectPublicKey(), limits)
	if err != nil {
		clear(password)
		return nil, 0, nil, nil, err
	}
	signer, err := localkey.OpenEncrypted(keyPath, profile, spki, password)
	if err != nil {
		clear(password)
		return nil, 0, nil, nil, err
	}
	return chain, profile, signer, password, nil
}

func compositeProof(chain [][]byte, profile composite.Profile,
	sign func([]byte) ([]byte, error), subject, audience, operation string,
	csrDER []byte,
) (string, error) {
	algorithm, err := jose.CompositeSignatureAlgorithm(profile)
	if err != nil {
		return "", err
	}
	if len(chain) < 2 || len(chain) > maxCompositeCLIChainCertificates {
		return "", errors.New("composite JOSE proof requires a bounded certificate chain")
	}
	x5c := make([]string, 0, len(chain))
	for _, cert := range chain {
		x5c = append(x5c, base64.StdEncoding.EncodeToString(cert))
	}
	proofSigner := compositeProofSigner{profile: profile, sign: sign, alg: algorithm}
	signer, err := gojose.NewSigner(gojose.SigningKey{
		Algorithm: algorithm, Key: proofSigner,
	}, new(gojose.SignerOptions).WithHeader(
		gojose.HeaderKey(jose.X5cInsecureKey), x5c,
	))
	if err != nil {
		return "", err
	}
	identifier := make([]byte, 16)
	if _, err := rand.Read(identifier); err != nil {
		return "", err
	}
	now := time.Now().UTC()
	claims := compositeLifecycleClaims{
		Claims: jose.Claims{
			ID: hex.EncodeToString(identifier), Issuer: "step-ca-client/1.0",
			Subject: subject, Audience: []string{audience},
			IssuedAt:  jose.NewNumericDate(now),
			NotBefore: jose.NewNumericDate(now.Add(-time.Second)),
			Expiry:    jose.NewNumericDate(now.Add(time.Minute)),
		},
		Operation: operation,
	}
	if len(csrDER) != 0 {
		digest := sha256.Sum256(csrDER)
		claims.CSRHash = base64.RawURLEncoding.EncodeToString(digest[:])
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	proof, err := signer.Sign(payload)
	if err != nil {
		return "", err
	}
	return proof.CompactSerialize()
}

func compositeCAURL(ctx *cli.Context) (string, error) {
	caURL, err := flags.ParseCaURL(ctx)
	if err != nil {
		return "", err
	}
	parsed, err := url.Parse(caURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("composite CA URL must be an HTTPS origin")
	}
	if parsed.Path != "" && parsed.Path != "/" {
		return "", errors.New("composite CA URL must not contain a path")
	}
	return parsed.Scheme + "://" + parsed.Host, nil
}

func compositeOfflineClient(ctx *cli.Context) (*cautils.OfflineCA, error) {
	configPath := ctx.String("ca-config")
	if configPath == "" {
		return nil, errors.New("offline composite CA requires --ca-config")
	}
	return cautils.NewOfflineCA(ctx, configPath)
}

func compositePost(ctx *cli.Context, caURL, proof string, csrDER []byte) (*api.SignResponse, error) {
	maxBytes, err := utils.CompositeMaxBytes(ctx)
	if err != nil {
		return nil, err
	}
	rootPath := ctx.String("root")
	if rootPath == "" {
		return nil, errors.New("composite CA requires a trusted service TLS root")
	}
	root, err := os.Open(rootPath)
	if err != nil {
		return nil, err
	}
	rootPEM, readErr := io.ReadAll(io.LimitReader(root, 2<<20+1))
	if err := errors.Join(readErr, root.Close()); err != nil {
		return nil, err
	}
	if len(rootPEM) > 2<<20 {
		return nil, errors.New("service TLS root exceeds 2 MiB")
	}
	client, err := cautils.NewOnlineClient(ctx, caURL, ca.WithCABundle(rootPEM), ca.WithNoDefaultIdentity())
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()
	if csrDER == nil {
		return client.RenewWithCompositeProof(context.Background(), proof, maxBytes)
	}
	return client.RekeyWithCompositeProof(context.Background(), proof, csrDER, maxBytes)
}

func compositeOutput(ctx *cli.Context, original, output string, chain []api.Certificate) error {
	if sameCompositePath(original, output) && !ctx.Bool("force") {
		confirmed, err := ui.PromptYesNo("Would you like to overwrite " + original)
		if err != nil || !confirmed {
			return errors.New("composite certificate was not overwritten")
		}
	}
	var encoded []byte
	for _, certificate := range chain {
		encoded = append(encoded, pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE", Bytes: certificate.Raw,
		})...)
	}
	return fileutil.WriteFile(output, encoded, 0600)
}

func compositeRenew(ctx *cli.Context, certPath, keyPath string) error {
	maxBytes, err := utils.CompositeMaxBytes(ctx)
	if err != nil {
		return err
	}
	if ctx.String("kms") != "" {
		return errors.New("composite renewal requires an encrypted local subject key")
	}
	after, err := slhAfterLifecycle(ctx, maxBytes)
	if err != nil {
		return err
	}
	if ctx.Bool("daemon") {
		return compositeRenewDaemon(ctx, certPath, keyPath, maxBytes, after)
	}
	if ctx.IsSet("renew-period") {
		return errors.New("--renew-period requires --daemon")
	}
	return compositeRenewOnce(ctx, certPath, keyPath, maxBytes, after)
}

func compositeRenewOnce(ctx *cli.Context, certPath, keyPath string, maxBytes int64, after func() error) (result error) {
	output := ctx.String("out")
	if output == "" {
		output = certPath
	}
	if sameCompositePath(output, keyPath) {
		return errors.New("composite certificate output cannot overwrite the private key")
	}
	if ctx.String("password-file") == "" {
		return errors.New("composite certificate requires --password-file")
	}
	if !ctx.Bool("offline") {
		if err := selectCompositeServiceRoot(ctx); err != nil {
			return err
		}
	}
	chain, profile, signer, password, err := compositeLocalIdentity(ctx, certPath, keyPath)
	if err != nil {
		return err
	}
	defer clear(password)
	previous, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return err
	}
	if err := utils.PreserveExpectedEKUs(ctx, previous); err != nil {
		return err
	}
	if err := validateCompositeSignResponse(ctx, profile, signer.PublicKey(),
		compositeAPIResponse(chain)); err != nil {
		return err
	}
	leaf, err := composite.ParseCompositeSubject(chain[0], utils.CompositeDERLimits(maxBytes))
	if err != nil {
		return err
	}
	metadata, err := leaf.Metadata()
	if err != nil {
		return err
	}
	within, err := slhLifecycleWithinWindow(ctx, metadata.NotBefore, metadata.NotAfter, "renewed")
	if err != nil || !within {
		return err
	}
	if sameCompositePath(certPath, output) {
		if output != certPath {
			return errors.New("composite renewal cannot replace a certificate alias")
		}
		if !ctx.Bool("force") && !ctx.Bool("daemon") {
			confirmed, err := ui.PromptYesNo("Would you like to overwrite " + certPath)
			if err != nil || !confirmed {
				return errors.New("renewal canceled before signing")
			}
		}
	} else if err := newSignatureOutput(output); err != nil {
		return err
	}
	var audience string
	var offline *cautils.OfflineCA
	var caURL string
	if ctx.Bool("offline") {
		offline, err = compositeOfflineClient(ctx)
		if err == nil {
			audience, err = offline.CompositeAudience("/1.0/renew")
		}
	} else {
		caURL, err = compositeCAURL(ctx)
		audience = caURL + "/1.0/renew"
	}
	if err != nil {
		return err
	}
	proof, err := compositeProof(chain, profile,
		func(payload []byte) ([]byte, error) { return signer.Sign(payload, nil) },
		metadata.Subject.CommonName, audience, "renew", nil)
	if err != nil {
		return err
	}
	var response *api.SignResponse
	if offline != nil {
		response, err = offline.RenewComposite(proof, nil)
	} else {
		response, err = compositePost(ctx, caURL, proof, nil)
	}
	if err != nil {
		return err
	}
	defer func() { result = cautils.ReportIssuanceResult(ctx.App.Writer, response, result) }()
	if err := validateCompositeSignResponse(ctx, profile, signer.PublicKey(), response); err != nil {
		return err
	}
	if err := validateCompositeLifecycleIdentity(metadata, response.CertChainPEM[0].Raw, utils.CompositeDERLimits(maxBytes)); err != nil {
		return err
	}
	if err := installCompositeRenewal(certPath, output, chain, compositeBundle(response.CertChainPEM), maxBytes); err != nil {
		return err
	}
	ui.Printf("Your certificate has been saved in %s.\n", output)
	return after()
}

func compositeAPIChain(chain [][]byte) []api.Certificate {
	encoded := make([]api.Certificate, 0, len(chain))
	for _, cert := range chain {
		encoded = append(encoded, api.Certificate{
			Certificate: &x509.Certificate{Raw: cert},
		})
	}
	return encoded
}

func compositeAPIResponse(chain [][]byte) *api.SignResponse {
	encoded := compositeAPIChain(chain)
	return &api.SignResponse{
		ServerPEM: encoded[0], CaPEM: encoded[1], CertChainPEM: encoded,
	}
}

// validateCompositeLifecycleIdentity runs after trust-path and SPKI checks.
// A valid, previously issued response must not be accepted as a renewal.
func validateCompositeLifecycleIdentity(old *x509.Certificate, der []byte, limits composite.DERLimits) error {
	leaf, err := composite.ParseCompositeSubject(der, limits)
	if err != nil {
		return err
	}
	issued, err := leaf.Metadata()
	if err != nil || old == nil || old.SerialNumber == nil || issued.SerialNumber == nil ||
		issued.SerialNumber.Cmp(old.SerialNumber) == 0 ||
		!sameCompositeSubject(old.RawSubject, old.Extensions, issued) ||
		issued.KeyUsage != old.KeyUsage || !sameCompositeExtension(old.Extensions, issued.Extensions, compositeEKU) {
		return errors.New("composite lifecycle response reused the serial or changed the certificate identity")
	}
	return nil
}
