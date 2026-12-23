package authority

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
	kmsapi "github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/uri"
)

const maxCompositeIssuerCertificates = composite.MaxTransportCertificates - 1

func checkCompositeTransportChain(chain []casapi.X509Certificate) error {
	der := make([][]byte, len(chain))
	for i, certificate := range chain {
		der[i] = certificate.RawDER()
	}
	return composite.CheckTransportChain(der)
}

var issuerDERLimits = composite.DERLimits{
	MaxBytes:    composite.MaxTransportChainDERBytes,
	MaxDepth:    32,
	MaxElements: 10000,
}

func compositeConstraintCertificates(chain []casapi.X509Certificate) ([]*x509.Certificate, error) {
	if len(chain) == 0 {
		return nil, errors.New("composite issuer chain is absent")
	}
	projections := make([]*x509.Certificate, 0, len(chain))
	for _, certificate := range chain {
		parsed, err := x509.ParseCertificate(certificate.RawDER())
		if err != nil {
			return nil, err
		}
		projections = append(projections, parsed)
	}
	return projections, nil
}

func readCompositeCertificateBundle(path string) ([]casapi.X509Certificate, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, composite.MaxTransportPEMBundleBytes+1))
	if err != nil || len(data) == 0 || len(data) > composite.MaxTransportPEMBundleBytes {
		return nil, errors.New("composite certificate bundle size is invalid")
	}
	var encoded [][]byte
	if data[0] == 0x30 {
		encoded = append(encoded, data)
	} else {
		remaining := bytes.TrimSpace(data)
		for len(remaining) != 0 {
			if !bytes.HasPrefix(remaining, []byte("-----BEGIN CERTIFICATE-----")) ||
				len(encoded) >= maxCompositeIssuerCertificates {
				return nil, errors.New("composite certificate bundle is invalid")
			}
			block, rest := pem.Decode(remaining)
			if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
				return nil, errors.New("composite certificate PEM block is invalid")
			}
			encoded = append(encoded, block.Bytes)
			remaining = bytes.TrimSpace(rest)
		}
	}
	if len(encoded) == 0 {
		return nil, errors.New("composite certificate bundle is empty")
	}
	result := make([]casapi.X509Certificate, 0, len(encoded))
	var totalDER int
	for _, der := range encoded {
		totalDER += len(der)
		if totalDER > composite.MaxTransportChainDERBytes {
			return nil, errors.New("composite certificate bundle exceeds the transport limit")
		}
		certificate, err := casapi.ParseCompositeChainMember(der, issuerDERLimits)
		if err != nil {
			return nil, err
		}
		result = append(result, certificate)
	}
	return result, nil
}

func compositeIssuerCA(certificate *composite.Certificate) error {
	if certificate == nil {
		return errors.New("composite issuer is absent")
	}
	basicOID, _ := asn1.Marshal(asn1.ObjectIdentifier{2, 5, 29, 19})
	usageOID, _ := asn1.Marshal(asn1.ObjectIdentifier{2, 5, 29, 15})
	var isCA, maySignCerts, maySignCRLs bool
	for _, extension := range certificate.Extensions() {
		switch {
		case bytes.Equal(extension.OID, basicOID):
			var constraints struct {
				IsCA       bool
				MaxPathLen int `asn1:"optional"`
			}
			rest, err := asn1.Unmarshal(extension.Value, &constraints)
			if err != nil || len(rest) != 0 {
				return errors.New("composite issuer CA constraints are invalid")
			}
			isCA = constraints.IsCA
		case bytes.Equal(extension.OID, usageOID):
			var usage asn1.BitString
			rest, err := asn1.Unmarshal(extension.Value, &usage)
			if err != nil || len(rest) != 0 {
				return errors.New("composite issuer key usages are invalid")
			}
			maySignCerts = usage.At(5) == 1
			maySignCRLs = usage.At(6) == 1
		}
	}
	if !isCA || !maySignCerts || !maySignCRLs {
		return errors.New("composite issuer cannot sign certificates and CRLs")
	}
	return nil
}

func validateCompositeIssuerValidity(certificate *composite.Certificate, subordinateCAs int, now time.Time) error {
	metadata, err := certificate.Metadata()
	if err != nil || !metadata.IsCA || now.Before(metadata.NotBefore) ||
		!now.Before(metadata.NotAfter) ||
		(metadata.MaxPathLenZero || metadata.MaxPathLen >= 0) && subordinateCAs > metadata.MaxPathLen {
		return errors.New("composite issuer validity or path length is invalid")
	}
	return nil
}

func subordinateCompositeCAs(chain []*composite.Certificate) int {
	count := 0
	for _, certificate := range chain {
		if !bytes.Equal(certificate.SubjectDER(), certificate.IssuerDER()) {
			count++
		}
	}
	return count
}

// loadCompositeIssuer binds the encrypted local key to the configured issuer
// certificate and checks its signature path to one configured root.
func loadCompositeIssuer(cfg *config.Config, password []byte, profile composite.Profile,
	managers ...kmsapi.KeyManager,
) ([]casapi.X509Certificate, casapi.CompositeIssuerSigner, error) {
	if cfg == nil || cfg.IntermediateCert == "" || cfg.IntermediateKey == "" ||
		len(cfg.Root) == 0 || len(cfg.Root) > maxCompositeIssuerCertificates {
		return nil, nil, errors.New("composite issuer configuration is incomplete")
	}
	if len(managers) > 1 {
		return nil, nil, errors.New("composite issuer manager count is invalid")
	}
	var manager kmsapi.KeyManager
	if len(managers) == 1 {
		manager = managers[0]
	}
	tokenKMS, err := configuredTokenIssuerManager(cfg.KMS, manager)
	if err != nil {
		return nil, nil, err
	}
	chain, err := readCompositeCertificateBundle(cfg.IntermediateCert)
	if err != nil {
		return nil, nil, err
	}
	// Reserve room for one leaf the size of the direct issuer. This catches
	// bundles that would make every ordinary issuance fail after startup.
	withLeaf := make([]casapi.X509Certificate, 0, len(chain)+1)
	withLeaf = append(withLeaf, chain[0])
	withLeaf = append(withLeaf, chain...)
	if err := checkCompositeTransportChain(withLeaf); err != nil {
		return nil, nil, errors.New("composite issuer chain leaves insufficient room for a leaf")
	}
	var parsed []*composite.Certificate
	now := time.Now().UTC()
	for _, encoded := range chain {
		certificate, err := encoded.Composite()
		if err != nil || compositeIssuerCA(certificate) != nil ||
			validateCompositeIssuerValidity(certificate, subordinateCompositeCAs(parsed), now) != nil {
			return nil, nil, errors.New("composite issuer CA certificate is invalid")
		}
		parsed = append(parsed, certificate)
	}
	if parsed[0].SubjectPublicKey().Profile() != profile {
		return nil, nil, errors.New("composite issuer public key does not match the configured profile")
	}
	for i := 0; i+1 < len(parsed); i++ {
		if !bytes.Equal(parsed[i].IssuerDER(), parsed[i+1].SubjectDER()) ||
			parsed[i].VerifySignature(parsed[i+1].SubjectPublicKey()) != nil {
			return nil, nil, errors.New("composite issuer chain is invalid")
		}
	}
	trusted := false
	last := parsed[len(parsed)-1]
	for _, path := range cfg.Root {
		roots, err := readCompositeCertificateBundle(path)
		if err != nil {
			return nil, nil, err
		}
		for _, encoded := range roots {
			root, err := encoded.Composite()
			if err != nil || compositeIssuerCA(root) != nil ||
				validateCompositeIssuerValidity(root, subordinateCompositeCAs(parsed), now) != nil ||
				!bytes.Equal(root.IssuerDER(), root.SubjectDER()) ||
				root.VerifySignature(root.SubjectPublicKey()) != nil {
				return nil, nil, errors.New("composite root is invalid")
			}
			if bytes.Equal(last.RawDER(), root.RawDER()) ||
				bytes.Equal(last.IssuerDER(), root.SubjectDER()) &&
					last.VerifySignature(root.SubjectPublicKey()) == nil {
				trusted = true
			}
		}
	}
	if !trusted {
		return nil, nil, errors.New("composite issuer has no configured root")
	}
	issuerPublicDER, err := composite.MarshalSubjectPublicKeyInfo(parsed[0].SubjectPublicKey(), issuerDERLimits)
	if err != nil {
		return nil, nil, err
	}
	prove := casapi.ProveCompositeIssuer
	if cfg.AuthorityConfig != nil && cfg.AuthorityConfig.RevocationOnlyIssuerSHA256 != "" {
		prove = casapi.ProveCompositeCRLIssuer
	}
	if tokenKMS {
		if manager == nil {
			return nil, nil, errors.New("composite PKCS #11 issuer manager or profile is invalid")
		}
		timeout, err := issuerProofTimeout(cfg.KMS.URI)
		if err != nil {
			return nil, nil, err
		}
		file, err := os.Open(cfg.IntermediateKey)
		if err != nil {
			return nil, nil, errors.New("cannot open composite PKCS #11 issuer reference")
		}
		data, readErr := io.ReadAll(io.LimitReader(file, composite.MaxTokenManifestBytes+1))
		closeErr := file.Close()
		if readErr != nil || closeErr != nil {
			return nil, nil, errors.New("cannot read composite PKCS #11 issuer reference")
		}
		manifest, err := composite.ParseTokenKeyManifest(data, profile)
		if err != nil {
			return nil, nil, err
		}
		signer, err := composite.OpenKMSSigner(manager, profile,
			composite.KMSKeyReference{Name: manifest.MLDSA},
			composite.KMSKeyReference{Name: manifest.Traditional},
			issuerPublicDER, issuerDERLimits)
		if err != nil {
			return nil, nil, errors.New("composite PKCS #11 issuer keys do not match certificate")
		}
		started := time.Now()
		err = prove(parsed[0], signer)
		// The PQ backend enforces its own deadline. Reject late results
		// from the full pair, including the synchronous traditional leg.
		if err == nil && time.Since(started) >= timeout {
			err = errors.New("composite issuer activation deadline exceeded")
		}
		if err != nil {
			if closeErr := signer.Close(); closeErr != nil {
				err = errors.Join(err, errors.New("composite PKCS #11 issuer close failed"))
			}
			return nil, nil, err
		}
		return chain, signer, nil
	}
	signer, err := localkey.OpenEncrypted(cfg.IntermediateKey, profile, issuerPublicDER, password)
	if err != nil {
		return nil, nil, err
	}
	if err := prove(parsed[0], signer); err != nil {
		return nil, nil, err
	}
	return chain, signer, nil
}

func issuerProofTimeout(value string) (time.Duration, error) {
	parsed, err := uri.ParseWithScheme("pkcs11", value)
	if err == nil {
		if limit, err := time.ParseDuration(parsed.Get("sign-timeout")); err == nil && limit > 0 {
			return limit, nil
		}
	}
	return 0, errors.New("composite issuer requires a positive PKCS #11 sign-timeout")
}
