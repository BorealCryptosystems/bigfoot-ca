//go:build go1.27

package ca

import (
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

func persistMLDSARekey(oldCertificate *x509.Certificate, roots *x509.CertPool, response *api.SignResponse, privateKey any, outCert, outKey string, writePrivateKey bool, certificatePEM []byte) (bool, error) {
	if _, ok := oldCertificate.PublicKey.(*mldsa.PublicKey); !ok {
		return false, nil
	}
	signer, ok := privateKey.(crypto.Signer)
	if !ok {
		return true, fmt.Errorf("rekey signer is missing")
	}
	if err := validateRekeyMLDSASigner(oldCertificate, signer); err != nil {
		return true, err
	}
	if _, err := validateMLDSAResponse(oldCertificate, roots, response, signer, "rekey"); err != nil {
		return true, err
	}
	if !writePrivateKey {
		return true, writeRekeyFiles(outCert, certificatePEM, "", nil)
	}
	keyBlock, err := pemutil.Serialize(privateKey)
	if err != nil {
		return true, fmt.Errorf("serialize rekeyed private key: %w", err)
	}
	return true, writeRekeyFiles(outCert, certificatePEM, outKey, pem.EncodeToMemory(keyBlock))
}

func persistMLDSARenew(oldCertificate *x509.Certificate, roots *x509.CertPool, response *api.SignResponse, privateKey any, outCert string, certificatePEM []byte) (bool, error) {
	if _, ok := oldCertificate.PublicKey.(*mldsa.PublicKey); !ok {
		return false, nil
	}
	if err := validateRekeyMLDSAExistingSigner(oldCertificate, privateKey); err != nil {
		return true, err
	}
	signer := privateKey.(crypto.Signer)
	newCertificate, err := validateMLDSAResponse(oldCertificate, roots, response, signer, "renew")
	if err != nil {
		return true, err
	}
	if !oldCertificate.PublicKey.(*mldsa.PublicKey).Equal(newCertificate.PublicKey) {
		return true, fmt.Errorf("renewed certificate changed the public key")
	}
	return true, writeRekeyFiles(outCert, certificatePEM, "", nil)
}

func validateMLDSAResponse(oldCertificate *x509.Certificate, roots *x509.CertPool, response *api.SignResponse, signer crypto.Signer, operation string) (*x509.Certificate, error) {
	if response == nil || len(response.CertChainPEM) == 0 || response.CertChainPEM[0].Certificate == nil {
		return nil, fmt.Errorf("%s response is missing a certificate", operation)
	}
	newCertificate := response.CertChainPEM[0].Certificate
	newPublicKey, ok := newCertificate.PublicKey.(*mldsa.PublicKey)
	if !ok || !newPublicKey.Equal(signer.Public()) {
		return nil, fmt.Errorf("%sed certificate does not match the private key", operation)
	}
	if newCertificate.SignatureAlgorithm != oldCertificate.SignatureAlgorithm {
		return nil, fmt.Errorf("%sed certificate changed the issuer signature algorithm", operation)
	}
	if roots == nil {
		return nil, fmt.Errorf("%s trust anchors are missing", operation)
	}
	intermediates := x509.NewCertPool()
	for _, certificate := range response.CertChainPEM[1:] {
		if certificate.Certificate == nil {
			return nil, fmt.Errorf("%s response contains an empty certificate", operation)
		}
		intermediates.AddCert(certificate.Certificate)
	}
	if oldCertificate.KeyUsage != newCertificate.KeyUsage || !sameCompositeExtension(oldCertificate.Extensions, newCertificate.Extensions, compositeEKU) {
		return nil, fmt.Errorf("%s changed certificate usages", operation)
	}
	usages := oldCertificate.ExtKeyUsage
	if len(usages) == 0 {
		usages = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	if err := utils.VerifyNativeUsages(newCertificate, x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates,
	}, usages); err != nil {
		return nil, fmt.Errorf("verify %s certificate: %w", operation, err)
	}
	return newCertificate, nil
}
