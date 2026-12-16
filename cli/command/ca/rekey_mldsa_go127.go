//go:build go1.27

package ca

import (
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"fmt"

	"github.com/urfave/cli"
)

func selectRekeyMLDSAKeyType(ctx *cli.Context, leaf *x509.Certificate) (string, error) {
	publicKey, ok := leaf.PublicKey.(*mldsa.PublicKey)
	if !ok {
		return "", nil
	}
	keyType := publicKey.Parameters().String()
	if ctx.IsSet("kty") && ctx.String("kty") != keyType {
		return "", fmt.Errorf("rekey key type does not match %s certificate", keyType)
	}
	if ctx.IsSet("curve") || ctx.IsSet("size") {
		return "", fmt.Errorf("ML-DSA rekey does not accept curve or size options")
	}
	return keyType, nil
}

func validateRekeyMLDSAExistingSigner(leaf *x509.Certificate, privateKey crypto.PrivateKey) error {
	publicKey, ok := leaf.PublicKey.(*mldsa.PublicKey)
	if !ok {
		return nil
	}
	signer, ok := privateKey.(crypto.Signer)
	if !ok || !publicKey.Equal(signer.Public()) {
		return fmt.Errorf("certificate and private key do not match")
	}
	return nil
}

func validateRekeyMLDSASigner(leaf *x509.Certificate, signer crypto.Signer) error {
	publicKey, ok := leaf.PublicKey.(*mldsa.PublicKey)
	if !ok {
		return nil
	}
	newPublicKey, ok := signer.Public().(*mldsa.PublicKey)
	if !ok || newPublicKey.Parameters() != publicKey.Parameters() {
		return fmt.Errorf("rekey requires a new %s private key", publicKey.Parameters())
	}
	if publicKey.Equal(newPublicKey) {
		return fmt.Errorf("rekey requires a different private key")
	}
	return nil
}
