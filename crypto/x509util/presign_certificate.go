// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package x509util

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"io"
	"reflect"
	"sync/atomic"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/signaturebound"
)

const maxPreSignChainDERBytes = 1<<24 - 1

var errPreSign = errors.New("certificate cannot be signed within the configured DER bound")

// NewPreSignCertificateSigner wraps the actual issuer signer for one call to
// x509.CreateCertificate. Go passes the complete TBS to MessageSigner before
// hashing it. The wrapper bounds the final leaf and supplied chain, calls
// beforeSign exactly once to commit the caller's signing claim, and only then
// delegates to the actual signer. A failed preflight or claim never signs.
//
// issuer must be the first certificate in chain, and underlying.Public must
// match its public key. All chain Raw values must be the exact certificates
// that the caller will return. The caller owns underlying and must bound the
// template, CSR and chain inputs before asking x509 to construct the TBS.
// beforeSign owns the durable claim and any additional storage-size check.
// It must not call SignMessage recursively. Neither a returned DER bound nor
// this wrapper proves that a native signing call has completed.
func NewPreSignCertificateSigner(underlying crypto.Signer, issuer *x509.Certificate,
	chain []*x509.Certificate, maxChainDERBytes int,
	beforeSign func(leafDERUpperBound, chainDERUpperBound int) error,
) (crypto.Signer, error) {
	if missingSigner(underlying) || issuer == nil || issuer.PublicKey == nil ||
		beforeSign == nil || len(chain) == 0 || chain[0] == nil ||
		len(chain) >= composite.MaxTransportCertificates ||
		maxChainDERBytes <= 0 || maxChainDERBytes > maxPreSignChainDERBytes ||
		len(chain) > maxChainDERBytes {
		return nil, errPreSign
	}
	if _, nested := underlying.(*preSignCertificateSigner); nested {
		return nil, errPreSign
	}
	if len(issuer.Raw) == 0 || !bytes.Equal(chain[0].Raw, issuer.Raw) ||
		!keyutil.Equal(issuer.PublicKey, underlying.Public()) {
		return nil, errPreSign
	}
	signatureMax, err := signaturebound.MaxSignatureBytes(issuer.PublicKey)
	if err != nil || signatureMax <= 0 || signatureMax > maxChainDERBytes {
		return nil, errPreSign
	}
	chainBytes := 0
	for _, certificate := range chain {
		if certificate == nil || len(certificate.Raw) == 0 ||
			len(certificate.Raw) > maxChainDERBytes-chainBytes {
			return nil, errPreSign
		}
		chainBytes += len(certificate.Raw)
	}
	wrapped := &preSignCertificateSigner{
		underlying:   underlying,
		public:       issuer.PublicKey,
		chainBytes:   chainBytes,
		maxBytes:     maxChainDERBytes,
		signatureMax: signatureMax,
		beforeSign:   beforeSign,
	}
	if getter, ok := underlying.(interface {
		SignatureAlgorithm() x509.SignatureAlgorithm
	}); ok {
		return &preSignCertificateSignerWithAlgorithm{
			preSignCertificateSigner: wrapped,
			getter:                   getter,
		}, nil
	}
	return wrapped, nil
}

type preSignCertificateSigner struct {
	underlying   crypto.Signer
	public       crypto.PublicKey
	chainBytes   int
	maxBytes     int
	signatureMax int
	beforeSign   func(leafDERUpperBound, chainDERUpperBound int) error
	used         atomic.Bool
}

// Preserve the optional algorithm selection used by SoftCAS without making
// every wrapped signer appear to supply an explicit choice.
type preSignCertificateSignerWithAlgorithm struct {
	*preSignCertificateSigner
	getter interface {
		SignatureAlgorithm() x509.SignatureAlgorithm
	}
}

func (signer *preSignCertificateSignerWithAlgorithm) SignatureAlgorithm() x509.SignatureAlgorithm {
	return signer.getter.SignatureAlgorithm()
}

func missingSigner(signer crypto.Signer) bool {
	if signer == nil {
		return true
	}
	value := reflect.ValueOf(signer)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface,
		reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}

func (signer *preSignCertificateSigner) Public() crypto.PublicKey {
	if signer == nil {
		return nil
	}
	return signer.public
}

// Sign refuses direct use because it receives a digest for RSA and ECDSA,
// which is insufficient to determine the complete certificate DER size.
func (*preSignCertificateSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errPreSign
}

func (signer *preSignCertificateSigner) SignMessage(random io.Reader, tbs []byte,
	opts crypto.SignerOpts,
) ([]byte, error) {
	if signer == nil || !signer.used.CompareAndSwap(false, true) ||
		opts == nil || len(tbs) == 0 || len(tbs) > signer.maxBytes ||
		!keyutil.Equal(signer.public, signer.underlying.Public()) {
		return nil, errPreSign
	}
	algorithm, err := tbsSignatureAlgorithm(tbs)
	if err != nil {
		return nil, errPreSign
	}
	bitString, ok := preSignTLVBytes(1 + signer.signatureMax)
	if !ok || len(algorithm) > signer.maxBytes-len(tbs) ||
		bitString > signer.maxBytes-len(tbs)-len(algorithm) {
		return nil, errPreSign
	}
	leafBytes, ok := preSignTLVBytes(len(tbs) + len(algorithm) + bitString)
	if !ok || leafBytes > signer.maxBytes-signer.chainBytes {
		return nil, errPreSign
	}
	if err := signer.beforeSign(leafBytes, leafBytes+signer.chainBytes); err != nil {
		return nil, err
	}
	// A copy prevents a token-backed MessageSigner from mutating the TBS that
	// crypto/x509 subsequently verifies and embeds in the certificate.
	signature, err := crypto.SignMessage(signer.underlying, random,
		append([]byte(nil), tbs...), opts)
	if err != nil {
		return nil, err
	}
	if len(signature) == 0 || len(signature) > signer.signatureMax {
		return nil, errPreSign
	}
	return signature, nil
}

func tbsSignatureAlgorithm(tbs []byte) ([]byte, error) {
	var outer asn1.RawValue
	rest, err := asn1.Unmarshal(tbs, &outer)
	if err != nil || len(rest) != 0 || outer.Class != 0 ||
		outer.Tag != asn1.TagSequence || !outer.IsCompound {
		return nil, errPreSign
	}
	rest = outer.Bytes
	var fields [8]asn1.RawValue
	count := 0
	for len(rest) > 0 {
		if count == len(fields) {
			return nil, errPreSign
		}
		var field asn1.RawValue
		next, err := asn1.Unmarshal(rest, &field)
		if err != nil || len(next) >= len(rest) {
			return nil, errPreSign
		}
		fields[count] = field
		count++
		rest = next
	}
	if (count != 7 && count != 8) ||
		fields[0].Class != 2 || fields[0].Tag != 0 || !fields[0].IsCompound ||
		fields[1].Class != 0 || fields[1].Tag != asn1.TagInteger ||
		fields[2].Class != 0 || fields[2].Tag != asn1.TagSequence ||
		!fields[2].IsCompound ||
		fields[3].Class != 0 || fields[3].Tag != asn1.TagSequence ||
		fields[4].Class != 0 || fields[4].Tag != asn1.TagSequence ||
		fields[5].Class != 0 || fields[5].Tag != asn1.TagSequence ||
		fields[6].Class != 0 || fields[6].Tag != asn1.TagSequence ||
		(count == 8 && (fields[7].Class != 2 || fields[7].Tag != 3 ||
			!fields[7].IsCompound)) {
		return nil, errPreSign
	}
	var identifier struct {
		Algorithm  asn1.ObjectIdentifier
		Parameters asn1.RawValue `asn1:"optional"`
	}
	trailing, err := asn1.Unmarshal(fields[2].FullBytes, &identifier)
	if err != nil || len(trailing) != 0 || len(identifier.Algorithm) == 0 {
		return nil, errPreSign
	}
	return fields[2].FullBytes, nil
}

func preSignTLVBytes(content int) (int, bool) {
	if content < 0 || content > maxPreSignChainDERBytes {
		return 0, false
	}
	header := 2
	if content >= 128 {
		for length := content; length > 0; length >>= 8 {
			header++
		}
	}
	if content > maxPreSignChainDERBytes-header {
		return 0, false
	}
	return content + header, true
}
