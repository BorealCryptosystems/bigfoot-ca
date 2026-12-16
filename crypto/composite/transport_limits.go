// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import "errors"

// GoTLSCertificateMessageBytes is the largest Certificate handshake body
// accepted by the supported Go crypto/tls implementations. Composite TLS
// authentication is not enabled by this bound.
const GoTLSCertificateMessageBytes = 1 << 18

// MaxTransportCertificates is one leaf and the 32 issuers supported by the CA.
const MaxTransportCertificates = 33

// MaxTransportChainDERBytes reserves the TLS 1.3 Certificate framing for the
// largest supported chain, with empty context and per-certificate extensions.
// A nonempty context or extensions reduce the effective room further.
const MaxTransportChainDERBytes = GoTLSCertificateMessageBytes - 1 - 3 - MaxTransportCertificates*(3+2)

const maxTransportObjectBase64Bytes = 4 * ((MaxTransportChainDERBytes + 2) / 3)
const maxTransportObjectLines = (maxTransportObjectBase64Bytes + 63) / 64

// MaxTransportPEMObjectBytes covers LF or CRLF PEM encoding of one maximum
// DER object plus a four-byte byte-order mark used by the CLI classifier.
const MaxTransportPEMObjectBytes = maxTransportObjectBase64Bytes +
	2*maxTransportObjectLines + 54 + 4 + 2

const maxTransportBundleBase64Bytes = 4 * ((MaxTransportChainDERBytes + 2*(MaxTransportCertificates-1) + 2) / 3)
const maxTransportBundleLines = (maxTransportBundleBase64Bytes + 63*MaxTransportCertificates + 63) / 64

// MaxTransportPEMBundleBytes covers LF or CRLF PEM for a full chain.
// The two added bytes per extra object account for independent base64 padding.
const MaxTransportPEMBundleBytes = maxTransportBundleBase64Bytes +
	2*maxTransportBundleLines + 56*MaxTransportCertificates + 4

// GoHTTPHeaderBytes is the default total request-header bound in net/http.
const GoHTTPHeaderBytes = 1 << 20

// MaxCompositeCRLDERBytes preserves the existing CRL limit. CRLs can contain
// many revocation entries and are not constrained by TLS Certificate framing.
const MaxCompositeCRLDERBytes = 36 << 20

// CheckTransportChain bounds the DER bytes and TLS Certificate framing of a
// complete leaf-first chain. It does not validate signatures or enable TLS.
func CheckTransportChain(chain [][]byte) error {
	if len(chain) == 0 || len(chain) > MaxTransportCertificates {
		return errors.New("composite certificate chain length is invalid")
	}
	messageBytes := 1 + 3
	for _, der := range chain {
		if len(der) == 0 || len(der) > MaxTransportChainDERBytes {
			return errors.New("composite certificate size exceeds the transport limit")
		}
		messageBytes += 3 + len(der) + 2
		if messageBytes > GoTLSCertificateMessageBytes {
			return errors.New("composite certificate chain exceeds the transport limit")
		}
	}
	return nil
}
