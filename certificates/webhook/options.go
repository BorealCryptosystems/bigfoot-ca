package webhook

import (
	"crypto/x509"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/sshutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
	"golang.org/x/crypto/ssh"
)

type RequestBodyOption func(*RequestBody) error

type Provisioner interface {
	GetName() string
}

func NewRequestBody(options ...RequestBodyOption) (*RequestBody, error) {
	rb := &RequestBody{}

	for _, fn := range options {
		if err := fn(rb); err != nil {
			return nil, err
		}
	}

	return rb, nil
}

// WithProvisionerName sets the provisioner name in the webhook request body
// using the name from the given provisioner. If p is nil, the provisioner name
// is left unchanged.
func WithProvisionerName(p Provisioner) RequestBodyOption {
	return func(rb *RequestBody) error {
		if p != nil {
			rb.ProvisionerName = p.GetName()
		}
		return nil
	}
}

func WithX509CertificateRequest(cr *x509.CertificateRequest) RequestBodyOption {
	return func(rb *RequestBody) error {
		rb.X509CertificateRequest = &X509CertificateRequest{
			CertificateRequest: x509util.NewCertificateRequestFromX509(cr),
			PublicKeyAlgorithm: cr.PublicKeyAlgorithm.String(),
			Raw:                cr.Raw,
		}
		if cr.PublicKey != nil {
			key, algorithm, err := marshalWebhookPublicKey(cr.PublicKey, cr.PublicKeyAlgorithm.String())
			if err != nil {
				return err
			}
			rb.X509CertificateRequest.PublicKey = key
			rb.X509CertificateRequest.PublicKeyAlgorithm = algorithm
		}

		return nil
	}
}

func WithX509Certificate(cert *x509util.Certificate, leaf *x509.Certificate) RequestBodyOption {
	return func(rb *RequestBody) error {
		rb.X509Certificate = &X509Certificate{
			Certificate:        cert,
			PublicKeyAlgorithm: leaf.PublicKeyAlgorithm.String(),
			NotBefore:          leaf.NotBefore,
			NotAfter:           leaf.NotAfter,
		}
		if leaf.PublicKey != nil {
			key, algorithm, err := marshalWebhookPublicKey(leaf.PublicKey, leaf.PublicKeyAlgorithm.String())
			if err != nil {
				return err
			}
			rb.X509Certificate.PublicKey = key
			rb.X509Certificate.PublicKeyAlgorithm = algorithm
		}

		return nil
	}
}

func WithAttestationData(data *AttestationData) RequestBodyOption {
	return func(rb *RequestBody) error {
		rb.AttestationData = data
		return nil
	}
}

func WithAuthorizationPrincipal(p string) RequestBodyOption {
	return func(rb *RequestBody) error {
		rb.AuthorizationPrincipal = p
		return nil
	}
}

func WithSSHCertificateRequest(cr sshutil.CertificateRequest) RequestBodyOption {
	return func(rb *RequestBody) error {
		rb.SSHCertificateRequest = &SSHCertificateRequest{
			Type:       cr.Type,
			KeyID:      cr.KeyID,
			Principals: cr.Principals,
		}
		if cr.Key != nil {
			rb.SSHCertificateRequest.PublicKey = cr.Key.Marshal()
		}
		return nil
	}
}

func WithSSHCertificate(cert *sshutil.Certificate, certTpl *ssh.Certificate) RequestBodyOption {
	return func(rb *RequestBody) error {
		rb.SSHCertificate = &SSHCertificate{
			Certificate: cert,
			ValidBefore: certTpl.ValidBefore,
			ValidAfter:  certTpl.ValidAfter,
		}
		if certTpl.Key != nil {
			rb.SSHCertificate.PublicKey = certTpl.Key.Marshal()
		}
		return nil
	}
}

func WithX5CCertificate(leaf *x509.Certificate) RequestBodyOption {
	return func(rb *RequestBody) error {
		rb.X5CCertificate = &X5CCertificate{
			Raw:                leaf.Raw,
			PublicKeyAlgorithm: leaf.PublicKeyAlgorithm.String(),
			NotBefore:          leaf.NotBefore,
			NotAfter:           leaf.NotAfter,
		}
		if leaf.PublicKey != nil {
			key, algorithm, err := marshalWebhookPublicKey(leaf.PublicKey, leaf.PublicKeyAlgorithm.String())
			if err != nil {
				return err
			}
			rb.X5CCertificate.PublicKey = key
			rb.X5CCertificate.PublicKeyAlgorithm = algorithm
		}

		return nil
	}
}

func marshalWebhookPublicKey(key any, algorithm string) ([]byte, string, error) {
	if kemKey, ok := key.(*mlkem.PublicKey); ok && kemKey != nil {
		encoded, err := mlkem.MarshalSPKI(kemKey)
		return encoded, string(kemKey.Profile()), err
	}
	if slhKey, ok := key.(*slhdsa.PublicKey); ok && slhKey != nil {
		encoded, err := slhdsa.MarshalSPKI(slhKey)
		return encoded, slhKey.Profile().String(), err
	}
	if compositeKey, ok := key.(*composite.PublicKey); ok {
		name, err := compositeKey.Profile().Name()
		if err != nil {
			return nil, "", err
		}
		encoded, err := composite.MarshalSubjectPublicKeyInfo(compositeKey, composite.DERLimits{
			MaxBytes:    len(compositeKey.Bytes()) + 128,
			MaxDepth:    4,
			MaxElements: 16,
		})
		return encoded, name, err
	}
	encoded, err := x509.MarshalPKIXPublicKey(key)
	return encoded, algorithm, err
}
