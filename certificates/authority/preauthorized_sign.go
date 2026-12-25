// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math/big"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/nosql/database"
)

// PreauthorizedSignCallbacks separate the durable signing claim from result
// publication. BeforeSign must commit a one-use claim; AfterSign must persist
// the exact certificate before the caller reports success. Neither callback
// may invoke the signer a second time after an uncertain effect.
type PreauthorizedSignCallbacks struct {
	Serial            string
	CSRHash           [32]byte
	IssuerFingerprint [32]byte
	BeforeSign        func(context.Context) error
	AfterSign         func(context.Context, [][]byte, []byte) error
	// CheckSize runs on the classical pre-sign path before granting the signer.
	CheckSize func(leafDERBytes, chainDERBytes int) error
}

// PreparedPreauthorizedSign captures one native issuer before the caller
// reserves its fingerprint and serial. Only a CAS with the optional prepared
// issuer capability can serve this path.
type PreparedPreauthorizedSign struct {
	ra        *raPreparation
	authority *Authority
	issuer    casapi.PreparedPreauthorizedIssuer
}

type preauthorizedCompositeSign struct {
	issuer    casapi.PreparedPreauthorizedIssuer
	claim     casapi.PreauthorizedSignClaim
	serial    *big.Int
	afterSign func(context.Context, [][]byte, []byte) error
}

func (a *Authority) PreparePreauthorizedSign() (
	*PreparedPreauthorizedSign, error,
) {
	if a.UsesIssuerRuntime() {
		return nil, ErrRevisionRequired
	}
	if a == nil || a.mtcRole || a.retiredIssuer != nil || a.x509CAService == nil ||
		casapi.TypeOf(a.x509CAService) != casapi.SoftCAS {
		return nil, errors.New("preauthorized signing is unavailable")
	}
	service, ok := a.x509CAService.(casapi.PreauthorizedCertificateAuthorityService)
	if !ok {
		return nil, errors.New("CA service lacks preauthorized signing")
	}
	issuer, err := service.PreparePreauthorizedIssuer()
	if err != nil || issuer == nil || issuer.IssuerFingerprint() == [32]byte{} {
		return nil, errors.New("preauthorized issuer is unavailable")
	}
	if len(a.intermediateX509Certs) == 0 ||
		a.intermediateX509Certs[0] == nil ||
		sha256.Sum256(a.intermediateX509Certs[0].Raw) !=
			issuer.IssuerFingerprint() {
		return nil, errors.New("preauthorized issuer differs from authority")
	}
	return &PreparedPreauthorizedSign{authority: a, issuer: issuer}, nil
}

func (p *PreparedPreauthorizedSign) IssuerFingerprint() [32]byte {
	if p != nil && p.ra != nil {
		return p.ra.issuer
	}
	if p == nil || p.issuer == nil {
		return [32]byte{}
	}
	return p.issuer.IssuerFingerprint()
}

func (p *PreparedPreauthorizedSign) claim(ctx context.Context,
	callbacks PreauthorizedSignCallbacks, csrDER []byte,
) (casapi.PreauthorizedSignClaim, *big.Int, error) {
	if p == nil || p.authority == nil || p.issuer == nil ||
		ctx == nil || ctx.Err() != nil ||
		callbacks.BeforeSign == nil || callbacks.AfterSign == nil ||
		callbacks.CSRHash == [32]byte{} ||
		sha256.Sum256(csrDER) != callbacks.CSRHash ||
		callbacks.IssuerFingerprint != p.IssuerFingerprint() {
		return casapi.PreauthorizedSignClaim{}, nil,
			errors.New("preauthorized signing claim is invalid")
	}
	serial, ok := new(big.Int).SetString(callbacks.Serial, 10)
	if !ok || serial.Sign() <= 0 || serial.String() != callbacks.Serial ||
		serial.BitLen() > 159 {
		return casapi.PreauthorizedSignClaim{}, nil,
			errors.New("preauthorized signing serial is invalid")
	}
	return casapi.PreauthorizedSignClaim{
		CSRHash:           callbacks.CSRHash,
		IssuerFingerprint: callbacks.IssuerFingerprint,
		Serial:            callbacks.Serial,
		CheckSize:         callbacks.CheckSize,
		Begin: func() error {
			if err := ctx.Err(); err != nil {
				return err
			}
			return callbacks.BeforeSign(ctx)
		},
	}, serial, nil
}

func preauthorizedCertificateData(prov provisioner.Interface) ([]byte, error) {
	if prov == nil || prov.GetID() == "" {
		return nil, errors.New("preauthorized provisioner is absent")
	}
	data := db.CertificateData{
		Provisioner: &db.ProvisionerData{
			ID: prov.GetID(), Name: prov.GetName(),
			Type: prov.GetType().String(),
		},
	}
	if ra, ok := prov.(interface{ RAInfo() *provisioner.RAInfo }); ok {
		data.RaInfo = ra.RAInfo()
	}
	wire, err := json.Marshal(data)
	if err != nil || len(wire) == 0 || len(wire) > 4<<10 {
		return nil, errors.New("preauthorized certificate attribution exceeds limit")
	}
	return wire, nil
}

// The signed result must outlive cancellation of the HTTP request. Four
// configured SQL operation intervals cover result CAS, read-back, CA store
// and its read-back; individual SQL operations retain their own timeout.
func (a *Authority) preauthorizedResultContext(
	requestContext context.Context,
) (context.Context, context.CancelFunc) {
	operationTimeout := database.DefaultSQLOperationTimeout
	if a.config != nil && a.config.DB != nil &&
		a.config.DB.SQLOperationTimeout != "" {
		if configured, err := time.ParseDuration(
			a.config.DB.SQLOperationTimeout); err == nil && configured > 0 {
			operationTimeout = configured
		}
	}
	if operationTimeout > time.Duration(1<<63-1)/4 {
		operationTimeout = time.Duration(1<<63-1) / 4
	}
	return context.WithTimeout(context.WithoutCancel(requestContext),
		4*operationTimeout)
}

// StoreClassicSQLCertificate is the authority's productive CA-store consumer.
// The caller must first validate and durably record the exact signed result;
// this method then writes and reads back the same leaf and attribution.
func (a *Authority) StoreClassicSQLCertificate(ctx context.Context,
	result db.ClassicSQLCACertificate,
) error {
	if a == nil || a.mtcRole || ctx == nil || ctx.Err() != nil {
		return errors.New("classic SQL CA store is unavailable")
	}
	store, ok := a.db.(interface {
		StoreClassicSQLCertificate(db.ClassicSQLCACertificate) error
	})
	if !ok {
		return errors.New("classic SQL CA store is unavailable")
	}
	return store.StoreClassicSQLCertificate(result)
}

// SignX509 records the exact native result through AfterSign before returning.
// The callback owner performs the durable ACME result and CA-store writes.
func (p *PreparedPreauthorizedSign) SignX509(ctx context.Context,
	csr *x509.CertificateRequest, signOpts provisioner.SignOptions,
	callbacks PreauthorizedSignCallbacks,
	extraOpts ...provisioner.SignOption,
) ([]*x509.Certificate, error) {
	if csr == nil {
		return nil, errors.New("preauthorized CSR is absent")
	}
	if p != nil && p.ra != nil {
		return p.signRA(ctx, csr, signOpts, callbacks, extraOpts)
	}
	claim, serial, err := p.claim(ctx, callbacks, csr.Raw)
	if err != nil {
		return nil, err
	}
	a := p.authority
	if a.config == nil || a.config.AuthorityConfig == nil {
		return nil, errors.New("preauthorized authority configuration is absent")
	}
	backdate := a.config.AuthorityConfig.Backdate.Duration
	chain, prov, err := a.signX509WithIssuer(ctx, csr, signOpts,
		func(leaf *x509.Certificate, selected provisioner.Interface,
			info *casapi.ProvisionerInfo,
		) ([]*x509.Certificate, error) {
			if selected != nil {
				selected = wrapProvisioner(selected, nil)
			}
			data, err := preauthorizedCertificateData(selected)
			if err != nil {
				return nil, err
			}
			if leaf.SerialNumber != nil && leaf.SerialNumber.Cmp(serial) != 0 {
				return nil, errors.New("certificate template changed the reserved serial")
			}
			leaf.SerialNumber = new(big.Int).Set(serial)
			lifetime := leaf.NotAfter.Sub(leaf.NotBefore.Add(backdate))
			response, err := p.issuer.CreateCertificate(
				&casapi.CreateCertificateRequest{
					Template: leaf, CSR: csr, Lifetime: lifetime,
					Backdate: backdate, Provisioner: info,
				}, claim)
			if err != nil {
				return nil, err
			}
			if response == nil || response.Certificate == nil ||
				len(response.CertificateChain) == 0 {
				return nil, errors.New("preauthorized CA response is incomplete")
			}
			if err := a.validateMLDSAIssuanceResponse(
				a.config.AuthorityConfig.X509Profile, csr, response); err != nil {
				return nil, err
			}
			full := append([]*x509.Certificate{response.Certificate},
				response.CertificateChain...)
			if sha256.Sum256(full[1].Raw) != callbacks.IssuerFingerprint {
				return nil, errors.New("preauthorized issuer changed")
			}
			der := make([][]byte, len(full))
			for index, certificate := range full {
				if certificate == nil {
					return nil, errors.New("preauthorized certificate chain is invalid")
				}
				der[index] = certificate.Raw
			}
			resultContext, cancel := a.preauthorizedResultContext(ctx)
			defer cancel()
			if err := callbacks.AfterSign(resultContext, der, data); err != nil {
				return nil, err
			}
			return full, nil
		}, extraOpts...)
	a.meter.X509Signed(chain, prov, err)
	return chain, err
}

// SignComposite preserves both signatures and registers the exact transport
// DER before the caller can publish the order.
func (p *PreparedPreauthorizedSign) SignComposite(ctx context.Context,
	request casapi.X509Request, signOpts provisioner.SignOptions,
	callbacks PreauthorizedSignCallbacks,
	extraOpts ...provisioner.SignOption,
) ([]casapi.X509Certificate, error) {
	if p == nil || p.authority == nil || p.authority.retiredIssuer != nil || p.authority.config != nil && p.authority.config.RAOperations != nil {
		return nil, errors.New("composite preauthorization is unavailable in this authority")
	}
	claim, serial, err := p.claim(ctx, callbacks, request.RawDER())
	if err != nil {
		return nil, err
	}
	prepared := &preauthorizedCompositeSign{
		issuer: p.issuer, claim: claim, serial: serial,
		afterSign: callbacks.AfterSign,
	}
	a := p.authority
	chain, prov, err := a.signCompositeWithPrepared(ctx, request,
		signOpts, prepared, extraOpts...)
	var projected []*x509.Certificate
	if err == nil {
		for _, item := range chain {
			certificate, parseErr := x509.ParseCertificate(item.RawDER())
			if parseErr != nil {
				err = parseErr
				break
			}
			projected = append(projected, certificate)
		}
	}
	a.meter.X509Signed(projected, prov, err)
	return chain, err
}
