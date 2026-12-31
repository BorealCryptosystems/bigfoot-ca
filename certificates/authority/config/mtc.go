// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// MTCConfig selects one MTC log or an explicitly initialized log family. Binary IDs and public keys are
// base64 in JSON. The CA signer is a reference to an existing KMS key; the
// MTC configuration stores no private key or credential.
type MTCConfig struct {
	// ServiceTLSUntilIssuerExpiry fixes the API and ACME TLS deadline to
	// that of the local HTTPS issuer. It does not affect subscriber terms.
	ServiceTLSUntilIssuerExpiry bool `json:"serviceTLSUntilIssuerExpiry,omitempty"`
	// CertificateValidityMonths sets a calendar term for ACME orders.
	// Zero preserves the provisioner's duration-based defaults.
	CertificateValidityMonths int    `json:"certificateValidityMonths,omitempty"`
	Laboratory                bool   `json:"laboratory"`
	ProvisionerID             string `json:"provisionerId"`
	CAID                      []byte `json:"caId"`
	MirrorID                  []byte `json:"mirrorId"`
	LogNumber                 uint16 `json:"logNumber"`
	// LastLogNumber enables automatic rotation over 1..LastLogNumber.
	// Zero selects one log. The range and capacity are immutable store identity.
	LastLogNumber uint16 `json:"lastLogNumber,omitempty"`
	// MaxActiveLandmarks bounds unexpired landmarks across the entire family,
	// including closed logs. It is required only for a multi-log family.
	MaxActiveLandmarks        int                          `json:"maxActiveLandmarks,omitempty"`
	CAPublic                  []byte                       `json:"caPublic"`
	MirrorPublic              []byte                       `json:"mirrorPublic"`
	SigningKey                string                       `json:"signingKey"`
	JournalPath               string                       `json:"journalPath"`
	ViewPath                  string                       `json:"viewPath"`
	ViewStore                 *db.Config                   `json:"viewStore,omitempty"`
	GuardURL                  string                       `json:"guardUrl"`
	MirrorURL                 string                       `json:"mirrorUrl"`
	TransportRoot             string                       `json:"transportRoot"`
	GuardClientCert           string                       `json:"guardClientCert"`
	GuardClientKey            string                       `json:"guardClientKey"`
	MirrorClientCert          string                       `json:"mirrorClientCert"`
	MirrorClientKey           string                       `json:"mirrorClientKey"`
	CACertificatePath         string                       `json:"caCertificate,omitempty"`
	MaxCRLBytes               int                          `json:"maxCRLBytes,omitempty"`
	MaxCRLEntries             int                          `json:"maxCRLEntries,omitempty"`
	GroupPatterns             [][]byte                     `json:"groupPatterns,omitempty"`
	MaxEntries                uint64                       `json:"maxEntries"`
	MaxBatch                  int                          `json:"maxBatch"`
	MaxOutstanding            int                          `json:"maxOutstanding"`
	CompletionPageSize        int                          `json:"completionPageSize"`
	MaxRetries                int                          `json:"maxRetries"`
	CheckpointInterval        *provisioner.Duration        `json:"checkpointInterval"`
	LandmarkCadence           *provisioner.Duration        `json:"landmarkCadence"`
	LandmarkInterval          *provisioner.Duration        `json:"landmarkInterval"`
	MaxLifetime               *provisioner.Duration        `json:"maxLifetime"`
	CompletionInterval        *provisioner.Duration        `json:"completionInterval"`
	TransportTimeout          *provisioner.Duration        `json:"transportTimeout"`
	TransportMaxRequestBytes  int64                        `json:"transportMaxRequestBytes"`
	TransportMaxResponseBytes int64                        `json:"transportMaxResponseBytes"`
	Distribution              *MTCDistributionConfig       `json:"distribution,omitempty"`
	Public                    *MTCPublicDistributionConfig `json:"public,omitempty"`
	LDP                       *MTCLDPConfig                `json:"ldp,omitempty"`
	Lifecycle                 *MTCLifecycleConfig          `json:"lifecycle,omitempty"`
}

// MTCLDPConfig enables one public endpoint derived from the distribution
// prefix. Its OID is experimental until assigned by IANA.
type MTCLDPConfig struct {
	ExperimentalOID   string `json:"experimentalOid"`
	MaxExtensionBytes int    `json:"maxExtensionBytes"`
}

// LDPBaseURI names this CA log's public endpoint; it is not a trust anchor.
func (m *MTCConfig) LDPBaseURI() string {
	if m == nil || m.LDP == nil || m.Public == nil {
		return ""
	}
	return m.Public.PrefixURL + "/" +
		strconv.FormatUint(uint64(m.LogNumber), 10) + "/ldp"
}

// ValidateMTCDatabaseType accepts the nosql drivers whose conditional
// transactions are used by the MTC journal and signing view.
func ValidateMTCDatabaseType(databaseType string) error {
	_, err := nosql.DriverScope(databaseType)
	if err != nil {
		return fmt.Errorf("mtc: unsupported authority database driver: %w", err)
	}
	return nil
}

// MTCPublicDistributionConfig enables a separate HTTPS listener for anonymous
// reads of locally promoted C2SP resources. It never carries mirror RPCs.
type MTCPublicDistributionConfig struct {
	PrefixURL             string                `json:"prefixUrl"`
	CRLURL                string                `json:"crlUrl"`
	Address               string                `json:"address"`
	ServerName            string                `json:"serverName,omitempty"`
	ServerCert            string                `json:"serverCert"`
	ServerKey             string                `json:"serverKey"`
	MaxResponseBytes      int                   `json:"maxResponseBytes"`
	MaxConcurrent         int                   `json:"maxConcurrent"`
	MaxActiveLandmarks    int                   `json:"maxActiveLandmarks"`
	MaxCheckpointAge      *provisioner.Duration `json:"maxCheckpointAge"`
	LDPCheckpointInterval *provisioner.Duration `json:"ldpCheckpointInterval,omitempty"`
	PromotionInterval     *provisioner.Duration `json:"promotionInterval"`
	ReadHeaderTimeout     *provisioner.Duration `json:"readHeaderTimeout"`
	ReadTimeout           *provisioner.Duration `json:"readTimeout"`
	WriteTimeout          *provisioner.Duration `json:"writeTimeout"`
	IdleTimeout           *provisioner.Duration `json:"idleTimeout"`
}

// MTCLifecycleConfig enables old-certificate proof validation for the ACME
// MTC renew/rekey extension. The two trust-state paths need separate backup
// domains. The digest pins the operator-approved initial trust policy.
type MTCLifecycleConfig struct {
	// TrustMode "generation" uses an already installed trust generation for a
	// new CA instance. The stable instance pin replaces PolicyFile/PolicyDigest;
	// startup never installs a policy or converts a historical trust store.
	TrustMode         string `json:"trustMode,omitempty"`
	InstancePinFile   string `json:"instancePinFile,omitempty"`
	InstancePinDigest []byte `json:"instancePinDigest,omitempty"`
	// CRLSource selects published or file for generation validation. CRLFile
	// is read afresh, with the active policy byte limit, only in file mode.
	CRLSource string `json:"crlSource,omitempty"`
	CRLFile   string `json:"crlFile,omitempty"`
	// PolicyFile selects an independently approved GenericTrustPolicyV1 in
	// c2sp-private mode. PolicyDigest pins its exact bytes. An omitted file
	// retains the strict two-cosigner policy derived from this CA configuration.
	PolicyFile          string                `json:"policyFile,omitempty"`
	ClientCert          string                `json:"clientCert"`
	ClientKey           string                `json:"clientKey"`
	StatePath           string                `json:"statePath"`
	AnchorPath          string                `json:"anchorPath"`
	StateStore          *db.Config            `json:"stateStore,omitempty"`
	AnchorStore         *db.Config            `json:"anchorStore,omitempty"`
	PolicyDigest        []byte                `json:"policyDigest"`
	MaxPolicyBytes      int                   `json:"maxPolicyBytes"`
	MaxCheckpointBytes  int64                 `json:"maxCheckpointBytes"`
	MaxLandmarkBytes    int64                 `json:"maxLandmarkBytes"`
	MaxActiveLandmarks  int                   `json:"maxActiveLandmarks"`
	MaxTileRequests     int                   `json:"maxTileRequests"`
	MaxCheckpointAge    *provisioner.Duration `json:"maxCheckpointAge"`
	MaxFutureSkew       *provisioner.Duration `json:"maxFutureSkew"`
	MaxProofBytes       int64                 `json:"maxProofBytes"`
	MaxProofHeaderBytes int64                 `json:"maxProofHeaderBytes"`
	MaxProofLifetime    *provisioner.Duration `json:"maxProofLifetime"`
	ProofClockSkew      *provisioner.Duration `json:"proofClockSkew"`
	MaxReplayRecords    int                   `json:"maxReplayRecords"`
}

// MTCDistributionConfig exposes only published C2SP resources to named mTLS
// readers on a separate listener. ReaderCerts are PEM chains.
type MTCDistributionConfig struct {
	// TrustUpdateOrigin explicitly enables the read-only generation update
	// route on this listener. The generation must authorize this exact origin
	// and the listener TLS key as its delegated validation service.
	TrustUpdateOrigin  string                `json:"trustUpdateOrigin,omitempty"`
	Address            string                `json:"address"`
	ServerName         string                `json:"serverName,omitempty"`
	ServerCert         string                `json:"serverCert"`
	ServerKey          string                `json:"serverKey"`
	ClientRoot         string                `json:"clientRoot"`
	ReaderCerts        []string              `json:"readerCerts"`
	MaxResponseBytes   int                   `json:"maxResponseBytes"`
	MaxConcurrent      int                   `json:"maxConcurrent"`
	MaxActiveLandmarks int                   `json:"maxActiveLandmarks"`
	ReadHeaderTimeout  *provisioner.Duration `json:"readHeaderTimeout"`
	ReadTimeout        *provisioner.Duration `json:"readTimeout"`
	WriteTimeout       *provisioner.Duration `json:"writeTimeout"`
	IdleTimeout        *provisioner.Duration `json:"idleTimeout"`
}

// Validate refuses an incomplete MTC configuration before opening a store or
// network listener. Laboratory mode additionally confines every endpoint to
// loopback.
func (m *MTCConfig) Validate(address string) error {
	return m.ValidateForDatabase(address, nil)
}

// ValidateForDatabase also checks that all CA-owned MTC stores select the
// authority's driver.
func (m *MTCConfig) ValidateForDatabase(address string,
	authorityDB *db.Config,
) error {
	if m == nil {
		return nil
	}
	if err := m.validateStoreTopology(authorityDB); err != nil {
		return err
	}
	if err := m.ValidateLogFamily(authorityDB); err != nil {
		return err
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" || port == "" ||
		m.Laboratory && !mtcLoopbackHost(host) ||
		m.ProvisionerID == "" || m.SigningKey == "" ||
		m.CertificateValidityMonths < 0 || m.CertificateValidityMonths > 12 ||
		(m.CertificateValidityMonths != 0 && m.CACertificatePath == "") ||
		m.TransportRoot == "" || m.GuardClientCert == "" ||
		m.GuardClientKey == "" || m.MirrorClientCert == "" ||
		m.MirrorClientKey == "" || m.MaxEntries == 0 ||
		m.MaxEntries > merkle.MaxTreeSize ||
		m.MaxBatch <= 0 || m.MaxOutstanding <= 0 ||
		m.CompletionPageSize <= 0 || m.MaxRetries < 0 ||
		m.TransportMaxRequestBytes <= 0 ||
		m.TransportMaxResponseBytes <= 0 ||
		m.CACertificatePath != "" &&
			(m.MaxCRLBytes <= 0 || m.MaxCRLEntries <= 0) ||
		!mtcDurationAtLeast(m.CheckpointInterval, time.Second) ||
		!mtcDurationAtLeast(m.LandmarkCadence, time.Second) ||
		!mtcDurationAtLeast(m.LandmarkInterval, time.Second) ||
		!mtcDurationAtLeast(m.MaxLifetime, time.Second) ||
		!mtcDurationAtLeast(m.CompletionInterval, time.Second) ||
		!mtcDurationAtLeast(m.TransportTimeout, time.Nanosecond) ||
		m.LogNumber == 0 {
		return errors.New("mtc: incomplete or invalid MTC configuration")
	}
	if _, err := certificate.LogOrigin(m.CAID, m.LogNumber); err != nil {
		return err
	}
	if _, err := certificate.Name(m.MirrorID); err != nil {
		return err
	}
	if string(m.CAID) == string(m.MirrorID) {
		return errors.New("mtc: CA and mirror identities must differ")
	}
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA44(), m.CAPublic); err != nil {
		return err
	}
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA44(), m.MirrorPublic); err != nil {
		return err
	}
	if bytes.Equal(m.CAPublic, m.MirrorPublic) {
		return errors.New("mtc: CA and mirror signing keys must differ")
	}
	for _, endpoint := range []string{m.GuardURL, m.MirrorURL} {
		parsed, err := url.Parse(endpoint)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" ||
			parsed.User != nil || parsed.RawQuery != "" ||
			parsed.Fragment != "" || parsed.Path != "" && parsed.Path != "/" {
			return errors.New("mtc: invalid guard or mirror endpoint")
		}
		if parsed.Hostname() == "" || m.Laboratory &&
			!mtcLoopbackHost(parsed.Hostname()) {
			return errors.New("mtc: laboratory services must be local")
		}
	}
	if m.Distribution != nil {
		d := m.Distribution
		if d.TrustUpdateOrigin != "" {
			u, err := url.Parse(d.TrustUpdateOrigin)
			if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil ||
				u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery ||
				u.Fragment != "" || u.String() != d.TrustUpdateOrigin ||
				m.Laboratory && !mtcLoopbackHost(u.Hostname()) ||
				m.Lifecycle == nil || m.Lifecycle.TrustMode != "generation" {
				return errors.New("mtc: trust update requires a canonical HTTPS origin and generation lifecycle state")
			}
		}
		listenerHost, listenerPort, err := net.SplitHostPort(d.Address)
		listenerIP := net.ParseIP(listenerHost)
		_, caPort, _ := net.SplitHostPort(address)
		if err != nil || listenerHost == "" || listenerPort == "" ||
			listenerPort == "0" ||
			listenerPort == caPort && strings.EqualFold(listenerHost, host) ||
			m.Laboratory && !mtcLoopbackHost(listenerHost) ||
			m.Laboratory && d.ServerName != "" &&
				!mtcLoopbackHost(d.ServerName) ||
			listenerIP != nil && listenerIP.IsUnspecified() && d.ServerName == "" ||
			d.ServerCert == "" || d.ServerKey == "" || d.ClientRoot == "" ||
			len(d.ReaderCerts) == 0 || d.MaxResponseBytes <= 0 ||
			d.MaxConcurrent <= 0 || d.MaxActiveLandmarks <= 0 {
			return errors.New("mtc: invalid private distribution configuration")
		}
		if !mtcDurationAtLeast(d.ReadHeaderTimeout, time.Nanosecond) ||
			!mtcDurationAtLeast(d.ReadTimeout, time.Nanosecond) ||
			!mtcDurationAtLeast(d.WriteTimeout, time.Nanosecond) ||
			!mtcDurationAtLeast(d.IdleTimeout, time.Nanosecond) ||
			d.ReadTimeout.Duration < d.ReadHeaderTimeout.Duration {
			return errors.New("mtc: invalid private distribution configuration")
		}
		for _, reader := range d.ReaderCerts {
			if reader == "" {
				return errors.New("mtc: empty distribution reader certificate")
			}
		}
	}
	if m.Public != nil {
		p := m.Public
		prefixURL, prefixErr := url.Parse(p.PrefixURL)
		crlURL, crlErr := url.Parse(p.CRLURL)
		publicHost, publicPort, splitErr := net.SplitHostPort(p.Address)
		publicIP := net.ParseIP(publicHost)
		if prefixErr != nil || prefixURL.Scheme != "https" ||
			prefixURL.Host == "" || prefixURL.User != nil ||
			prefixURL.RawQuery != "" || prefixURL.Fragment != "" ||
			prefixURL.RawPath != "" || prefixURL.String() != p.PrefixURL ||
			prefixURL.Path != "" && (path.Clean(prefixURL.Path) != prefixURL.Path ||
				strings.HasSuffix(prefixURL.Path, "/")) ||
			crlErr != nil || crlURL.Scheme != "https" ||
			crlURL.Host != prefixURL.Host || crlURL.User != nil ||
			crlURL.RawQuery != "" || crlURL.Fragment != "" ||
			crlURL.RawPath != "" || crlURL.String() != p.CRLURL ||
			crlURL.Path == "" || crlURL.Path == "/" ||
			path.Clean(crlURL.Path) != crlURL.Path ||
			strings.HasSuffix(crlURL.Path, "/") ||
			prefixURL.Path != "" &&
				strings.HasPrefix(crlURL.Path, prefixURL.Path+"/") ||
			splitErr != nil || publicHost == "" || publicPort == "" ||
			p.Address == address ||
			m.Distribution != nil && p.Address == m.Distribution.Address ||
			m.Laboratory && !mtcLoopbackHost(publicHost) ||
			m.Laboratory && p.ServerName != "" &&
				!mtcLoopbackHost(p.ServerName) ||
			publicIP != nil && publicIP.IsUnspecified() && p.ServerName == "" ||
			p.ServerCert == "" || p.ServerKey == "" ||
			p.MaxResponseBytes <= 0 || p.MaxResponseBytes < m.MaxCRLBytes ||
			p.MaxConcurrent <= 0 ||
			p.MaxActiveLandmarks <= 0 ||
			!mtcDurationAtLeast(p.MaxCheckpointAge, time.Nanosecond) ||
			!mtcDurationAtLeast(p.PromotionInterval, time.Nanosecond) ||
			!mtcDurationAtLeast(p.ReadHeaderTimeout, time.Nanosecond) ||
			!mtcDurationAtLeast(p.ReadTimeout, time.Nanosecond) ||
			!mtcDurationAtLeast(p.WriteTimeout, time.Nanosecond) ||
			!mtcDurationAtLeast(p.IdleTimeout, time.Nanosecond) {
			return errors.New("mtc: invalid public distribution configuration")
		}
		if p.LDPCheckpointInterval != nil && (m.LDP == nil || p.LDPCheckpointInterval.Duration <= 0) {
			return errors.New("mtc: ldpCheckpointInterval requires LDP and a positive duration")
		}
		if m.LDP != nil && (p.MaxActiveLandmarks > 256 || p.MaxCheckpointAge.Duration <= 2*time.Second) {
			return errors.New("mtc: LDP requires at most 256 active landmarks and more than two seconds of checkpoint freshness")
		}
		if m.LDP != nil {
			// A selection can run early for freshness. The effective wake
			// cannot exceed half the age. Reserve one poll, whole-second
			// signature precision and a full HTTP write. Future timestamps
			// are refused, not given an implicit clock-skew allowance.
			age := p.MaxCheckpointAge.Duration
			poll := min(p.PromotionInterval.Duration, age/2)
			if p.LDPCheckpointInterval != nil {
				poll = min(poll, p.LDPCheckpointInterval.Duration)
			}
			if p.WriteTimeout.Duration > age-poll-time.Second {
				return errors.New("mtc: LDP freshness margin must include the promotion poll, one second of timestamp precision and writeTimeout")
			}
		}
		if p.PromotionInterval.Duration >= p.MaxCheckpointAge.Duration ||
			p.ReadTimeout.Duration < p.ReadHeaderTimeout.Duration {
			return errors.New("mtc: inconsistent public distribution durations")
		}
	}
	if m.LDP != nil {
		if m.Public == nil || m.LDP.MaxExtensionBytes <= 0 ||
			m.LDP.MaxExtensionBytes > certificate.DefaultLimits().MaxExtensionBytes {
			return errors.New("mtc: invalid LDP extension configuration")
		}
		// Decimal log numbers grow monotonically in encoded length. Use the
		// runtime URI builder and encoder for the longest endpoint before
		// admitting a family, including DER length transitions.
		endpoint, err := m.LDPBaseURIForLog(max(m.LogNumber, m.LastLogNumber))
		if err != nil {
			return err
		}
		if _, err := ldp.BuildExtension(m.LDP.ExperimentalOID,
			[]string{endpoint}, 1,
			m.LDP.MaxExtensionBytes); err != nil {
			return errors.New("mtc: invalid LDP endpoint or OID")
		}
	}
	if m.Lifecycle != nil {
		l := m.Lifecycle
		if err := l.validateTrustSource(); err != nil {
			return err
		}
		if m.Distribution == nil || l.ClientCert == "" || l.ClientKey == "" ||
			l.MaxPolicyBytes <= 0 ||
			l.MaxPolicyBytes > database.MaxBoundedGetValueBytes-40 ||
			l.MaxCheckpointBytes <= 0 ||
			l.MaxLandmarkBytes <= 0 || l.MaxActiveLandmarks <= 0 ||
			l.MaxTileRequests <= 0 || l.MaxProofBytes <= 0 ||
			l.MaxReplayRecords <= 0 ||
			l.MaxProofBytes > math.MaxInt ||
			l.MaxCheckpointBytes > math.MaxInt ||
			l.MaxLandmarkBytes > math.MaxInt ||
			l.MaxProofHeaderBytes <= 0 ||
			l.MaxProofHeaderBytes > l.MaxProofBytes ||
			!mtcDurationAtLeast(l.MaxCheckpointAge, time.Nanosecond) ||
			!mtcDurationAtLeast(l.MaxFutureSkew, 0) ||
			!mtcDurationAtLeast(l.MaxProofLifetime, time.Second) ||
			!mtcDurationAtLeast(l.ProofClockSkew, 0) {
			return errors.New("mtc: invalid lifecycle validation configuration")
		}
	}
	return nil
}

func (l *MTCLifecycleConfig) validateTrustSource() error {
	if l.TrustMode == "generation" {
		if l.CRLSource != "published" && l.CRLSource != "file" ||
			(l.CRLSource == "file") != (l.CRLFile != "") {
			return errors.New("mtc: generation lifecycle requires crlSource published or file; only file requires crlFile")
		}
	} else if l.CRLSource != "" || l.CRLFile != "" {
		return errors.New("mtc: explicit CRL source requires generation lifecycle")
	}

	if l.TrustMode == "generation" {
		if l.InstancePinFile == "" || len(l.InstancePinDigest) != 32 ||
			l.PolicyFile != "" || len(l.PolicyDigest) != 0 || l.MaxActiveLandmarks > 256 {
			return errors.New("mtc: generation lifecycle requires instancePinFile/instancePinDigest and refuses historical policyFile/policyDigest")
		}
		return nil
	}
	if l.TrustMode != "" || l.InstancePinFile != "" || len(l.InstancePinDigest) != 0 || len(l.PolicyDigest) != 32 {
		return errors.New("mtc: invalid lifecycle trust mode or independent pin")
	}
	return nil
}

func (m *MTCConfig) validateStoreTopology(authorityDB *db.Config) error {
	if authorityDB == nil || ValidateMTCDatabaseType(authorityDB.Type) != nil {
		return errors.New("mtc: a supported persistent authority database is required")
	}
	scope, err := nosql.DriverScope(authorityDB.Type)
	if err != nil {
		return err
	}
	if scope != database.SharedTransactions {
		return m.validateLocalStoreTopology(authorityDB)
	}
	if authorityDB.DataSource == "" {
		return errors.New("mtc: SQL authority data source is required")
	}
	view := m.ViewStore
	if m.JournalPath != "" || m.ViewPath != "" || view == nil ||
		view.DataSource == "" || view.Database == "" ||
		!strings.EqualFold(view.Type, authorityDB.Type) ||
		view.DataSource == authorityDB.DataSource &&
			view.Database == authorityDB.Database {
		return errors.New("mtc: SQL view must use an independent store with the authority driver")
	}
	if lifecycle := m.Lifecycle; lifecycle != nil {
		state, anchor := lifecycle.StateStore, lifecycle.AnchorStore
		if state == nil || anchor == nil || state.DataSource == "" ||
			anchor.DataSource == "" ||
			state.DataSource == anchor.DataSource &&
				state.Database == anchor.Database ||
			state.DataSource == authorityDB.DataSource &&
				state.Database == authorityDB.Database ||
			anchor.DataSource == authorityDB.DataSource &&
				anchor.Database == authorityDB.Database ||
			state.DataSource == view.DataSource &&
				state.Database == view.Database ||
			anchor.DataSource == view.DataSource &&
				anchor.Database == view.Database ||
			!strings.EqualFold(state.Type, authorityDB.Type) ||
			!strings.EqualFold(anchor.Type, authorityDB.Type) ||
			lifecycle.StatePath != "" || lifecycle.AnchorPath != "" {
			return errors.New("mtc: lifecycle stores must use distinct SQL data sources with the authority driver")
		}
	}
	return nil
}

func mtcDurationAtLeast(value *provisioner.Duration, minimum time.Duration) bool {
	return value != nil && value.Duration >= minimum
}

func mtcLoopbackHost(host string) bool {
	ip := net.ParseIP(host)
	return strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback()
}
