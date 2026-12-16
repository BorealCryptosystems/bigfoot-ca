// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"errors"
	"math"
	"net"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// MTCConfig selects one MTC log. Binary IDs and public keys are
// base64 in JSON. The CA signer is a reference to an existing KMS key; the
// MTC configuration stores no private key or credential.
type MTCConfig struct {
	Laboratory                bool                         `json:"laboratory"`
	ProvisionerID             string                       `json:"provisionerId"`
	CAID                      []byte                       `json:"caId"`
	MirrorID                  []byte                       `json:"mirrorId"`
	LogNumber                 uint16                       `json:"logNumber"`
	CAPublic                  []byte                       `json:"caPublic"`
	MirrorPublic              []byte                       `json:"mirrorPublic"`
	SigningKey                string                       `json:"signingKey"`
	JournalPath               string                       `json:"journalPath"`
	ViewPath                  string                       `json:"viewPath"`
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
	Lifecycle                 *MTCLifecycleConfig          `json:"lifecycle,omitempty"`
}

// MTCPublicDistributionConfig enables a separate HTTPS listener for anonymous
// reads of locally promoted C2SP resources. It never carries mirror RPCs.
type MTCPublicDistributionConfig struct {
	PrefixURL          string                `json:"prefixUrl"`
	CRLURL             string                `json:"crlUrl"`
	Address            string                `json:"address"`
	ServerName         string                `json:"serverName,omitempty"`
	ServerCert         string                `json:"serverCert"`
	ServerKey          string                `json:"serverKey"`
	MaxResponseBytes   int                   `json:"maxResponseBytes"`
	MaxConcurrent      int                   `json:"maxConcurrent"`
	MaxActiveLandmarks int                   `json:"maxActiveLandmarks"`
	MaxCheckpointAge   *provisioner.Duration `json:"maxCheckpointAge"`
	PromotionInterval  *provisioner.Duration `json:"promotionInterval"`
	ReadHeaderTimeout  *provisioner.Duration `json:"readHeaderTimeout"`
	ReadTimeout        *provisioner.Duration `json:"readTimeout"`
	WriteTimeout       *provisioner.Duration `json:"writeTimeout"`
	IdleTimeout        *provisioner.Duration `json:"idleTimeout"`
}

// MTCLifecycleConfig enables old-certificate proof validation for the ACME
// MTC renew/rekey extension. The two trust-state paths need separate backup
// domains. The digest pins the operator-approved initial trust policy.
type MTCLifecycleConfig struct {
	ClientCert          string                `json:"clientCert"`
	ClientKey           string                `json:"clientKey"`
	StatePath           string                `json:"statePath"`
	AnchorPath          string                `json:"anchorPath"`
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
	if m == nil {
		return nil
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" || port == "" ||
		m.Laboratory && !mtcLoopbackHost(host) ||
		m.ProvisionerID == "" || m.SigningKey == "" ||
		m.JournalPath == "" || m.ViewPath == "" ||
		m.TransportRoot == "" || m.GuardClientCert == "" ||
		m.GuardClientKey == "" || m.MirrorClientCert == "" ||
		m.MirrorClientKey == "" || m.MaxEntries == 0 ||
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
		if p.PromotionInterval.Duration >= p.MaxCheckpointAge.Duration ||
			p.ReadTimeout.Duration < p.ReadHeaderTimeout.Duration {
			return errors.New("mtc: inconsistent public distribution durations")
		}
	}
	if m.Lifecycle != nil {
		l := m.Lifecycle
		if m.Distribution == nil || l.ClientCert == "" || l.ClientKey == "" ||
			l.StatePath == "" || l.AnchorPath == "" ||
			l.StatePath == l.AnchorPath || len(l.PolicyDigest) != 32 ||
			l.MaxPolicyBytes <= 0 || l.MaxCheckpointBytes <= 0 ||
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

func mtcDurationAtLeast(value *provisioner.Duration, minimum time.Duration) bool {
	return value != nil && value.Duration >= minimum
}

func mtcLoopbackHost(host string) bool {
	ip := net.ParseIP(host)
	return strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback()
}
