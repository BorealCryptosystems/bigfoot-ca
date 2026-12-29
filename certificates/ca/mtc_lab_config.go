// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// mtcLabConfig is a separate process configuration for one private service.
// All byte slices are JSON base64 values.
type mtcLabConfig struct {
	Laboratory       bool                   `json:"laboratory"`
	Role             string                 `json:"role"`
	FencedProtocol   bool                   `json:"fencedProtocol,omitempty"`
	Address          string                 `json:"address"`
	ServerName       string                 `json:"serverName,omitempty"`
	CAID             []byte                 `json:"caId"`
	MirrorID         []byte                 `json:"mirrorId"`
	LogNumber        uint16                 `json:"logNumber"`
	LastLogNumber    uint16                 `json:"lastLogNumber,omitempty"`
	CAPublic         []byte                 `json:"caPublic"`
	MirrorPublic     []byte                 `json:"mirrorPublic"`
	ServerCert       string                 `json:"serverCert"`
	ServerKey        string                 `json:"serverKey"`
	ClientRoot       string                 `json:"clientRoot"`
	GuardClientCert  string                 `json:"guardClientCert"`
	MirrorClientCert string                 `json:"mirrorClientCert"`
	GuardPath        string                 `json:"guardPath"`
	MirrorLogPath    string                 `json:"mirrorLogPath"`
	MirrorStatePath  string                 `json:"mirrorStatePath"`
	MirrorSigningKey string                 `json:"mirrorSigningKey"`
	MaxReservations  uint64                 `json:"maxReservations"`
	MaxEntries       uint64                 `json:"maxEntries"`
	MaxBatch         int                    `json:"maxBatch"`
	MaxBodyBytes     int64                  `json:"maxBodyBytes"`
	MaxConcurrent    int                    `json:"maxConcurrent"`
	ReadHeaderTime   string                 `json:"readHeaderTimeout"`
	ReadTime         string                 `json:"readTimeout"`
	WriteTime        string                 `json:"writeTimeout"`
	IdleTime         string                 `json:"idleTimeout"`
	ShutdownTime     string                 `json:"shutdownTimeout"`
	Public           *mtcMirrorPublicConfig `json:"public,omitempty"`
}

// mtcMirrorPublicConfig selects a separate HTTPS listener for anonymous
// C2SP reads. The private mirror submission listener remains mTLS only.
type mtcMirrorPublicConfig struct {
	PrefixURL         string `json:"prefixUrl"`
	Address           string `json:"address"`
	ServerName        string `json:"serverName,omitempty"`
	ServerCert        string `json:"serverCert"`
	ServerKey         string `json:"serverKey"`
	MaxResponseBytes  int    `json:"maxResponseBytes"`
	MaxConcurrent     int    `json:"maxConcurrent"`
	MaxCheckpointAge  string `json:"maxCheckpointAge"`
	PromotionInterval string `json:"promotionInterval"`
	ReadHeaderTime    string `json:"readHeaderTimeout"`
	ReadTime          string `json:"readTimeout"`
	WriteTime         string `json:"writeTimeout"`
	IdleTime          string `json:"idleTimeout"`
}

type mtcPublicValidated struct {
	checkpointAge time.Duration
	interval      time.Duration
	readHeader    time.Duration
	read          time.Duration
	write         time.Duration
	idle          time.Duration
}

type mtcLabValidated struct {
	origin       string
	caName       string
	mirrorName   string
	caPublic     *mldsa.PublicKey
	mirrorPublic *mldsa.PublicKey
	limits       transport.Limits
	readHeader   time.Duration
	read         time.Duration
	write        time.Duration
	idle         time.Duration
	shutdown     time.Duration
	public       *mtcPublicValidated
}

// MaxMTCServiceConfigurationBytes is the input bound for a private service's
// configuration, including offline preparation of a replacement mirror.
const MaxMTCServiceConfigurationBytes = 1 << 20

func loadMTCLabConfig(path string) (mtcLabConfig, error) {
	data, err := readMTCFile(path, MaxMTCServiceConfigurationBytes)
	if err != nil {
		return mtcLabConfig{}, err
	}
	return parseMTCLabConfig(data)
}

func parseMTCLabConfig(data []byte) (mtcLabConfig, error) {
	if len(data) == 0 || len(data) > MaxMTCServiceConfigurationBytes {
		return mtcLabConfig{}, errors.New("MTC service configuration exceeds its size bound")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return mtcLabConfig{}, errors.New("MTC service configuration must be an object")
	}
	seen := make(map[string]bool)
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return mtcLabConfig{}, err
		}
		key, ok := token.(string)
		if !ok || seen[strings.ToLower(key)] {
			return mtcLabConfig{}, errors.New("duplicate MTC service configuration key")
		}
		seen[strings.ToLower(key)] = true
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return mtcLabConfig{}, err
		}
	}
	if _, err := decoder.Token(); err != nil {
		return mtcLabConfig{}, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return mtcLabConfig{}, errors.New("extra data after MTC service configuration")
	}
	strict := json.NewDecoder(bytes.NewReader(data))
	strict.DisallowUnknownFields()
	var cfg mtcLabConfig
	if err := strict.Decode(&cfg); err != nil {
		return mtcLabConfig{}, err
	}
	return cfg, nil
}

func (cfg mtcLabConfig) validate() (mtcLabValidated, error) {
	var valid mtcLabValidated
	host, port, err := net.SplitHostPort(cfg.Address)
	ip := net.ParseIP(host)
	if err != nil || host == "" || port == "" ||
		cfg.Laboratory && (ip == nil || !ip.IsLoopback()) ||
		cfg.Laboratory && cfg.ServerName != "" &&
			!mtcServiceLoopbackName(cfg.ServerName) ||
		ip != nil && ip.IsUnspecified() && cfg.ServerName == "" ||
		(cfg.Role != "guard" && cfg.Role != "mirror") ||
		cfg.ServerCert == "" || cfg.ServerKey == "" ||
		cfg.ClientRoot == "" || cfg.GuardClientCert == "" ||
		cfg.MirrorClientCert == "" || cfg.MaxBodyBytes <= 0 ||
		cfg.MaxConcurrent <= 0 {
		return valid, errors.New("incomplete or invalid MTC service")
	}
	if cfg.LastLogNumber != 0 {
		if cfg.LogNumber != 1 || cfg.LastLogNumber <= 1 || cfg.FencedProtocol || cfg.Public != nil {
			return valid, errors.New("unsupported multi-log MTC service configuration")
		}
		if cfg.MaxEntries == 0 || cfg.MaxEntries > 1<<48-1 || (cfg.Role == "guard" && cfg.MaxReservations < cfg.MaxEntries) {
			return valid, errors.New("MTC guard family requires an entry capacity covered by its reservation limit")
		}
	}
	if cfg.Role == "guard" && (cfg.GuardPath == "" || cfg.MaxReservations == 0) {
		return valid, errors.New("MTC guard store and capacity are required")
	}
	if cfg.Role == "mirror" && (cfg.MirrorLogPath == "" ||
		cfg.MirrorStatePath == "" || cfg.MirrorSigningKey == "" ||
		cfg.MaxEntries == 0 || cfg.MaxBatch <= 0 ||
		uint64(cfg.MaxBatch) > cfg.MaxEntries) {
		return valid, errors.New("MTC mirror stores, key and capacities are required")
	}
	valid.origin, err = certificate.LogOrigin(cfg.CAID, cfg.LogNumber)
	if err != nil {
		return valid, err
	}
	valid.caName, err = certificate.Name(cfg.CAID)
	if err != nil {
		return valid, err
	}
	valid.mirrorName, err = certificate.Name(cfg.MirrorID)
	if err != nil || valid.caName == valid.mirrorName {
		return valid, errors.New("invalid or shared MTC service identities")
	}
	valid.caPublic, err = mldsa.NewPublicKey(mldsa.MLDSA44(), cfg.CAPublic)
	if err != nil {
		return valid, err
	}
	valid.mirrorPublic, err = mldsa.NewPublicKey(mldsa.MLDSA44(), cfg.MirrorPublic)
	if err != nil || bytes.Equal(cfg.CAPublic, cfg.MirrorPublic) {
		return valid, errors.New("invalid or shared MTC cosigning keys")
	}
	for _, entry := range []struct {
		value string
		out   *time.Duration
	}{
		{cfg.ReadHeaderTime, &valid.readHeader},
		{cfg.ReadTime, &valid.read},
		{cfg.WriteTime, &valid.write},
		{cfg.IdleTime, &valid.idle},
		{cfg.ShutdownTime, &valid.shutdown},
	} {
		*entry.out, err = time.ParseDuration(entry.value)
		if err != nil || *entry.out <= 0 {
			return valid, fmt.Errorf("invalid MTC service timeout %q", entry.value)
		}
	}
	valid.limits = transport.Limits{
		MaxBodyBytes:  cfg.MaxBodyBytes,
		MaxConcurrent: cfg.MaxConcurrent,
	}
	if cfg.Public != nil {
		prefix, prefixErr := url.Parse(cfg.Public.PrefixURL)
		if cfg.Role != "mirror" || cfg.Public.Address == cfg.Address ||
			prefixErr != nil || prefix.Scheme != "https" ||
			prefix.Host == "" || prefix.User != nil ||
			prefix.RawQuery != "" || prefix.Fragment != "" ||
			prefix.RawPath != "" || prefix.String() != cfg.Public.PrefixURL ||
			prefix.Path != "" && (path.Clean(prefix.Path) != prefix.Path ||
				strings.HasSuffix(prefix.Path, "/")) ||
			cfg.Public.ServerCert == "" || cfg.Public.ServerKey == "" ||
			cfg.Public.MaxResponseBytes <= 0 || cfg.Public.MaxConcurrent <= 0 {
			return valid, errors.New("public MTC distribution requires a separate mirror listener")
		}
		publicHost, publicPort, splitErr := net.SplitHostPort(cfg.Public.Address)
		if splitErr != nil || publicHost == "" || publicPort == "" ||
			cfg.Laboratory && !mtcServiceLoopbackName(publicHost) ||
			cfg.Laboratory && cfg.Public.ServerName != "" &&
				!mtcServiceLoopbackName(cfg.Public.ServerName) {
			return valid, errors.New("invalid public MTC mirror address")
		}
		public := new(mtcPublicValidated)
		for _, entry := range []struct {
			value string
			out   *time.Duration
		}{
			{cfg.Public.MaxCheckpointAge, &public.checkpointAge},
			{cfg.Public.PromotionInterval, &public.interval},
			{cfg.Public.ReadHeaderTime, &public.readHeader},
			{cfg.Public.ReadTime, &public.read},
			{cfg.Public.WriteTime, &public.write},
			{cfg.Public.IdleTime, &public.idle},
		} {
			// The CA claims fenced promotions; the mirror has no timer.
			if cfg.FencedProtocol && entry.out == &public.interval &&
				entry.value == "" {
				continue
			}
			*entry.out, err = time.ParseDuration(entry.value)
			if err != nil || *entry.out <= 0 {
				return valid, errors.New("invalid public MTC mirror duration")
			}
		}
		if (!cfg.FencedProtocol &&
			public.interval >= public.checkpointAge) ||
			public.read < public.readHeader {
			return valid, errors.New("inconsistent public MTC mirror durations")
		}
		valid.public = public
	}
	return valid, nil
}

func mtcServiceLoopbackName(name string) bool {
	ip := net.ParseIP(name)
	return strings.EqualFold(name, "localhost") ||
		ip != nil && ip.IsLoopback()
}

func mtcLabClientFingerprint(path string, roots *x509.CertPool) ([32]byte, error) {
	var fingerprint [32]byte
	encoded, err := readMTCFile(path, 4*certificate.DefaultLimits().MaxCertificateBytes)
	if err != nil {
		return fingerprint, err
	}
	intermediates := x509.NewCertPool()
	var leaf *x509.Certificate
	for len(bytes.TrimSpace(encoded)) != 0 {
		block, rest := pem.Decode(encoded)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Bytes) == 0 {
			return fingerprint, errors.New("invalid MTC client certificate chain")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fingerprint, err
		}
		if leaf == nil {
			leaf = cert
		} else {
			intermediates.AddCert(cert)
		}
		encoded = rest
	}
	if leaf == nil {
		return fingerprint, errors.New("MTC client certificate absent")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return fingerprint, err
	}
	return sha256.Sum256(leaf.Raw), nil
}
