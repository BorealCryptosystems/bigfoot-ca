package tls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

func TestPolicySubprocess(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		godebug   string
		wantPanic bool
	}{
		{name: "default"},
		{name: "demote", godebug: "tlsdemote256ecc=0"},
		{name: "disable mlkem", godebug: "tlsmlkem=0"},
		{name: "disable secp hybrid", godebug: "tlssecpmlkem=0"},
		{name: "kex pq", godebug: "tlskex=pq"},
		{name: "kex pq handshake", godebug: "tlskex=pq"},
		{name: "kex no256", godebug: "tlskex=no256ecc"},
		{name: "auth pq", godebug: "tlsauth=pq"},
		{name: "auth pq handshake", godebug: "tlsauth=pq"},
		{name: "auth no256", godebug: "tlsauth=no256ecc"},
		{name: "invalid", godebug: "tlskex=invalid", wantPanic: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			command := exec.Command(executable, "-test.run=^TestPolicySubprocessChild$")
			for _, variable := range os.Environ() {
				if !strings.HasPrefix(variable, "GODEBUG=") &&
					!strings.HasPrefix(variable, "BIGFOOT_TLS_POLICY_CASE=") {
					command.Env = append(command.Env, variable)
				}
			}
			command.Env = append(command.Env,
				"GODEBUG="+tc.godebug,
				"BIGFOOT_TLS_POLICY_CASE="+tc.name)
			output, err := command.CombinedOutput()
			if tc.wantPanic {
				if err == nil || !strings.Contains(string(output), "unknown GODEBUG setting tlskex=invalid") {
					t.Fatalf("invalid policy result: %v, %s", err, output)
				}
				return
			}
			if err != nil {
				t.Fatalf("policy subprocess: %v, %s", err, output)
			}
		})
	}
}

func TestPolicySubprocessChild(t *testing.T) {
	mode := os.Getenv("BIGFOOT_TLS_POLICY_CASE")
	if mode == "" {
		return
	}
	config := &Config{}
	if mode == "default" || mode == "kex pq" || mode == "kex no256" {
		checkPQServerVersions(t, mode)
	}
	switch mode {
	case "default", "demote":
		curves := config.curvePreferences(VersionTLS13)
		_, shares, err := config.clientKeyShares(curves)
		if err != nil || len(shares) != 2 || shares[0].group != X25519MLKEM768 {
			t.Fatalf("default key shares: %v, %v", shares, err)
		}
		fallback := CurveP384
		if mode == "demote" {
			fallback = X25519
		}
		if shares[1].group != fallback {
			t.Fatalf("fallback key share = %v, want %v", shares[1].group, fallback)
		}
	case "disable mlkem":
		curves := config.curvePreferences(VersionTLS13)
		_, shares, err := config.clientKeyShares(curves)
		if err != nil || len(shares) != 1 || shares[0].group != CurveP384 {
			t.Fatalf("classical key share after tlsmlkem=0: %v, %v", shares, err)
		}
	case "disable secp hybrid":
		if !config.supportsCurve(VersionTLS13, X25519MLKEM768) ||
			config.supportsCurve(VersionTLS13, SecP256r1MLKEM768) ||
			config.supportsCurve(VersionTLS13, SecP384r1MLKEM1024) {
			t.Fatal("tlssecpmlkem=0 did not isolate the two secp hybrids")
		}
	case "kex pq":
		if config.supportsCurve(VersionTLS13, X25519) ||
			!config.supportsCurve(VersionTLS13, X25519MLKEM768) ||
			slices.Contains(config.supportedVersions(true, false), VersionTLS12) {
			t.Fatal("tlskex=pq allowed a classical key exchange or TLS 1.2")
		}
	case "kex pq handshake":
		if _, err := testTrustAnchorPair(t, []byte{0x2a}); err != nil {
			t.Fatalf("trust-anchor handshake with PQ key exchange: %v", err)
		}
	case "kex no256":
		if config.supportsCurve(VersionTLS13, CurveP256) ||
			config.supportsCurve(VersionTLS13, X25519) ||
			!config.supportsCurve(VersionTLS13, CurveP384) {
			t.Fatal("tlskex=no256ecc selected disallowed curves")
		}
	case "auth pq":
		if authPolicyAllowsSignatureAlgorithm(VersionTLS13, ECDSAWithP384AndSHA384) ||
			!authPolicyAllowsSignatureAlgorithm(VersionTLS13, MLDSA44) ||
			slices.Contains(config.supportedVersions(true, false), VersionTLS12) {
			t.Fatal("tlsauth=pq allowed classical authentication or TLS 1.2")
		}
	case "auth pq handshake":
		if _, err := testTrustAnchorPair(t, []byte{0x2a}); err == nil {
			t.Fatal("trust-anchor handshake accepted classical certificate under tlsauth=pq")
		}
	case "auth no256":
		if authPolicyAllowsPublicKey(&ecdsa.PublicKey{Curve: elliptic.P256()}) ||
			!authPolicyAllowsPublicKey(&ecdsa.PublicKey{Curve: elliptic.P384()}) ||
			!authPolicyAllowsPublicKey(&rsa.PublicKey{}) {
			t.Fatal("tlsauth=no256ecc selected disallowed keys")
		}
	default:
		t.Fatalf("unknown policy test case %q", mode)
	}
}
