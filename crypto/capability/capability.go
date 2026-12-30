// Package capability reports the cryptographic functions demonstrated by this
// build. A compiler feature does not imply that CA issuance is integrated.
package capability

import (
	"encoding/json"
	"io"
	"runtime"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/internal/sigprofile"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

const (
	Available   = "available"
	Unavailable = "unavailable"
	NotVerified = "not_verified"

	ToolchainReason               = "ML-DSA requires Go 1.27"
	IssuerReason                  = "ML-DSA X.509 issuance is not integrated"
	ProtocolReason                = "ML-DSA is not integrated for this protocol"
	KeyProviderReason             = "key provider has not been verified for ML-DSA"
	CompositeIssuerReason         = "composite X.509 CA issuance is not integrated"
	CompositeQualificationReason  = "composite X.509 CA integration is under verification"
	CompositeInitializationReason = "composite CA initialization is not integrated in this command"
	SLHProviderReason             = "SLH-DSA key provider has not been verified"
	PKCS11ModuleReason            = "PKCS #11 v3.2 code path present; module and profile not verified"
	PKCS11DisabledReason          = "PKCS #11 support is disabled in this build"
	UnknownProfileCode            = "unknown_profile"
	InvalidProfileCode            = "invalid_profile"
	ToolchainCode                 = "toolchain_unavailable"
	NotIntegratedCode             = "not_integrated"
	ProviderUnknownCode           = "provider_not_verified"
)

var mldsaAlgorithms = []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}

var compositeAlgorithms = sigprofile.Names()

var sshCompositeAlgorithms = []string{
	"ssh-mldsa44-ed25519",
	"ssh-mldsa87-p384",
}

// Entry is a capability at a specific algorithm, operation, protocol, and key
// provider. Status describes what this build can currently claim.
type Entry struct {
	Algorithm string `json:"algorithm"`
	Operation string `json:"operation"`
	Protocol  string `json:"protocol"`
	Provider  string `json:"provider"`
	MinimumGo string `json:"minimumGo"`
	Status    string `json:"status"`
	Reason    string `json:"reason,omitempty"`
}

// Matrix is the shared server and CLI capability document.
type Matrix struct {
	SchemaVersion int       `json:"schemaVersion"`
	GoVersion     string    `json:"goVersion"`
	Entries       []Entry   `json:"entries"`
	Features      []Feature `json:"features"`
}

// Error is a safe, structured refusal that can cross CLI, config, and HTTP
// boundaries without including a key, token, provider URI, or CSR.
type Error struct {
	Code   string
	Reason string
}

func (e *Error) Error() string { return "capability unavailable: " + e.Reason }

// StatusCode gives the CA error renderer HTTP 422 when a request path returns
// this error without translating it to a different HTTP error.
func (e *Error) StatusCode() int { return 422 }

// ToolchainUnavailable reports a required primitive missing from the build.
func ToolchainUnavailable() *Error {
	return &Error{Code: ToolchainCode, Reason: ToolchainReason}
}

// IsMLDSA reports whether name is one of the exact supported parameter names.
func IsMLDSA(name string) bool {
	for _, algorithm := range mldsaAlgorithms {
		if name == algorithm {
			return true
		}
	}
	return false
}

// IsComposite reports the exact RFC 10073 profiles configured by this fork.
func IsComposite(name string) bool {
	return sigprofile.Arc(name) != 0
}

// IsSLH reports an exact RFC 9909 Pure or Hash profile name. It does not
// claim that any particular key provider has been qualified for the profile.
func IsSLH(name string) bool {
	for _, profile := range slhdsa.Profiles() {
		if name == profile.String() {
			return true
		}
	}
	return false
}

// CheckX509Profile validates an explicitly requested CA profile. The classic
// setting preserves the existing CA behavior. An explicit ML-DSA profile is
// admitted only with a supported toolchain and a provider with a binding
// checked at key use. PKCS #11 additionally requires a compatible token;
// accepting the provider name does not attest a module.
// For SLH, the issuer signer is proved and bound to its certificate at startup;
// this profile check does not qualify the provider for interoperability.
func CheckX509Profile(profile, provider string) error {
	if profile == "" || profile == "classic" {
		return nil
	}
	if IsComposite(profile) {
		if !mldsaCompiled {
			return ToolchainUnavailable()
		}
		arc := sigprofile.Arc(profile)
		if provider == "softkms" && !sigprofile.Compiled(arc) {
			return &Error{Code: NotIntegratedCode, Reason: BrainpoolReason}
		}
		if provider == "pkcs11" {
			if !sigprofile.PKCS11(arc) {
				return &Error{Code: ProviderUnknownCode, Reason: "composite profile unavailable on this provider"}
			}
			if !pkcs11Compiled {
				return &Error{Code: NotIntegratedCode, Reason: PKCS11DisabledReason}
			}
			return nil
		}
		if provider != "softkms" {
			return &Error{Code: ProviderUnknownCode, Reason: KeyProviderReason}
		}
		return nil
	}
	if IsSLH(profile) {
		// The selected signer is bound to the issuer SPKI at startup. A
		// provider name alone cannot prove or disprove RFC 9909 signing.
		if provider == "pkcs11" && !pkcs11Compiled {
			return &Error{Code: NotIntegratedCode, Reason: PKCS11DisabledReason}
		}
		return nil
	}
	if !IsMLDSA(profile) {
		return &Error{Code: UnknownProfileCode,
			Reason: "unknown X.509 profile"}
	}
	if !mldsaCompiled {
		return ToolchainUnavailable()
	}
	if provider == "pkcs11" && !pkcs11Compiled {
		return &Error{Code: NotIntegratedCode, Reason: PKCS11DisabledReason}
	}
	if provider != "softkms" && provider != "pkcs11" {
		return &Error{Code: ProviderUnknownCode, Reason: KeyProviderReason}
	}
	return nil
}

// CheckKeyGeneration rejects unavailable ML-DSA key generation before the
// caller enters a crypto stub or opens a provider.
func CheckKeyGeneration(algorithm, provider string) error {
	if !IsMLDSA(algorithm) {
		return &Error{Code: UnknownProfileCode,
			Reason: "unknown key algorithm"}
	}
	if !mldsaCompiled {
		return ToolchainUnavailable()
	}
	if provider == "pkcs11" && !pkcs11Compiled {
		return &Error{Code: NotIntegratedCode, Reason: PKCS11DisabledReason}
	}
	if provider != "softkms" && provider != "pkcs11" {
		return &Error{Code: ProviderUnknownCode, Reason: KeyProviderReason}
	}
	return nil
}

// Current builds a fresh, deterministic matrix. PKCS #11 rows describe code
// paths but remain NotVerified until a selected real module is qualified.
func Current() Matrix {
	matrix := Matrix{SchemaVersion: 1, GoVersion: runtime.Version()}
	matrix.Features = currentFeatures()
	for _, algorithm := range []string{"ECDSA-P256", "RSA-3072", "Ed25519"} {
		matrix.Entries = append(matrix.Entries, Entry{
			Algorithm: algorithm, Operation: "x509.issue", Protocol: "x509",
			Provider: "softkms", MinimumGo: "1.26", Status: Available,
		})
	}
	for _, algorithm := range mldsaAlgorithms {
		for _, operation := range []string{"key.generate", "sign", "verify"} {
			entry := Entry{Algorithm: algorithm, Operation: operation,
				Protocol: "local", Provider: "softkms", MinimumGo: "1.27",
				Status: Available}
			if !mldsaCompiled {
				entry.Status, entry.Reason = Unavailable, ToolchainReason
			}
			matrix.Entries = append(matrix.Entries, entry)
		}
		for _, operation := range []struct{ name, protocol string }{
			{"x509.issue", "x509"}, {"x509.renew", "x509"},
			{"x509.rekey", "x509"}, {"x509.revoke", "x509"},
			{"acme.issue", "acme"},
			{"ssh.issue", "ssh"}, {"tls.identity", "tls"},
		} {
			status := Unavailable
			reason := ProtocolReason
			if !mldsaCompiled {
				reason = ToolchainReason
			} else if operation.name == "x509.issue" ||
				operation.name == "x509.renew" ||
				operation.name == "x509.rekey" ||
				operation.name == "x509.revoke" ||
				operation.name == "acme.issue" ||
				operation.name == "tls.identity" {
				status, reason = Available, ""
			}
			matrix.Entries = append(matrix.Entries, Entry{
				Algorithm: algorithm, Operation: operation.name,
				Protocol: operation.protocol, Provider: "softkms",
				MinimumGo: "1.27", Status: status, Reason: reason,
			})
		}
		for _, provider := range []string{"cloudkms", "awskms", "azurekms",
			"pkcs11", "yubikey", "tpmkms", "sshagentkms", "capi", "mackms", "kms"} {
			if provider == "pkcs11" {
				operations := []struct{ name, protocol string }{
					{"key.generate", "local"}, {"sign", "local"}, {"verify", "local"},
					{"x509.issue", "x509"}, {"x509.renew", "x509"},
					{"x509.rekey", "x509"}, {"x509.revoke", "x509"},
					{"acme.issue", "acme"},
				}
				if algorithm == "ML-DSA-44" {
					operations = append(operations, struct{ name, protocol string }{"mtc.cosign", "mtc"})
				}
				for _, operation := range operations {
					status, reason := NotVerified, PKCS11ModuleReason
					if !mldsaCompiled {
						status, reason = Unavailable, ToolchainReason
					} else if !pkcs11Compiled {
						status, reason = Unavailable, PKCS11DisabledReason
					}
					matrix.Entries = append(matrix.Entries, Entry{
						Algorithm: algorithm, Operation: operation.name,
						Protocol: operation.protocol, Provider: provider,
						MinimumGo: "1.27", Status: status, Reason: reason,
					})
				}
				continue
			}
			entry := Entry{
				Algorithm: algorithm, Operation: "key.generate", Protocol: "local",
				Provider: provider, MinimumGo: "1.27", Status: NotVerified,
				Reason: KeyProviderReason,
			}
			if !mldsaCompiled {
				entry.Status, entry.Reason = Unavailable, ToolchainReason
			}
			matrix.Entries = append(matrix.Entries, entry)
		}
	}
	for _, algorithm := range compositeAlgorithms {
		for _, operation := range []struct {
			name     string
			protocol string
		}{
			{"key.generate", "local"},
			{"sign", "local"},
			{"verify", "local"},
			{
				name:     "x509.issue",
				protocol: "x509",
			},
			{
				name:     "x509.renew",
				protocol: "x509",
			},
			{
				name:     "x509.rekey",
				protocol: "x509",
			},
			{
				name:     "x509.revoke",
				protocol: "x509",
			},
			{
				name:     "acme.issue",
				protocol: "acme",
			},
		} {
			reason := ""
			status := Available
			if !mldsaCompiled {
				reason = ToolchainReason
				status = Unavailable
			} else if !sigprofile.Compiled(sigprofile.Arc(algorithm)) {
				status, reason = Unavailable, BrainpoolReason
			}
			matrix.Entries = append(matrix.Entries, Entry{
				Algorithm: algorithm, Operation: operation.name, Protocol: operation.protocol,
				Provider: "softkms", MinimumGo: "1.27",
				Status: status, Reason: reason,
			})
		}
		// The paired token signer only accepts a subset of the software
		// profiles. Admission is a static guard, never a token probe.
		status, reason := NotVerified, PKCS11ModuleReason
		if err := CheckX509Profile(algorithm, "pkcs11"); err != nil {
			status, reason = Unavailable, err.Error()
		}
		matrix.Entries = append(matrix.Entries, Entry{
			Algorithm: algorithm,
			Operation: "x509.issue",
			Protocol:  "x509",
			Provider:  "pkcs11",
			MinimumGo: "1.27",
			Status:    status,
			Reason:    reason,
		})
	}
	for _, algorithm := range sshCompositeAlgorithms {
		for _, operation := range []string{"ssh.issue", "ssh.renew", "ssh.rekey", "ssh.revoke"} {
			entry := Entry{
				Algorithm: algorithm,
				Operation: operation,
				Protocol:  "ssh",
				Provider:  "softkms",
				MinimumGo: "1.27",
				Status:    Available,
			}
			if !mldsaCompiled {
				entry.Status = Unavailable
				entry.Reason = ToolchainReason
			}
			matrix.Entries = append(matrix.Entries, entry)
		}
	}
	for _, profile := range slhdsa.Profiles() {
		algorithm := profile.String()
		for _, operation := range []string{"key.generate", "sign", "verify"} {
			matrix.Entries = append(matrix.Entries, Entry{
				Algorithm: algorithm,
				Operation: operation,
				Protocol:  "local",
				Provider:  "softkms",
				MinimumGo: "1.26",
				Status:    Available,
			})
		}
		for _, operation := range []string{
			"x509.issue", "x509.renew", "x509.rekey", "x509.revoke",
		} {
			matrix.Entries = append(matrix.Entries, Entry{
				Algorithm: algorithm,
				Operation: operation,
				Protocol:  "x509",
				Provider:  "softkms",
				MinimumGo: "1.26",
				Status:    Available,
			})
		}
		for _, operation := range []struct {
			name     string
			protocol string
		}{
			{"acme.issue", "acme"},
			{"ssh.issue", "ssh"},
			{"tls.identity", "tls"},
		} {
			minimumGo := "1.26"
			status, reason := Unavailable, "SLH-DSA subject keys are not integrated for this protocol"
			switch operation.name {
			case "acme.issue":
				status, reason = Available, ""
			case "tls.identity":
				minimumGo = "1.27"
				if profile.Mode() == slhdsa.Pure {
					status, reason = Available, ""
				} else {
					reason = "HashSLH-DSA is not a TLS signature scheme"
				}
			}
			matrix.Entries = append(matrix.Entries, Entry{
				Algorithm: algorithm,
				Operation: operation.name,
				Protocol:  operation.protocol,
				Provider:  "softkms",
				MinimumGo: minimumGo,
				Status:    status,
				Reason:    reason,
			})
		}
		for _, provider := range []string{
			"cloudkms", "awskms", "azurekms", "pkcs11", "yubikey",
			"tpmkms", "sshagentkms", "capi", "mackms", "kms",
		} {
			if provider == "pkcs11" {
				for _, operation := range []struct{ name, protocol string }{
					{"key.generate", "local"}, {"sign", "local"}, {"verify", "local"},
					{"x509.issue", "x509"}, {"x509.renew", "x509"},
					{"x509.rekey", "x509"}, {"x509.revoke", "x509"},
				} {
					status, reason := NotVerified, PKCS11ModuleReason
					if !pkcs11Compiled {
						status, reason = Unavailable, PKCS11DisabledReason
					}
					matrix.Entries = append(matrix.Entries, Entry{
						Algorithm: algorithm, Operation: operation.name,
						Protocol: operation.protocol, Provider: provider,
						MinimumGo: "1.26", Status: status, Reason: reason,
					})
				}
				continue
			}
			matrix.Entries = append(matrix.Entries, Entry{
				Algorithm: algorithm,
				Operation: "x509.issue",
				Protocol:  "x509",
				Provider:  provider,
				MinimumGo: "1.26",
				Status:    NotVerified,
				Reason:    SLHProviderReason,
			})
		}
	}
	appendProfileCapabilities(&matrix)
	return matrix
}

// WriteJSON writes the same machine-readable matrix for the CA and CLI.
func WriteJSON(w io.Writer) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(Current())
}
