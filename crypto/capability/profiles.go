package capability

import (
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/compositekem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/internal/sigprofile"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

// BrainpoolReason reports an absent build dependency, not a failed token probe.
const BrainpoolReason = "Brainpool requires cgo and the OpenSSL 3 software backend"

// appendProfileCapabilities reports compiled operations only. In particular,
// no local success asserts that a remote CA has enabled a profile or that
// a provider has passed qualification.
func appendProfileCapabilities(matrix *Matrix) {
	for _, name := range compositeAlgorithms {
		arc := sigprofile.Arc(name)
		compiled := mldsaCompiled && sigprofile.Compiled(arc)
		condition := "complete protected key pair and both signatures verified"
		if sigprofile.NeedsOpenSSL(arc) {
			condition += ", OpenSSL 3 provider permitting this group"
		}
		for _, operation := range []string{"key.generate", "sign", "verify"} {
			addSoftwareFeature(matrix, name, "signature", operation, condition, compiled)
		}
		addSoftwareFeature(matrix, name, "issuer", "x509.issue", condition+", active issuer bound to its certificate and authorized subject profile", compiled)
		for _, op := range []string{"x509.csr", "x509.renew", "x509.rekey", "acme.csr"} {
			addSoftwareFeature(matrix, name, "subject", op, "matching private key, accepted issuer and provisioner policy", compiled)
		}
	}
	for _, p := range []mlkem.Profile{mlkem.MLKEM512, mlkem.MLKEM768, mlkem.MLKEM1024} {
		addKEMFeatures(matrix, p)
	}
	for _, p := range compositekem.Profiles() {
		addKEMFeatures(matrix, mlkem.Profile(p))
	}
}

func addKEMFeatures(matrix *Matrix, p mlkem.Profile) {
	condition := "dedicated local key and exact parameter set"
	if p == mlkem.Profile(compositekem.MLKEM768BrainpoolP256) || p == mlkem.Profile(compositekem.MLKEM1024BrainpoolP384) {
		condition += ", OpenSSL 3 provider permitting this group"
	}
	compiled := p.Available()
	status, reason := Available, ""
	if !compiled {
		status, reason = Unavailable, BrainpoolReason
	}
	for _, op := range []struct{ role, name, protocol string }{
		{"subject", "key.generate", "local"},
		{"issuer", "kem.encapsulate", "local"},
		{"subject", "kem.decapsulate", "local"},
		{"subject", "acme.pop", "acme"},
	} {
		required := condition
		if op.name == "acme.pop" {
			required += ", authorized ACME PoP-01 provisioner, trusted account, valid proof and available order capacity"
		}
		addSoftwareFeature(matrix, string(p), op.role, op.name, required, compiled)
		matrix.Entries = append(matrix.Entries, Entry{
			Algorithm: string(p),
			Operation: op.name,
			Protocol:  op.protocol,
			Provider:  "softkms",
			MinimumGo: "1.27",
			Status:    status,
			Reason:    reason,
		})
	}
}

func addSoftwareFeature(matrix *Matrix, algorithm, role, operation, condition string, compiled bool) {
	feature := Feature{
		Name:           operation,
		Role:           role,
		Algorithm:      algorithm,
		Provider:       "softkms",
		Recognized:     true,
		Implementation: "implemented",
		Build:          "compiled",
		Availability:   "conditional",
		Activation:     "unknown",
		Maturity:       "experimental",
		Qualification:  NotVerified,
		Conditions:     condition,
	}
	if !compiled {
		feature.Build = "disabled"
		feature.Availability = Unavailable
		feature.Reason = BrainpoolReason
		if !mldsaCompiled && IsComposite(algorithm) {
			feature.Reason = ToolchainReason
		}
	}
	matrix.Features = append(matrix.Features, feature)
}
