// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package decision

import (
	"slices"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
)

// AlgorithmFamily returns the policy selector for a complete supported key.
// A component filter is explicit and never substitutes for the whole profile.
func AlgorithmFamily(a Algorithm) string {
	switch {
	case !validKeyAlgorithm(a):
		return ""
	case capability.IsComposite(a.Name):
		return "Composite-ML-DSA"
	case a.composite():
		return "Composite-ML-KEM"
	case a.kem():
		return "ML-KEM"
	case capability.IsSLH(a.Name):
		return "SLH-DSA"
	case capability.IsMLDSA(a.Name):
		return "ML-DSA"
	default:
		return a.Name
	}
}

// AlgorithmComponents returns the two public component profiles of an
// exact catalog entry. Only the catalog classifies input as composite.
// No SPKI, signature, or independent key use is inferred here.
func AlgorithmComponents(a Algorithm) []Algorithm {
	if !a.composite() || !validKeyAlgorithm(a) {
		return nil
	}
	parts := strings.Split(a.Name, "-")
	var pq, other Algorithm
	switch {
	case strings.HasPrefix(parts[1], "MLDSA"):
		pq.Name = "ML-DSA-" + strings.TrimPrefix(parts[1], "MLDSA")
	case strings.HasPrefix(parts[1], "MLKEM"):
		pq.Name = "ML-KEM-" + strings.TrimPrefix(parts[1], "MLKEM")
	default:
		return nil
	}
	switch {
	case strings.HasPrefix(parts[2], "RSA"):
		bits, err := strconv.ParseUint(strings.TrimPrefix(parts[2], "RSA"), 10, 32)
		if err != nil {
			return nil
		}
		other = Algorithm{Name: "RSA", Bits: uint32(bits)}
	case parts[2] == "ECDSA" || parts[2] == "ECDH":
		curve := parts[3]
		if strings.HasPrefix(curve, "P") {
			curve = "P-" + curve[1:]
		}
		other = Algorithm{Name: parts[2], Curve: curve}
	default:
		other.Name = parts[2]
	}
	return []Algorithm{pq, other}
}

func validHash(h string) bool {
	switch h {
	case "", "SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512",
		"SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE128", "SHAKE256", "none":
		return true
	}
	return false
}

func validComponent(a Algorithm) bool {
	switch a.Name {
	case "Ed448", "X25519", "X448":
		return a.Curve == "" && a.Bits == 0
	case "ECDH", "ECDSA":
		return a.Bits == 0 && validCurve(a.Curve)
	default:
		return !a.composite() && validKeyAlgorithm(a)
	}
}

func validCurve(curve string) bool {
	switch curve {
	case "P-256", "P-384", "P-521", "brainpoolP256r1", "brainpoolP384r1":
		return true
	}
	return false
}

func (r Restriction) validSelectors() bool {
	switch r.Family {
	case "", "RSA", "ECDSA", "Ed25519", "ML-DSA", "SLH-DSA", "ML-KEM", "Composite-ML-DSA", "Composite-ML-KEM":
	default:
		return false
	}
	if r.Profile != (Algorithm{}) && !validKeyAlgorithm(r.Profile) ||
		r.Curve != "" && !validCurve(r.Curve) || !validHash(r.Hash) ||
		r.Component != (Algorithm{}) && !validComponent(r.Component) ||
		r.Bits != 0 && !(Algorithm{Name: "RSA", Bits: r.Bits}).signing() {
		return false
	}
	if r.Profile != (Algorithm{}) && !r.matchesKey(r.Profile) {
		return false
	}
	return true
}

func (r Restriction) matchesKey(a Algorithm) bool {
	return (r.Profile == (Algorithm{}) || r.Profile == a) &&
		(r.Family == "" || AlgorithmFamily(a) == r.Family) &&
		(r.Curve == "" || r.Curve == a.Curve) && (r.Bits == 0 || r.Bits == a.Bits) &&
		(r.Component == (Algorithm{}) || slices.Contains(AlgorithmComponents(a), r.Component))
}

// MatchesUse reports a match on a fully known usage. The authority must
// separately apply group, operation and time selectors. An unknown hash
// cannot constitute proof that a restriction is satisfied.
func (r Restriction) MatchesUse(u CryptoUse) bool {
	return slices.Contains(r.Roles, u.Role) &&
		(r.Generation == "" || r.Generation == u.Generation) &&
		r.matchesKey(u.Algorithm) && (r.Hash == "" || r.Hash == u.Hash)
}

func (f PopulationFacts) uses() ([]CryptoUse, bool) {
	generation := uuid.UUID(f.Generation).String()
	uses := []CryptoUse{{Role: IssuerKey, Algorithm: f.Signer, Generation: generation}}
	if f.Operation == PublishCRL {
		uses = append(uses, CryptoUse{Role: CRLSignature, Algorithm: f.Signer, Generation: generation})
	} else {
		uses = append(uses,
			CryptoUse{Role: SubjectKey, Algorithm: f.Subject, Generation: generation},
			CryptoUse{Role: CertificateSignature, Algorithm: f.Signer, Generation: generation},
		)
		if f.Operation == Rekey {
			uses = append(uses, CryptoUse{Role: ReplacementKey, Algorithm: f.Subject, Generation: generation})
		}
	}
	for _, u := range f.Uses {
		if !validRole(u.Role) || !validKeyAlgorithm(u.Algorithm) || !validHash(u.Hash) {
			return nil, false
		}
		if u.Generation == "" {
			u.Generation = generation
		} else if !canonicalGeneration(u.Generation) {
			return nil, false
		}
		switch u.Role {
		case IssuerKey, SubjectKey, ReplacementKey, CertificateSignature, CRLSignature:
			i := slices.IndexFunc(uses, func(v CryptoUse) bool {
				return v.Role == u.Role && v.Generation == u.Generation && v.Algorithm == u.Algorithm
			})
			if i < 0 || uses[i].Hash != "" {
				return nil, false
			}
			uses[i] = u
		default:
			uses = append(uses, u)
		}
	}
	return uses, true
}

// Unknown facts relevant to a denial produce an explicit indeterminate
// outcome. They never allow the evaluator to grant by omission.
func (r Restriction) matchUses(f PopulationFacts, uses []CryptoUse) (match, known bool) {
	known = true
	if r.Group != "" && r.Group != f.Group || !slices.Contains(r.Operations, f.Operation) {
		return false, true
	}
	for _, role := range r.Roles {
		found := false
		for _, u := range uses {
			if u.Role != role {
				continue
			}
			found = true
			if r.Generation != "" && r.Generation != u.Generation || !r.matchesKey(u.Algorithm) {
				continue
			}
			if r.Hash != "" && u.Hash == "" {
				known = false
			} else if r.Hash == "" || r.Hash == u.Hash {
				match = true
			}
		}
		if !found {
			switch role {
			case ChainSignature, TrustAnchor, HistoricalVerification:
				known = false
			case HolderProof:
				if f.Operation == Rekey || f.Operation == Renew {
					known = false
				}
			}
		}
	}
	return match, known
}
