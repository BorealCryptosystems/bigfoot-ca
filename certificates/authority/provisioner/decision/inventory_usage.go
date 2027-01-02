// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package decision

import (
	"crypto/x509"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
)

func signatureHash(cert *x509.Certificate, signer Algorithm) string {
	switch cert.SignatureAlgorithm {
	case x509.SHA1WithRSA, x509.ECDSAWithSHA1:
		return "SHA-1"
	case x509.SHA256WithRSA, x509.ECDSAWithSHA256, x509.SHA256WithRSAPSS:
		return "SHA-256"
	case x509.SHA384WithRSA, x509.ECDSAWithSHA384, x509.SHA384WithRSAPSS:
		return "SHA-384"
	case x509.SHA512WithRSA, x509.ECDSAWithSHA512, x509.SHA512WithRSAPSS:
		return "SHA-512"
	case x509.PureEd25519:
		return "none"
	}
	if signer.composite() {
		switch {
		case strings.HasSuffix(signer.Name, "-SHA256"):
			return "SHA-256"
		case strings.HasSuffix(signer.Name, "-SHA512"):
			return "SHA-512"
		case strings.HasSuffix(signer.Name, "-SHAKE256"):
			return "SHAKE256"
		}
	}
	return ""
}

func (e inventoryEntry) publicUses() []CryptoUse {
	r := e.row
	uses := []CryptoUse{{Role: SubjectKey, Algorithm: r.Subject, Generation: r.Generation}}
	if r.Signer.signing() {
		uses = append(uses,
			CryptoUse{Role: IssuerKey, Algorithm: r.Signer, Generation: r.Generation},
			CryptoUse{Role: CertificateSignature, Algorithm: r.Signer, Generation: r.Generation, Hash: e.signatureHash})
	}
	for _, u := range r.Uses {
		if u.Generation == "" {
			u.Generation = r.Generation
		}
		if !slices.Contains(uses, u) {
			uses = append(uses, u)
		}
	}
	return uses
}

func (e inventoryEntry) exposures(at time.Time) ([]string, []string, bool) {
	r := e.row
	incomplete := r.Incomplete || !r.Signer.signing() || !canonicalGeneration(r.Generation)
	var causes, grants []string
	uses := e.publicUses()
	for _, restriction := range r.Rules.Restrictions {
		if restriction.State == Unrestricted || restriction.Group != "" && restriction.Group != r.Group ||
			!inInterval(at, restriction.Start, restriction.End) {
			continue
		}
		for _, role := range restriction.Roles {
			if role == HolderProof || role == ReplacementKey {
				continue
			}
			if !slices.ContainsFunc(uses, func(u CryptoUse) bool { return u.Role == role }) {
				incomplete = true
			}
		}
		for _, u := range uses {
			if restriction.Hash != "" && u.Hash == "" && slices.Contains(restriction.Roles, u.Role) && restriction.matchesKey(u.Algorithm) {
				incomplete = true
			}
			if !restriction.MatchesUse(u) {
				continue
			}
			causes = append(causes, restriction.ID)
			break
		}
	}
	for _, g := range r.Rules.Exceptions {
		if !inInterval(at, g.Start, g.End) || g.PredecessorSHA256 != "" && g.PredecessorSHA256 != e.fingerprint ||
			g.Group != "" && g.Group != r.Group || g.Generation != "" && g.Generation != r.Generation ||
			g.Profile != (Algorithm{}) && g.Profile != r.Subject {
			continue
		}
		if g.RestrictionID != "" && !slices.Contains(causes, g.RestrictionID) {
			continue
		}
		grants = append(grants, g.ID)
	}
	return causes, grants, incomplete
}

// Conformance describes the current profile and issuer against the active
// issuance window. It does not imply an authorization to issue again.
func (e inventoryEntry) conforms(at time.Time) truth {
	r := e.row
	id, err := uuid.Parse(r.Generation)
	if err != nil || r.Incomplete || !r.Signer.signing() || r.Rules.Policy == nil || e.status != "valid" {
		return unknown
	}
	f := PopulationFacts{
		Group: r.Group, Now: at, Operation: Issue, Generation: id,
		Subject: r.Subject, Signer: r.Signer, NotBefore: e.cert.NotBefore, NotAfter: e.cert.NotAfter,
		Uses: slices.DeleteFunc(slices.Clone(r.Uses), func(u CryptoUse) bool { return u.Role == CRLSignature }),
	}
	d := EvaluatePopulation(f, r.Rules)
	switch d.Reason {
	case "INVALID_POLICY", "INVALID_FACTS", "CRYPTO_FACTS_REQUIRED":
		return unknown
	}
	return asTruth(d.Allowed() && d.NotAfter.Equal(e.cert.NotAfter))
}

func (e inventoryEntry) policyMatch(field, v string, at time.Time) truth {
	if field == "conforms" {
		out := e.conforms(at)
		if v == "false" {
			return out.invert()
		}
		return out
	}
	causes, grants, partial := e.exposures(at)
	if field == "exception" {
		causes = grants
	}
	if slices.Contains(causes, v) {
		return isTrue
	}
	if partial {
		return unknown
	}
	return isFalse
}
