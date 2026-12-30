// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package decision evaluates authenticated X.509 facts and an exact, resolved
// policy without reading keys, clocks, configuration or storage. It is not a
// credential verifier. Adapters must derive the facts from the final request,
// verified evidence and authoritative records, never from client assertions.
package decision

import (
	"crypto/x509"
	"time"
)

// Operation identifies a permission, independently of the proof used.
type Operation string

const (
	Issue      Operation = "issue"
	Renew      Operation = "renew"
	Rekey      Operation = "rekey"
	Revoke     Operation = "revoke"
	PublishCRL Operation = "publish-crl"
)

// Protocol is the authenticated source of the request.
type Protocol uint8

const (
	Native Protocol = iota + 1
	ACME
	Publisher
)

// Proof denotes evidence verified for this principal, object, profile and
// generation. HolderAndNewKey requires separate possession of the new key.
type Proof uint8

const (
	SignedRequest Proof = iota + 1
	Holder
	HolderAndNewKey
	OrderAndCSR
	OrderAndKEM
	AuthorizedRevocation
	AuthorizedPublication
)

// KeyState covers the effective key and ALL its component identities. Clear
// requires both a complete compromise lookup and successful role separation.
type KeyState uint8

const (
	Clear KeyState = iota + 1
	Blocked
	WrongRole
)

// Relation compares canonical public material, independently of its encoding.
// NewKey means no common components. SameKey takes precedence over partial reuse.
type Relation uint8

const (
	SameKey Relation = iota + 1
	NewKey
	SharedComponent
)

// Algorithm carries the exact registered name, plus the modulus size for RSA
// or named curve for ECDSA. Other parameter sets are part of the name.
type Algorithm struct {
	Name  string
	Bits  uint32
	Curve string
}

// Profile includes the exact final end-entity usages. Extended is the mask
// returned by ExtendedUsages. Zero means there is no EKU extension.
type Profile struct {
	Algorithm Algorithm
	Usage     x509.KeyUsage
	Extended  uint32
}

// Scope is an exact policy key. Names are validated, canonical identifiers
// owned by the authenticated adapter. Generation is a nonzero UUID in bytes.
// Subject is empty only for CRL publication. A revocation uses the exact
// historical issuer and subject, even when their profiles are no longer
// supported for issuance.
type Scope struct {
	Protocol    Protocol
	Provisioner string
	Population  string
	Generation  [16]byte
	Signer      Algorithm
	Subject     Profile
}

// IssuerState is the activation state of the generation.
type IssuerState uint8

const (
	Prepared IssuerState = iota + 1
	Active
	Restricted
	RevocationOnly
	Retired
)

// Link identifies the historical evidence verified by the trusted adapter.
// Exact and Overlap require corroborated order/leaf identifiers, no duplicates,
// a valid reservation and authorization of every identifier in the new order.
type Link uint8

const (
	NativeLink Link = iota + 1
	Exact
	Overlap
)

// CertificateStatus requires a verified revocation lookup. Validity dates
// and the compromise status of key material are independent of this status.
type CertificateStatus uint8

const (
	Current CertificateStatus = iota + 1
	Revoked
)

// Predecessor is present exactly when a native holder or replaces link was
// supplied. Never turn an invalid link into an absent one. Authorization by a
// compromised key alone cannot establish NativeLink. Key describes the
// predecessor independently from the requested target key.
type Predecessor struct {
	Link                Link
	Provisioner         string
	Account             string
	Generation          [16]byte
	Subject             Profile
	Relation            Relation
	Key                 KeyState
	NotBefore, NotAfter time.Time
	Status              CertificateStatus
}

// Request contains the final facts. Intent must be empty for ACME finalize,
// where the engine derives the operation. Authorized requires an authenticated
// active principal, verified assignment and a mandate bound to both object
// and operation. For ACME finalize the mandate must cover every operation
// derivable from these verified facts. A revocation requires a resolved,
// authenticated original issuance and its exact historical scope.
// SigningReady includes provider, engine, path, validity and role checks.
// LeafReady additionally requires the configured parent-status policy.
type Request struct {
	Scope                   Scope
	Intent                  Operation
	Proof                   Proof
	Account                 string
	Authorized              bool
	State                   IssuerState
	SigningReady, LeafReady bool
	SignerKey, Key          KeyState
	Previous                *Predecessor
	Now                     time.Time
}

// Permission preserves the distinction between omission and explicit refusal.
type Permission uint8

const (
	Inherit Permission = iota
	Allow
	Deny
)

// Rights assigns independent rights. An explicit denial is a ceiling at
// every level. Inheriting all levels grants nothing.
type Rights struct {
	Issue, Renew, Rekey, Revoke, PublishCRL Permission
}

// Status applies to one signature usage, never to the revocation record.
type Status uint8

const (
	Permitted Status = iota + 1
	ByException
	Forbidden
)

// Exception is an independently approved grant for the exact algorithm,
// usage, issuer, population, provisioner and operation. ReviewAt is an alert.
// EndsAt, when nonzero, is an exclusive UTC deadline.
type Exception struct {
	Scope                        Scope
	Operation                    Operation
	Approved                     bool
	Owner, Reason, RiskReference string
	ReviewAt, EndsAt             time.Time
}

// Policy is one resolved row, not a collection of independently allowed
// parameter lists. Its builder must reject duplicate rows and apply configured
// input limits. Signing by a restricted generation needs an explicit grant
// at Issuer. Recording a revocation uses the independent Revoke hierarchy.
// Grace is in whole seconds and must also fit the provisioner's entitlement.
type Policy struct {
	Scope                                   Scope
	Global, Provisioner, Population, Issuer Rights
	GraceSeconds, MaxGraceSeconds           int64
	AllowOverlap                            bool
	CertificateSigning, CRLSigning          Status
	Exception                               *Exception
	// Exceptions grants independent operations. It is mutually exclusive with
	// the historical Exception field. Omission preserves historical encoding.
	Exceptions []Exception `json:",omitempty"`
}

// Result has a nonempty operation only on success. Reason is a stable,
// redacted code. ReviewDue never grants a right or changes the operation.
type Result struct {
	Operation Operation
	Reason    string
	ReviewDue bool
}

// Allowed reports a positive decision. The zero value is not a grant.
func (r Result) Allowed() bool {
	return r.Operation != "" && r.Reason == ""
}
