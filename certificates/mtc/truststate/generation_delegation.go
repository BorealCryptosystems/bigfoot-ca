// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/smallstep/nosql/database"
)

// GenerationWireRecord is the public response of the existing private trust
// update route. The payload retains its canonical representation and exact
// approved digest; transport metadata is not evidence of subtree validation.
type GenerationWireRecord struct {
	Identity [32]byte
	Version  uint64
	Digest   [32]byte
	Payload  []byte
}

// PrepareGenerationForPublication is for the explicitly trusted update
// authority itself. It performs all subtree validation locally, then binds
// the resulting generation to the independently approved service identity.
// Recipients can delegate to that authority; this method never delegates its
// own work or accepts a caller assertion that roots have been checked.
// serverCertificate is the actual configured public TLS leaf, not a private
// key. The serving endpoint must check the same identity before publication.
func (store *GenerationStore) PrepareGenerationForPublication(ctx context.Context, payload []byte,
	approval TrustTransitionApproval, evidence []byte, serverCertificate []byte, now time.Time,
) (*PreparedGeneration, error) {
	if store == nil || len(serverCertificate) == 0 || len(serverCertificate) > store.pair.configuration.maxPolicy ||
		!validGenerationServiceApproval(approval) {
		return nil, ErrState
	}
	leaf, err := x509.ParseCertificate(serverCertificate)
	if err != nil {
		return nil, err
	}
	origin, err := url.Parse(approval.Validation.Origin)
	if err != nil || leaf.VerifyHostname(origin.Hostname()) != nil || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) ||
		sha256.Sum256(leaf.RawSubjectPublicKeyInfo) != approval.ServiceSPKI {
		return nil, ErrState
	}
	return store.prepare(ctx, payload, approval, evidence, now,
		generationAssurance{Mode: generationValidationDelegated, SPKI: approval.ServiceSPKI}, generationProofsLocal)
}

func validGenerationServiceApproval(approval TrustTransitionApproval) bool {
	if approval.PolicyVersion == 0 || approval.Validation.Mode != "delegated" ||
		approval.Validation.Role != "subtree-validation-authority" || !generationHTTPSURL(approval.Validation.Origin, true) {
		return false
	}
	origin, err := url.Parse(approval.Validation.Origin)
	return err == nil && origin.Path == ""
}

// PrepareDelegatedGeneration consumes and closes an actual response obtained
// from a verifying HTTPS client. The SDK caller owns that client and must not
// fabricate response/TLS state from serialized input. The product transport
// supplies its own pinned, redirect-free mTLS client's response directly.
// The peer SPKI is checked before reading or decoding JSON, including on reused
// connections and resumed TLS sessions. Invalid delegated input cannot install trust.
// Authenticated contradictions can still freeze an installed log.
func (store *GenerationStore) PrepareDelegatedGeneration(ctx context.Context, response *http.Response,
	approval TrustTransitionApproval, evidence []byte, now time.Time, maxResponseBytes int64,
) (prepared *PreparedGeneration, resultErr error) {
	if response == nil || response.Body == nil {
		return nil, ErrState
	}
	closeBody := sync.OnceValue(response.Body.Close)
	defer func() {
		if err := closeBody(); err != nil {
			prepared = nil
			resultErr = errors.Join(resultErr, err)
		}
	}()
	if store == nil || ctx == nil || now.IsZero() || !validGenerationServiceApproval(approval) ||
		maxResponseBytes <= 0 || maxResponseBytes > 2*database.MaxBoundedGetValueBytes+4096 ||
		response.StatusCode != http.StatusOK || response.Request == nil || response.Request.URL == nil {
		return nil, ErrState
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	request := response.Request
	if request.Method != http.MethodGet || request.URL.Scheme+"://"+request.URL.Host != approval.Validation.Origin ||
		request.URL.Path != "/internal/mtc/trust/state" || request.URL.EscapedPath() != request.URL.Path ||
		request.URL.RawQuery != "" || request.URL.ForceQuery || request.URL.User != nil || request.URL.Fragment != "" {
		return nil, ErrState
	}
	connection := response.TLS
	if connection == nil || connection.Version < tls.VersionTLS13 || !connection.HandshakeComplete ||
		len(connection.PeerCertificates) == 0 || len(connection.VerifiedChains) == 0 || len(connection.VerifiedChains[0]) == 0 ||
		connection.PeerCertificates[0] == nil || connection.VerifiedChains[0][0] == nil ||
		!bytes.Equal(connection.PeerCertificates[0].Raw, connection.VerifiedChains[0][0].Raw) ||
		sha256.Sum256(connection.PeerCertificates[0].RawSubjectPublicKeyInfo) != approval.ServiceSPKI {
		return nil, ErrState
	}
	stop := context.AfterFunc(ctx, func() { _ = closeBody() })
	defer stop()
	data, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil {
		return nil, errors.Join(err, ctx.Err())
	}
	if int64(len(data)) > maxResponseBytes {
		return nil, ErrLimit
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var wire GenerationWireRecord
	if err := decodeCanonicalGenerationJSONBounded(bytes.TrimSuffix(data, []byte{'\n'}), int(maxResponseBytes),
		2*database.MaxBoundedGetValueBytes+4096, &wire); err != nil {
		return nil, errors.Join(ErrState, err)
	}
	if wire.Identity != store.pair.anchor.identity || wire.Version != approval.PolicyVersion || wire.Digest != approval.Digest ||
		sha256.Sum256(wire.Payload) != wire.Digest {
		return nil, ErrState
	}
	return store.prepare(ctx, wire.Payload, approval, evidence, now,
		generationAssurance{Mode: generationValidationDelegated, SPKI: approval.ServiceSPKI}, generationProofsDelegated)
}

// PublicationSnapshot reads a coherent generation certified by this exact
// configured update authority. A changed service key or origin cannot silently
// publish the old authority's results. The HTTP handler passes its configured
// TLS identity. Recipients independently verify the real connection and,
// for continuity, the validation target in each approved log with retained roots.
func (store *GenerationStore) PublicationSnapshot(ctx context.Context, origin string, serviceSPKI [32]byte, now time.Time) (GenerationWireRecord, error) {
	if store == nil {
		return GenerationWireRecord{}, ErrState
	}
	_, current, document, err := store.currentDocument(ctx, now)
	if err != nil {
		return GenerationWireRecord{}, err
	}
	if document.Validation.Mode != "delegated" ||
		document.Validation.Origin != origin || current.security.Assurance.SPKI != serviceSPKI {
		return GenerationWireRecord{}, ErrState
	}
	for _, h := range current.security.Heads {
		if h.frozen() && h.Log >= document.LogRange.First && h.Log <= document.LogRange.Last {
			return GenerationWireRecord{}, ErrDivergence
		}
	}
	return GenerationWireRecord{Identity: current.security.Identity, Version: current.policy.Version,
		Digest: current.policy.Digest, Payload: current.policy.Payload}, nil
}
