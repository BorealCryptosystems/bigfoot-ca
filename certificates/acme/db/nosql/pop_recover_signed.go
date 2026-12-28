// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/smallstep/nosql"
)

// RecoverSignedPoPBatch reuses the exact traced DER. The callback must
// establish its presence in the authority store and verify the current
// provisioner before returning nil. It is never called under a PoP lock.
func (db *DB) RecoverSignedPoPBatch(ctx context.Context, now time.Time,
	start, count int,
	confirm func(context.Context, string, []*x509.Certificate) error,
) error {
	if db == nil || ctx == nil || now.IsZero() || confirm == nil || count <= 0 {
		return errors.New("invalid ACME PoP signed recovery request")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	db.popMu.Lock()
	capacity := db.popCapacity
	ready := db.popReady && !db.popPoisoned
	db.popMu.Unlock()
	if !ready || start < 0 || start >= capacity || count > capacity {
		return errors.New("ACME PoP reconciliation is required")
	}
	// An unresolved order keeps its own slot and must still fail startup.
	// Keep only the first failure, so a full batch of blocked orders cannot
	// grow the error or prevent later independent orders from making progress.
	var firstErr error
	for offset := 0; offset < count; offset++ {
		if err := ctx.Err(); err != nil {
			return errors.Join(firstErr, err)
		}
		db.popMu.Lock()
		ready = db.popReady && !db.popPoisoned && capacity == db.popCapacity
		db.popMu.Unlock()
		if !ready {
			return errors.Join(firstErr, errors.New("ACME PoP reconciliation is required"))
		}
		slot := (start + offset) % capacity
		if err := db.recoverSignedPoPSlot(ctx, now, slot, confirm); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if err := ctx.Err(); err != nil {
		return errors.Join(firstErr, err)
	}
	return firstErr
}

func (db *DB) recoverSignedPoPSlot(ctx context.Context, now time.Time,
	slot int, confirm func(context.Context, string, []*x509.Certificate) error,
) error {
	ref, err := db.readPoPSlot(slot)
	if nosql.IsErrNotFound(err) {
		return nil
	}
	if err != nil || ref.Version != 1 || ref.OrderID == "" {
		return errors.New("ACME PoP recovery slot is corrupt")
	}
	trace, err := db.readPoPTrace(ref.OrderID)
	if nosql.IsErrNotFound(err) {
		// ReconcilePoP validates the state of slots without a trace.
		return nil
	}
	if err != nil {
		return err
	}
	if trace.Phase != popTraceSigned && trace.Phase != popTraceStored {
		return nil
	}
	db.popMu.Lock()
	owned := db.popFinalizers[ref.OrderID] != ""
	db.popMu.Unlock()
	if owned {
		return nil
	}
	order, err := db.getPoPDBOrder(ctx, ref.OrderID)
	if err != nil || order.PoP == nil || !order.PoP.Valid() ||
		order.Status != acme.StatusProcessing ||
		trace.Slot != slot || trace.AccountID != order.AccountID ||
		trace.ProvisionerID != order.ProvisionerID ||
		order.Assignment == nil && !now.Before(order.ExpiresAt) {
		return errors.New("ACME PoP signed order requires incident repair")
	}
	if order.Assignment != nil {
		return nil
	}
	account, err := db.getPoPDBAccount(ctx, order.AccountID)
	if err != nil || account.Status != acme.StatusValid ||
		!accountMatchesPoPProvisioner(account, order.ProvisionerID,
			order.PoP) {
		return errors.New("ACME PoP signed account is no longer authorized")
	}
	chain, err := db.readPoPSignedChain(ref.OrderID, trace, order)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !db.PoPReady() {
		return errors.New("ACME PoP reconciliation is required")
	}
	if err := confirm(ctx, order.ProvisionerID, chain); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := db.stageStoredPoPOrder(ctx, order.AccountID,
		order.ProvisionerID, order.ID, "", chain, true); err != nil {
		return err
	}
	_, err = db.publishPoPCertificate(ctx,
		order.AccountID, order.ProvisionerID, order.ID, "",
		&acme.Certificate{
			AccountID: order.AccountID, OrderID: order.ID,
			Leaf: chain[0], Intermediates: chain[1:],
		}, true)
	return err
}

func (db *DB) readPoPSignedChain(orderID string, trace *popTrace,
	order *dbOrder,
) ([]*x509.Certificate, error) {
	return db.readPoPSignedChainContext(context.Background(), orderID, trace, order)
}

func (db *DB) readPoPSignedChainContext(ctx context.Context, orderID string, trace *popTrace,
	order *dbOrder,
) ([]*x509.Certificate, error) {
	data, err := db.getBoundedContext(ctx, popTraceDERTable, []byte(orderID),
		2*composite.MaxTransportChainDERBytes)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 ||
		len(data) > 2*composite.MaxTransportChainDERBytes ||
		sha256.Sum256(data) != trace.DERHash {
		return nil, errors.New("ACME PoP signed DER is absent or corrupt")
	}
	var encoded [][]byte
	if err := json.Unmarshal(data, &encoded); err != nil ||
		len(encoded) < 2 || len(encoded) > 32 {
		return nil, errors.New("ACME PoP signed chain format is invalid")
	}
	chain := make([]*x509.Certificate, 0, len(encoded))
	total := 0
	for _, der := range encoded {
		if len(der) == 0 ||
			len(der) > composite.MaxTransportChainDERBytes-total {
			return nil, errors.New("ACME PoP signed chain exceeds transport bound")
		}
		total += len(der)
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		chain = append(chain, cert)
	}
	binding, err := trace.serialBinding()
	if err != nil {
		return nil, err
	}
	stored, err := db.getBoundedContext(ctx, popTraceDERTable, trace.serialKey(), sha256.Size)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(binding, stored) {
		return nil, errors.New("ACME PoP serial reservation changed")
	}
	leaf := chain[0]
	key, err := mlkem.ParseSPKI(leaf.RawSubjectPublicKeyInfo)
	if err != nil || !trace.matchesOrder(order) || key.Profile() != order.PoP.Profile ||
		!bytes.Equal(leaf.RawSubjectPublicKeyInfo, order.PoP.SubjectSPKI) ||
		leaf.SerialNumber == nil || leaf.SerialNumber.String() != trace.Serial ||
		trace.Decision.IssuerFingerprint != sha256.Sum256(chain[1].Raw) ||
		leaf.IsCA ||
		leaf.KeyUsage != x509.KeyUsageKeyEncipherment ||
		composite.CheckKEMIssuer(leaf, chain[1]) != nil ||
		!popRecoveryIdentityMatches(order, leaf) {
		return nil, errors.New("ACME PoP signed certificate changed its order binding")
	}
	return chain, nil
}

func popRecoveryIdentityMatches(order *dbOrder, leaf *x509.Certificate) bool {
	if order == nil || leaf == nil || len(leaf.EmailAddresses) != 0 ||
		len(leaf.URIs) != 0 {
		return false
	}
	var names []string
	var ips []string
	for _, id := range order.Identifiers {
		switch id.Type {
		case acme.DNS:
			names = append(names, strings.ToLower(id.Value))
		case acme.IP:
			ip := net.ParseIP(id.Value)
			if ip == nil {
				return false
			}
			ips = append(ips, ip.String())
		case acme.PoP:
			if id.Value != "" {
				return false
			}
		default:
			return false
		}
	}
	actualNames := make([]string, 0, len(leaf.DNSNames))
	for _, name := range leaf.DNSNames {
		actualNames = append(actualNames, strings.ToLower(name))
	}
	actualIPs := make([]string, 0, len(leaf.IPAddresses))
	for _, ip := range leaf.IPAddresses {
		actualIPs = append(actualIPs, ip.String())
	}
	slices.Sort(names)
	slices.Sort(ips)
	slices.Sort(actualNames)
	slices.Sort(actualIPs)
	if !slices.Equal(names, actualNames) || !slices.Equal(ips, actualIPs) {
		return false
	}
	if leaf.Subject.CommonName == "" {
		return true
	}
	for _, name := range names {
		if strings.EqualFold(name, leaf.Subject.CommonName) {
			return true
		}
	}
	for _, ip := range ips {
		if parsed := net.ParseIP(leaf.Subject.CommonName); parsed != nil &&
			parsed.String() == ip {
			return true
		}
	}
	return false
}
