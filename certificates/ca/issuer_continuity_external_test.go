// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

type continuityExternalPair struct {
	Name       string   `json:"name"`
	Profile    string   `json:"profile"`
	Generation string   `json:"generation"`
	Root       string   `json:"root"`
	Issuer     string   `json:"issuer"`
	ParentCRL  string   `json:"parent_crl"`
	Chain      string   `json:"chain"`
	Server     string   `json:"server"`
	Client     string   `json:"client"`
	ServerKey  string   `json:"server_key"`
	ClientKey  string   `json:"client_key"`
	List       string   `json:"list"`
	Revoked    string   `json:"revoked_list,omitempty"`
	Serials    []string `json:"serials"`
	Leaves     []string `json:"leaf_sha256"`
}

func continuityExternalDigest(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

func exportContinuityExternalPair(t *testing.T, directory, name, subjectProfile string, e continuityExternalIssuer, client transitionClient) (continuityExternalPair, []observedLeaf) {
	t.Helper()
	pair := continuityExternalPair{
		Name: name, Profile: subjectProfile, Generation: e.spec.Path.Generation.String(),
		Root: name + "-root.pem", Issuer: name + "-issuer.pem", ParentCRL: name + "-parent.crl.pem",
		Chain: name + "-chain.pem", Server: name + "-server.pem", Client: name + "-client.pem",
		ServerKey: name + "-server.key", ClientKey: name + "-client.key", List: name + ".crl.pem",
	}
	continuityExternalPEM(t, directory, pair.Root, "CERTIFICATE", e.parent.Raw)
	continuityExternalPEM(t, directory, pair.Issuer, "CERTIFICATE", e.cert.Raw)
	chain := [][]byte{e.cert.Raw}
	for i := len(e.intermediates) - 1; i >= 0; i-- {
		chain = append(chain, e.intermediates[i])
	}
	continuityExternalPEM(t, directory, pair.Chain, "CERTIFICATE", chain...)
	continuityExternalPEM(t, directory, pair.ParentCRL, "X509 CRL", e.parentCRL)
	var leaves []observedLeaf
	for _, files := range [][2]string{{pair.Server, pair.ServerKey}, {pair.Client, pair.ClientKey}} {
		key := continuityExternalKey(t, subjectProfile)
		leaf := client.issueContinuityExternal(t, key, e.spec.Path.Generation, http.StatusCreated)
		require.Equal(t, e.cert.Raw, leaf.issuer.Raw)
		require.Equal(t, []string{e.url}, leaf.cert.CRLDistributionPoints)
		continuityExternalPEM(t, directory, files[0], "CERTIFICATE", leaf.cert.Raw)
		block, err := pemutil.Serialize(key, pemutil.WithPKCS8(true))
		require.NoError(t, err)
		// Synthetic peer keys exist only in the private disposable fixture.
		// They are never copied to the public qualification proof directory.
		require.NoError(t, os.WriteFile(filepath.Join(directory, files[1]), pem.EncodeToMemory(block), 0600))
		pair.Serials = append(pair.Serials, leaf.cert.SerialNumber.String())
		pair.Leaves = append(pair.Leaves, continuityExternalDigest(leaf.cert.Raw))
		leaves = append(leaves, leaf)
	}
	continuityExternalPEM(t, directory, pair.List, "X509 CRL", client.readList(t, e.transitionIssuer))
	return pair, leaves
}

// This integration test adds only the missing independent peer validation.
// Existing DN, conversion, maintenance and interruption suites are not rerun.
// Both hierarchies use actual CA HTTP issuance, the runtime and a nosql store.
func TestIssuerContinuityExternalPeers(t *testing.T) {
	runner := os.Getenv("BIGFOOT_CONTINUITY_CLIENT_RUNNER")
	proof := os.Getenv("BIGFOOT_CONTINUITY_PROOF")
	if runner == "" || proof == "" {
		t.Skip("requires the pinned external continuity peer runner and proof directory")
	}
	for _, indirect := range []bool{false, true} {
		name := "direct"
		if indirect {
			name = "external-parent"
		}
		t.Run(name, func(t *testing.T) {
			cfg := budgetAuthorityConfig(t)
			cfg.AuthorityConfig.Template = &config.ASN1DN{}
			native, acme, public := budgetListener(t), budgetListener(t), budgetListener(t)
			cfg.Address, cfg.InsecureAddress = native.Addr().String(), public.Addr().String()
			cfg.CRL = &config.CRLConfig{Enabled: true, CacheDuration: &provisioner.Duration{Duration: time.Hour}}
			require.Equal(t, boundProvisioner, enableBoundOrders(t, cfg, acme))
			signer := transitionSigner(t, cfg)
			prov := cfg.AuthorityConfig.Provisioners[len(cfg.AuthorityConfig.Provisioners)-1].(*provisioner.JWK)
			prov.SignaturePolicy.AllowedProfiles = append(prov.SignaturePolicy.AllowedProfiles, "SLH-DSA-SHA2-128f")
			profiles := []string{"ECDSA", "ML-DSA-65", "SLH-DSA-SHA2-128f"}
			first := newContinuityExternalIssuer(t, profiles[0], "e1", cfg.InsecureAddress, indirect)
			fixture := transitionSite(t, first.transitionIssuer)
			fixture.openTransition(t, cfg, nil)
			first.registerExternal(t, fixture.store)
			active := []transitionIssuer{first.transitionIssuer}
			subjects := []decision.Algorithm{{Name: "ML-DSA-65"}, {Name: "SLH-DSA-SHA2-128f"}}
			// Mixed leaves remain live after their issuance permission is withdrawn.
			// Keep their exact recording grants through every later transition.
			fixture.revocationSubjects = subjects
			fixture.transitionRights(t, active, first.spec.CRLScope, decision.Rights{Issue: decision.Allow}, subjects...)
			instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true), WithIssuerService(fixture.service))
			require.NoError(t, err)
			roots := serveBudgetListener(t, instance, instance.srv, native)
			serveBudgetListener(t, instance, instance.acmeSrv, acme)
			serveBudgetListener(t, instance, instance.insecureSrv, public)
			client := newTransitionClient(t, cfg, roots, signer)
			directory := t.TempDir()
			var pairs []continuityExternalPair
			pair, firstLeaves := exportContinuityExternalPair(t, directory, "e1", profiles[0], first, client)
			pairs = append(pairs, pair)
			mixed, _ := exportContinuityExternalPair(t, directory, "mixed", profiles[1], first, client)
			pairs = append(pairs, mixed)
			mixedSLH, _ := exportContinuityExternalPair(t, directory, "mixed-slh", profiles[2], first, client)
			pairs = append(pairs, mixedSLH)
			issuers := []continuityExternalIssuer{first}
			for i, label := range []string{"e3", "e4"} {
				next := newContinuityExternalIssuer(t, profiles[i+1], label, cfg.InsecureAddress, indirect)
				next.registerExternal(t, fixture.store)
				active = append(active, next.transitionIssuer)
				fixture.transitionRights(t, active, next.spec.CRLScope, decision.Rights{Issue: decision.Allow})
				pair, _ := exportContinuityExternalPair(t, directory, label, profiles[i+1], next, client)
				pairs = append(pairs, pair)
				issuers = append(issuers, next)
			}
			// A new parent at constant issuer key changes the path version only.
			// The old leaf is also checked against this genuinely alternative path.
			recertified := issuers[1].recertify(t, issuers[2], fixture.store)
			active[1] = recertified.transitionIssuer
			fixture.transitionRights(t, active, registry.Digest{}, decision.Rights{Issue: decision.Allow})
			recert, _ := exportContinuityExternalPair(t, directory, "e3-recert", profiles[1], recertified, client)
			pairs = append(pairs, recert)
			alternative := recert
			alternative.Name = "e3-alternative"
			alternative.Server, alternative.ServerKey = pairs[3].Server, pairs[3].ServerKey
			alternative.Client, alternative.ClientKey = pairs[3].Client, pairs[3].ClientKey
			alternative.Serials, alternative.Leaves = pairs[3].Serials, pairs[3].Leaves
			pairs = append(pairs, alternative)
			// A PQ issuer cross-certified by the classical path remains mixed.
			crossed := issuers[2].recertify(t, first, fixture.store)
			active[2] = crossed.transitionIssuer
			fixture.transitionRights(t, active, registry.Digest{}, decision.Rights{Issue: decision.Allow})
			cross, _ := exportContinuityExternalPair(t, directory, "e4-cross", profiles[2], crossed, client)
			pairs = append(pairs, cross)
			otherLists := [][]byte{client.readList(t, active[1]), client.readList(t, active[2])}
			// Existing generations remain valid while the new default changes.
			// Removing issuance rights does not replace the original CRL URL.
			active[0].spec.State = decision.RevocationOnly
			fixture.transitionRights(t, active, registry.Digest{}, decision.Rights{Issue: decision.Allow})
			client.issueContinuityExternal(t, transitionKey(t, false), first.spec.Path.Generation, http.StatusForbidden)
			for _, leaf := range firstLeaves {
				client.revoke(t, leaf)
			}
			require.NoError(t, instance.auth.ScopedLists().Publish(t.Context(), first.spec.CRLScope))
			pairs[0].Revoked = "e1-revoked.crl.pem"
			continuityExternalPEM(t, directory, pairs[0].Revoked, "X509 CRL", client.readList(t, first.transitionIssuer))
			for i, before := range otherLists {
				require.Equal(t, before, client.readList(t, active[i+1]), "other population CRL changed")
			}
			manifest := struct {
				Authority string                   `json:"authority"`
				Hierarchy string                   `json:"hierarchy"`
				Pairs     []continuityExternalPair `json:"pairs"`
			}{fixture.store.AuthorityID().String(), name, pairs}
			require.NotEqual(t, uuid.Nil.String(), manifest.Authority)
			raw, err := json.MarshalIndent(manifest, "", "  ")
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(filepath.Join(directory, "manifest.json"), raw, 0600))
			command := exec.CommandContext(t.Context(), "python3", "-B", runner, directory, filepath.Join(proof, name))
			command.Env = append(os.Environ(), "PYTHONHASHSEED=0")
			output, err := command.CombinedOutput()
			t.Log(string(output))
			require.NoError(t, err)
			require.NoError(t, instance.Stop())
		})
	}
}
