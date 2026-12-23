// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"crypto/sha256"
	"net/http"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
)

func TestPoPTermination(t *testing.T) {
	for _, scenario := range []string{"account", "proof", "identifier", "challenge", "foreign", "unexpired", "reserved", "engaged", "lost-claim-response", "expired-engaged", "expired-reserved", "removed-policy"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := context.Background()
			db := newEABAccountTestDB(t)
			if err := db.ConfigurePoP(1, 1, 32<<10); err != nil {
				t.Fatal(err)
			}
			if err := db.ReconcilePoP(ctx, time.Now()); err != nil {
				t.Fatal(err)
			}
			account := &acme.Account{Status: acme.StatusValid, Key: newPoPAccountKey(t), ProvisionerID: "provisioner", ProvisionerName: "provisioner"}
			decision := testPoPDecision()
			if scenario == "removed-policy" {
				administration := newAdminPoPRevision(t, db)
				account.ProvisionerID = administration.ProvisionerID
				decision = administration.Decision
			}
			if err := db.CreateAccount(ctx, account); err != nil {
				t.Fatal(err)
			}
			expires := time.Now().Add(time.Hour)
			order, auths, _ := prepareK04MaintenanceOrder(t, account.ID, expires)
			order.PoP.AccountKeyID = poPKeyID(t, account.Key)
			order.ProvisionerID = account.ProvisionerID
			proof := make([]byte, sha256.Size)
			proof[0] = 1
			verifier := sha256.Sum256(proof)
			if err := db.CreatePoPOrder(ctx, order, auths, verifier); err != nil {
				t.Fatal(err)
			}
			dns, az := auths[0], auths[1]
			response := *dns.Challenges[0]
			response.AuthorizationID = dns.ID
			preserveProof := false
			signed := scenario == "engaged" || scenario == "expired-engaged" || scenario == "lost-claim-response"
			reserved := scenario == "reserved" || scenario == "expired-reserved" || scenario == "removed-policy"
			switch scenario {
			case "account":
				account.Status = acme.StatusDeactivated
				if err := db.UpdateAccount(ctx, account); err != nil {
					t.Fatal(err)
				}
			case "challenge":
				response.Status = acme.StatusInvalid
				if err := db.UpdateChallenge(ctx, &response); err != nil {
					t.Fatal(err)
				}
			case "foreign":
				dns.AccountID = "different-account"
				dns.Status = acme.StatusDeactivated
				if err := db.UpdateAuthorization(ctx, dns); err == nil {
					t.Fatal("foreign authorization change accepted")
				}
				preserveProof = true
			case "unexpired":
				dns.Status = acme.StatusInvalid
				if err := db.UpdateExpiredAuthorization(ctx, dns); err == nil {
					t.Fatal("premature expiry accepted")
				}
				preserveProof = true
			case "proof", "identifier":
				target := dns
				if scenario == "proof" {
					target = az
				}
				target.Status = acme.StatusDeactivated
				if err := db.UpdateAuthorization(ctx, target); err != nil {
					t.Fatal(err)
				}
			default:
				response.Status = acme.StatusValid
				if err := db.UpdateChallenge(ctx, &response); err != nil {
					t.Fatal(err)
				}
				if _, err := db.VerifyPoPChallenge(ctx, account, az.ID, az.Challenges[0].ID, proof); err != nil {
					t.Fatal(err)
				}
				token, err := db.BeginPoPFinalizer(ctx, order.ID)
				if err != nil {
					t.Fatal(err)
				}
				defer db.EndPoPFinalizer(order.ID, token)
				if _, err := db.ReservePoPOrder(ctx, account.ID, order.ProvisionerID, order.ID, token); err == nil {
					t.Fatal("missing decision accepted")
				}
				ctx = casapi.WithKEMIssuanceDecision(ctx, decision)
				if _, err := db.ReservePoPOrder(ctx, account.ID, order.ProvisionerID, order.ID, token); err != nil {
					t.Fatal(err)
				}
				if scenario == "removed-policy" {
					if err := db.db.Del([]byte("provisioners"), []byte(order.ProvisionerID)); err != nil {
						t.Fatal(err)
					}
					if err := db.ClaimPoPSigning(ctx, account.ID, order.ProvisionerID, order.ID, token); err == nil {
						t.Fatal("deleted policy permitted signing")
					}
					pending, err := db.readPoPTrace(order.ID)
					if err != nil || pending.Phase != popTraceReserved || pending.Engaged {
						t.Fatalf("stale policy crossed signing boundary: %v", err)
					}
				}
				altered := decision
				altered.Serial = "2"
				if err := db.ClaimPoPSigning(casapi.WithKEMIssuanceDecision(ctx, altered), account.ID, order.ProvisionerID, order.ID, token); err == nil {
					t.Fatal("different decision accepted")
				}
				if scenario == "lost-claim-response" {
					store := db.db
					db.db = &transactionReportedAfterCommit{DB: store}
					err := db.ClaimPoPSigning(ctx, account.ID, order.ProvisionerID, order.ID, token)
					db.db = store
					if err == nil {
						t.Fatal("uncertain signing claim reported success")
					}
				} else if signed {
					if err := db.ClaimPoPSigning(ctx, account.ID, order.ProvisionerID, order.ID, token); err != nil {
						t.Fatal(err)
					}
				}
				if signed {
					// If the caller lost the claim response it may try to abort.
					// The committed trace must prevent both abort and a second claim.
					if err := db.AbortPoPOrder(ctx, account.ID, order.ProvisionerID, order.ID, token); err == nil {
						t.Fatal("aborted a committed signing claim")
					}
					trace, err := db.readPoPTrace(order.ID)
					if err != nil || trace.Phase != popTraceEngaged || !trace.Engaged {
						t.Fatalf("abort changed the signing claim: %v", err)
					}
					current, err := db.GetOrder(ctx, order.ID)
					if err != nil || current.Status != acme.StatusProcessing || current.CertificateID != "" {
						t.Fatalf("abort changed the processing order: %v", err)
					}
					err = db.ClaimPoPSigning(ctx, account.ID, order.ProvisionerID, order.ID, token)
					problem, ok := err.(*acme.Error)
					if !ok || problem.StatusCode() != http.StatusForbidden ||
						problem.Type != "urn:ietf:params:acme:error:orderNotReady" {
						t.Fatalf("unexpected repeated claim result: %v", err)
					}
				}
				if scenario == "expired-engaged" || scenario == "expired-reserved" {
					if err := db.SweepPoP(ctx, expires.Add(time.Minute)); err != nil {
						t.Fatal(err)
					}
				} else {
					dns.Status = acme.StatusDeactivated
					if err := db.UpdateAuthorization(ctx, dns); err != nil {
						t.Fatal(err)
					}
				}
				if err := db.ClaimPoPSigning(ctx, account.ID, order.ProvisionerID, order.ID, token); err == nil {
					t.Fatal("claim accepted after termination")
				}
			}
			if preserveProof {
				assertK04PendingProof(t, db, order, az.ID, az.Challenges[0].ID, verifier[:])
				return
			}
			current, err := db.GetOrder(ctx, order.ID)
			if err != nil || current.Status != acme.StatusInvalid || current.CertificateID != "" {
				t.Fatalf("nonterminal order after deactivation: %v", err)
			}
			challenge, err := db.getPoPDBChallenge(ctx, az.Challenges[0].ID)
			if err != nil || len(challenge.PoPVerifier) != 0 || challenge.Error != nil || !signed && !reserved && challenge.Status != acme.StatusInvalid {
				t.Fatalf("pending verifier retained or spurious proof failure: %v", err)
			}
			index, err := db.readPoPCapacityIndex()
			if err != nil {
				t.Fatal(err)
			}
			if signed {
				if !index.Members[order.ID].Incident || index.Members[order.ID].Active || index.AccountCounts[account.ID] != 1 {
					t.Fatal("incident capacity lost")
				}
				trace, err := db.readPoPTrace(order.ID)
				if err != nil || trace.Phase != popTraceIncident || trace.Decision != testPoPDecision() {
					t.Fatalf("incident decision lost: %v", err)
				}
			} else if len(index.Members) != 0 {
				t.Fatal("unused slot retained")
			}
		})
	}
}
