// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancetest"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/poprepair"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/smallstep/nosql"
)

type k04CrashMarker struct {
	Phase    string            `json:"phase"`
	OrderID  string            `json:"orderID"`
	Serial   string            `json:"serial,omitempty"`
	LeafHash [sha256.Size]byte `json:"leafHash,omitempty"`
}

type k04CrashDB struct {
	*acmeNoSQL.DB
	phase     string
	directory string
}

func (s *k04CrashDB) signal(phase, orderID string,
	leaf *x509.Certificate,
) {
	if crashCut(s.phase) != phase {
		return
	}
	marker := k04CrashMarker{Phase: s.phase, OrderID: orderID}
	if leaf != nil {
		marker.Serial = leaf.SerialNumber.String()
		marker.LeafHash = sha256.Sum256(leaf.Raw)
	}
	encoded, err := json.Marshal(marker)
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(s.directory, "phase.json"),
		encoded, 0600); err != nil {
		panic(err)
	}
	select {}
}

func (s *k04CrashDB) ReservePoPOrder(ctx context.Context,
	accountID, provisionerID, orderID, token string,
) (*acme.Order, error) {
	s.signal("before-reserved", orderID, nil)
	order, err := s.DB.ReservePoPOrder(ctx, accountID,
		provisionerID, orderID, token)
	if err == nil {
		s.signal("reserved", orderID, nil)
	}
	return order, err
}

func (s *k04CrashDB) StageSignedPoPOrder(ctx context.Context,
	accountID, provisionerID, orderID, token string,
	chain []*x509.Certificate,
) error {
	s.signal("before-trace", orderID, chain[0])
	if s.phase == "late-signature" {
		if err := s.DB.SweepPoP(ctx, time.Now().Add(48*time.Hour)); err != nil {
			return err
		}
		if err := s.DB.StageSignedPoPOrder(ctx, accountID, provisionerID, orderID, token, chain); err == nil {
			return errors.New("late signature allowed authority publication")
		}
		s.signal("late-signature", orderID, chain[0])
	}
	if err := s.DB.StageSignedPoPOrder(ctx, accountID,
		provisionerID, orderID, token, chain); err != nil {
		return err
	}
	s.signal("mixed-signed", orderID, chain[0])
	s.signal("signed", orderID, chain[0])
	return nil
}

func (s *k04CrashDB) StageStoredPoPOrder(ctx context.Context,
	accountID, provisionerID, orderID, token string,
	chain []*x509.Certificate,
) error {
	if instrumentCrashSignatures() {
		recordCrashEvent(s.directory, "authority-stored")
	}
	s.signal("before-stored", orderID, chain[0])
	if s.phase == "late-storage" {
		if err := s.DB.SweepPoP(ctx, time.Now().Add(48*time.Hour)); err != nil {
			return err
		}
		if err := s.DB.StageStoredPoPOrder(ctx, accountID, provisionerID, orderID, token, chain); err == nil {
			return errors.New("late storage allowed ACME publication")
		}
		s.signal("late-storage", orderID, chain[0])
	}
	if err := s.DB.StageStoredPoPOrder(ctx, accountID,
		provisionerID, orderID, token, chain); err != nil {
		return err
	}
	s.signal("stored", orderID, chain[0])
	return nil
}

func (s *k04CrashDB) PublishPoPCertificate(ctx context.Context,
	accountID, provisionerID, orderID, token string,
	certificate *acme.Certificate,
) (*acme.Order, error) {
	s.signal("before-published", orderID, certificate.Leaf)
	order, err := s.DB.PublishPoPCertificate(ctx, accountID,
		provisionerID, orderID, token, certificate)
	if err == nil {
		if instrumentCrashSignatures() {
			recordCrashEvent(s.directory, "published")
		}
		s.signal("published", orderID, certificate.Leaf)
	}
	return order, err
}

func TestK04ProcessKillChild(t *testing.T) {
	if os.Getenv("BIGFOOT_TEST_POP_CRASH_DIR") == "" {
		t.Skip("helper process")
	}
	driver := os.Getenv("BIGFOOT_TEST_POP_CRASH_DRIVER")
	if driver != "bbolt" && driver != "badgerv1" && driver != "badgerv2" {
		t.Fatal("invalid crash driver")
	}
	profile := mlkem.MLKEM512
	if mixedCrashIssuer(os.Getenv("BIGFOOT_TEST_POP_CRASH_PHASE")) {
		profile = mixedPoPKEM
	}
	testPoPRealACMEIssuance(t, driver, profile,
		false, false, false, false, false, false)
	t.Fatal("child completed without reaching the selected crash phase")
}

func TestK04RealProcessKillAcrossIssuancePhases(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		phases := []string{
			"before-reserved", "reserved", "before-trace", "signed", "before-stored",
			"stored", "before-published", "published", "late-signature", "late-storage", "mixed-signed",
		}
		if instrumentCrashSignatures() {
			// Late completion and late storage already induce expiry. The
			// mixed-signed position is the same as signed in this overlay.
			for _, cut := range []string{
				"before-reserved", "reserved", "engaged", "between", "before-trace",
				"signed", "before-stored", "stored", "before-published", "published",
			} {
				for _, reason := range []string{"expiry", "authorization", "account"} {
					phases = append(phases, cut+"-"+reason)
				}
			}
		}
		for _, phase := range phases {
			t.Run(driver+"/"+phase, func(t *testing.T) {
				directory := t.TempDir()
				maintenancetest.PrivateDirectory(t, directory)
				command := exec.Command(os.Args[0],
					"-test.run=^TestK04ProcessKillChild$", "-test.count=1")
				command.Env = append(os.Environ(),
					"BIGFOOT_TEST_POP_CRASH_DIR="+directory,
					"BIGFOOT_TEST_POP_CRASH_DRIVER="+driver,
					"BIGFOOT_TEST_POP_CRASH_PHASE="+phase,
				)
				var output bytes.Buffer
				command.Stdout = &output
				command.Stderr = &output
				if err := command.Start(); err != nil {
					t.Fatal(err)
				}
				finished := make(chan error, 1)
				go func() { finished <- command.Wait() }()
				var marker k04CrashMarker
				deadline := time.NewTimer(30 * time.Second)
				defer deadline.Stop()
				poll := time.NewTicker(20 * time.Millisecond)
				defer poll.Stop()
			wait:
				for {
					select {
					case err := <-finished:
						t.Fatalf("child exited before phase %s: %v; %s",
							phase, err, output.String())
					case <-deadline.C:
						_ = command.Process.Kill()
						<-finished
						t.Fatalf("child did not reach phase %s; %s",
							phase, output.String())
					case <-poll.C:
						encoded, err := os.ReadFile(filepath.Join(directory, "phase.json"))
						if err == nil && json.Unmarshal(encoded, &marker) == nil &&
							marker.Phase == phase && marker.OrderID != "" {
							break wait
						}
					}
				}
				if err := command.Process.Kill(); err != nil {
					t.Fatalf("could not kill child at %s: %v", phase, err)
				}
				if err := <-finished; err == nil {
					t.Fatal("child exited cleanly instead of being killed")
				}
				if instrumentCrashSignatures() {
					checkCrashCounters(t, directory, phase, false)
					t.Setenv("BIGFOOT_TEST_POP_CRASH_DIR", directory)
					t.Setenv("BIGFOOT_TEST_POP_STAGE", "recovery")
				}
				verifyK04CrashOutcome(t, driver, phase, directory, marker)
				if instrumentCrashSignatures() {
					checkCrashCounters(t, directory, phase, true)
				}
			})
		}
	}
}

func verifyK04CrashOutcome(t *testing.T, driver, phase, directory string,
	marker k04CrashMarker,
) {
	t.Helper()
	var acmeOptions []nosql.Option
	if driver != "bbolt" {
		acmeOptions = append(acmeOptions,
			nosql.WithBadgerFileLoadingMode(nosql.BadgerFileIO))
	}
	store, err := nosql.New(driver, filepath.Join(directory, "acme.db"),
		acmeOptions...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	configuration, err := config.LoadConfiguration("../../ca/testdata/ca.json")
	if err != nil {
		t.Fatal(err)
	}
	secrets, err := filepath.Abs("../../ca/testdata/secrets")
	if err != nil {
		t.Fatal(err)
	}
	configuration.Root = []string{filepath.Join(secrets, "root_ca.crt")}
	configuration.IntermediateCert = filepath.Join(secrets, "intermediate_ca.crt")
	configuration.IntermediateKey = filepath.Join(secrets, "intermediate_ca_key")
	configuration.FederatedRoots = []string{filepath.Join(secrets, "federated_ca.crt")}
	profile := mlkem.MLKEM512
	if mixedCrashIssuer(phase) {
		profile = mixedPoPKEM
		// Only the previous public root survives this issuer change. The
		// recovery authority has no access to the earlier signing secret.
		configuration.Root = append(configuration.Root, filepath.Join(directory, "mixed-root.crt"))
	}
	configuration.AuthorityConfig.Provisioners = append(
		configuration.AuthorityConfig.Provisioners,
		poPIssuanceProvisioner(profile),
	)
	authorityConfig := &db.Config{
		Type: driver, DataSource: filepath.Join(directory, "authority.db"),
	}
	if driver != "bbolt" {
		authorityConfig.BadgerFileLoadingMode = nosql.BadgerFileIO
	}
	authorityStore, err := db.New(authorityConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = authorityStore.Shutdown() })
	session, err := poprepair.Start(store, authorityStore.(*db.DB).DB,
		authorityStore.(*db.DB), driver,
		filepath.Join(directory, "acme.db"),
		filepath.Join(directory, "authority.db"),
		filepath.Join(directory, "backup"), 4, 4, 32<<10)
	if err != nil {
		t.Fatal(err)
	}
	acmeDB := session.ACME
	a, err := authority.New(configuration, authority.WithDatabase(authorityStore))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.CloseForReload)
	diagnosis, err := session.Diagnose(context.Background(), marker.OrderID,
		time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if instrumentCrashSignatures() && isInvalidatedCut(phase) {
		checkInvalidatedCut(t, phase, session, marker, authorityStore.(*db.DB), a)
		return
	}
	wantAction := "recover-signed"
	if phase == "late-signature" {
		wantAction = "conserve"
	} else if phase == "late-storage" {
		wantAction = "resolve-incident"
	} else if phase == "reserved" {
		wantAction = "invalidate-reserved"
	} else if phase == "before-reserved" || phase == "before-trace" ||
		phase == "published" {
		wantAction = "conserve"
	}
	if diagnosis.State.Action != wantAction {
		t.Fatalf("offline diagnosis action at %s = %s, want %s",
			phase, diagnosis.State.Action, wantAction)
	}
	if phase == "late-signature" || phase == "late-storage" {
		if diagnosis.State.OrderStatus != acme.StatusInvalid || diagnosis.State.DERHash == [sha256.Size]byte{} ||
			diagnosis.State.Serial != marker.Serial || diagnosis.State.ACMEPublished || diagnosis.State.AuthorityStored != (phase == "late-storage") {
			t.Fatal("late signing result lost or published an ACME certificate")
		}
	}
	if phase == "signed" || phase == "mixed-signed" {
		if _, err := authorityStore.GetCertificate(marker.Serial); !nosql.IsErrNotFound(err) {
			t.Fatalf("certificate was stored before the authority stage: %v", err)
		}
	}
	if wantAction != "conserve" {
		if err := session.Apply(context.Background(), marker.OrderID,
			"0000000000000000000000000000000000000000000000000000000000000000",
			time.Now(), a.ConfirmKEMPoPStored); err == nil {
			t.Fatal("offline repair accepted a wrong confirmation")
		}
		if err := session.Apply(context.Background(), marker.OrderID,
			diagnosis.Confirmation, time.Now(),
			a.ConfirmKEMPoPStored); err != nil {
			t.Fatalf("offline repair of %s: %v", phase, err)
		}
	}
	if err := acmeDB.ReconcilePoP(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	order, err := acmeDB.GetOrder(context.Background(), marker.OrderID)
	if err != nil {
		t.Fatal(err)
	}
	if phase == "late-signature" || phase == "late-storage" {
		if order.Status != acme.StatusInvalid || order.CertificateID != "" {
			t.Fatal("offline repair revived an invalid order")
		}
		if _, err := acmeDB.GetCertificate(context.Background(), "pop-"+order.ID); err == nil {
			t.Fatal("offline repair published late DER")
		}
		if _, err := store.Get([]byte("acme_pop_trace_der"), []byte("serial/"+marker.Serial)); err != nil {
			t.Fatal("offline repair lost the serial reservation")
		}
		if _, err := store.Get([]byte("acme_pop_trace_der"), []byte(order.ID)); err != nil {
			t.Fatal("offline repair lost the signed DER")
		}
		if phase == "late-storage" {
			if _, err := store.Get([]byte("acme_pop_trace_der"), []byte("resolved/"+order.ID)); err != nil {
				t.Fatal("offline repair lost the incident receipt")
			}
			archived, err := session.Diagnose(t.Context(), marker.OrderID, time.Now())
			if err != nil || archived.State.Phase != "resolved-v3" || archived.State.Action != "conserve" ||
				archived.State.DERHash != diagnosis.State.DERHash || archived.State.Serial != marker.Serial ||
				!archived.State.AuthorityStored || archived.State.ACMEPublished ||
				archived.State.OrderStatus != acme.StatusInvalid {
				t.Fatalf("resolved receipt does not establish the authority-only result: %v", err)
			}
			if err := session.Apply(t.Context(), marker.OrderID, diagnosis.Confirmation, time.Now(), a.ConfirmKEMPoPStored); err == nil {
				t.Fatal("replayed incident resolution")
			}
		}
		return
	}
	if phase == "before-reserved" {
		if order.Status != acme.StatusReady || order.CertificateID != "" {
			t.Fatalf("order changed before reservation commit: %s", order.Status)
		}
		return
	}
	if phase == "before-trace" {
		// The one-use signing claim is durable, but the signed DER is not.
		if order.Status != acme.StatusProcessing || order.CertificateID != "" {
			t.Fatalf("engaged signing outcome was not retained: %s", order.Status)
		}
		if _, err := authorityStore.GetCertificate(marker.Serial); !nosql.IsErrNotFound(err) {
			t.Fatalf("authority stored certificate before signed trace: %v", err)
		}
		if err := session.Apply(context.Background(), marker.OrderID,
			diagnosis.Confirmation, time.Now(), a.ConfirmKEMPoPStored); err == nil {
			t.Fatal("uncertain signing outcome was repaired as reserved-only")
		}
		return
	}
	if phase == "reserved" {
		if order.Status != acme.StatusInvalid || order.CertificateID != "" {
			t.Fatalf("untraced result was published after kill: %s", order.Status)
		}
		return
	}
	if phase == "before-stored" || phase == "repair-after-authority" ||
		phase == "stored" ||
		phase == "before-published" || phase == "published" {
		certificate, err := authorityStore.GetCertificate(marker.Serial)
		if err != nil || sha256.Sum256(certificate.Raw) != marker.LeafHash {
			t.Fatalf("authority DER is absent or changed at %s: %v", phase, err)
		}
	}
	for attempt := 0; attempt < 2; attempt++ {
		if err := acmeDB.RecoverSignedPoPBatch(context.Background(),
			time.Now(), 0, 4, a.ConfirmKEMPoPStored); err != nil {
			t.Fatalf("exact DER recovery %d at %s: %v", attempt, phase, err)
		}
	}
	order, err = acmeDB.GetOrder(context.Background(), marker.OrderID)
	if err != nil || order.Status != acme.StatusValid || order.CertificateID == "" {
		t.Fatalf("order not published exactly once after %s: %v", phase, err)
	}
	certificate, err := acmeDB.GetCertificate(context.Background(), order.CertificateID)
	if err != nil || certificate.Leaf.SerialNumber.String() != marker.Serial ||
		sha256.Sum256(certificate.Leaf.Raw) != marker.LeafHash {
		t.Fatalf("ACME DER changed after %s: %v", phase, err)
	}
	if _, err := authorityStore.(*db.DB).GetCertificateData(marker.Serial); err != nil {
		t.Fatalf("recovered certificate has no revocation provenance: %v", err)
	}
	if _, err := store.Get([]byte("acme_pop_trace"),
		[]byte(marker.OrderID)); !nosql.IsErrNotFound(err) {
		t.Fatalf("completed order retained a trace: %v", err)
	}
	if marker.Serial == "" || marker.LeafHash == [sha256.Size]byte{} {
		t.Fatal(errors.New("crash signal omitted signed certificate identity"))
	}
	t.Log(fmt.Sprintf("driver=%s phase=%s order=%s serial=%s",
		driver, phase, marker.OrderID, marker.Serial))
}
