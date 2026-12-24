// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

func TestRevocationStatusCanceledBeforeSigning(t *testing.T) {
	q := authority.RevocationQuery{
		AuthorityID:  "00000000-0000-0000-0000-000000000000",
		IssuerSHA256: strings.Repeat("0", 64), Serial: "123",
	}
	client := &AdminClient{endpoint: &url.URL{Scheme: "https", Host: "127.0.0.1:1"}}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if report, err := client.RevocationStatus(ctx, q); !errors.Is(err, context.Canceled) || report != nil {
		t.Fatalf("canceled read returned %T, %T", report, err)
	}
}

// Use the service identity at TLS and an independent administrator at the
// application layer. Never log webhook secrets, tokens or command output.
func verifyServiceAdministration(t *testing.T, cli, dir, origin, root, pw, id string, pair tls.Certificate, service []string) {
	t.Helper()
	if id == "" {
		id = "00000000-0000-0000-0000-000000000000"
	}
	path := func(name string) string { return filepath.Join(dir, name) }
	cert, key := path("admin.crt"), path("admin.key")
	base := slices.Concat([]string{"--ca-url=" + origin, "--root=" + root}, service)
	admin := []string{"--admin-cert=" + cert, "--admin-key=" + key, "--admin-password-file=" + pw}
	run := func(success bool, args, auth []string) []byte {
		t.Helper()
		body, err := exec.CommandContext(t.Context(), cli, slices.Concat(args, base, auth)...).Output()
		if (err == nil) != success {
			t.Fatalf("%s %s: expected success=%t, error=%T", args[0], args[1], success, err)
		}
		return body
	}
	chain, err := pemutil.ReadCertificateBundle(cert)
	if err != nil || len(chain) < 2 {
		t.Fatal("missing administrator issuer")
	}
	q := authority.RevocationQuery{AuthorityID: id, IssuerSHA256: fmt.Sprintf("%x", sha256.Sum256(chain[1].Raw)), Serial: chain[0].SerialNumber.String()}
	args := []string{"ca", "revocation", "status", q.Serial, "--issuer-sha256=" + q.IssuerSHA256, "--authority-id=" + id, "--json"}
	run(false, args, []string{"--admin-cert=" + path("service.crt"), "--admin-key=" + path("service.key"), "--admin-password-file=" + pw})
	var got authority.RevocationReport
	if json.Unmarshal(run(true, args, admin), &got) != nil || got.RevocationQuery != q || got.State != authority.RevocationNotRecorded {
		t.Fatal("incorrect administrative read under service TLS")
	}
	var publication struct {
		Number, Serial string
		Present        bool
	}
	body := run(true, []string{"crl", "inspect", "--target-chain=" + cert, "--ca=" + root, "--format=json"}, nil)
	if json.Unmarshal(body, &publication) != nil || publication.Serial != q.Serial || publication.Present || publication.Number == "" {
		t.Fatal("incorrect authenticated publication")
	}
	k, err := pemutil.Read(key, pemutil.WithPasswordFile(pw))
	if err != nil {
		t.Fatal("administrator unavailable")
	}
	client, err := NewAdminClient(origin, WithRootFile(root), WithAdminX5C(chain, k, pw), WithNoDefaultIdentity(), WithTransportIdentity(origin, pair))
	if err != nil {
		t.Fatal("cannot create administrative client")
	}
	// No request is issued via this webhook. Check persistence separately
	// after each CLI mutation, using the authenticated administrative SDK.
	const name = "service-check"
	for _, op := range []string{"add", "update", "remove"} {
		args := []string{"ca", "provisioner", "webhook", op, "acme", name}
		endpoint := origin + "/" + op
		if op != "remove" {
			args = append(args, "--url="+endpoint, "--kind=AUTHORIZING")
		}
		run(true, args, admin)
		prov, err := client.GetProvisionerWithContext(t.Context(), WithProvisionerName("acme"))
		if err != nil {
			t.Fatal("webhook verification read failed")
		}
		if op == "remove" {
			if len(prov.Webhooks) != 0 {
				t.Fatal("webhook removal not persisted")
			}
		} else if len(prov.Webhooks) != 1 || prov.Webhooks[0].Name != name || prov.Webhooks[0].Url != endpoint || prov.Webhooks[0].Id == "" {
			t.Fatalf("webhook %s not persisted", op)
		}
	}
}
