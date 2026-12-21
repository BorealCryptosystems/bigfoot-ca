// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/urfave/cli"
)

func TestIssueSLHCertificateOnline(t *testing.T) {
	if folder := os.Getenv("BIGFOOT_TEST_SLH_OFFLINE_CHILD"); folder != "" {
		testSLHOfflineCLIChild(t, folder)
		return
	}
	testIssueSLHCertificateOnline(t, false)
}

func TestIssueSLHCertificateOnlineClassicIssuer(t *testing.T) {
	testIssueSLHCertificateOnline(t, true)
}

func testSLHOfflineCLIChild(t *testing.T, folder string) {
	t.Helper()
	flags := func(name string) *flag.FlagSet {
		set := flag.NewFlagSet(name, flag.ContinueOnError)
		set.Bool("offline", false, "")
		set.Bool("force", false, "")
		set.String("ca-config", "", "")
		set.String("ca-root", "", "")
		set.String("password-file", "", "")
		set.String("out", "", "")
		set.String("out-cert", "", "")
		set.String("out-key", "", "")
		return set
	}
	base := []string{
		"--offline", "--force",
		"--ca-config=" + filepath.Join(folder, "ca.json"),
		"--ca-root=" + filepath.Join(folder, "issuer.crt"),
		"--password-file=" + filepath.Join(folder, "password.txt"),
	}
	oldCertificate := filepath.Join(folder, "renewed.crt")
	oldKey := filepath.Join(folder, "issued.key")
	refusedOutput := filepath.Join(folder, "offline-wrong-key.crt")
	wrongKey := flags("slh-offline-wrong-key")
	if err := wrongKey.Parse(append(append([]string{}, base...),
		"--out="+refusedOutput, oldCertificate,
		filepath.Join(folder, "provided-rekey.key"))); err != nil {
		t.Fatal(err)
	}
	if err := renewCertificateAction(cli.NewContext(cli.NewApp(), wrongKey, nil)); err == nil {
		t.Fatal("offline SLH renewal accepted a different old key")
	}
	if _, err := os.Stat(refusedOutput); !os.IsNotExist(err) {
		t.Fatal("offline SLH refusal wrote a certificate")
	}
	renewedOutput := filepath.Join(folder, "offline-renewed.crt")
	renew := flags("slh-offline-renew")
	if err := renew.Parse(append(append([]string{}, base...),
		"--out="+renewedOutput, oldCertificate, oldKey)); err != nil {
		t.Fatal(err)
	}
	if err := renewCertificateAction(cli.NewContext(cli.NewApp(), renew, nil)); err != nil {
		t.Fatalf("offline SLH renewal: %v", err)
	}
	rekey := flags("slh-offline-rekey")
	if err := rekey.Parse(append(append([]string{}, base...),
		"--out-cert="+filepath.Join(folder, "offline-rekeyed.crt"),
		"--out-key="+filepath.Join(folder, "offline-rekeyed.key"),
		renewedOutput, oldKey)); err != nil {
		t.Fatal(err)
	}
	if err := rekeyCertificateAction(cli.NewContext(cli.NewApp(), rekey, nil)); err != nil {
		t.Fatalf("offline SLH rekey: %v", err)
	}
}
