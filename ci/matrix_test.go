package main

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

func TestValidateCompilerProfile(t *testing.T) {
	if err := validateCompilerProfile("pqc-openssl", "1.27.5"); err != nil {
		t.Fatal(err)
	}
	if err := validateCompilerProfile("pqc", "1.27.5"); err != nil {
		t.Fatal(err)
	}
	for _, input := range []struct {
		profile string
		version string
	}{
		{profile: "classic", version: "1.26.5"},
		{profile: "pqc", version: "1.26.5"},
		{profile: "pqc", version: ""},
		{profile: "", version: "1.27.5"},
	} {
		if err := validateCompilerProfile(input.profile, input.version); err == nil {
			t.Fatalf("accepted profile %q with Go %q", input.profile, input.version)
		}
	}
}

func TestRequireForkModules(t *testing.T) {
	const prefix = "github.com/BorealCryptosystems/bigfoot-ca/"
	certificateMetadata := strings.Join([]string{
		"mod\t" + prefix + "certificates\t(devel)\t",
		"dep\t" + prefix + "cli-utils\tv0.0.0-j0.2\th1:test",
		"dep\t" + prefix + "crypto\tv0.0.0-p07.1\th1:test",
	}, "\n")
	if err := requireForkModules(certificateMetadata, "certificates"); err != nil {
		t.Fatal(err)
	}
	replacedMetadata := strings.ReplaceAll(certificateMetadata, "\th1:test", "")
	if err := requireForkModules(replacedMetadata, "certificates"); err != nil {
		t.Fatal(err)
	}
	badMain := strings.Replace(certificateMetadata, "certificates\t(devel)",
		"certificates\tv0.0.0-j0.2", 1)
	if err := requireForkModules(badMain, "certificates"); err == nil {
		t.Fatal("accepted a versioned main module")
	}
	badDependency := strings.Replace(certificateMetadata, "crypto\tv0.0.0-p07.1",
		"crypto\tv0.0.0-other", 1)
	if err := requireForkModules(badDependency, "certificates"); err == nil {
		t.Fatal("accepted an unexpected dependency version")
	}
	if err := requireForkModules(certificateMetadata+"\n"+certificateMetadata, "certificates"); err == nil {
		t.Fatal("accepted duplicate module metadata")
	}
	unknownModule := certificateMetadata + "\ndep\t" + prefix + "unexpected\tv0.0.0-j0.2"
	if err := requireForkModules(unknownModule, "certificates"); err == nil {
		t.Fatal("accepted an unexpected fork module")
	}
}

func TestRequireForkModulesForCLI(t *testing.T) {
	const prefix = "github.com/BorealCryptosystems/bigfoot-ca/"
	metadata := strings.Join([]string{
		"mod\t" + prefix + "cli\t(devel)",
		"dep\t" + prefix + "certificates\tv0.0.0-p07.2",
		"dep\t" + prefix + "cli-utils\tv0.0.0-j0.2",
		"dep\t" + prefix + "crypto\tv0.0.0-p07.1",
	}, "\n")
	if err := requireForkModules(metadata, "cli"); err != nil {
		t.Fatal(err)
	}
	for name, invalid := range map[string]string{
		"stale crypto":       strings.Replace(metadata, "v0.0.0-p07.1", "v0.0.0-j0.2", 1),
		"wrong certificates": strings.Replace(metadata, "v0.0.0-p07.2", "v0.0.0-p07.1", 1),
		"wrong cli-utils":    strings.Replace(metadata, "v0.0.0-j0.2", "v0.0.0-p07.1", 1),
		"missing crypto":     metadata[:strings.LastIndex(metadata, "\n")],
		"wrong kind":         strings.Replace(metadata, "dep\t", "mod\t", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if err := requireForkModules(invalid, "cli"); err == nil {
				t.Fatal("accepted inconsistent CLI metadata")
			}
		})
	}
}

func TestWithModfile(t *testing.T) {
	got := withModfile("/tmp/certificates.mod", "list", "-m", "all")
	if strings.Join(got, " ") != "list -modfile=/tmp/certificates.mod -m all" {
		t.Fatalf("unexpected arguments: %v", got)
	}
	got = withModfile("", "list", "-m", "all")
	if strings.Join(got, " ") != "list -m all" {
		t.Fatalf("unexpected isolated arguments: %v", got)
	}
}

func TestCheckEnvironment(t *testing.T) {
	env := []string{
		"GOWORK=off", "GOENV=off", "GOFLAGS=", "GOINSECURE=", "GOTOOLCHAIN=local",
		"CGO_ENABLED=0", "GOAUTH=off", "GOVCS=*:off",
		"GOPRIVATE=github.com/BorealCryptosystems/bigfoot-ca/*",
		"GONOPROXY=github.com/BorealCryptosystems/bigfoot-ca/*",
		"GONOSUMDB=github.com/BorealCryptosystems/bigfoot-ca/*",
		"GOPROXY=file:///tmp/frozen-proxy", "GOSUMDB=off",
	}
	if err := checkEnvironmentForCGO(env, "modfile", "1"); err == nil {
		t.Fatal("OpenSSL accepted CGO disabled")
	}
	enabled := setEnv(append([]string(nil), env...), "CGO_ENABLED", "1")
	if err := checkEnvironmentForCGO(enabled, "modfile", "1"); err != nil {
		t.Fatal(err)
	}
	if err := checkEnvironment(enabled, "modfile"); err == nil {
		t.Fatal("portable build accepted CGO")
	}
	if err := checkEnvironment(env, "modfile"); err != nil {
		t.Fatal(err)
	}
	for _, mutation := range []string{
		"GOFLAGS=-mod=mod", "GOPROXY=https://untrusted.example",
		"GOPROXY=file:///tmp/frozen-proxy|https://untrusted.example",
		"GOSUMDB=sum.golang.org",
	} {
		modified := append([]string{}, env...)
		key := strings.SplitN(mutation, "=", 2)[0] + "="
		for index, entry := range modified {
			if strings.HasPrefix(entry, key) {
				modified[index] = mutation
				break
			}
		}
		if err := checkEnvironment(modified, "modfile"); err == nil {
			t.Fatalf("accepted unsafe environment mutation %s", mutation)
		}
	}
}

func TestCheckSelection(t *testing.T) {
	const parent = `{"Test":"order","Action":"pass"}`
	const leaf = `{"Test":"order/key","Action":"pass"}`
	for _, tc := range []struct {
		name, log string
		success   bool
	}{
		{"empty", "", false},
		{"parent only", parent, false},
		{"duplicate", leaf + "\n" + leaf, false},
		{"unselected", leaf + "\n" + `{"Action":"pass","Test":"issuer/subject/other"}`, false},
		{"package failed", leaf + "\n" + `{"Action":"fail"}`, false},
		{"leaf", leaf + "\n" + parent, true},
		{"skipped", `{"Test":"order/key","Action":"skip"}`, false},
		{"output only", `{"Test":"order/key","Action":"output","Output":"PASS"}`, false},
		{"malformed", leaf + "\ninvalid", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if (checkSelection(tc.log, []string{"order/key"}, nil) == nil) != tc.success {
				t.Fatal("incorrect terminal coverage decision")
			}
		})
	}
}

func TestBrainpoolSelection(t *testing.T) {
	const entry = `{"Test":"TestSoftwareIssuerInventory","Action":"pass"}`
	if checkBrainpoolCoverage(entry, false) == nil || checkBrainpoolCoverage(entry, true) == nil {
		t.Fatal("missing profiles accepted")
	}
	const assertion = `{"Test":"TestKEMIssuerMatrix/%s/%s","Action":"pass"}`
	issuers := []string{"id-MLDSA65-ECDSA-brainpoolP256r1-SHA512", "id-MLDSA87-ECDSA-brainpoolP384r1-SHA512"}
	subjects := []string{"id-MLKEM768-ECDH-brainpoolP256r1-SHA3-256", "id-MLKEM1024-ECDH-brainpoolP384r1-SHA3-256"}
	portable, full := entry, entry
	for _, issuer := range issuers {
		for _, subject := range subjects {
			full += "\n" + fmt.Sprintf(assertion, issuer, subject)
		}
	}
	for _, profile := range append(issuers, subjects...) {
		portable += "\n" + fmt.Sprintf(`{"Test":"TestSoftwareIssuerInventory","Action":"output","Output":"portable build: %s unavailable"}`, profile)
	}
	if err := checkBrainpoolCoverage(full, false); err != nil {
		t.Fatal(err)
	}
	if err := checkBrainpoolCoverage(portable, true); err != nil {
		t.Fatal(err)
	}
	if checkBrainpoolCoverage(full, true) == nil || checkBrainpoolCoverage(portable, false) == nil {
		t.Fatal("incorrect backend accepted")
	}
}

func TestIssuanceSelectionPartition(t *testing.T) {
	seen := make(map[string]bool)
	logs := make(map[string]bool)
	var signed, kem, binary, eku, handshakes, managedKeys, managedCLI int
	for _, group := range issuanceSelections() {
		if logs[group.name] || len(group.expected) == 0 {
			t.Fatalf("duplicate or empty group %q", group.name)
		}
		logs[group.name] = true
		var selectors []*regexp.Regexp
		for part := range strings.SplitSeq(group.pattern, "/") {
			selectors = append(selectors, regexp.MustCompile(part))
		}
		for _, name := range group.expected {
			path := strings.Split(name, "/")
			if seen[name] || len(path) != len(selectors)+1 {
				t.Fatalf("duplicate or invalid leaf %s", name)
			}
			seen[name] = true
			for i, selector := range selectors {
				if !selector.MatchString(path[i]) {
					t.Fatalf("filter %s misses %s", group.pattern, name)
				}
			}
			switch path[0] {
			case "TestSoftCASMixedSignatureMatrix", "TestSoftCASSignatureSquares":
				signed++
			case "TestKEMIssuerMatrix":
				kem++
			case "TestACMEKEMSimpleIssuerBinary", "TestACMEKEMCompositeIssuerBinary":
				binary++
			case "TestKMSSoftKMSRoundTripAllProfiles":
				managedKeys++
			case "TestSoftKMSCompositeLifecycleCLI":
				managedCLI++
			case "TestExpectedEKUACME":
				if strings.Contains(path[3], "MLKEM") {
					handshakes++
				} else {
					eku++
				}
			default:
				t.Fatalf("unclassified leaf %s", name)
			}
		}
	}
	if managedKeys != 18 || managedCLI != 18 {
		t.Fatalf("incomplete SoftKMS coverage: provider=%d lifecycle=%d", managedKeys, managedCLI)
	}
	if signed != 48*48 || kem != 48*15 || binary != 48*15 || eku != 6*3*7 || handshakes != 6*3*3 {
		t.Fatalf("incomplete partition: signed=%d kem=%d binary=%d eku=%d tls=%d", signed, kem, binary, eku, handshakes)
	}
}

func TestIncompletePackageEvidence(t *testing.T) {
	const leaf = `{"Action":"pass","Test":"suite/issuer/leaf"}`
	wanted := []string{"suite/issuer/leaf", packagePass}
	if checkSelection(leaf, wanted, nil) == nil {
		t.Fatal("interrupted package accepted")
	}
	if err := checkSelection(leaf+"\n"+`{"Action":"pass"}`, wanted, nil); err != nil {
		t.Fatal(err)
	}
}

func TestIssuanceAllowsOnlyAncestorPasses(t *testing.T) {
	const parent = `{"Action":"pass","Test":"suite/issuer/usage"}`
	const leaf = `{"Action":"pass","Test":"suite/issuer/usage/RSA"}`
	want := []string{"suite/issuer/usage/RSA"}
	if err := checkSelection(leaf+"\n"+parent, want, nil); err != nil {
		t.Fatal(err)
	}
	if checkSelection(leaf+"\n"+strings.Replace(parent, "usage", "other", 1), want, nil) == nil {
		t.Fatal("unrequested sibling accepted")
	}
}

func TestSuiteOutcomes(t *testing.T) {
	const events = `{"Action":"start","Package":"ca"}
{"Action":"run","Package":"ca","Test":"SQL"}
{"Action":"run","Package":"ca","Test":"SQL/mysql"}
{"Action":"output","Package":"ca","Test":"SQL/mysql","Output":"sensitive input"}
{"Action":"skip","Package":"ca","Test":"SQL/mysql"}
{"Action":"pass","Package":"ca","Test":"SQL"}
{"Action":"pass","Package":"ca"}
`
	log, skips, err := suiteOutcomes([]byte(events))
	if err != nil || len(skips) != 1 || skips[0] != "ca SQL/mysql" || strings.Contains(string(log), "sensitive") {
		t.Fatalf("wrong event summary: %v %v", skips, err)
	}
	for _, broken := range []string{
		strings.Replace(events, "skip", "fail", 1),
		strings.Replace(events, "skip", "output", 1),
		strings.TrimSuffix(events, `{"Action":"pass","Package":"ca"}`+"\n"),
		events + "{",
	} {
		if _, _, err := suiteOutcomes([]byte(broken)); err == nil {
			t.Fatal("accepted incomplete or failed suite")
		}
	}
}

func TestSuiteFailureKeepsOnlyLocationAndElapsed(t *testing.T) {
	const events = `{"Action":"start","Package":"ca"}
{"Action":"run","Package":"ca","Test":"TestIssuer"}
{"Action":"output","Package":"ca","Test":"TestIssuer","Output":"    issuer_test.go:57: sensitive input"}
{"Action":"fail","Package":"ca","Test":"TestIssuer","Elapsed":1.25}
{"Action":"fail","Package":"ca"}
`
	log, _, err := suiteOutcomes([]byte(events))
	if err == nil || !strings.Contains(string(log), "issuer_test.go:57") ||
		!strings.Contains(string(log), "1.250s") || strings.Contains(string(log), "sensitive") {
		t.Fatal("failure evidence lost its location or exposed test output")
	}
}

func TestSQLImports(t *testing.T) {
	const adapter = "bigfoot-dep github.com/smallstep/nosql/postgresql github.com/jackc/pgx/v5\n"
	if err := checkSQLImports(adapter + "bigfoot-dep github.com/jackc/pgx/v5 github.com/jackc/puddle/v2\r\n"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", adapter + "bigfoot-dep x github.com/go-sql-driver/mysql", adapter + "bigfoot-dep github.com/smallstep/nosql/mysql github.com/smallstep/nosql/sqltest", adapter + "bigfoot-dep github.com/smallstep/nosql/sqltest testing"} {
		if checkSQLImports(bad) == nil {
			t.Fatal("accepted missing or unsafe dependency graph")
		}
	}
}
