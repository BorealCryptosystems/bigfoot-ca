package main

import (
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
