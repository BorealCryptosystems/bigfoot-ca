package main

import (
	"strings"
	"testing"
)

func TestRequireForkModules(t *testing.T) {
	const prefix = "github.com/BorealCryptosystems/bigfoot-ca/"
	certificateMetadata := strings.Join([]string{
		"mod\t" + prefix + "certificates\t(devel)\t",
		"dep\t" + prefix + "cli-utils\tv0.0.0-j0.2\th1:test",
		"dep\t" + prefix + "crypto\tv0.0.0-j0.2\th1:test",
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
	badDependency := strings.Replace(certificateMetadata, "crypto\tv0.0.0-j0.2",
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
