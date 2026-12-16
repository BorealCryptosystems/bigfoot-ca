package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompositeRequestLimitConfiguration(t *testing.T) {
	defaultConfig := &Config{AuthorityConfig: &AuthConfig{X509Profile: "classic"}}
	if got := defaultConfig.MaxCompositeRequestBytes(); got != DefaultCompositeRequestLimitBytes {
		t.Fatalf("default composite request limit = %d", got)
	}
	customLimit := int64(32 << 10)
	customConfig := &Config{AuthorityConfig: &AuthConfig{
		X509Profile: "classic", CompositeRequestLimitBytes: &customLimit,
	}}
	if err := customConfig.ValidateX509Profile(); err != nil {
		t.Fatal(err)
	}
	if got := customConfig.MaxCompositeRequestBytes(); got != customLimit {
		t.Fatalf("configured composite request limit = %d", got)
	}
	for _, invalid := range []int64{0, -1} {
		invalidConfig := &Config{AuthorityConfig: &AuthConfig{
			X509Profile: "classic", CompositeRequestLimitBytes: &invalid,
		}}
		if err := invalidConfig.ValidateX509Profile(); err == nil ||
			!strings.Contains(err.Error(), "authority.compositeRequestLimitBytes") {
			t.Fatalf("invalid limit %d: %v", invalid, err)
		}
	}
	path := filepath.Join(t.TempDir(), "ca.json")
	if err := os.WriteFile(path,
		[]byte(`{"authority":{"x509Profile":"classic","compositeRequestLimitBytes":32768}}`),
		0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadConfiguration(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := loaded.MaxCompositeRequestBytes(); got != customLimit {
		t.Fatalf("loaded composite request limit = %d", got)
	}
}

func TestCompositeLifecycleLimitConfiguration(t *testing.T) {
	defaultConfig := &Config{AuthorityConfig: &AuthConfig{X509Profile: "classic"}}
	if got := defaultConfig.MaxCompositeLifecycleBytes(); got != DefaultCompositeLifecycleLimitBytes {
		t.Fatalf("default lifecycle limit = %d", got)
	}
	custom := int64(256 << 20)
	configured := &Config{AuthorityConfig: &AuthConfig{
		X509Profile: "classic", CompositeLifecycleLimitBytes: &custom,
	}}
	if err := configured.ValidateX509Profile(); err != nil {
		t.Fatal(err)
	}
	if got := configured.MaxCompositeLifecycleBytes(); got != custom {
		t.Fatalf("configured lifecycle limit = %d", got)
	}
	for _, invalid := range []int64{0, -1} {
		item := &Config{AuthorityConfig: &AuthConfig{
			X509Profile: "classic", CompositeLifecycleLimitBytes: &invalid,
		}}
		if err := item.ValidateX509Profile(); err == nil ||
			!strings.Contains(err.Error(), "authority.compositeLifecycleLimitBytes") {
			t.Fatalf("invalid lifecycle limit %d: %v", invalid, err)
		}
	}
	path := filepath.Join(t.TempDir(), "ca.json")
	if err := os.WriteFile(path, []byte(
		`{"authority":{"x509Profile":"classic","compositeLifecycleLimitBytes":268435456}}`,
	), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadConfiguration(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := loaded.MaxCompositeLifecycleBytes(); got != custom {
		t.Fatalf("loaded lifecycle limit = %d", got)
	}
}
