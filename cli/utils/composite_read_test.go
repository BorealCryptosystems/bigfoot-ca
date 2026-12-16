package utils

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadCompositeFileBoundaries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "certificate.pem")
	input := []byte{0xef, 0xbb, 0xbf, 'x'}
	if err := os.WriteFile(path, input, 0600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadCompositeFile(path, int64(len(input)))
	if err != nil || !bytes.Equal(got, []byte("x")) {
		t.Fatalf("file at limit: %q, %v", got, err)
	}
	if _, err := ReadCompositeFile(path, int64(len(input)-1)); err == nil ||
		!strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("file above limit was accepted: %v", err)
	}
}

func TestReadFileWithCompositeLimitPreservesClassic(t *testing.T) {
	path := filepath.Join(t.TempDir(), "large-classic.pem")
	input := []byte("classical certificate file")
	if err := os.WriteFile(path, input, 0600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadFileWithCompositeLimit(path, 8, func([]byte) bool { return false })
	if err != nil || !bytes.Equal(got, input) {
		t.Fatalf("classical input changed: %q, %v", got, err)
	}
	if _, err := ReadFileWithCompositeLimit(path, 8, func([]byte) bool { return true }); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("composite input was accepted: %v", err)
	}
}

func TestReadFileWithCompositeLimitPreservesClassicStdin(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "stdin")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	input := []byte("classical input larger than limit")
	if _, err := file.Write(input); err != nil {
		t.Fatal(err)
	}
	original := stdin
	stdin = file
	defer func() { stdin = original }()
	if _, err := file.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	got, err := ReadFileWithCompositeLimit("-", 4, func([]byte) bool { return false })
	if err != nil || !bytes.Equal(got, input) {
		t.Fatalf("classical stdin changed: %q, %v", got, err)
	}
	if _, err := file.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFileWithCompositeLimit("-", 4, func([]byte) bool { return true }); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized composite stdin accepted: %v", err)
	}
}

func TestReadFileWithProfileLimits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "input.pem")
	input := []byte("profile-specific certificate input")
	if err := os.WriteFile(path, input, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"slh", "composite", ""} {
		classifier := func([]byte) string { return kind }
		got, err := ReadFileWithProfileLimits(path, int64(len(input)),
			int64(len(input)), classifier)
		if err != nil || !bytes.Equal(got, input) {
			t.Fatalf("%s at limit: %q, %v", kind, got, err)
		}
		if kind == "" {
			got, err = ReadFileWithProfileLimits(path, 1, 1, classifier)
			if err != nil || !bytes.Equal(got, input) {
				t.Fatalf("classical input changed: %q, %v", got, err)
			}
			continue
		}
		_, err = ReadFileWithProfileLimits(path, int64(len(input)-1),
			int64(len(input)-1), classifier)
		if err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("%s above limit was accepted: %v", kind, err)
		}
	}
}

func TestReadFileWithProfileLimitsAmbiguousPrefixKeepsInheritedReader(t *testing.T) {
	path := filepath.Join(t.TempDir(), "incomplete.pem")
	input := []byte("-----BEGIN CERTIFICATE-----\n" + strings.Repeat("A", 128))
	if err := os.WriteFile(path, input, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readFileWithProfileLimits(path, 16, 16, 32,
		func([]byte) string { return "" })
	if err != nil || !bytes.Equal(got, input) {
		t.Fatalf("ambiguous input behavior changed: %q, %v", got, err)
	}
}

func TestStripBOMPrefixMatchesInheritedReader(t *testing.T) {
	for _, mark := range [][]byte{
		{0xef, 0xbb, 0xbf},
		{0xfe, 0xff},
		{0xff, 0xfe},
		{0x00, 0x00, 0xfe, 0xff},
		{0xff, 0xfe, 0x00, 0x00},
		nil,
	} {
		input := append(bytes.Clone(mark), []byte("-----BEGIN CERTIFICATE-----")...)
		if got := StripBOMPrefix(input); !bytes.Equal(got, []byte("-----BEGIN CERTIFICATE-----")) {
			t.Fatalf("mark %x was not stripped: %q", mark, got)
		}
	}
}
