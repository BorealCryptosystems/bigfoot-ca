// Command matrix builds the four bigfoot-ca modules and records their module
// graphs. Temporary modfiles resolve the fork locally without merging graphs.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

var modules = []string{"crypto", "cli-utils", "certificates", "cli"}

var forbidden = []string{
	"go.step.sm/crypto",
	"github.com/smallstep/certificates",
	"github.com/smallstep/cli-utils",
	"github.com/smallstep/cli",
}

type commandResult struct {
	Name     string `json:"name"`
	Command  string `json:"command"`
	Dir      string `json:"dir"`
	ExitCode int    `json:"exit_code"`
	Log      string `json:"log"`
}

type binaryResult struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

type report struct {
	Mode      string          `json:"mode"`
	Profile   string          `json:"profile"`
	GoVersion string          `json:"go_version"`
	HostOS    string          `json:"host_os"`
	HostArch  string          `json:"host_arch"`
	Source    string          `json:"source"`
	Commands  []commandResult `json:"commands"`
	Binaries  []binaryResult  `json:"binaries"`
	Result    string          `json:"result"`
	Error     string          `json:"error,omitempty"`
}

func validateCompilerProfile(profile, version string) error {
	if (profile != "pqc" && profile != "pqc-openssl") || version == "" {
		return errors.New("pqc profile and exact Go version are required")
	}
	if version != "1.27.5" {
		return errors.New("compiler profile and Go version disagree")
	}
	return nil
}

func main() {
	full := flag.Bool("full", false, "run the full OpenSSL qualification selection")
	mode := flag.String("mode", "modfile", "modfile or isolated")
	profile := flag.String("profile", "", "pqc or pqc-openssl compiler profile")
	wantGo := flag.String("go-version", "", "expected exact Go version")
	out := flag.String("out", "", "absolute output directory")
	flag.Parse()
	if *mode != "modfile" && *mode != "isolated" {
		fail(errors.New("unknown build mode"))
	}
	if err := validateCompilerProfile(*profile, *wantGo); err != nil {
		fail(err)
	}
	if *out == "" || !filepath.IsAbs(*out) {
		fail(errors.New("an absolute output directory is required"))
	}
	root, err := os.Getwd()
	if err != nil {
		fail(err)
	}
	if relative, err := filepath.Rel(root, *out); err == nil &&
		(relative == "." || (!strings.HasPrefix(relative, ".."+string(filepath.Separator)) && relative != "..")) {
		fail(errors.New("output directory must be outside the candidate sources"))
	}
	for _, module := range modules {
		if _, err := os.Stat(filepath.Join(root, module, "go.mod")); err != nil {
			fail(fmt.Errorf("missing %s/go.mod: %w", module, err))
		}
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		fail(err)
	}
	r := report{Mode: *mode, Profile: *profile, HostOS: runtime.GOOS,
		HostArch: runtime.GOARCH, Source: root, Result: "FAIL"}
	stop := func(err error) {
		r.Error = err.Error()
		_ = writeReport(*out, r)
		fail(err)
	}
	env := setEnv(append([]string{}, os.Environ()...), "GOWORK", "off")
	env = setEnv(env, "GOTOOLCHAIN", "local")
	cgo := "0"
	if *profile == "pqc-openssl" {
		if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
			stop(errors.New("OpenSSL job requires Linux amd64"))
		}
		cgo = "1"
	}
	env = setEnv(env, "CGO_ENABLED", cgo)
	if err := checkEnvironmentForCGO(env, *mode, cgo); err != nil {
		stop(err)
	}
	if cgo == "1" {
		// The software profile uses libcrypto without the optional PC/SC stack.
		env = setEnv(env, "GOFLAGS", "-tags=noyubikey")
		env = setEnv(env, "BIGFOOT_REQUIRE_OPENSSL", "1")
	}
	modFiles := make(map[string]string, len(modules))
	if _, err := run(&r, *out, "go-env", root, env, "go", "env", "-json",
		"GOVERSION", "GOOS", "GOARCH", "GOWORK", "GOENV", "GOFLAGS", "GOINSECURE",
		"GOTOOLCHAIN", "CGO_ENABLED", "GOAUTH", "GOVCS", "GOPROXY", "GOSUMDB",
		"GOPRIVATE", "GONOPROXY", "GONOSUMDB", "GOMODCACHE", "GOCACHE",
		"GOTMPDIR", "GOTELEMETRY"); err != nil {
		stop(fmt.Errorf("Go environment capture: %w", err))
	}
	version, err := run(&r, *out, "go-version", root, env, "go", "version")
	if err != nil {
		stop(err)
	}
	r.GoVersion = strings.TrimSpace(version)
	if !strings.HasPrefix(r.GoVersion, "go version go"+*wantGo+" ") {
		err := fmt.Errorf("expected Go %s, got %s", *wantGo, r.GoVersion)
		stop(err)
	}
	if _, err := run(&r, *out, "matrix-self-test", root, env,
		"go", "test", "-count=1", "./ci/matrix.go", "./ci/matrix_test.go"); err != nil {
		stop(fmt.Errorf("matrix self-test: %w", err))
	}
	if *mode == "modfile" {
		modDir := filepath.Join(*out, "modfiles")
		if err := os.MkdirAll(modDir, 0o755); err != nil {
			stop(err)
		}
		for _, module := range modules {
			moduleDir := filepath.Join(root, module)
			modFile := filepath.Join(modDir, module+".mod")
			sumFile := filepath.Join(modDir, module+".sum")
			if err := copyFile(filepath.Join(moduleDir, "go.mod"), modFile); err != nil {
				stop(fmt.Errorf("%s modfile copy: %w", module, err))
			}
			if err := copyFile(filepath.Join(moduleDir, "go.sum"), sumFile); err != nil {
				stop(fmt.Errorf("%s sumfile copy: %w", module, err))
			}
			args := []string{"mod", "edit", "-modfile=" + modFile}
			for _, dependency := range modules {
				if dependency == module {
					continue
				}
				path := "github.com/BorealCryptosystems/bigfoot-ca/" + dependency
				args = append(args, "-replace="+path+"="+filepath.Join(root, dependency))
			}
			if _, err := run(&r, *out, module+"-modfile-replace", moduleDir, env,
				"go", args...); err != nil {
				stop(fmt.Errorf("%s modfile replace: %w", module, err))
			}
			modFiles[module] = modFile
		}
	}
	profileFiles, err := run(&r, *out, "crypto-profile-files", filepath.Join(root, "crypto"),
		env, "go", withModfile(modFiles["crypto"], "list", "-mod=readonly", "-f", `{{join .GoFiles ","}}`, "./mldsa")...)
	if err != nil {
		stop(fmt.Errorf("ML-DSA compiler profile: %w", err))
	}
	go127 := strings.Contains(profileFiles, "mldsa_go127.go")
	stub := strings.Contains(profileFiles, "mldsa_stub.go")
	if !go127 || stub {
		stop(fmt.Errorf("ML-DSA files do not match the %s compiler profile", *profile))
	}
	for _, module := range modules {
		dir := filepath.Join(root, module)
		modFile := modFiles[module]
		graph, err := run(&r, *out, module+"-modules", dir, env, "go",
			withModfile(modFile, "list", "-mod=readonly", "-m", "all")...)
		if err == nil {
			err = rejectOldCentral(graph)
		}
		if err != nil {
			stop(fmt.Errorf("%s module graph: %w", module, err))
		}
		packageName := "./..."
		if module == "certificates" {
			packageName = "./cmd/bigfoot-ca"
		} else if module == "cli" {
			packageName = "./cmd/bigfoot"
		}
		deps, err := run(&r, *out, module+"-deps", dir, env, "go",
			withModfile(modFile, "list", "-mod=readonly", "-deps", packageName)...)
		if err == nil {
			err = rejectOldCentral(deps)
		}
		if err != nil {
			stop(fmt.Errorf("%s package graph: %w", module, err))
		}
		if module == "crypto" || module == "cli-utils" {
			_, err = run(&r, *out, module+"-build", dir, env, "go",
				withModfile(modFile, "build", "-mod=readonly", "./...")...)
		} else {
			name := "bigfoot-ca"
			packageName := "./cmd/bigfoot-ca"
			if module == "cli" {
				name = "bigfoot"
				packageName = "./cmd/bigfoot"
			}
			if runtime.GOOS == "windows" {
				name += ".exe"
			}
			path := filepath.Join(*out, name)
			_, err = run(&r, *out, module+"-build", dir, env, "go",
				withModfile(modFile, "build", "-mod=readonly", "-trimpath", "-o", path, packageName)...)
			if err == nil {
				var binary binaryResult
				binary, err = hashBinary(path)
				if err == nil {
					r.Binaries = append(r.Binaries, binary)
					var metadata string
					metadata, err = run(&r, *out, module+"-version-m", root, env, "go", "version", "-m", path)
					if err == nil {
						err = rejectOldCentral(metadata)
						if err == nil {
							err = requireForkModules(metadata, module)
						}
					}
				}
			}
		}
		if err != nil {
			stop(fmt.Errorf("%s build: %w", module, err))
		}
		switch module {
		case "crypto":
			_, err = run(&r, *out, module+"-test", dir, env, "go",
				withModfile(modFile, "test", "-mod=readonly", "-count=1", "./x509util")...)
			if err == nil {
				_, err = run(&r, *out, "capability-test", dir, env, "go",
					withModfile(modFile, "test", "-mod=readonly", "-count=1", "./capability")...)
			}
			if err == nil {
				_, err = run(&r, *out, "mldsa-test", dir, env, "go",
					withModfile(modFile, "test", "-mod=readonly", "-count=1", "./mldsa")...)
			}
		case "cli-utils":
			_, err = run(&r, *out, module+"-test", dir, env, "go",
				withModfile(modFile, "test", "-mod=readonly", "-count=1", "./...")...)
		case "certificates":
			// Full SLH-DSA issuance and renewal across all profiles can exceed the default ten-minute test timeout.
			_, err = run(&r, *out, module+"-api-test", dir, env, "go",
				withModfile(modFile, "test", "-mod=readonly", "-count=1", "-timeout=45m", "-parallel=4", "./api")...)
			if err == nil {
				configTests := strings.Join([]string{
					"TestLoadConfigurationProfileAdmissionAndRefusal",
					"TestCapabilityCheckPrecedesSkipValidation",
					"TestLoadConfigurationPreservesClassicDefault",
					"TestLoadConfigurationRejectsNonTextProfile",
					"TestLoadConfigurationAcceptsLargeClassicJSON",
					"TestProfileProviderErrorHidesURI",
					"TestSaveAndCommitLargeConfigurationRoundTrip",
					"TestConfigurationFileLimitCalculation",
					"TestLoadConfigurationSizeBoundary",
					"TestSaveAndCommitAtSizeLimit",
					"TestSaveAndCommitSizeLimitPreserveFile",
					"TestLoadedNearLimitPreservesFileWhenCommitTooLarge",
				}, "|")
				_, err = run(&r, *out, "config-capability-test", dir, env, "go",
					withModfile(modFile, "test", "-mod=readonly", "-count=1", "-run", configTests, "./authority/config")...)
			}
			if err == nil {
				_, err = run(&r, *out, "authority-constructor-capability-test", dir, env, "go",
					withModfile(modFile, "test", "-mod=readonly", "-count=1", "-run", "TestConstructorsCheckProfileAfterOptions", "./authority")...)
			}
			if err == nil {
				_, err = run(&r, *out, "api-capability-error-test", dir, env, "go",
					withModfile(modFile, "test", "-mod=readonly", "-count=1", "-run", "TestCapabilityErrorKeepsReasonInHTTPResponse", "./api/render")...)
			}
			if err == nil {
				_, err = run(&r, *out, module+"-ca-test", dir, env, "go",
					withModfile(modFile, "test", "-mod=readonly", "-count=1", "-run", "TestCASign|TestCARoot|TestCAHealth|TestCARenew", "./ca")...)
			}
		case "cli":
			_, err = run(&r, *out, module+"-test", dir, env, "go",
				withModfile(modFile, "test", "-mod=readonly", "-count=1", "-run", "TestCertificateSignCommand|TestCertificateVerifyCommand", "./integration")...)
		}
		if err != nil {
			stop(fmt.Errorf("%s tests: %w", module, err))
		}
	}
	stepName := "bigfoot"
	caName := "bigfoot-ca"
	if runtime.GOOS == "windows" {
		stepName += ".exe"
		caName += ".exe"
	}
	e2eEnv := setEnv(env, "GOWORK", "off")
	e2eEnv = setEnv(e2eEnv, "GO111MODULE", "off")
	e2eEnv = setEnv(e2eEnv, "BIGFOOT_CLI_BIN", filepath.Join(*out, stepName))
	e2eEnv = setEnv(e2eEnv, "BIGFOOT_CA_BIN", filepath.Join(*out, caName))
	_, err = run(&r, *out, "capability-and-classic-e2e", root, e2eEnv,
		"go", "test", "-count=1", "-v", "./ci/e2e")
	if err != nil {
		stop(fmt.Errorf("capability and classic CA/CLI scenario: %w", err))
	}
	if err := softwareTests(&r, *out, root, env, modFiles, stepName, caName, *full); err != nil {
		stop(err)
	}
	r.Result = "PASS"
	if err := writeReport(*out, r); err != nil {
		fail(err)
	}
	fmt.Printf("PASS %s %s %s: %d binaries\n", runtime.GOOS, *wantGo, *profile, len(r.Binaries))
}

func softwareTests(r *report, out, root string, env []string, mods map[string]string, cliName, caName string, full bool) error {
	env = setEnv(env, "BIGFOOT_CLI_BIN", filepath.Join(out, cliName))
	env = setEnv(env, "BIGFOOT_CA_BIN", filepath.Join(out, caName))
	// This test requires explicit failure when the backend is absent.
	if _, err := run(r, out, "brainpool-backend", filepath.Join(root, "crypto"), env, "go", withModfile(mods["crypto"], "test", "-count=1", "-mod=readonly", "./internal/brainpool")...); err != nil {
		return err
	}
	if r.Profile != "pqc-openssl" {
		return nil
	}
	if full {
		env = setEnv(env, "BIGFOOT_FULL_ISSUANCE", "1")
	}
	suites := []struct {
		module   string
		packages []string
		pattern  string
	}{
		{"certificates", []string{"./cas/softcas"}, "^TestSoftwareIssuerInventory$|^TestKEMIssuerMatrix$/.*brainpool.*/.*brainpool.*"},
		{"certificates", []string{"./acme/api", "./acme/db/nosql", "./authority", "./ca"}, "^Test(AccountOrdersPageLinkAndRefusals|OrderProfileV3PersistenceAndImmutability|ValidateKEMOrderIdentity|TransportIdentityScope|GetAccountOrdersFollowsSignedRFCObjectPages)$"},
		{"cli", []string{"./command/ca/...", "./utils/cautils"}, "^Test(HealthWithStrictClientAuthentication|KEMAccountCredentialJWERoundTrip|InitCompositeProfiles)$"},
	}
	for i, suite := range suites {
		// Use the existing ceiling for SLH-DSA issuance and renewal.
		args := []string{"test", "-mod=readonly", "-count=1", "-parallel=4", "-timeout=45m"}
		if !full {
			args = append(args, "-run", suite.pattern)
		}
		args = append(args, suite.packages...)
		if _, err := run(r, out, fmt.Sprintf("openssl-%s-%d", suite.module, i), filepath.Join(root, suite.module), env, "go", withModfile(mods[suite.module], args...)...); err != nil {
			return fmt.Errorf("OpenSSL %s tests: %w", suite.module, err)
		}
	}
	return nil
}

func writeReport(out string, r report) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(out, "report.json"), append(data, '\n'), 0o644)
}

func run(r *report, out, name, dir string, env []string, program string, args ...string) (string, error) {
	command := exec.Command(program, args...)
	command.Dir = dir
	command.Env = env
	data, err := command.CombinedOutput()
	log := filepath.Join(out, name+".txt")
	if writeErr := os.WriteFile(log, data, 0o644); writeErr != nil {
		return "", writeErr
	}
	exitCode := 0
	if err != nil {
		exitCode = -1
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			exitCode = exit.ExitCode()
		}
	}
	r.Commands = append(r.Commands, commandResult{Name: name, Command: program + " " + strings.Join(args, " "),
		Dir: dir, ExitCode: exitCode, Log: log})
	if err != nil {
		return string(data), fmt.Errorf("%s exited %d: %w", name, exitCode, err)
	}
	return string(data), nil
}

func withModfile(file string, args ...string) []string {
	if file == "" || len(args) == 0 {
		return args
	}
	result := make([]string, 0, len(args)+1)
	result = append(result, args[0], "-modfile="+file)
	return append(result, args[1:]...)
}

func copyFile(source, target string) error {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer input.Close()
	output, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(output, input)
	closeErr := output.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

func rejectOldCentral(output string) error {
	for _, path := range forbidden {
		if strings.Contains(output, path) {
			return fmt.Errorf("old central module or package present: %s", path)
		}
	}
	return nil
}

func requireForkModules(metadata, module string) error {
	const prefix = "github.com/BorealCryptosystems/bigfoot-ca/"
	type record struct {
		kind    string
		version string
	}
	found := make(map[string]record)
	for _, line := range strings.Split(metadata, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || (fields[0] != "mod" && fields[0] != "dep") ||
			!strings.HasPrefix(fields[1], prefix) {
			continue
		}
		if _, duplicate := found[fields[1]]; duplicate {
			return fmt.Errorf("duplicate fork module metadata: %s", fields[1])
		}
		found[fields[1]] = record{kind: fields[0], version: fields[2]}
	}
	// Pin the linked modules independently of the build graph under inspection.
	want := map[string]record{
		prefix + "cli-utils": {kind: "dep", version: "v0.0.0-j0.2"},
		prefix + "crypto":    {kind: "dep", version: "v0.0.0-p07.1"},
	}
	switch module {
	case "certificates":
	case "cli":
		want[prefix+"certificates"] = record{kind: "dep", version: "v0.0.0-p07.2"}
	default:
		return fmt.Errorf("unexpected executable module: %s", module)
	}
	want[prefix+module] = record{kind: "mod", version: "(devel)"}
	for path, expected := range want {
		entry, ok := found[path]
		if !ok {
			return fmt.Errorf("binary does not link %s", path)
		}
		if entry != expected {
			return fmt.Errorf("binary links unexpected module %s: got %q %q, want %q %q",
				path, entry.kind, entry.version, expected.kind, expected.version)
		}
	}
	for path := range found {
		if _, ok := want[path]; !ok {
			return fmt.Errorf("binary links unexpected fork module: %s", path)
		}
	}
	return nil
}

func hashBinary(path string) (binaryResult, error) {
	file, err := os.Open(path)
	if err != nil {
		return binaryResult{}, err
	}
	defer file.Close()
	hash := sha256.New()
	size, err := io.Copy(hash, file)
	if err != nil {
		return binaryResult{}, err
	}
	return binaryResult{Name: filepath.Base(path), SHA256: strings.ToUpper(hex.EncodeToString(hash.Sum(nil))),
		Bytes: size}, nil
}

func setEnv(env []string, key, value string) []string {
	prefix := key + "="
	for i := range env {
		if strings.HasPrefix(strings.ToUpper(env[i]), strings.ToUpper(prefix)) {
			env[i] = prefix + value
			return env
		}
	}
	return append(env, prefix+value)
}

func checkEnvironment(env []string, mode string) error {
	return checkEnvironmentForCGO(env, mode, "0")
}

func checkEnvironmentForCGO(env []string, mode, cgo string) error {
	values := make(map[string]string, len(env))
	for _, entry := range env {
		key, value, found := strings.Cut(entry, "=")
		if found {
			values[strings.ToUpper(key)] = value
		}
	}
	expected := map[string]string{
		"GOWORK": "off", "GOENV": "off", "GOFLAGS": "", "GOINSECURE": "",
		"GOTOOLCHAIN": "local", "CGO_ENABLED": cgo, "GOAUTH": "off", "GOVCS": "*:off",
	}
	forkPattern := "github.com/BorealCryptosystems/bigfoot-ca/*"
	if mode == "modfile" {
		expected["GOPRIVATE"] = forkPattern
		expected["GONOPROXY"] = forkPattern
		expected["GONOSUMDB"] = forkPattern
	} else {
		expected["GOPRIVATE"] = ""
		expected["GONOPROXY"] = "none"
		expected["GONOSUMDB"] = ""
	}
	for key, want := range expected {
		if got, ok := values[key]; (ok && got != want) || (!ok && want != "") {
			return fmt.Errorf("unapproved Go environment: %s", key)
		}
	}
	proxy := values["GOPROXY"]
	if strings.Contains(proxy, "|") {
		return errors.New("unapproved Go proxy fallback separator")
	}
	if proxy == "https://proxy.golang.org" && values["GOSUMDB"] == "sum.golang.org" {
		if mode == "modfile" {
			return nil
		}
	} else if values["GOSUMDB"] == "off" && proxy != "" {
		fileOnly := true
		for _, source := range strings.Split(proxy, ",") {
			if !strings.HasPrefix(source, "file:///") {
				fileOnly = false
			}
		}
		if fileOnly {
			return nil
		}
	}
	return errors.New("unapproved Go proxy or checksum database")
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
