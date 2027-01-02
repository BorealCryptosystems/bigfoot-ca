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
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

var modules = []string{"crypto", "cli-utils", "certificates", "cli"}

var forbidden = []string{
	"go.step.sm/crypto",
	"github.com/smallstep/certificates",
	"github.com/smallstep/cli-utils",
	"github.com/smallstep/cli",
}

type commandResult struct {
	Name      string   `json:"name"`
	Command   string   `json:"command"`
	Dir       string   `json:"dir"`
	ExitCode  int      `json:"exit_code"`
	ElapsedMS int64    `json:"elapsed_ms"`
	Log       string   `json:"log"`
	Skipped   []string `json:"skipped,omitempty"`
}

type binaryResult struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

type report struct {
	RegressionsOnly bool            `json:"regressions_only,omitempty"`
	Mode            string          `json:"mode"`
	Profile         string          `json:"profile"`
	GoVersion       string          `json:"go_version"`
	HostOS          string          `json:"host_os"`
	HostArch        string          `json:"host_arch"`
	Source          string          `json:"source"`
	Commands        []commandResult `json:"commands"`
	Binaries        []binaryResult  `json:"binaries"`
	Result          string          `json:"result"`
	Error           string          `json:"error,omitempty"`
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
	regressionsOnly := flag.Bool("regressions-only", false, "build the candidate and run only the required regression suites")
	full := flag.Bool("full", false, "run retained test packages and profile-specific issuance partitions")
	mode := flag.String("mode", "modfile", "modfile or isolated")
	profile := flag.String("profile", "", "pqc or pqc-openssl compiler profile")
	wantGo := flag.String("go-version", "", "expected exact Go version")
	out := flag.String("out", "", "absolute output directory")
	flag.Parse()
	if *full && *regressionsOnly {
		fail(errors.New("full and regressions-only cannot be combined"))
	}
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
	r := report{RegressionsOnly: *regressionsOnly, Mode: *mode, Profile: *profile, HostOS: runtime.GOOS,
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
		"go", "test", "-count=1", "./ci/matrix.go", "./ci/regressions.go", "./ci/matrix_test.go", "./ci/regressions_test.go"); err != nil {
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
		if *regressionsOnly {
			continue
		}
		// Full runs discover these packages with the same toolchain and
		// binaries. cli-utils has no later pass. The short composite HTTP
		// case exercises a distinct root selection before full issuance.
		if *full && module != "cli-utils" {
			if module == "certificates" && *profile == "pqc-openssl" {
				_, err = run(&r, *out, "composite-http-default", dir, env, "go",
					withModfile(modFile, "test", "-mod=readonly", "-count=1",
						"-timeout=45m", "-parallel=4", "-run", "^TestCompositeHTTPSignRenewRekeyRevoke$", "./api")...)
				if err != nil {
					stop(err)
				}
			}
			continue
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
			if err == nil {
				_, err = run(&r, *out, "tls-provenance-test", dir, env, "go",
					withModfile(modFile, "test", "-mod=readonly", "-count=1", "-run", "^TestProvenanceManifest", "./mtctls")...)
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
					"TestCompositeProviderSelectionDiagnostics",
					"TestCheckConfig",
					"TestOfflineConflictDiagnostics",
					"TestPKI_WriteHelmTemplate",
					"TestSaveAndCommitLargeConfigurationRoundTrip",
					"TestConfigurationFileLimitCalculation",
					"TestLoadConfigurationSizeBoundary",
					"TestSaveAndCommitAtSizeLimit",
					"TestSaveAndCommitSizeLimitPreserveFile",
					"TestLoadedNearLimitPreservesFileWhenCommitTooLarge",
				}, "|")
				_, err = run(&r, *out, "config-capability-test", dir, env, "go",
					withModfile(modFile, "test", "-mod=readonly", "-count=1", "-run", configTests, "./authority/config", "./cmd/bigfoot-ca", "./pki")...)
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
	if *regressionsOnly {
		if err := runRegressionSuites(&r, *out, root, regressionEnvironment(env, *out, stepName, caName), modFiles["certificates"], false); err != nil {
			stop(err)
		}
		r.Result = "PASS"
		if err := writeReport(*out, r); err != nil {
			fail(err)
		}
		fmt.Println("PASS required regressions only")
		return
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

func regressionEnvironment(env []string, out, cliName, caName string) []string {
	env = setEnv(env, "BIGFOOT_CLI_BIN", filepath.Join(out, cliName))
	env = setEnv(env, "BIGFOOT_CA_BIN", filepath.Join(out, caName))
	env = setEnv(env, "BIGFOOT_MTC_SERVICE_BINARY", filepath.Join(out, caName))
	env = setEnv(env, "BIGFOOT_MTC_CLI_BIN", filepath.Join(out, cliName))
	return env
}

func softwareTests(r *report, out, root string, env []string, mods map[string]string, cliName, caName string, full bool) error {
	env = regressionEnvironment(env, out, cliName, caName)
	if err := runRegressionSuites(r, out, root, env, mods["certificates"], full); err != nil {
		return err
	}
	portable := r.Profile != "pqc-openssl"
	if !full {
		for _, cliSuite := range append(populationCLISuites(), checkpointCLISuite()) {
			cliOutput, err := run(r, out, regressionLogName(cliSuite), filepath.Join(root, "cli"), env, "go",
				regressionTestArgs(cliSuite, env, mods["cli"])...)
			if err != nil {
				return err
			}
			if err := checkRegressionResults(cliOutput, cliSuite); err != nil {
				return fmt.Errorf("CLI %s coverage: %w", cliSuite.pkg, err)
			}
		}
	}
	if !full || portable {
		// This test requires explicit failure when the backend is absent.
		if _, err := run(r, out, "brainpool-backend", filepath.Join(root, "crypto"), env, "go", withModfile(mods["crypto"], "test", "-count=1", "-mod=readonly", "./internal/brainpool")...); err != nil {
			return err
		}
		// Go accepts a filter matching no tests. Verify the actual named
		// issuer/subject pairs, including in the quick selection.
		pattern := "^TestSoftwareIssuerInventory$"
		if !portable {
			pattern += "|^TestKEMIssuerMatrix$/.*brainpool.*/.*brainpool.*"
		}
		inventory, err := run(r, out, "brainpool-coverage", filepath.Join(root, "certificates"), env, "go",
			withModfile(mods["certificates"], "test", "-count=1", "-mod=readonly", "-json", "-run", pattern, "./cas/softcas")...)
		if err != nil {
			return err
		}
		if err := checkBrainpoolCoverage(inventory, portable); err != nil {
			return err
		}
	}
	if portable {
		if full {
			return runRetainedSoftwareTests(r, out, root, env, mods)
		}
		return nil
	}
	if full {
		env = setEnv(env, "BIGFOOT_FULL_ISSUANCE", "1")
		// Driver-limit tests live with nosql and are not included by ./... in
		// the certificates module. Preserve their full-selection coverage.
		output, err := run(r, out, "nosql-transaction-limits", filepath.Join(root, "certificates"), env, "go",
			withModfile(mods["certificates"], "test", "-mod=readonly", "-count=1",
				"-timeout=300s", "-json", "-run", "^TestBadgerRealTransactionLimitIsAtomic$",
				"github.com/smallstep/nosql")...)
		if err != nil {
			return err
		}
		if err := checkSelection(output, []string{
			"TestBadgerRealTransactionLimitIsAtomic/badgerv1",
			"TestBadgerRealTransactionLimitIsAtomic/badgerv2",
		}, nil); err != nil {
			return fmt.Errorf("nosql transaction limit coverage: %w", err)
		}
		if err := runRetainedSoftwareTests(r, out, root, env, mods); err != nil {
			return err
		}
		return runIssuanceSelections(r, out, root, env, mods)
	}
	suites := []struct {
		module   string
		packages []string
		pattern  string
	}{
		{"certificates", []string{"./cas/softcas"}, ""},
		{"certificates", []string{"./acme/api", "./acme/db/nosql", "./authority", "./ca"}, "^Test(AccountOrdersPageLinkAndRefusals|OrderProfileV3PersistenceAndImmutability|ValidateKEMOrderIdentity|TransportIdentityScope|GetAccountOrdersFollowsSignedRFCObjectPages)$"},
		{"cli", []string{"./command/ca/...", "./utils/cautils"}, "^Test(HealthWithStrictClientAuthentication|KEMAccountCredentialJWERoundTrip|InitCompositeProfiles)$"},
	}
	for i, suite := range suites {
		// Quick software coverage; full campaigns discover all retained packages.
		args := []string{"test", "-mod=readonly", "-count=1", "-parallel=4", "-timeout=45m"}
		if suite.pattern == "" {
			continue
		}
		args = append(args, "-run", suite.pattern)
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
	// Names come from the static catalogue. Keep subprocess output private.
	started := time.Now()
	fmt.Printf("START %s\n", name)
	command := exec.Command(program, args...)
	command.Dir = dir
	command.Env = env
	var data []byte
	var err error
	if program == "go" && slices.Contains(args, "-json") {
		// Go module/build diagnostics use stderr and are not test2json events.
		// Do not mix them into the evidence stream or publish their contents.
		command.Stderr = io.Discard
		data, err = command.Output()
	} else {
		data, err = command.CombinedOutput()
	}
	var skipped []string
	logData := data
	if program == "go" && len(args) > 0 && args[0] == "test" && slices.Contains(args, "-json") {
		// General suites include optional fixtures. Keep skips visible even
		// when their parent passes. Required leaves are checked separately.
		var evidenceErr error
		logData, skipped, evidenceErr = suiteOutcomes(data)
		err = errors.Join(err, evidenceErr)
	}
	if strings.HasPrefix(name, "openssl-") {
		data = logData
	}
	log := filepath.Join(out, name+".txt")
	if writeErr := os.WriteFile(log, logData, 0o644); writeErr != nil {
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
	elapsed := time.Since(started)
	fmt.Printf("END %s exit=%d elapsed=%s\n", name, exitCode, elapsed.Round(time.Millisecond))
	r.Commands = append(r.Commands, commandResult{Name: name, ElapsedMS: elapsed.Milliseconds(), Command: program + " " + strings.Join(args, " "),
		Dir: dir, ExitCode: exitCode, Log: log, Skipped: skipped})
	if err != nil {
		return string(data), fmt.Errorf("%s exited %d: %w", name, exitCode, err)
	}
	return string(data), nil
}

// suiteOutcomes omits arbitrary test output, which can contain credentials.
// A package pass records command completion only, never a verdict on a child.
func suiteOutcomes(data []byte) ([]byte, []string, error) {
	var log strings.Builder
	var skipped []string
	active := make(map[string]bool)
	var invalid bool
	var packages int
	// Keep only a bounded source location from testing.T diagnostics. Never
	// copy failure messages, absolute paths or arbitrary subprocess output.
	locations := make(map[string]string)
	sourceLine := regexp.MustCompile(`^\s*([A-Za-z0-9_]{1,128}_test\.go:[0-9]{1,8}):`)
	for line := range strings.SplitSeq(string(data), "\n") {
		if line == "" {
			continue
		}
		var event struct {
			Package, Test, Action, Output string
			Elapsed                       float64
		}
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			invalid = true
			continue
		}
		key := event.Package + " " + event.Test
		switch event.Action {
		case "start", "run":
			if active[key] {
				invalid = true
			}
			active[key] = true
		case "output":
			if active[key] && event.Test != "" {
				if m := sourceLine.FindStringSubmatch(event.Output); m != nil {
					locations[key] = m[1]
				}
			}
		case "build-fail":
			fmt.Fprintln(&log, "build-fail", event.Package)
			invalid = true
		case "fail", "pass", "skip":
			if !active[key] || event.Action == "fail" {
				invalid = true
			}
			if event.Action == "fail" {
				fmt.Fprintf(&log, "failure elapsed=%.3fs last_test_location=%q\n", event.Elapsed, locations[key])
			}
			delete(locations, key)
			delete(active, key)
			if event.Test == "" {
				packages++
			}
			if event.Action == "skip" {
				skipped = append(skipped, strings.TrimSpace(key))
			}
			fmt.Fprintf(&log, "%s %s\n", event.Action, key)
		}
	}
	if invalid || packages == 0 || len(active) != 0 {
		return []byte(log.String()), skipped, errors.New("failed or incomplete Go suite")
	}
	return []byte(log.String()), skipped, nil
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

// Explicit contract, independent of the algorithms selected by the provider.
var compositeIssuers = []string{
	"id-MLDSA44-RSA2048-PSS-SHA256",
	"id-MLDSA44-RSA2048-PKCS15-SHA256",
	"id-MLDSA44-Ed25519-SHA512",
	"id-MLDSA44-ECDSA-P256-SHA256",
	"id-MLDSA65-RSA3072-PSS-SHA512",
	"id-MLDSA65-RSA3072-PKCS15-SHA512",
	"id-MLDSA65-RSA4096-PSS-SHA512",
	"id-MLDSA65-RSA4096-PKCS15-SHA512",
	"id-MLDSA65-ECDSA-P256-SHA512",
	"id-MLDSA65-ECDSA-P384-SHA512",
	"id-MLDSA65-ECDSA-brainpoolP256r1-SHA512",
	"id-MLDSA65-Ed25519-SHA512",
	"id-MLDSA87-ECDSA-P384-SHA512",
	"id-MLDSA87-ECDSA-brainpoolP384r1-SHA512",
	"id-MLDSA87-Ed448-SHAKE256",
	"id-MLDSA87-RSA3072-PSS-SHA512",
	"id-MLDSA87-RSA4096-PSS-SHA512",
	"id-MLDSA87-ECDSA-P521-SHA512",
}

var kemSubjects = []string{
	"ML-KEM-512",
	"ML-KEM-768",
	"ML-KEM-1024",
	"id-MLKEM768-RSA2048-SHA3-256",
	"id-MLKEM768-RSA3072-SHA3-256",
	"id-MLKEM768-RSA4096-SHA3-256",
	"id-MLKEM768-X25519-SHA3-256",
	"id-MLKEM768-ECDH-P256-SHA3-256",
	"id-MLKEM768-ECDH-P384-SHA3-256",
	"id-MLKEM768-ECDH-brainpoolP256r1-SHA3-256",
	"id-MLKEM1024-RSA3072-SHA3-256",
	"id-MLKEM1024-ECDH-P384-SHA3-256",
	"id-MLKEM1024-ECDH-brainpoolP384r1-SHA3-256",
	"id-MLKEM1024-X448-SHA3-256",
	"id-MLKEM1024-ECDH-P521-SHA3-256",
}

const packagePass = "<package>"

// checkSelection only accepts terminal test events. Parent passes, output
// containing a test name or skipped leaves cannot satisfy coverage.
func checkSelection(output string, expected []string, unavailable []string) error {
	if len(expected) == 0 {
		return errors.New("empty test selection")
	}
	missing := make(map[string]bool, len(expected)+len(unavailable))
	parents := make(map[string]bool)
	for _, name := range expected {
		if name == "" || missing[name] {
			return fmt.Errorf("invalid or duplicate test selection %q", name)
		}
		missing[name] = true
		for i := strings.LastIndexByte(name, '/'); i >= 0; i = strings.LastIndexByte(name[:i], '/') {
			parents[name[:i]] = true
		}
	}
	for _, name := range unavailable {
		missing["portable build: "+name+" unavailable"] = true
	}
	seen := make(map[string]bool)
	for line := range strings.SplitSeq(output, "\n") {
		if line == "" {
			continue
		}
		var event struct{ Action, Test, Output string }
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			return fmt.Errorf("invalid test event: %w", err)
		}
		switch event.Action {
		case "pass":
			if event.Test == "" {
				event.Test = packagePass
			}
			if event.Test != packagePass && !missing[event.Test] && !parents[event.Test] {
				return fmt.Errorf("duplicate or unselected result %q", event.Test)
			}
			if seen[event.Test] {
				return fmt.Errorf("duplicate terminal result for %q", event.Test)
			}
			seen[event.Test] = true
			delete(missing, event.Test)
		case "skip", "fail":
			return fmt.Errorf("test %q did not pass", event.Test)
		case "output":
			if event.Test == "TestSoftwareIssuerInventory" {
				if _, suffix, found := strings.Cut(event.Output, "portable build: "); found {
					delete(missing, "portable build: "+strings.TrimSpace(suffix))
				}
			}
		}
	}
	for name := range missing {
		return fmt.Errorf("missing test evidence for %q", name)
	}
	return nil
}

func checkBrainpoolCoverage(output string, portable bool) error {
	var issuers, subjects []string
	for _, issuer := range compositeIssuers {
		if strings.Contains(issuer, "brainpool") {
			issuers = append(issuers, issuer)
		}
	}
	for _, subject := range kemSubjects {
		if strings.Contains(subject, "brainpool") {
			subjects = append(subjects, subject)
		}
	}
	if len(issuers) != 2 || len(subjects) != 2 {
		return errors.New("incomplete Brainpool inventory")
	}
	expected := []string{"TestSoftwareIssuerInventory"}
	if portable {
		return checkSelection(output, expected, append(issuers, subjects...))
	}
	for _, issuer := range issuers {
		for _, subject := range subjects {
			expected = append(expected, "TestKEMIssuerMatrix/"+issuer+"/"+subject)
		}
	}
	return checkSelection(output, expected, nil)
}

const engineTests = "^Test(SoftCASSignatureSquares|SoftCASMixedSignatureMatrix|KEMIssuerMatrix)$"

func simpleIssuers() []string {
	simple := []string{"RSA-3072", "ECDSA-P256", "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}
	for _, mode := range []string{"SLH-DSA", "HashSLH-DSA"} {
		for _, hash := range []string{"SHA2", "SHAKE"} {
			for _, size := range []string{"128s", "128f", "192s", "192f", "256s", "256f"} {
				simple = append(simple, mode+"-"+hash+"-"+size)
			}
		}
	}
	return simple
}

type issuanceSelection struct {
	module, pkg, name, pattern string
	expected                   []string
}

func issuanceSelections() []issuanceSelection {
	simple := simpleIssuers()
	issuers := slices.Concat(simple, compositeIssuers)
	var selections []issuanceSelection
	// Six profiles per family, with a separate budget for each group.
	// A complete software run covers all ordered pairs, including KEM.
	for group := range slices.Chunk(issuers, 6) {
		var patterns, expected []string
		for _, issuer := range group {
			patterns = append(patterns, regexp.QuoteMeta(issuer))
			for _, subject := range issuers {
				suite := "TestSoftCASSignatureSquares"
				if slices.Contains(simple, issuer) != slices.Contains(simple, subject) {
					suite = "TestSoftCASMixedSignatureMatrix"
				}
				expected = append(expected, suite+"/"+issuer+"/"+subject)
			}
			for _, subject := range kemSubjects {
				expected = append(expected, "TestKEMIssuerMatrix/"+issuer+"/"+subject)
			}
		}
		selections = append(selections, issuanceSelection{
			module: "certificates", pkg: "./cas/softcas",
			name:     fmt.Sprintf("softcas-%02d", len(selections)),
			pattern:  engineTests + "/^(" + strings.Join(patterns, "|") + ")$",
			expected: expected,
		})
	}
	add := func(module, pkg, path string, leaves []string) {
		var expected []string
		for _, leaf := range leaves {
			expected = append(expected, path+"/"+leaf)
		}
		selections = append(selections, issuanceSelection{
			module: module, pkg: pkg, name: strings.ReplaceAll(path, "/", "-"),
			pattern:  "^" + strings.ReplaceAll(regexp.QuoteMeta(path), "/", "$/^") + "$",
			expected: expected,
		})
	}
	signed := []string{"RSA", "ECDSA", "Ed25519", "ML-DSA-65", "SLH-DSA-SHA2-128f", "HashSLH-DSA-SHA2-128f", "id-MLDSA65-ECDSA-P256-SHA512"}
	checks := append(signed, "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")
	for _, issuer := range []string{"Composite", "RSA-3072", "ECDSA-P256", "Ed25519", "ML-DSA-44", "SLH-DSA-SHA2-128f"} {
		for _, usage := range []string{"client", "server", "both"} {
			add("cli", "./command/ca", "TestExpectedEKUACME/"+issuer+"/"+usage, checks)
		}
	}
	for _, issuer := range simple {
		add("cli", "./utils/cautils", "TestACMEKEMSimpleIssuerBinary/"+issuer, kemSubjects)
	}
	for _, issuer := range compositeIssuers {
		add("cli", "./utils/cautils", "TestACMEKEMCompositeIssuerBinary/"+issuer, kemSubjects)
	}
	add("crypto", "./composite", "TestKMSSoftKMSRoundTripAllProfiles", compositeIssuers)
	add("cli", "./command/ca", "TestSoftKMSCompositeLifecycleCLI", compositeIssuers)
	return selections
}

// Private reports keep concurrent output independent. Merge in catalogue
// order, including failures, only once all selected commands have exited.
func runIssuanceSelections(r *report, out, root string, env []string, mods map[string]string) error {
	selections := issuanceSelections()
	reports := make([]report, len(selections))
	failures := make([]error, len(selections))
	jobs := make(chan int)
	var workers sync.WaitGroup
	for range min(4, runtime.GOMAXPROCS(0)) {
		workers.Go(func() {
			for i := range jobs {
				s := selections[i]
				args := withModfile(mods[s.module], "test", "-count=1", "-json", "-mod=readonly",
					"-parallel=4", "-timeout=45m", "-run", s.pattern, s.pkg)
				log, err := run(&reports[i], out, s.name, filepath.Join(root, s.module), env, "go", args...)
				if err == nil {
					err = checkSelection(log, append(s.expected, packagePass), nil)
				}
				if err != nil {
					failures[i] = fmt.Errorf("%s: %w", s.name, err)
				}
			}
		})
	}
	for i := range selections {
		jobs <- i
	}
	close(jobs)
	workers.Wait()
	for _, local := range reports {
		r.Commands = append(r.Commands, local.Commands...)
	}
	return errors.Join(failures...)
}
