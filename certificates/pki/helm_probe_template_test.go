// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package pki

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"text/template"

	"github.com/Masterminds/sprig/v3"
	"go.yaml.in/yaml/v3"
)

func TestHelmStrictClientAuthProbeGate(t *testing.T) {
	chartPath := filepath.Join("..", "..", "charts", "bigfoot-ca", "templates", "ca.yaml")
	chart, err := os.ReadFile(chartPath)
	if err != nil {
		t.Fatal(err)
	}
	prefix, _, found := strings.Cut(string(chart), "apiVersion:")
	if !found {
		t.Fatal("chart has no resource after its validation block")
	}
	guard, err := template.New("ca-validation").Funcs(sprig.TxtFuncMap()).Parse(prefix)
	if err != nil {
		t.Fatal(err)
	}
	execProbe := map[string]any{
		"exec": map[string]any{
			"command": []string{"/usr/bin/curl", "--cert", "/probe/tls.crt", "--key", "/probe/tls.key"},
		},
	}
	httpProbe := map[string]any{
		"httpGet": map[string]any{"path": "/health", "port": 9000},
	}
	emptyExecProbe := map[string]any{
		"exec": map[string]any{"command": []string{}},
	}
	for _, candidate := range []struct {
		name           string
		injectedStrict bool
		externalStrict bool
		ingress        bool
		liveness       any
		readiness      any
		wantRefusal    bool
		refusalText    string
	}{
		{name: "default HTTPS probes"},
		{name: "non-strict ingress", ingress: true},
		{name: "injected strict without probes", injectedStrict: true, wantRefusal: true},
		{name: "injected strict with only liveness", injectedStrict: true, liveness: execProbe, wantRefusal: true},
		{name: "injected strict with HTTPS probes", injectedStrict: true, liveness: httpProbe, readiness: httpProbe, wantRefusal: true},
		{name: "injected strict with empty exec", injectedStrict: true, liveness: emptyExecProbe, readiness: emptyExecProbe, wantRefusal: true},
		{name: "injected strict with exec probes", injectedStrict: true, liveness: execProbe, readiness: execProbe},
		{name: "external strict without probes", externalStrict: true, wantRefusal: true},
		{name: "external strict with exec probes", externalStrict: true, liveness: execProbe, readiness: execProbe},
		{name: "injected strict with ingress", injectedStrict: true, ingress: true, liveness: execProbe, readiness: execProbe, wantRefusal: true, refusalText: "cannot use path-routing Ingress"},
		{name: "external strict with ingress", externalStrict: true, ingress: true, liveness: execProbe, readiness: execProbe, wantRefusal: true, refusalText: "cannot use path-routing Ingress"},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			caConfig := map[string]any{}
			if candidate.injectedStrict {
				caConfig["requireClientCertificate"] = true
			}
			values := map[string]any{
				"replicaCount": 1,
				"ingress":      map[string]any{"enabled": candidate.ingress},
				"ca": map[string]any{
					"role": "classic",
					"db":   map[string]any{"backend": "badger"},
					"probes": map[string]any{
						"strictClientAuth": candidate.externalStrict,
						"liveness":         candidate.liveness,
						"readiness":        candidate.readiness,
					},
				},
				"inject": map[string]any{
					"enabled": candidate.injectedStrict,
					"config": map[string]any{
						"files": map[string]any{"ca.json": caConfig},
					},
				},
			}
			var output bytes.Buffer
			err := guard.Execute(&output, map[string]any{"Values": values})
			if candidate.wantRefusal {
				message := candidate.refusalText
				if message == "" {
					message = "explicit exec liveness and readiness probes"
				}
				if err == nil || !strings.Contains(err.Error(), message) {
					t.Fatalf("strict probe configuration was accepted: %v", err)
				}
			} else if err != nil {
				t.Fatalf("valid probe configuration was refused: %v", err)
			}
		})
	}
}

func TestHelmConnectionTestClientIdentity(t *testing.T) {
	chartPath := filepath.Join("..", "..", "charts", "bigfoot-ca", "templates", "tests", "test-connection.yaml")
	chart, err := os.ReadFile(chartPath)
	if err != nil {
		t.Fatal(err)
	}
	functions := sprig.TxtFuncMap()
	functions["include"] = func(name string, _ any) string {
		switch name {
		case "bigfoot-ca.fullname":
			return "test-ca"
		case "bigfoot-ca.labels":
			return "app: test-ca"
		default:
			t.Fatalf("unexpected Helm include: %s", name)
			return ""
		}
	}
	functions["toYaml"] = func(value any) (string, error) {
		wire, err := yaml.Marshal(value)
		return string(wire), err
	}
	connectionTest, err := template.New("test-connection").Funcs(functions).Parse(string(chart))
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []struct {
		name         string
		strict       bool
		external     bool
		secret       string
		security     map[string]any
		wantRefusal  bool
		refusalText  string
		wantIdentity bool
	}{
		{name: "non-strict default"},
		{name: "strict without identity", strict: true, wantRefusal: true, refusalText: "testClientIdentitySecret"},
		{name: "strict with identity", strict: true, secret: "health-client", wantIdentity: true},
		{name: "external strict without identity", external: true, wantRefusal: true, refusalText: "testClientIdentitySecret"},
		{name: "external strict with identity", external: true, secret: "health-client", wantIdentity: true},
		{name: "strict without pod security", strict: true, secret: "health-client", security: map[string]any{}, wantRefusal: true, refusalText: "podSecurityContext"},
		{name: "strict with root user", strict: true, secret: "health-client", security: map[string]any{"runAsNonRoot": false, "runAsUser": 0, "runAsGroup": 101, "fsGroup": 101}, wantRefusal: true, refusalText: "podSecurityContext"},
		{name: "strict without group access", strict: true, secret: "health-client", security: map[string]any{"runAsNonRoot": true, "runAsUser": 100, "runAsGroup": 101}, wantRefusal: true, refusalText: "podSecurityContext"},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			caConfig := map[string]any{}
			if candidate.strict {
				caConfig["requireClientCertificate"] = true
			}
			security := map[string]any{
				"runAsNonRoot": true,
				"runAsUser":    100,
				"runAsGroup":   101,
				"fsGroup":      101,
			}
			if candidate.security != nil {
				security = candidate.security
			}
			values := map[string]any{
				"podSecurityContext": security,
				"ca": map[string]any{
					"probes": map[string]any{
						"strictClientAuth":         candidate.external,
						"testClientIdentitySecret": candidate.secret,
					},
				},
				"inject": map[string]any{
					"enabled": candidate.strict,
					"config": map[string]any{
						"files": map[string]any{"ca.json": caConfig},
					},
				},
				"service": map[string]any{"port": 9000},
				"existingSecrets": map[string]any{
					"enabled":       false,
					"certsAsSecret": false,
				},
			}
			var output bytes.Buffer
			err := connectionTest.Execute(&output, map[string]any{
				"Values":  values,
				"Release": map[string]any{"Namespace": "test"},
			})
			if candidate.wantRefusal {
				if err == nil || !strings.Contains(err.Error(), candidate.refusalText) {
					t.Fatalf("invalid strict hook was accepted or had wrong error: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got := output.String()
			var manifest map[string]any
			if err := yaml.Unmarshal(output.Bytes(), &manifest); err != nil {
				t.Fatalf("rendered connection test is invalid YAML: %v\n%s", err, got)
			}
			if manifest["kind"] != "Pod" {
				t.Fatalf("rendered connection test is not a Pod: %v", manifest["kind"])
			}
			spec, ok := manifest["spec"].(map[string]any)
			if !ok {
				t.Fatalf("rendered connection test has no Pod spec: %v", manifest["spec"])
			}
			podSecurity, hasSecurity := spec["securityContext"].(map[string]any)
			if hasSecurity != candidate.wantIdentity {
				t.Fatalf("unexpected Pod security context: %v", spec["securityContext"])
			}
			if candidate.wantIdentity && (podSecurity["runAsNonRoot"] != true ||
				podSecurity["runAsUser"] != 100 || podSecurity["runAsGroup"] != 101 ||
				podSecurity["fsGroup"] != 101) {
				t.Fatalf("client Secret is not readable by a non-root group: %v", podSecurity)
			}
			if candidate.wantIdentity {
				volumes, ok := spec["volumes"].([]any)
				if !ok || len(volumes) != 2 {
					t.Fatalf("rendered hook lacks its two volumes: %v", spec["volumes"])
				}
				clientVolume, ok := volumes[1].(map[string]any)
				if !ok || clientVolume["name"] != "client-identity" {
					t.Fatalf("rendered hook lacks its client volume: %v", volumes[1])
				}
				secret, ok := clientVolume["secret"].(map[string]any)
				if !ok || secret["secretName"] != "health-client" || secret["defaultMode"] != 0o440 {
					t.Fatalf("client Secret mode or name is invalid: %v", clientVolume["secret"])
				}
			}
			for _, fragment := range []string{"kind: Pod", "root_ca.crt", "/health"} {
				if !strings.Contains(got, fragment) {
					t.Fatalf("missing %q in rendered hook:\n%s", fragment, got)
				}
			}
			for _, fragment := range []string{"- '--cert'", "- '--key'", "secretName: \"health-client\"", "mountPath: /etc/bigfoot-ca-client"} {
				if strings.Contains(got, fragment) != candidate.wantIdentity {
					t.Fatalf("identity fragment %q mismatch in rendered hook:\n%s", fragment, got)
				}
			}
		})
	}
}
