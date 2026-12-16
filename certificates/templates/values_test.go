package templates

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
	"text/template"
)

func TestSSHConfigTemplateInvokesBigfoot(t *testing.T) {
	tmpl, err := template.New("ssh").Funcs(StepFuncMap()).Parse(DefaultSSHTemplateData["step_config.tpl"])
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	data := map[string]any{"User": map[string]any{
		"GOOS": "linux", "StepPath": "/home/test/.bigfoot",
		"Context": "", "Console": false, "Provisioner": "", "User": "",
	}}
	if err := tmpl.Execute(&output, data); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"Match exec \"bigfoot ssh check-host", "ProxyCommand bigfoot ssh proxycommand"} {
		if !strings.Contains(output.String(), command) {
			t.Fatalf("missing %q in SSH config: %s", command, output.String())
		}
	}
	if strings.Contains(output.String(), "step ssh") {
		t.Fatalf("SSH config invokes upstream executable: %s", output.String())
	}
}

func TestDefaultTemplates(t *testing.T) {
	sshTemplates := DefaultSSHTemplates
	sshTemplatesData := DefaultSSHTemplateData
	t.Cleanup(func() {
		DefaultSSHTemplates = sshTemplates
		DefaultSSHTemplateData = sshTemplatesData
	})

	DefaultSSHTemplates = SSHTemplates{
		User: []Template{
			{Name: "foo.tpl", Type: Snippet, TemplatePath: "templates/ssh/foo.tpl", Path: "/tmp/foo", Comment: "#"},
		},
		Host: []Template{
			{Name: "bar.tpl", Type: Snippet, TemplatePath: "templates/ssh/bar.tpl", Path: "/tmp/bar", Comment: "#"},
		},
	}
	DefaultSSHTemplateData = map[string]string{
		"foo.tpl": "foo",
		"bar.tpl": "bar",
	}

	tests := []struct {
		name string
		want *Templates
	}{
		{"ok", &Templates{
			SSH: &SSHTemplates{
				User: []Template{
					{Name: "foo.tpl", Type: Snippet, Content: []byte("foo"), Path: "/tmp/foo", Comment: "#"},
				},
				Host: []Template{
					{Name: "bar.tpl", Type: Snippet, Content: []byte("bar"), Path: "/tmp/bar", Comment: "#"},
				},
			},
			Data: map[string]any{},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := DefaultTemplates(); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("DefaultTemplates() = %v, want %v", got, tt.want)
			}
		})
	}
}
