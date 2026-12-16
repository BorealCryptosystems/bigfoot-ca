package cmd

import (
	"bytes"
	"regexp"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAppHasAllCommands(t *testing.T) {
	app := newApp(&bytes.Buffer{}, &bytes.Buffer{})
	require.NotNil(t, app)

	require.Equal(t, "bigfoot", app.Name)
	require.Equal(t, "bigfoot", app.HelpName)

	names := make([]string, 0, len(app.Commands))
	for _, c := range app.Commands {
		names = append(names, c.Name)
	}
	require.ElementsMatch(t, []string{
		"help", "api", "base64", "capabilities", "fileserver", "path",
		"certificate", "completion", "context", "crl",
		"crypto", "oauth", "version", "ca", "beta", "ssh",
	}, names)
}

const ansi = "[\u001B\u009B][[\\]()#;?]*(?:(?:(?:[a-zA-Z\\d]*(?:;[a-zA-Z\\d]*)*)?\u0007)|(?:(?:\\d{1,4}(?:;\\d{0,4})*)?[\\dA-PRZcf-ntqry=><~]))"

var ansiRegex = regexp.MustCompile(ansi)

func TestAppRuns(t *testing.T) {
	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}

	app := newApp(stdout, stderr)
	require.NotNil(t, app)

	err := app.Run([]string{"bigfoot"})
	require.NoError(t, err)
	require.Empty(t, stderr.Bytes())

	output := ansiRegex.ReplaceAllString(stdout.String(), "")
	require.Contains(t, output, "bigfoot -- plumbing for distributed systems")
}

func TestMissingKMSPluginNamesBigfootExecutable(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	t.Setenv("BIGFOOTPATH", t.TempDir())
	app := newApp(&bytes.Buffer{}, &bytes.Buffer{})
	err := app.Run([]string{"bigfoot", "kms"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "bigfoot-kms-plugin")
	require.NotContains(t, err.Error(), "step-kms-plugin")
}
