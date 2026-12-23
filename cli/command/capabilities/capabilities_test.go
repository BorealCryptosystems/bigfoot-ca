package capabilities

import (
	"bytes"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/urfave/cli"
)

func TestLocalCapabilityOutput(t *testing.T) {
	app := cli.NewApp()
	app.Commands = command.Retrieve()
	var actual, expected bytes.Buffer
	app.Writer = &actual
	if err := app.Run([]string{"bigfoot", "capabilities"}); err != nil {
		t.Fatal(err)
	}
	if err := capability.WriteJSON(&expected); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(actual.Bytes(), expected.Bytes()) {
		t.Fatal("CLI and local Go capability contract differ")
	}
	actual.Reset()
	if err := app.Run([]string{"bigfoot", "capabilities", "https://unexpected.invalid"}); err == nil || actual.Len() != 0 {
		t.Fatal("accepted a remote target")
	}
}
