package main

import (
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/step"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/internal/cmd"
)

// Version is set by an LDFLAG at build time representing the git tag or commit
// for the current release
var Version = "N/A"

// BuildTime is set by an LDFLAG at build time representing the timestamp at
// the time of build
var BuildTime = "N/A"

// AppName is the name of the binary. Defaults to "bigfoot" if not set.
var AppName = ""

func init() {
	step.Set("Bigfoot CA CLI", Version, BuildTime)
	ca.UserAgent = step.Version()
	cmd.SetName(AppName)
}

func main() {
	cmd.Run()
}
