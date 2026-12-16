// Copyright 2026 BorealCryptosystems. Licensed under Apache-2.0.

package api

import (
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/sshpop"
)

// checkSSHCompositeRequestSize checks parsed composite fields before token or
// replacement-key processing. read.JSON remains the Step-CA JSON reader; its
// initial allocation is outside this composite-specific bound.
func checkSSHCompositeRequestSize(ott string, publicKey []byte, certLimit int64) error {
	if !sshpop.IsComposite(ott, certLimit) {
		return nil
	}
	maxToken, err := sshpop.MaxTokenBytes(certLimit)
	if err != nil {
		return errs.BadRequest("invalid SSH composite certificate limit")
	}
	if int64(len(ott)) > maxToken || int64(len(publicKey)) > certLimit {
		return errs.BadRequest("SSH composite request exceeds configured certificate limit")
	}
	return nil
}
