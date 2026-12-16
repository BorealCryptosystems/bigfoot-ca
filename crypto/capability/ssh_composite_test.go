// Copyright 2026 BorealCryptosystems. Licensed under Apache-2.0.

package capability

import "testing"

func TestSSHCompositeCapabilityRows(t *testing.T) {
	entries := Current().Entries
	for _, algorithm := range sshCompositeAlgorithms {
		for _, operation := range []string{"ssh.issue", "ssh.renew", "ssh.rekey"} {
			matches := 0
			for _, entry := range entries {
				if entry.Algorithm != algorithm || entry.Operation != operation {
					continue
				}
				matches++
				if entry.Protocol != "ssh" || entry.Provider != "softkms" || entry.MinimumGo != "1.27" {
					t.Fatalf("incorrect SSH composite capability: %+v", entry)
				}
				if mldsaCompiled && (entry.Status != Available || entry.Reason != "") {
					t.Fatalf("compiled SSH composite capability unavailable: %+v", entry)
				}
				if !mldsaCompiled && (entry.Status != Unavailable || entry.Reason != ToolchainReason) {
					t.Fatalf("unsupported toolchain announced SSH composite: %+v", entry)
				}
			}
			if matches != 1 {
				t.Fatalf("%s %s has %d entries, want one", algorithm, operation, matches)
			}
		}
	}
}
