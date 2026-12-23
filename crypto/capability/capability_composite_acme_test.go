package capability

import "testing"

func TestCompositeACMEIssuanceCapability(t *testing.T) {
	for _, algorithm := range compositeAlgorithms {
		found := false
		for _, entry := range Current().Entries {
			if entry.Algorithm != algorithm || entry.Operation != "acme.issue" || entry.Provider != "softkms" {
				continue
			}
			found = true
			if entry.Protocol != "acme" || entry.MinimumGo != "1.27" {
				t.Errorf("%s ACME entry has wrong protocol/toolchain: %+v", algorithm, entry)
			}
			want := Unavailable
			if CheckX509Profile(algorithm, "softkms") == nil {
				want = Available
			}
			if entry.Status != want {
				t.Errorf("%s ACME entry status = %s, want %s", algorithm, entry.Status, want)
			}
		}
		if !found {
			t.Errorf("missing %s ACME issuance entry", algorithm)
		}
	}
}
