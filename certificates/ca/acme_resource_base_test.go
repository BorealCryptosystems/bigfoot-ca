package ca

import "testing"

func TestManagedDirectoryAliasScope(t *testing.T) {
	const origin = "https://ca.example:9443"
	const exact = origin + "/acme/user/order/123"
	for _, prefix := range []string{"/acme/", "/2.0/acme/"} {
		directory := origin + prefix + "user/directory"
		if err := ValidateKEMOrderURL(directory, exact); err != nil {
			t.Fatal(err)
		}
		for _, wrong := range []string{
			origin + "/acme/other/order/123",
			origin + "/acme/user/order/123?next=1",
			origin + "/acme/user/order/../123",
			origin + "/acme/user/order/%31",
			"https://ca.example/acme/user/order/123",
			"https://other.example:9443/acme/user/order/123",
			origin + "/2.0/acme/user/order/123",
		} {
			if ValidateKEMOrderURL(directory, wrong) == nil {
				t.Fatal("noncanonical order accepted")
			}
		}
	}
	for _, path := range []string{"/nested/2.0/acme/user/directory", "/2.0/acme/other/user/directory", "/2.0/acme/%75ser/directory", "/2.0/acme//user/directory", "/2.0/acme/other/directory"} {
		if ValidateKEMOrderURL(origin+path, exact) == nil {
			t.Fatal("unrelated directory accepted")
		}
	}
}
