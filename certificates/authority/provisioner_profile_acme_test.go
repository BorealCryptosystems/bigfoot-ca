package authority

import (
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

func TestValidateACMEIssuanceProfile(t *testing.T) {
	configured := &provisioner.ACME{Name: "acme"}
	collection := provisioner.NewCollection(provisioner.Audiences{})
	if err := collection.Store(configured); err != nil {
		t.Fatal(err)
	}
	a := &Authority{provisioners: collection}
	for _, profile := range []string{jose.MLDSA44, "id-MLDSA44-Ed25519-SHA512"} {
		if err := a.validateIssuanceProvisionerProfile(profile, configured); err != nil {
			t.Fatalf("configured ACME provisioner rejected for %s: %v", profile, err)
		}
		for _, candidate := range []provisioner.Interface{
			&provisioner.ACME{Name: "acme"},
			&provisioner.ACME{Name: "other"},
			(*provisioner.ACME)(nil),
			&provisioner.OIDC{Name: "oidc"},
			nil,
		} {
			if err := a.validateIssuanceProvisionerProfile(profile, candidate); err == nil {
				t.Fatalf("unconfigured or unqualified provisioner accepted for %s: %T", profile, candidate)
			}
		}
		if err := validateRenewalProvisionerProfile(profile, configured); err == nil {
			t.Fatalf("ACME provisioner allowed direct renewal for %s", profile)
		}
	}
	if err := a.validateIssuanceProvisionerProfile("", &provisioner.OIDC{Name: "oidc"}); err != nil {
		t.Fatalf("classical provisioner changed: %v", err)
	}
}
