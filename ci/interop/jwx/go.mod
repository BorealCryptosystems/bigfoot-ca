module github.com/BorealCryptosystems/bigfoot-ca/ci/interop/jwx

go 1.27.5

require (
	github.com/BorealCryptosystems/bigfoot-ca/crypto v0.0.0
	github.com/go-jose/go-jose/v4 v4.1.9
	github.com/jwx-go/compsig/v4 v4.1.0
	github.com/lestrrat-go/jwx/v4 v4.6.0
)

require (
	filippo.io/edwards25519 v1.2.0 // indirect
	filippo.io/mldsa v1.0.0 // indirect
	github.com/cloudflare/circl v1.6.5 // indirect
	github.com/jwx-go/ed448/v4 v4.0.5 // indirect
	github.com/jwx-go/mldsa/v4 v4.0.6 // indirect
	github.com/lestrrat-go/dsig v1.4.0 // indirect
	github.com/lestrrat-go/dsig-circl-ed448 v1.0.0 // indirect
	github.com/lestrrat-go/option/v3 v3.0.0-alpha1 // indirect
	github.com/pkg/errors v0.9.1 // indirect
	golang.org/x/crypto v0.60.0 // indirect
	golang.org/x/net v0.64.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/term v0.48.0 // indirect
	golang.org/x/text v0.44.0 // indirect
)

replace github.com/BorealCryptosystems/bigfoot-ca/crypto => ../../../crypto
