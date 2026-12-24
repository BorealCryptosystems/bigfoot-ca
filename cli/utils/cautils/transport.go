package cautils

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"strings"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/step"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

// TransportFlags are deliberately read as a pair. Applying defaults to each
// file separately could mix profiles or forward a context key to a new CA.
func TransportFlags() []cli.Flag {
	return []cli.Flag{
		cli.StringFlag{Name: "client-cert", EnvVar: step.IgnoreEnvVar, Usage: "Client certificate chain PEM for the selected HTTPS service"},
		cli.StringFlag{Name: "client-key", EnvVar: step.IgnoreEnvVar, Usage: "Client TLS key PEM matching --client-cert"},
		cli.StringFlag{Name: "client-key-password-file", EnvVar: step.IgnoreEnvVar, Usage: "Password file for the encrypted TLS transport key only"},
	}
}

func transportFiles(ctx *cli.Context) (cert, key, password, origin string, err error) {
	cert, key = ctx.String("client-cert"), ctx.String("client-key")
	password = ctx.String("client-key-password-file")
	if ctx.IsSet("client-key-password-file") && password == "" {
		err = errors.New("empty client key password path")
		return
	}
	if ctx.Command.Name == "health" && !ctx.IsSet("client-cert") && !ctx.IsSet("client-key") {
		cert, key = os.Getenv("BIGFOOT_HEALTH_CLIENT_CERT"), os.Getenv("BIGFOOT_HEALTH_CLIENT_KEY")
	}
	if password != "" || cert != "" || key != "" || ctx.IsSet("client-cert") || ctx.IsSet("client-key") {
		switch ctx.Command.Name {
		case "issue-mtc", "retrieve-mtc", "revoke-mtc":
			// MTC commands select the ACME directory positionally. Neither
			// the account URL nor the distribution URI may choose this origin.
			origin = ctx.Args().First()
		default:
			origin = ctx.String("acme")
		}
		if origin == "" {
			origin, err = flags.ParseCaURLIfExists(ctx)
		}
	} else if step.Contexts() != nil {
		var cfg map[string]any
		cfg, err = step.Contexts().GetConfig()
		if err != nil {
			return
		}
		c, hasCert := cfg["client-cert"]
		k, hasKey := cfg["client-key"]
		pw, hasPassword := cfg["client-key-password-file"]
		if hasPassword {
			password, _ = pw.(string)
			if password == "" {
				err = errors.New("invalid context client key password path")
				return
			}
		}
		if !hasKey && !hasCert && !hasPassword {
			return
		}
		cert, _ = c.(string)
		key, _ = k.(string)
		origin, _ = cfg["client-origin"].(string)
		if origin == "" {
			origin, _ = cfg["ca-url"].(string)
		}
		if origin != "" && !strings.Contains(origin, "://") {
			origin = "https://" + origin
		}
	} else {
		return
	}
	if err != nil {
		return
	}
	if cert == "" || key == "" {
		err = errors.New("client-cert and client-key must be provided together")
	} else if origin == "" {
		err = errors.New("a TLS client identity requires an explicitly selected HTTPS service")
	}
	return
}

// Bound both local inputs before parsing. A chain may include large SLH
// signatures. Keep the secret separate from other password flags.
func loadServicePair(cert, key, password string) (tls.Certificate, error) {
	const maxIdentityPEM = 1 << 20
	const maxPassword = 64 << 10
	var empty tls.Certificate
	for _, path := range []string{cert, key, password} {
		if path == "" {
			continue
		}
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() {
			return empty, errors.New("expected a regular TLS identity file")
		}
	}
	chain, err := utils.ReadCompositeFile(cert, maxIdentityPEM)
	if err != nil {
		return empty, err
	}
	encoded, err := utils.ReadCompositeFile(key, maxIdentityPEM)
	if err != nil {
		return empty, err
	}
	defer clear(encoded)
	if password == "" {
		return tls.X509KeyPair(chain, encoded)
	}
	pass, err := utils.ReadCompositeFile(password, maxPassword)
	if err != nil {
		return empty, err
	}
	defer clear(pass)
	secret := bytes.TrimRight(pass, "\r\n")
	if len(secret) == 0 {
		return empty, errors.New("empty transport key password")
	}
	block, rest := pem.Decode(encoded)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 || block.Type != "ENCRYPTED PRIVATE KEY" && !x509.IsEncryptedPEMBlock(block) {
		return empty, errors.New("expected one encrypted transport key")
	}
	defer clear(block.Bytes)
	signer, err := pemutil.ParseKey(encoded, pemutil.WithPassword(secret))
	if err != nil {
		return empty, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		return empty, err
	}
	defer clear(der)
	raw := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	defer clear(raw)
	return tls.X509KeyPair(chain, raw)
}

// TransportIdentity loads the service credential separately from signing,
// account and administrative keys. No network input determines its origin.
func TransportIdentity(ctx *cli.Context) (string, *tls.Certificate, error) {
	cert, key, password, origin, err := transportFiles(ctx)
	if err != nil || cert == "" {
		return "", nil, err
	}
	if ctx.Bool("offline") {
		return "", nil, errors.New("a TLS client identity is incompatible with offline operation")
	}
	pair, err := loadServicePair(cert, key, password)
	if err != nil {
		if ctx.Command.Name == "health" {
			return "", nil, errors.New("load health client certificate and key: invalid pair")
		}
		return "", nil, errors.New("cannot load matching client TLS certificate and key")
	}
	return origin, &pair, nil
}

// TransportOptions keeps application credentials independent of the TLS
// handshake. Never use the endpoint supplied by a token as the trusted origin.
func TransportOptions(ctx *cli.Context, endpoint string, opts ...ca.ClientOption) ([]ca.ClientOption, error) {
	origin, pair, err := TransportIdentity(ctx)
	if err != nil {
		return nil, err
	}
	if pair == nil {
		// An ambient SDK identity has no origin binding. Clear it before
		// applying any explicit holder or protocol credentials.
		return append([]ca.ClientOption{ca.WithNoDefaultIdentity()}, opts...), nil
	}
	if endpoint == "" {
		return nil, errors.New("missing service URL for TLS client identity")
	}
	// A command may contact both the ACME listener and the API for
	// publication checks. Only the operator-selected API URL can add a
	// second destination, never an advertised distribution point.
	if ctx.IsSet("client-cert") && ctx.IsSet("client-key") && ctx.String("acme") != "" && ctx.String("ca-url") != "" {
		api, err := flags.ParseCaURLIfExists(ctx)
		if err != nil {
			return nil, err
		}
		if endpoint == api || endpoint == ctx.String("ca-url") {
			origin = api
		}
	}
	return append(opts, ca.WithNoDefaultIdentity(), ca.WithTransportIdentity(origin, *pair)), nil
}

// NewOnlineClient applies the selected service identity to a CA client.
func NewOnlineClient(ctx *cli.Context, endpoint string, opts ...ca.ClientOption) (*ca.Client, error) {
	opts, err := TransportOptions(ctx, endpoint, opts...)
	if err != nil {
		return nil, err
	}
	return ca.NewClient(endpoint, opts...)
}

func newOnlineAdminClient(ctx *cli.Context, endpoint string, opts ...ca.ClientOption) (*ca.AdminClient, error) {
	opts, err := TransportOptions(ctx, endpoint, opts...)
	if err != nil {
		return nil, err
	}
	return ca.NewAdminClient(endpoint, opts...)
}
