package cautils

import (
	"crypto/tls"
	"errors"
	"os"
	"strings"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/step"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
)

// TransportFlags are deliberately read as a pair. Applying defaults to each
// file separately could mix profiles or forward a context key to a new CA.
func TransportFlags() []cli.Flag {
	return []cli.Flag{
		cli.StringFlag{Name: "client-cert", EnvVar: step.IgnoreEnvVar, Usage: "Client certificate chain PEM for the selected HTTPS service"},
		cli.StringFlag{Name: "client-key", EnvVar: step.IgnoreEnvVar, Usage: "Client TLS key PEM matching --client-cert"},
	}
}

func transportFiles(ctx *cli.Context) (cert, key, origin string, err error) {
	cert, key = ctx.String("client-cert"), ctx.String("client-key")
	if ctx.Command.Name == "health" && !ctx.IsSet("client-cert") && !ctx.IsSet("client-key") {
		cert, key = os.Getenv("BIGFOOT_HEALTH_CLIENT_CERT"), os.Getenv("BIGFOOT_HEALTH_CLIENT_KEY")
	}
	if cert != "" || key != "" || ctx.IsSet("client-cert") || ctx.IsSet("client-key") {
		origin = ctx.String("acme")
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
		if !hasKey && !hasCert {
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

// TransportIdentity loads the service credential separately from signing,
// account and administrative keys. No network input determines its origin.
func TransportIdentity(ctx *cli.Context) (string, *tls.Certificate, error) {
	cert, key, origin, err := transportFiles(ctx)
	if err != nil || cert == "" {
		return "", nil, err
	}
	if ctx.Bool("offline") {
		return "", nil, errors.New("a TLS client identity is incompatible with offline operation")
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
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
		return opts, nil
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
