package token

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"

	"github.com/google/uuid"
	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
)

func createCommand() cli.Command {
	return cli.Command{
		Name:   "create",
		Action: cli.ActionFunc(createAction),
		Usage:  "create a new token",
		UsageText: `**bigfoot api token create** <team> <crt-file> <key-file>
**--api-url**=<url> [**--audience**=<name>]
`,
		Flags: []cli.Flag{
			apiURLFlag,
			audienceFlag,
		},
		Description: `**bigfoot api token create** creates a new token for connecting to an external management API.
The operator must select that API with --api-url. The request transmits the
public certificate chain and team identifier using the supplied client key for mTLS.

## POSITIONAL ARGUMENTS

<team>
:  UUID or slug of the team the API token will be issued for. This is available in the management dashboard.

<crt-file>
:  File to read the certificate (PEM format). This certificate must be signed by a trusted root configured in the management dashboard.

<key-file>
:  File to read the private key (PEM format).

## EXAMPLES
Use a certificate to get a new API token:
'''
$ bigfoot api token create ff98be70-7cc3-4df5-a5db-37f5d3c96e23 internal.crt internal.key --api-url https://management.example.com
'''

Get a token using the team slug:
'''
$ bigfoot api token create teamfoo internal.crt internal.key --api-url https://management.example.com
'''
`,
	}
}

type createTokenReq struct {
	TeamID   string   `json:"teamID"`
	TeamSlug string   `json:"teamSlug"`
	Bundle   [][]byte `json:"bundle"`
	Audience string   `json:"audience,omitempty"`
}

type createTokenResp struct {
	Token   string `json:"token"`
	Message string `json:"message"`
}

const maxTokenResponseBytes = 1 << 20

func readTokenResponse(body io.Reader) (createTokenResp, error) {
	var result createTokenResp
	limited := io.LimitReader(body, maxTokenResponseBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return result, err
	}
	if len(data) > maxTokenResponseBytes {
		return result, errors.New("token API response exceeds size limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&result); err != nil {
		return result, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return result, errors.New("token API response contains trailing data")
	}
	return result, nil
}

func configuredTokenAPIURL(configuredURL string) (string, error) {
	if configuredURL == "" {
		return "", errors.New("--api-url must be set explicitly")
	}
	parsedURL, err := url.Parse(configuredURL)
	if err != nil {
		return "", errors.New("invalid external management API URL")
	}
	if parsedURL.Scheme != "https" || parsedURL.Host == "" ||
		parsedURL.User != nil || parsedURL.Opaque != "" ||
		parsedURL.RawQuery != "" || parsedURL.Fragment != "" {
		return "", errors.New("--api-url must be an HTTPS URL without credentials, query or fragment")
	}
	parsedURL.Path = path.Join(parsedURL.Path, "api/auth")
	return parsedURL.String(), nil
}

func tokenHTTPClient(clientCert tls.Certificate) http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &clientCert, nil
		},
		MinVersion: tls.VersionTLS12,
	}
	return http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func createAction(ctx *cli.Context) (err error) {
	if err := errs.NumberOfArguments(ctx, 3); err != nil {
		return err
	}

	args := ctx.Args()

	teamID := args.Get(0)
	crtFile := args.Get(1)
	keyFile := args.Get(2)

	apiURL, err := configuredTokenAPIURL(ctx.String("api-url"))
	if err != nil {
		return err
	}

	clientCert, err := tls.LoadX509KeyPair(crtFile, keyFile)
	if err != nil {
		return err
	}
	b := &bytes.Buffer{}
	r := &createTokenReq{
		Bundle:   clientCert.Certificate,
		Audience: ctx.String("audience"),
	}
	if err := uuid.Validate(teamID); err != nil {
		r.TeamSlug = teamID
	} else {
		r.TeamID = teamID
	}
	err = json.NewEncoder(b).Encode(r)
	if err != nil {
		return err
	}

	post, err := http.NewRequest("POST", apiURL, b)
	if err != nil {
		return err
	}
	post.Header.Set("Content-Type", "application/json")
	client := tokenHTTPClient(clientCert)
	defer client.CloseIdleConnections()
	resp, err := client.Do(post) // #nosec G704 -- request depends on configuration
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 201 {
		return fmt.Errorf("failed to create token: %d", resp.StatusCode)
	}
	respBody, err := readTokenResponse(resp.Body)
	if err != nil {
		return err
	}
	if respBody.Token == "" {
		return errors.New("token API response has no token")
	}

	// Print message to stderr for humans and token to stdout for scripts
	ui.PrintSelected("Token successfully created", "")
	fmt.Println(respBody.Token)

	return nil
}
