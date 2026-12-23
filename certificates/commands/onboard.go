package commands

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"

	"github.com/pkg/errors"
	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/randutil"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/pki"
)

type onboardingConfiguration struct {
	Name          string `json:"name"`
	DNS           string `json:"dns"`
	Address       string `json:"address"`
	ACMEAddress   string `json:"acmeAddress"`
	ACMEPublicURL string `json:"acmePublicURL"`
	password      []byte
}

type onboardingPayload struct {
	Fingerprint string `json:"fingerprint"`
}

const maxOnboardingResponseBytes = 1 << 20

func init() {
	command.Register(cli.Command{
		Name:      "onboard",
		Usage:     "configure and run bigfoot-ca from the upstream onboarding guide",
		UsageText: "**bigfoot-ca onboard** <token>",
		Action:    onboardAction,
		Description: `**bigfoot-ca onboard** uses the upstream onboarding service.
Compatibility of this inherited service with Bigfoot CA is not qualified.
Set BIGFOOT_CA_ONBOARDING_URL to the HTTPS URL of a service you have approved
before running this command. It sends the token in the request URL and the CA
fingerprint in a later POST to that service.

Start the CA with a token supplied by that service:
'''
$ bigfoot-ca onboard <token>
'''

## POSITIONAL ARGUMENTS

<token>
:  The token string provided by the onboarding guide.`,
	})
}

func configuredOnboardingURL() (*url.URL, error) {
	onboarding := os.Getenv("BIGFOOT_CA_ONBOARDING_URL")
	if onboarding == "" {
		return nil, errors.New("BIGFOOT_CA_ONBOARDING_URL must be set explicitly")
	}

	u, err := url.Parse(onboarding)
	if err != nil {
		return nil, errors.Wrap(err, "invalid onboarding URL")
	}
	if u.Scheme != "https" || u.Host == "" || u.User != nil ||
		u.Opaque != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("onboarding URL must be an HTTPS URL without credentials, query or fragment")
	}
	return u, nil
}

func onboardingHTTPClient() *http.Client {
	return &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

func onboardAction(ctx *cli.Context) error {
	if ctx.NArg() == 0 {
		return cli.ShowCommandHelp(ctx, "onboard")
	}
	if err := errs.NumberOfArguments(ctx, 1); err != nil {
		return err
	}
	u, err := configuredOnboardingURL()
	if err != nil {
		return err
	}

	ui.Println("Connecting to onboarding guide...")

	token := ctx.Args().Get(0)
	onboardingURL := u.ResolveReference(&url.URL{Path: token}).String()

	client := onboardingHTTPClient()
	res, err := client.Get(onboardingURL)
	if err != nil {
		return errors.New("onboarding guide request failed")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("onboarding guide returned HTTP %d", res.StatusCode)
	}

	var cfg onboardingConfiguration
	if err := readJSON(res.Body, &cfg); err != nil {
		return errors.Wrap(err, "error unmarshaling response")
	}

	password, err := randutil.ASCII(32)
	if err != nil {
		return err
	}
	cfg.password = []byte(password)

	ui.Println("Initializing bigfoot-ca with the following configuration:")
	ui.PrintSelected("Name", cfg.Name)
	ui.PrintSelected("DNS", cfg.DNS)
	ui.PrintSelected("Address", cfg.Address)
	ui.PrintSelected("ACME address", cfg.ACMEAddress)
	ui.PrintSelected("ACME public URL", cfg.ACMEPublicURL)
	ui.PrintSelected("Password", password)
	ui.Println()

	caConfig, fp, err := onboardPKI(cfg)
	if err != nil {
		return err
	}

	payload, err := json.Marshal(onboardingPayload{Fingerprint: fp})
	if err != nil {
		return errors.Wrap(err, "error marshaling payload")
	}

	resp, err := client.Post(onboardingURL, "application/json", bytes.NewBuffer(payload))
	if err != nil {
		return errors.New("onboarding fingerprint submission failed; inspect the initialized CA before retrying")
	}
	defer resp.Body.Close()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("onboarding fingerprint submission returned HTTP %d; inspect the initialized CA before retrying", resp.StatusCode)
	}

	ui.Println("Initialized!")
	ui.Println("Bigfoot CA is starting. Please return to the onboarding guide in your browser to continue.")

	srv, err := ca.New(caConfig, ca.WithPassword(cfg.password), ca.WithLocalStoreInitialization(caConfig.DB != nil))
	if err != nil {
		fatal(err)
	}

	go ca.StopReloaderHandler(srv)
	if err := srv.Run(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fatal(err)
	}

	return nil
}

func onboardPKI(cfg onboardingConfiguration) (*config.Config, string, error) {
	if err := (&config.Config{
		Address:       cfg.Address,
		ACMEAddress:   cfg.ACMEAddress,
		ACMEPublicURL: cfg.ACMEPublicURL,
	}).ValidateListenerAddresses(); err != nil {
		return nil, "", err
	}
	var opts = []pki.Option{
		pki.WithAddress(cfg.Address),
		pki.WithACMEAddress(cfg.ACMEAddress),
		pki.WithACMEPublicURL(cfg.ACMEPublicURL),
		pki.WithDNSNames([]string{cfg.DNS}),
		pki.WithProvisioner("admin"),
	}

	p, err := pki.New(apiv1.Options{
		Type:      apiv1.SoftCAS,
		IsCreator: true,
	}, opts...)
	if err != nil {
		return nil, "", err
	}

	// Generate pki
	ui.Println("Generating root certificate...")
	root, err := p.GenerateRootCertificate(cfg.Name, cfg.Name, cfg.Name, cfg.password)
	if err != nil {
		return nil, "", err
	}

	ui.Println("Generating intermediate certificate...")
	err = p.GenerateIntermediateCertificate(cfg.Name, cfg.Name, cfg.Name, root, cfg.password)
	if err != nil {
		return nil, "", err
	}

	// Write files to disk
	if err := p.WriteFiles(); err != nil {
		return nil, "", err
	}

	// Generate provisioner
	ui.Println("Generating admin provisioner...")
	if err := p.GenerateKeyPairs(cfg.password); err != nil {
		return nil, "", err
	}

	// Generate and write configuration
	caConfig, err := p.GenerateConfig()
	if err != nil {
		return nil, "", err
	}

	b, err := json.MarshalIndent(caConfig, "", "   ") //nolint:gosec // config struct contains password field by design
	if err != nil {
		return nil, "", errors.Wrapf(err, "error marshaling %s", p.GetCAConfigPath())
	}
	if err := fileutil.WriteFile(p.GetCAConfigPath(), b, 0666); err != nil {
		return nil, "", errs.FileError(err, p.GetCAConfigPath())
	}

	return caConfig, p.GetRootFingerprint(), nil
}

func readJSON(r io.ReadCloser, v any) error {
	defer r.Close()
	data, err := io.ReadAll(io.LimitReader(r, maxOnboardingResponseBytes+1))
	if err != nil {
		return err
	}
	if len(data) > maxOnboardingResponseBytes {
		return errors.New("onboarding response exceeds size limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(v); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("onboarding response contains trailing data")
	}
	return nil
}
