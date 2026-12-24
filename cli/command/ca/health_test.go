package ca

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	stepca "github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/minica"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

// reservePort "reserves" a TCP port by opening a listener on a random
// port and immediately closing it. The port can then be assumed to be
// available for running a server on.
func reservePort(t *testing.T) (host, port string) {
	t.Helper()
	l, err := net.Listen("tcp", ":0")
	require.NoError(t, err)

	address := l.Addr().String()
	err = l.Close()
	require.NoError(t, err)

	host, port, err = net.SplitHostPort(address)
	require.NoError(t, err)

	return
}

func Test_healthAction(t *testing.T) {
	dir := t.TempDir()
	m, err := minica.New(minica.WithName("Step Integration"))
	require.NoError(t, err)

	rootFilepath := filepath.Join(dir, "root.crt")
	_, err = pemutil.Serialize(m.Root, pemutil.WithFilename(rootFilepath))
	require.NoError(t, err)

	intermediateCertFilepath := filepath.Join(dir, "intermediate.crt")
	_, err = pemutil.Serialize(m.Intermediate, pemutil.WithFilename(intermediateCertFilepath))
	require.NoError(t, err)

	intermediateKeyFilepath := filepath.Join(dir, "intermediate.key")
	_, err = pemutil.Serialize(m.Signer, pemutil.WithFilename(intermediateKeyFilepath))
	require.NoError(t, err)

	// get a random address to listen on and connect to; currently no nicer way to get one before starting the server
	// TODO(hs): find/implement a nicer way to expose the CA URL, similar to how e.g. httptest.Server exposes it?
	host, port := reservePort(t)
	_, acmePort := reservePort(t)
	for acmePort == port {
		_, acmePort = reservePort(t)
	}

	cfg := &config.Config{
		Root:             []string{rootFilepath},
		IntermediateCert: intermediateCertFilepath,
		IntermediateKey:  intermediateKeyFilepath,
		Address:          net.JoinHostPort(host, port), // reuse the address that was just "reserved"
		ACMEAddress:      net.JoinHostPort(host, acmePort),
		ACMEPublicURL:    fmt.Sprintf("https://localhost:%s", acmePort),
		DNSNames:         []string{"127.0.0.1", "[::1]", "localhost"},
		AuthorityConfig: &config.AuthConfig{
			AuthorityID:    "stepca-test",
			DeploymentType: "standalone-test",
		},
		Logger: json.RawMessage(`{"format": "text"}`),
	}
	c, err := stepca.New(cfg)
	require.NoError(t, err)

	var wg sync.WaitGroup

	wg.Go(func() {
		err = c.Run()
		require.ErrorIs(t, err, http.ErrServerClosed)
	})

	caCommand := cli.Command{Name: "ca"}
	caCommand.Subcommands = []cli.Command{healthCommand()}

	app := cli.NewApp()
	app.Commands = cli.Commands{caCommand}
	err = app.Run([]string{"step", "ca", "health", "--root", rootFilepath, "--ca-url", fmt.Sprintf("https://localhost:%s", port)})
	assert.NoError(t, err)

	// done testing; stop and wait for the server to quit
	err = c.Stop()
	require.NoError(t, err)

	wg.Wait()
}

func TestHealthWithStrictClientAuthentication(t *testing.T) {
	dir := t.TempDir()
	mini, err := minica.New(minica.WithName("Health client authentication"))
	require.NoError(t, err)
	rootFile := filepath.Join(dir, "root.crt")
	_, err = pemutil.Serialize(mini.Root, pemutil.WithFilename(rootFile))
	require.NoError(t, err)
	issuerFile := filepath.Join(dir, "issuer.crt")
	_, err = pemutil.Serialize(mini.Intermediate, pemutil.WithFilename(issuerFile))
	require.NoError(t, err)
	issuerKeyFile := filepath.Join(dir, "issuer.key")
	_, err = pemutil.Serialize(mini.Signer, pemutil.WithFilename(issuerKeyFile))
	require.NoError(t, err)

	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	clientCert, err := mini.Sign(&x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "health-probe"},
		PublicKey:    publicKey,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	require.NoError(t, err)
	clientCertFile := filepath.Join(dir, "client.crt")
	chainPEM := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientCert.Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: mini.Intermediate.Raw})...)
	require.NoError(t, os.WriteFile(clientCertFile, chainPEM, 0600))
	privateKeyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	require.NoError(t, err)
	clientKeyFile := filepath.Join(dir, "client.key")
	require.NoError(t, os.WriteFile(clientKeyFile,
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKeyDER}), 0600))

	host, port := reservePort(t)
	_, acmePort := reservePort(t)
	for acmePort == port {
		_, acmePort = reservePort(t)
	}
	config := &config.Config{
		Root:                     []string{rootFile},
		IntermediateCert:         issuerFile,
		IntermediateKey:          issuerKeyFile,
		Address:                  net.JoinHostPort(host, port),
		ACMEAddress:              net.JoinHostPort(host, acmePort),
		ACMEPublicURL:            fmt.Sprintf("https://localhost:%s", acmePort),
		DNSNames:                 []string{"127.0.0.1", "[::1]", "localhost"},
		RequireClientCertificate: true,
		DB:                       &db.Config{Type: "badgerv1", DataSource: filepath.Join(dir, "ca.db")},
		AuthorityConfig:          &config.AuthConfig{AuthorityID: "health-mtls-test", DeploymentType: "standalone-test"},
	}
	roleStore, err := db.OpenForRole(config.DB)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, roleStore.Shutdown()) })
	server, err := stepca.New(config, stepca.WithDatabase(roleStore), stepca.WithLocalStoreInitialization(true))
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { done <- server.Run() }()
	t.Cleanup(func() {
		_ = server.Stop()
		<-done
	})
	address := net.JoinHostPort("localhost", port)
	deadline := time.Now().Add(5 * time.Second)
	for {
		connection, dialErr := net.DialTimeout("tcp", address, time.Second)
		if dialErr == nil {
			connection.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("strict API listener did not start: %v", dialErr)
		}
		time.Sleep(10 * time.Millisecond)
	}
	newHealthApp := func() *cli.App {
		app := cli.NewApp()
		app.Commands = cli.Commands{{Name: "ca", Subcommands: []cli.Command{healthCommand()}}}
		return app
	}
	args := []string{"bigfoot", "ca", "health", "--root", rootFile,
		"--ca-url", "https://" + address, "--client-cert", clientCertFile, "--client-key", clientKeyFile}
	err = newHealthApp().Run(args)
	require.Error(t, err, "a signed but unrecorded client certificate must be refused")
	require.NoError(t, roleStore.StoreCertificate(clientCert))
	err = newHealthApp().Run(args)
	require.NoError(t, err)
	// Exercise the real handlers and compare the installed DER. A
	// successful health check says nothing about the other commands.
	for _, tt := range []struct {
		name  string
		cmd   cli.Command
		extra []string
		want  []byte
	}{
		{"root", rootCommand(), []string{"--fingerprint", fmt.Sprintf("%x", sha256.Sum256(mini.Root.Raw))}, mini.Root.Raw},
		{"roots", rootsCommand(), nil, mini.Root.Raw},
		{"rootsPEM", rootsCommand(), []string{"--pem"}, mini.Root.Raw},
		{"intermediates", intermediatesCommand(), []string{"--ca-root", rootFile}, mini.Intermediate.Raw},
		{"intermediatesPEM", intermediatesCommand(), []string{"--ca-root", rootFile, "--pem"}, mini.Intermediate.Raw},
		{"federation", federationCommand(), nil, mini.Root.Raw},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cmds := cli.Commands{tt.cmd}
			cautils.RegisterServiceFlags(cmds)
			run := func(args ...string) error {
				app := cli.NewApp()
				app.Commands = cli.Commands{{Name: "ca", Subcommands: cmds}}
				return app.Run(append([]string{"bigfoot", "ca", tt.cmd.Name, "--root", rootFile, "--ca-url", "https://" + address}, args...))
			}
			output := filepath.Join(t.TempDir(), "bundle.pem")
			require.Error(t, run(append(tt.extra, output)...))
			require.NoFileExists(t, output)
			trusted := append([]string{"--client-cert", clientCertFile, "--client-key", clientKeyFile}, tt.extra...)
			require.NoError(t, run(append(trusted, output)...))
			bundle, err := pemutil.ReadCertificateBundle(output)
			require.NoError(t, err)
			require.NotEmpty(t, bundle)
			require.Equal(t, tt.want, bundle[0].Raw)
		})
	}
	t.Setenv("BIGFOOT_HEALTH_CLIENT_CERT", clientCertFile)
	t.Setenv("BIGFOOT_HEALTH_CLIENT_KEY", clientKeyFile)
	err = newHealthApp().Run([]string{"bigfoot", "ca", "health", "--root", rootFile,
		"--ca-url", "https://" + address})
	require.NoError(t, err)
}

func TestHealthRejectsIncompleteClientIdentity(t *testing.T) {
	rootFile := filepath.Join(t.TempDir(), "root.crt")
	require.NoError(t, os.WriteFile(rootFile, []byte("unused"), 0600))
	for _, args := range [][]string{
		{"--client-cert", "client.crt"},
		{"--client-key", "client.key"},
	} {
		app := cli.NewApp()
		app.Commands = cli.Commands{{Name: "ca", Subcommands: []cli.Command{healthCommand()}}}
		command := append([]string{"bigfoot", "ca", "health", "--root", rootFile, "--ca-url", "https://localhost:9000"}, args...)
		err := app.Run(command)
		require.ErrorContains(t, err, "client-cert and client-key must be provided together")
	}
}

func TestHealthRejectsUnreadableClientIdentity(t *testing.T) {
	rootFile := filepath.Join(t.TempDir(), "root.crt")
	require.NoError(t, os.WriteFile(rootFile, []byte("unused"), 0600))
	app := cli.NewApp()
	app.Commands = cli.Commands{{Name: "ca", Subcommands: []cli.Command{healthCommand()}}}
	err := app.Run([]string{"bigfoot", "ca", "health", "--root", rootFile, "--ca-url", "https://localhost:9000", "--client-cert", "missing.crt", "--client-key", "missing.key"})
	require.ErrorContains(t, err, "load health client certificate and key")
}

func TestHealthRejectsIncompleteClientIdentityFromEnvironment(t *testing.T) {
	rootFile := filepath.Join(t.TempDir(), "root.crt")
	require.NoError(t, os.WriteFile(rootFile, []byte("unused"), 0600))
	t.Setenv("BIGFOOT_HEALTH_CLIENT_CERT", "client.crt")
	t.Setenv("BIGFOOT_HEALTH_CLIENT_KEY", "")
	app := cli.NewApp()
	app.Commands = cli.Commands{{Name: "ca", Subcommands: []cli.Command{healthCommand()}}}
	err := app.Run([]string{"bigfoot", "ca", "health", "--root", rootFile, "--ca-url", "https://localhost:9000"})
	require.ErrorContains(t, err, "client-cert and client-key must be provided together")
}
