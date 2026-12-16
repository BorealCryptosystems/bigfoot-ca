package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"

	compsig "github.com/jwx-go/compsig/v4"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jws"
)

const maxMessageBytes = 1 << 20

type request struct {
	URL            string   `json:"url"`
	ServerName     string   `json:"serverName"`
	ServiceRootPEM []byte   `json:"serviceRootPEM"`
	Algorithm      string   `json:"algorithm"`
	PrivatePKCS8   []byte   `json:"privatePKCS8"`
	CertificateDER [][]byte `json:"certificateDER"`
	Claims         []byte   `json:"claims"`
}

type result struct {
	Status int    `json:"status"`
	Body   []byte `json:"body"`
	Token  string `json:"token"`
}

func algorithm(name string) (jwa.SignatureAlgorithm, error) {
	switch name {
	case compsig.MLDSA44Ed25519().String():
		return compsig.MLDSA44Ed25519(), nil
	case compsig.MLDSA65ES256().String():
		return compsig.MLDSA65ES256(), nil
	case compsig.MLDSA87ES384().String():
		return compsig.MLDSA87ES384(), nil
	default:
		return jwa.EmptySignatureAlgorithm(), errors.New("unsupported composite algorithm")
	}
}

func validateLoopbackURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil ||
		parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Path != "/renew" {
		return errors.New("invalid local CA URL")
	}
	host, _, err := net.SplitHostPort(parsed.Host)
	if err != nil {
		return errors.New("invalid local CA address")
	}
	address := net.ParseIP(host)
	if address == nil || !address.IsLoopback() {
		return errors.New("CA address is not loopback")
	}
	return nil
}

func run() error {
	data, err := io.ReadAll(io.LimitReader(os.Stdin, maxMessageBytes+1))
	if err != nil || len(data) > maxMessageBytes {
		return errors.New("invalid client input size")
	}
	defer clear(data)
	var input request
	if err := json.Unmarshal(data, &input); err != nil {
		return errors.New("invalid client input")
	}
	defer clear(input.PrivatePKCS8)
	if len(input.CertificateDER) != 2 || len(input.Claims) == 0 {
		return errors.New("incomplete client input")
	}
	if err := validateLoopbackURL(input.URL); err != nil {
		return err
	}
	alg, err := algorithm(input.Algorithm)
	if err != nil {
		return err
	}
	var privateInfo struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}
	rest, err := asn1.Unmarshal(input.PrivatePKCS8, &privateInfo)
	if err != nil || len(rest) != 0 {
		return errors.New("invalid composite private key")
	}
	defer clear(privateInfo.PrivateKey)
	key, err := compsig.NewPrivateKey(alg, privateInfo.PrivateKey)
	if err != nil {
		return errors.New("incompatible composite private key")
	}
	headers := jws.NewHeaders()
	if err := headers.Set("x5cInsecure", []string{
		base64.StdEncoding.EncodeToString(input.CertificateDER[0]),
		base64.StdEncoding.EncodeToString(input.CertificateDER[1]),
	}); err != nil {
		return err
	}
	token, err := jws.Sign(input.Claims, jws.WithKey(alg, key, jws.WithProtectedHeaders(headers)))
	if err != nil {
		return errors.New("external JOSE signing failed")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(input.ServiceRootPEM) {
		return errors.New("invalid service root")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, input.URL,
		bytes.NewReader([]byte("{}")))
	if err != nil {
		return errors.New("invalid service URL")
	}
	httpRequest.Header.Set("Content-Type", "application/json")
	httpRequest.Header.Set("Authorization", "Bearer "+string(token))
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: roots, ServerName: input.ServerName,
	}}}
	response, err := client.Do(httpRequest)
	if err != nil {
		return errors.New("external HTTPS request failed")
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, maxMessageBytes+1))
	if err != nil || len(body) > maxMessageBytes {
		return errors.New("invalid service response size")
	}
	return json.NewEncoder(os.Stdout).Encode(result{
		Status: response.StatusCode,
		Body:   body,
		Token:  string(token),
	})
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
