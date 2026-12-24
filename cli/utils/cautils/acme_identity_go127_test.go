//go:build go1.27

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

func TestIdentityChallengesCLI(t *testing.T) {
	binary := buildHierarchyCLI(t)
	testKEMWithChallengeProbe(t, binary, nil, 0, &mixedKEMHierarchy{"classic", "classic"}, exerciseIdentityChallenges)
}

func exerciseIdentityChallenges(t *testing.T, binary string, trusted []string, dir, webroot string) {
	const pair = "id-MLDSA65-ECDSA-P256-SHA512"
	const kemPair = "id-MLKEM768-X25519-SHA3-256"
	for i, tc := range []struct{ profile, method, identifier string }{
		{"OKP", "http-01", "127.0.0.1"},
		{"ML-DSA-65", "tls-alpn-01", "localhost"},
		{"SLH-DSA-SHA2-128f", "dns-01", "service.example.test"},
		{pair, "auto", "*.example.test"},
		{"ML-KEM-768", "tls-alpn-01", "127.0.0.1"},
		{kemPair, "dns-01", "*.kem.example.test"},
		{kemPair, "dns-01", "service.kem.example.test"},
	} {
		t.Run(tc.profile+"/"+tc.method, func(t *testing.T) {
			path := filepath.Join(dir, fmt.Sprintf("identity-%d", i))
			cert, key := path+".crt", path+".key"
			args := append([]string{"ca", "certificate"}, trusted...)
			args = append(args, "--provisioner=pop-acme", "--kty="+tc.profile, "--acme-challenge="+tc.method)
			if tc.profile == "ML-KEM-768" || tc.profile == kemPair {
				args = append(args, "--kem-enrollment=acme-pop-01")
			}
			switch tc.method {
			case "http-01":
				args = append(args, "--webroot="+webroot)
			case "tls-alpn-01":
				socket, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				addr := socket.Addr().(*net.TCPAddr)
				previous := acme.InsecurePortTLSALPN01
				acme.InsecurePortTLSALPN01 = addr.Port
				t.Cleanup(func() { acme.InsecurePortTLSALPN01 = previous })
				if err := socket.Close(); err != nil {
					t.Fatal(err)
				}
				args = append(args, "--tls-alpn-listen="+addr.String())
			}
			cmd := exec.CommandContext(t.Context(), binary, append(args, tc.identifier, cert, key)...)
			if tc.method == "dns-01" || tc.method == "auto" {
				publishManualTXT(t, cmd, tc.identifier)
			} else if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("identity validation: %v %.200s", err, out)
			}
			raw, err := os.ReadFile(cert)
			if err != nil {
				t.Fatal(err)
			}
			block, _ := pem.Decode(raw)
			if block == nil {
				t.Fatal("certificate absent")
			}
			leaf, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			if ip := net.ParseIP(tc.identifier); ip != nil {
				if len(leaf.IPAddresses) != 1 || !ip.Equal(leaf.IPAddresses[0]) || len(leaf.DNSNames) != 0 {
					t.Fatal("authorized IP mismatch")
				}
			} else if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != tc.identifier || len(leaf.IPAddresses) != 0 {
				t.Fatal("authorized DNS name mismatch")
			}
		})
	}
}

// Publish exactly the TXT value printed by the external CLI on a private
// authoritative UDP socket. The CA performs its ordinary resolver lookup.
func publishManualTXT(t *testing.T, cmd *exec.Cmd, identifier string) {
	t.Helper()
	name := "_acme-challenge." + strings.TrimPrefix(identifier, "*.") + "."
	zone := serveIdentityZone(t, name)
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	published := false
	scanner := bufio.NewScanner(output)
	var diagnostic string
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "Publish TXT ") {
			diagnostic = line
			continue
		}
		parts := strings.Fields(line)
		if published || len(parts) != 4 || parts[2] != name {
			_ = in.Close()
			continue
		}
		digest, err := base64.RawURLEncoding.DecodeString(parts[3])
		if err != nil || len(digest) != 32 {
			_ = in.Close()
			continue
		}
		zone.Store(name, parts[3])
		if _, err := fmt.Fprintln(in, "yes"); err != nil {
			t.Error(err)
		}
		published = true
	}
	_ = in.Close()
	if err := errors.Join(scanner.Err(), cmd.Wait()); err != nil || !published {
		t.Fatalf("DNS validation failed: %v %.180s", err, diagnostic)
	}
}

func serveIdentityZone(t *testing.T, name string) *sync.Map {
	t.Helper()
	dns, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	previous := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, dns.LocalAddr().String())
		},
	}
	var zone sync.Map
	done := make(chan struct{})
	go func() {
		defer close(done)
		var wire [1500]byte
		for {
			n, addr, err := dns.ReadFrom(wire[:])
			if err != nil {
				return
			}
			var packet dnsmessage.Message
			if packet.Unpack(wire[:n]) != nil || len(packet.Questions) != 1 {
				continue
			}
			q := packet.Questions[0]
			packet.Header.Response = true
			packet.Header.Authoritative = true
			packet.Header.RecursionAvailable = false
			if txt, ok := zone.Load(name); ok && q.Name.String() == name && q.Type == dnsmessage.TypeTXT {
				packet.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class},
					Body:   &dnsmessage.TXTResource{TXT: []string{txt.(string)}},
				}}
			} else {
				packet.Header.RCode = dnsmessage.RCodeNameError
			}
			answer, err := packet.Pack()
			if err != nil {
				t.Error(err)
				return
			}
			if _, err := dns.WriteTo(answer, addr); err != nil && !errors.Is(err, net.ErrClosed) {
				t.Error(err)
				return
			}
		}
	}()
	t.Cleanup(func() {
		net.DefaultResolver = previous
		if err := dns.Close(); err != nil {
			t.Error(err)
		}
		<-done
	})
	return &zone
}
