// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package decision

import (
	"cmp"
	"crypto/x509"
	"encoding/json"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"text/scanner"
	"time"
	"unicode/utf8"
)

// Three-valued predicates are essential for partial historical data. NOT
// must never turn an unknown or unreadable property into a definite match.
type truth uint8

const (
	unknown truth = iota
	isFalse
	isTrue
)

func asTruth(v bool) truth {
	if v {
		return isTrue
	}
	return isFalse
}

func (v truth) invert() truth {
	switch v {
	case isTrue:
		return isFalse
	case isFalse:
		return isTrue
	default:
		return unknown
	}
}

type predicate struct {
	op          string
	left, right *predicate
	field       string
	value       string
	numeric     int64
}

type queryParser struct {
	s         scanner.Scanner
	token     rune
	literal   string
	remaining int
	failed    bool
}

func (p *queryParser) advance() {
	if p.remaining <= 0 {
		p.failed = true
		p.token = scanner.EOF
		p.literal = ""
		return
	}
	p.remaining--
	p.token = p.s.Scan()
	p.literal = p.s.TokenText()
}

func parseExpression(s string) (*predicate, error) {
	if s == "" || len(s) > 8192 || !utf8.ValidString(s) {
		return nil, ErrSelection
	}
	p := queryParser{remaining: 257}
	p.s.Init(strings.NewReader(s))
	p.s.Mode = scanner.ScanIdents | scanner.ScanStrings | scanner.ScanInts
	p.s.Error = func(_ *scanner.Scanner, _ string) { p.failed = true }
	p.advance()
	n := p.parse(1, 0)
	if n == nil || p.failed || p.token != scanner.EOF {
		return nil, ErrSelection
	}
	return n, nil
}

func priority(s string) int {
	switch s {
	case "OR":
		return 1
	case "AND":
		return 2
	default:
		return 0
	}
}

func (p *queryParser) parse(minPriority, depth int) *predicate {
	if depth > 24 || p.failed {
		return nil
	}
	var left *predicate
	switch p.literal {
	case "NOT":
		p.advance()
		child := p.parse(3, depth+1)
		if child == nil {
			return nil
		}
		left = &predicate{op: "NOT", left: child}
	case "(":
		p.advance()
		left = p.parse(1, depth+1)
		if left == nil || p.literal != ")" {
			return nil
		}
		p.advance()
	default:
		left = p.comparison()
		if left == nil {
			return nil
		}
	}
	for priority(p.literal) >= minPriority {
		join := p.literal
		p.advance()
		right := p.parse(priority(join)+1, depth+1)
		if right == nil {
			return nil
		}
		left = &predicate{op: join, left: left, right: right}
	}
	return left
}

func (p *queryParser) comparison() *predicate {
	if p.token != scanner.Ident {
		return nil
	}
	n := &predicate{field: p.literal}
	p.advance()
	n.op = p.literal
	switch n.op {
	case "=":
		p.advance()
	case "!", "<", ">":
		p.advance()
		if p.literal == "=" {
			n.op += "="
			p.advance()
		} else if n.op == "!" {
			return nil
		}
	default:
		return nil
	}
	switch n.field {
	case "bits", "remainingSeconds":
		if p.token != scanner.Int {
			return nil
		}
		v, err := strconv.ParseInt(p.literal, 10, 64)
		if err != nil {
			return nil
		}
		n.numeric = v
	default:
		if p.token != scanner.String || json.Unmarshal([]byte(p.literal), &n.value) != nil ||
			!identifier(n.value) || strings.ContainsRune(n.value, utf8.RuneError) {
			return nil
		}
		switch n.field {
		case "issued", "notBefore", "expires":
			if !exactPolicyTime(n.value) {
				return nil
			}
			v, _ := time.Parse(time.RFC3339, n.value)
			n.numeric = v.Unix()
		default:
			if n.op != "=" && n.op != "!=" || !n.normalize() {
				return nil
			}
		}
	}
	p.advance()
	return n
}

func (n *predicate) normalize() bool {
	switch n.field {
	case "thumbprint":
		n.value = strings.ToLower(n.value)
		return exactFingerprint(n.value)
	case "serial":
		i := strings.LastIndexByte(n.value, ':')
		if i <= 0 || i >= len(n.value)-1 {
			return false
		}
		number := n.value[i+1:]
		return len(number) <= 48 && number[0] != '0' && strings.Trim(number, "0123456789") == ""
	case "status":
		return slices.Contains([]string{"valid", "expired", "revoked", "future"}, n.value)
	case "dns":
		n.value = dnsName(n.value)
		return n.value != ""
	case "email":
		n.value = mailName(n.value)
		return n.value != ""
	case "uri":
		n.value = uriName(n.value)
		return n.value != ""
	case "ip":
		a, err := netip.ParseAddr(n.value)
		n.value = a.Unmap().String()
		return err == nil && a.Zone() == ""
	case "ku":
		_, ok := usageBits[n.value]
		return ok
	case "eku":
		_, ok := usageNames[n.value]
		if ok {
			return true
		}
		fallthrough
	case "policy":
		_, err := x509.ParseOID(n.value)
		return err == nil
	case "group", "origin", "returnOrigin", "profile", "family", "curve", "component",
		"signature", "hash", "issuer", "authority", "generation", "path", "subject", "cn",
		"provisioner", "protocol", "restriction", "exception":
		return true
	case "conforms":
		return n.value == "true" || n.value == "false"
	default:
		return false
	}
}

func (n *predicate) eval(e inventoryEntry, at time.Time) truth {
	switch n.op {
	case "NOT":
		return n.left.eval(e, at).invert()
	case "AND":
		a := n.left.eval(e, at)
		if a == isFalse {
			return a
		}
		b := n.right.eval(e, at)
		if a == isTrue || b == isFalse {
			return b
		}
		return unknown
	case "OR":
		a := n.left.eval(e, at)
		if a == isTrue {
			return a
		}
		b := n.right.eval(e, at)
		if a == isFalse || b == isTrue {
			return b
		}
		return unknown
	}
	if n.field == "restriction" || n.field == "exception" || n.field == "conforms" {
		v := e.policyMatch(n.field, n.value, at)
		if n.op == "!=" {
			return v.invert()
		}
		return v
	}
	var num int64
	switch n.field {
	case "bits":
		if e.row.Subject.Bits == 0 {
			return unknown
		}
		num = int64(e.row.Subject.Bits)
	case "remainingSeconds":
		num = e.cert.NotAfter.Unix() - at.Unix()
	case "issued":
		if e.row.IssuedAt.IsZero() {
			return unknown
		}
		num = e.row.IssuedAt.Unix()
	case "notBefore":
		num = e.cert.NotBefore.Unix()
	case "expires":
		num = e.cert.NotAfter.Unix()
	default:
		values := e.values(n.field)
		if len(values) == 0 {
			return unknown
		}
		found := slices.Contains(values, n.value)
		return asTruth(found == (n.op == "="))
	}
	c := cmp.Compare(num, n.numeric)
	switch n.op {
	case "=":
		return asTruth(c == 0)
	case "!=":
		return asTruth(c != 0)
	case ">":
		return asTruth(c > 0)
	case ">=":
		return asTruth(c >= 0)
	case "<":
		return asTruth(c < 0)
	default:
		return asTruth(c <= 0)
	}
}

func dnsName(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

func mailName(name string) string {
	i := strings.LastIndexByte(name, '@')
	if i < 1 || i+1 == len(name) {
		return ""
	}
	return name[:i+1] + dnsName(name[i+1:])
}

func uriName(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() {
		return ""
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	return u.String()
}

var usageBits = map[string]x509.KeyUsage{
	"digitalSignature":  x509.KeyUsageDigitalSignature,
	"contentCommitment": x509.KeyUsageContentCommitment,
	"keyEncipherment":   x509.KeyUsageKeyEncipherment,
	"dataEncipherment":  x509.KeyUsageDataEncipherment,
	"keyAgreement":      x509.KeyUsageKeyAgreement,
	"keyCertSign":       x509.KeyUsageCertSign,
	"cRLSign":           x509.KeyUsageCRLSign,
	"encipherOnly":      x509.KeyUsageEncipherOnly,
	"decipherOnly":      x509.KeyUsageDecipherOnly,
}

var usageNames = map[string]x509.ExtKeyUsage{
	"any":                            x509.ExtKeyUsageAny,
	"serverAuth":                     x509.ExtKeyUsageServerAuth,
	"clientAuth":                     x509.ExtKeyUsageClientAuth,
	"codeSigning":                    x509.ExtKeyUsageCodeSigning,
	"emailProtection":                x509.ExtKeyUsageEmailProtection,
	"ipsecEndSystem":                 x509.ExtKeyUsageIPSECEndSystem,
	"ipsecTunnel":                    x509.ExtKeyUsageIPSECTunnel,
	"ipsecUser":                      x509.ExtKeyUsageIPSECUser,
	"timeStamping":                   x509.ExtKeyUsageTimeStamping,
	"ocspSigning":                    x509.ExtKeyUsageOCSPSigning,
	"microsoftServerGatedCrypto":     x509.ExtKeyUsageMicrosoftServerGatedCrypto,
	"netscapeServerGatedCrypto":      x509.ExtKeyUsageNetscapeServerGatedCrypto,
	"microsoftCommercialCodeSigning": x509.ExtKeyUsageMicrosoftCommercialCodeSigning,
	"microsoftKernelCodeSigning":     x509.ExtKeyUsageMicrosoftKernelCodeSigning,
}

func algorithmLabel(a Algorithm) string {
	if a.Name == "" {
		return ""
	}
	if a.Bits != 0 {
		return a.Name + "-" + strconv.FormatUint(uint64(a.Bits), 10)
	}
	if a.Curve != "" {
		return a.Name + "-" + strings.ReplaceAll(a.Curve, "-", "")
	}
	return a.Name
}

func (e inventoryEntry) values(field string) []string {
	c, r := e.cert, e.row
	var values []string
	add := func(v string) {
		if v != "" {
			values = append(values, v)
		}
	}
	switch field {
	case "thumbprint":
		add(e.fingerprint)
	case "serial":
		if r.Generation != "" {
			add(r.Generation + ":" + c.SerialNumber.String())
		}
		if r.Issuer != "" {
			add(r.Issuer + ":" + c.SerialNumber.String())
		}
	case "group":
		add(r.Group)
		add(r.GroupName)
	case "origin":
		add(r.Origin)
		add(r.OriginName)
	case "returnOrigin":
		add(r.ReturnOrigin)
		add(r.ReturnOriginName)
	case "profile":
		add(algorithmLabel(r.Subject))
	case "family":
		add(AlgorithmFamily(r.Subject))
	case "curve":
		add(r.Subject.Curve)
	case "component":
		for _, a := range AlgorithmComponents(r.Subject) {
			add(algorithmLabel(a))
		}
	case "signature":
		if c.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
			add(c.SignatureAlgorithm.String())
		}
		add(algorithmLabel(r.Signer))
	case "hash":
		add(e.signatureHash)
	case "issuer":
		add(r.Issuer)
	case "authority":
		add(r.Authority)
	case "generation":
		add(r.Generation)
	case "path":
		add(r.Path)
	case "subject":
		add(c.Subject.String())
	case "cn":
		add(c.Subject.CommonName)
	case "dns":
		for _, v := range c.DNSNames {
			add(dnsName(v))
		}
	case "email":
		for _, v := range c.EmailAddresses {
			add(mailName(v))
		}
	case "uri":
		for _, v := range c.URIs {
			add(uriName(v.String()))
		}
	case "ip":
		for _, v := range c.IPAddresses {
			add(v.String())
		}
	case "ku":
		for name, bit := range usageBits {
			if c.KeyUsage&bit != 0 {
				add(name)
			}
		}
	case "eku":
		for name, usage := range usageNames {
			if slices.Contains(c.ExtKeyUsage, usage) {
				add(name)
			}
		}
		for _, oid := range c.UnknownExtKeyUsage {
			add(oid.String())
		}
	case "policy":
		for _, oid := range c.Policies {
			add(oid.String())
		}
	case "status":
		add(e.status)
	case "provisioner":
		add(r.Provisioner)
	case "protocol":
		add(r.Protocol)
	}
	return values
}

func (n *predicate) trackSerials(out map[string]string) {
	if n == nil {
		return
	}
	if n.field == "serial" {
		out[n.value] = ""
	}
	n.left.trackSerials(out)
	n.right.trackSerials(out)
}

// ParsePopulationAlgorithm parses an exact algorithm selector, independently
// of provider availability. Ambiguous family names require a family query.
func ParsePopulationAlgorithm(name string) (Algorithm, error) {
	a := Algorithm{Name: name}
	switch {
	case strings.HasPrefix(name, "ECDSA-P"):
		curve := strings.TrimPrefix(name, "ECDSA-P")
		a = Algorithm{Name: "ECDSA", Curve: "P-" + strings.TrimPrefix(curve, "-")}
	case strings.HasPrefix(name, "RSA"):
		value := strings.TrimPrefix(strings.TrimPrefix(name, "RSA"), "-")
		n, err := strconv.ParseUint(value, 10, 32)
		if err != nil || strconv.FormatUint(n, 10) != value {
			return Algorithm{}, ErrSelection
		}
		a = Algorithm{Name: "RSA", Bits: uint32(n)}
	}
	if !validKeyAlgorithm(a) {
		return Algorithm{}, ErrSelection
	}
	return a, nil
}
