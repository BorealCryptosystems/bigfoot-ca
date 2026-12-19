// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

func TestReadGenericACMEProblemPreservesValidatedUserAction(t *testing.T) {
	response := &http.Response{
		StatusCode: http.StatusForbidden,
		Header: http.Header{
			"Content-Type": {"application/problem+json"},
			"Link": {`<https://ca.example/directory>;rel="index", ` +
				`<https://terms.example/new>;title="new; terms";rel="terms-of-service"`},
		},
		Body: io.NopCloser(strings.NewReader(`{"type":"` + acmeUserActionRequiredType +
			`","detail":"private remote text","instance":"https://ca.example/agree?token=private"}`)),
	}
	err := (&ACMEClient{}).readGenericACMEProblem(response)
	var problem *GenericACMEProblemError
	if !errors.As(err, &problem) || problem.Type != acmeUserActionRequiredType ||
		problem.HTTPStatus != http.StatusForbidden ||
		problem.TermsURL != "https://terms.example/new" ||
		problem.InstanceURL != "https://ca.example/agree?token=private" {
		t.Fatalf("user action problem = %#v, %v", problem, err)
	}
	if strings.Contains(err.Error(), "private") {
		t.Fatal("remote detail or URL token leaked through the error string")
	}
}

func TestACMELinkRelationSpacing(t *testing.T) {
	for _, test := range []struct {
		value string
		valid bool
	}{
		{"terms-of-service", true},
		{"index  terms-of-service", true},
		{"index\tterms-of-service", false},
		{"index\u00a0terms-of-service", false},
		{" terms-of-service", false},
	} {
		_, err := parseACMELinkRelations(test.value)
		if (err == nil) != test.valid {
			t.Errorf("relation %q: error %v, want valid %t", test.value, err, test.valid)
		}
	}
	if _, err := acmeTermsOfServiceLink(http.Header{
		"Link": {`<https://terms.example/new>; rel="index` + "\t" + `terms-of-service"`},
	}); err == nil {
		t.Fatal("tab-separated terms relation accepted")
	}
	if target, err := acmeTermsOfServiceLink(http.Header{
		"Link": {`<https://terms.example/new>; rel=TERMS-OF-SERVICE`},
	}); err != nil || target != "https://terms.example/new" {
		t.Fatalf("case-insensitive relation rejected: %q, %v", target, err)
	}
}

func TestACMELinkRFC8288FirstRelationAndValuelessExtension(t *testing.T) {
	const certificateURL = "https://ca.example.test/acme/certificate/id"
	for _, test := range []struct {
		name          string
		link          string
		wantAlternate bool
	}{
		{
			name:          "unknown extension without value",
			link:          `<?view=relative>; x; rel=acme-optional-alternate`,
			wantAlternate: true,
		},
		{
			name:          "quoted extension parameter",
			link:          `<?view=relative>; title="one; two"; rel=acme-optional-alternate`,
			wantAlternate: true,
		},
		{
			name: "first relation is unrelated",
			link: `<?view=relative>; rel=other; rel=acme-optional-alternate`,
		},
		{
			name:          "first relation is alternate",
			link:          `<?view=relative>; rel=acme-optional-alternate; rel=other`,
			wantAlternate: true,
		},
		{
			name: "foreign anchor still changes context",
			link: `<?view=relative>; x; rel=acme-optional-alternate; anchor="https://other.example.test/cert"`,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := mtcAlternateURLs([]string{test.link}, certificateURL)
			if err != nil {
				t.Fatal(err)
			}
			if (len(got) == 1) != test.wantAlternate {
				t.Fatalf("alternatives = %v, want alternate %t", got, test.wantAlternate)
			}
			if test.wantAlternate && got[0] != certificateURL+"?view=relative" {
				t.Fatalf("alternative = %q", got[0])
			}
		})
	}
	for _, link := range []string{
		`<https://terms.example/new>; x; rel=terms-of-service`,
		`<https://terms.example/new>; rel=terms-of-service; rel=other`,
		`<https://ca.example/index>; rel=index, <https://terms.example/new>; x; rel=terms-of-service`,
	} {
		got, err := acmeTermsOfServiceLink(http.Header{"Link": {link}})
		if err != nil || got != "https://terms.example/new" {
			t.Fatalf("terms link %q: got %q, %v", link, got, err)
		}
	}
	for _, link := range []string{
		`<https://terms.example/new>; rel=other; rel=terms-of-service`,
		`<https://terms.example/new>; rel; rel=terms-of-service`,
	} {
		if _, err := acmeTermsOfServiceLink(http.Header{"Link": {link}}); err == nil {
			t.Fatalf("terms link %q gained a later relation", link)
		}
	}
}

func TestACMELinkRFC8288RelationGrammarAndBounds(t *testing.T) {
	for _, relation := range []string{
		"terms-of-service",
		"TERMS-OF-SERVICE",
		"acme-optional-alternate",
		"https://example.test/relation;v=1",
		"urn:example:relation",
	} {
		if _, err := parseACMELinkRelations(relation); err != nil {
			t.Errorf("valid relation %q: %v", relation, err)
		}
	}
	for _, relation := range []string{
		"!",
		"! acme-optional-alternate",
		"1index",
		"index_thing",
		"/relative/relation",
		"https://example.test/%ZZ",
	} {
		if _, err := parseACMELinkRelations(relation); err == nil {
			t.Errorf("invalid relation %q accepted", relation)
		}
	}
	for _, link := range []string{
		`<?view=relative>; rel="! acme-optional-alternate"`,
		`<?view=relative>; rel; rel=acme-optional-alternate`,
		`<?view=relative>; rel=; rel=acme-optional-alternate`,
		`<?view=relative>; rel=""; rel=acme-optional-alternate`,
		`<?view=relative>; invalid name; rel=acme-optional-alternate`,
		`<?view=relative>; x=bad/value; rel=acme-optional-alternate`,
		"<?view=relative>;\u00a0rel=acme-optional-alternate",
		"\u00a0<?view=relative>; rel=acme-optional-alternate",
	} {
		if _, err := mtcAlternateURLs([]string{link}, "https://ca.example.test/acme/certificate/id"); err == nil {
			t.Errorf("malformed MTC link %q accepted", link)
		}
	}
}

func TestACMELinkRejectsSeventeenValidLinks(t *testing.T) {
	const certificateURL = "https://ca.example.test/acme/certificate/id"
	const termsURL = "https://terms.example/new"
	mtcLinks := make([]string, 0, maxGenericACMELinks+1)
	termsLinks := make([]string, 0, maxGenericACMELinks+1)
	for i := 0; i < maxGenericACMELinks; i++ {
		mtcLinks = append(mtcLinks, `<https://ca.example.test/ignored/`+
			strconv.Itoa(i)+`>; rel=index`)
		termsLinks = append(termsLinks, `<https://terms.example/ignored/`+
			strconv.Itoa(i)+`>; rel=index`)
	}
	mtcLinks = append(mtcLinks, `<?view=relative>; rel=acme-optional-alternate`)
	termsLinks = append(termsLinks, `<`+termsURL+`>; rel=terms-of-service`)
	for _, fixture := range []struct {
		name  string
		links []string
	}{
		{"MTC", mtcLinks},
		{"terms of service", termsLinks},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			assertValidACMELinkFixture(t, fixture.links, false)
		})
	}
	if got, err := mtcAlternateURLs(mtcLinks[maxGenericACMELinks:], certificateURL); err != nil ||
		len(got) != 1 || got[0] != certificateURL+"?view=relative" {
		t.Fatalf("last MTC link is not valid alone: %v, %v", got, err)
	}
	if got, err := mtcAlternateURLs(mtcLinks, certificateURL); err == nil {
		t.Errorf("17 valid MTC links accepted: %v", got)
	}
	if got, err := acmeTermsOfServiceLink(http.Header{"Link": termsLinks[maxGenericACMELinks:]}); err != nil || got != termsURL {
		t.Fatalf("last terms link is not valid alone: %q, %v", got, err)
	}
	if got, err := acmeTermsOfServiceLink(http.Header{"Link": termsLinks}); err == nil {
		t.Errorf("17 valid terms links accepted: %q", got)
	}
}

func TestACMELinkRejectsOversizedValidHeaders(t *testing.T) {
	const certificateURL = "https://ca.example.test/acme/certificate/id"
	const termsURL = "https://terms.example/new"
	padding := strings.Repeat("p", 1800)
	mtcLinks := make([]string, 0, 5)
	termsLinks := make([]string, 0, 5)
	for i := 0; i < 4; i++ {
		mtcLinks = append(mtcLinks, `<https://ca.example.test/ignored/`+
			strconv.Itoa(i)+`>; title="`+padding+`"; rel=index`)
		termsLinks = append(termsLinks, `<https://terms.example/ignored/`+
			strconv.Itoa(i)+`>; title="`+padding+`"; rel=index`)
	}
	mtcLinks = append(mtcLinks, `<?view=relative>; title="`+padding+`"; rel=acme-optional-alternate`)
	termsLinks = append(termsLinks, `<`+termsURL+`>; title="`+padding+`"; rel=terms-of-service`)
	for _, fixture := range []struct {
		name  string
		links []string
	}{
		{"MTC", mtcLinks},
		{"terms of service", termsLinks},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			assertValidACMELinkFixture(t, fixture.links, true)
		})
	}
	if got, err := mtcAlternateURLs(mtcLinks[len(mtcLinks)-1:], certificateURL); err != nil ||
		len(got) != 1 || got[0] != certificateURL+"?view=relative" {
		t.Fatalf("last padded MTC link is not valid alone: %v, %v", got, err)
	}
	if got, err := mtcAlternateURLs(mtcLinks, certificateURL); err == nil {
		t.Errorf("oversized valid MTC headers accepted: %v", got)
	}
	if got, err := acmeTermsOfServiceLink(http.Header{"Link": termsLinks[len(termsLinks)-1:]}); err != nil || got != termsURL {
		t.Fatalf("last padded terms link is not valid alone: %q, %v", got, err)
	}
	if got, err := acmeTermsOfServiceLink(http.Header{"Link": termsLinks}); err == nil {
		t.Errorf("oversized valid terms headers accepted: %q", got)
	}
}

func assertValidACMELinkFixture(t *testing.T, links []string, oversized bool) {
	t.Helper()
	var totalBytes int
	for _, link := range links {
		if len(link) >= 2048 {
			t.Fatalf("fixture link has %d bytes, expected fewer than 2048", len(link))
		}
		target, relations, err := parseACMELink(link)
		if err != nil || target == "" {
			t.Fatalf("fixture link is malformed: %q, %v", link, err)
		}
		if _, err := parseACMELinkRelations(relations); err != nil {
			t.Fatalf("fixture relation is malformed: %q, %v", relations, err)
		}
		totalBytes += len(link)
	}
	if oversized {
		if len(links) > maxGenericACMELinks || totalBytes <= maxGenericACMELinkBytes {
			t.Fatalf("fixture does not isolate byte bound: %d links, %d bytes", len(links), totalBytes)
		}
		return
	}
	if len(links) != maxGenericACMELinks+1 || totalBytes > maxGenericACMELinkBytes {
		t.Fatalf("fixture does not isolate link-count bound: %d links, %d bytes", len(links), totalBytes)
	}
}

func TestReadGenericACMEProblemRejectsUntrustedActionLinks(t *testing.T) {
	for _, sample := range []struct {
		name     string
		links    []string
		instance string
		body     string
	}{
		{"missing terms", nil, "https://ca.example/agree", ""},
		{"HTTP instance", []string{`<https://terms.example/new>;rel="terms-of-service"`}, "http://ca.example/agree", ""},
		{"duplicate terms", []string{`<https://terms.example/a>;rel="terms-of-service"`,
			`<https://terms.example/b>;rel="terms-of-service"`}, "https://ca.example/agree", ""},
		{"case alias type", []string{`<https://terms.example/new>;rel="terms-of-service"`},
			"https://ca.example/agree", `{"type":"` + acmeUserActionRequiredType +
				`","Type":"urn:ietf:params:acme:error:malformed","instance":"https://ca.example/agree"}`},
	} {
		t.Run(sample.name, func(t *testing.T) {
			body := sample.body
			if body == "" {
				body = `{"type":"` + acmeUserActionRequiredType +
					`","instance":"` + sample.instance + `"}`
			}
			response := &http.Response{
				StatusCode: http.StatusForbidden,
				Header: http.Header{
					"Content-Type": {"application/problem+json"},
					"Link":         sample.links,
				},
				Body: io.NopCloser(strings.NewReader(body)),
			}
			if err := (&ACMEClient{}).readGenericACMEProblem(response); err == nil {
				t.Fatal("untrusted user action response accepted")
			} else {
				var problem *GenericACMEProblemError
				if errors.As(err, &problem) {
					t.Fatal("invalid user action URLs were exposed")
				}
			}
		})
	}
}

func TestReadGenericACMEProblemKeepsAccountDoesNotExistTyped(t *testing.T) {
	response := &http.Response{
		StatusCode: http.StatusBadRequest,
		Header:     http.Header{"Content-Type": {"application/problem+json"}},
		Body: io.NopCloser(strings.NewReader(
			`{"type":"urn:ietf:params:acme:error:accountDoesNotExist","detail":"secret text"}`)),
	}
	err := (&ACMEClient{}).readGenericACMEProblem(response)
	var problem *GenericACMEProblemError
	if !errors.As(err, &problem) ||
		problem.Type != "urn:ietf:params:acme:error:accountDoesNotExist" ||
		problem.HTTPStatus != http.StatusBadRequest || problem.TermsURL != "" ||
		problem.InstanceURL != "" || strings.Contains(err.Error(), "secret") {
		t.Fatalf("accountDoesNotExist problem = %#v, %v", problem, err)
	}
}
