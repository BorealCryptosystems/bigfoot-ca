// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

const (
	maxGenericACMEProblemBytes = 64 << 10
	maxGenericACMELinkBytes    = 8192
	maxGenericACMELinks        = 16
	acmeUserActionRequiredType = "urn:ietf:params:acme:error:userActionRequired"
)

type genericACMEProblem struct {
	Type     string `json:"type"`
	Instance string `json:"instance"`
}

// GenericACMEProblemError preserves the ACME problem type and HTTP status
// without exposing the remote detail. TermsURL and InstanceURL are populated
// only for a validated RFC 8555 userActionRequired response. These HTTPS URLs
// are for human presentation; the client never opens them automatically.
type GenericACMEProblemError struct {
	Type        string
	HTTPStatus  int
	TermsURL    string
	InstanceURL string
}

func (e *GenericACMEProblemError) Error() string {
	if e == nil {
		return "ACME problem response is unavailable"
	}
	return "ACME server returned a problem (HTTP " + strconv.Itoa(e.HTTPStatus) + ")"
}

// A valid client problem is an authoritative refusal. A transient response
// or an unreadable body does not prove that a mutation failed.
func (c *ACMEClient) readNativeMutationProblem(response *http.Response) error {
	if response == nil {
		return &ACMEMutationOutcomeUncertainError{}
	}
	err := c.readACMEProblemResponse(response)
	var problem *acme.Error
	if response.StatusCode < 500 && response.StatusCode != http.StatusRequestTimeout &&
		response.StatusCode != http.StatusTooManyRequests && errors.As(err, &problem) {
		return err
	}
	return &ACMEMutationOutcomeUncertainError{cause: err}
}

func (c *ACMEClient) readACMEProblemResponse(response *http.Response) error {
	if response == nil || response.Body == nil {
		return errors.New("ACME problem response is invalid")
	}
	if c != nil && c.strictResources {
		return c.readGenericACMEProblem(response)
	}
	return readACMEError(response.Body)
}

// A malformed error response or an overload/server failure after a signed
// mutation does not establish that the mutation was refused. The caller must
// reconcile its durable intent before retrying.
func (c *ACMEClient) readACMEMutationProblemResponse(response *http.Response) error {
	return c.readOrderMutationProblem(response, false)
}

func (c *ACMEClient) readOrderMutationProblem(response *http.Response, track bool) error {
	if c == nil || (!track && !c.strictResources) {
		return c.readNativeMutationProblem(response)
	}
	if response == nil || response.StatusCode == http.StatusRequestTimeout ||
		response.StatusCode == http.StatusTooManyRequests ||
		response.StatusCode >= http.StatusInternalServerError {
		return &ACMEMutationOutcomeUncertainError{}
	}
	err := c.readGenericACMEProblem(response)
	var problem *GenericACMEProblemError
	if errors.As(err, &problem) {
		return err
	}
	return &ACMEMutationOutcomeUncertainError{cause: err}
}

func (c *ACMEClient) readGenericACMEProblem(response *http.Response) error {
	if response == nil || response.Body == nil || response.StatusCode < http.StatusBadRequest {
		return errors.New("ACME problem response is invalid")
	}
	var problem genericACMEProblem
	if err := readStrictACMEJSONWithMediaType(response, &problem,
		"application/problem+json", maxGenericACMEProblemBytes); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return errors.New("ACME problem response is malformed")
	}
	if len(problem.Type) == 0 || len(problem.Type) > 256 ||
		hasACMEControlByte(problem.Type) {
		return errors.New("ACME problem type is invalid")
	}
	parsedType, err := url.Parse(problem.Type)
	if err != nil || parsedType.Scheme == "" {
		return errors.New("ACME problem type is invalid")
	}
	result := &GenericACMEProblemError{
		Type:       problem.Type,
		HTTPStatus: response.StatusCode,
	}
	if problem.Type == acmeUserActionRequiredType {
		if response.StatusCode != http.StatusForbidden {
			return errors.New("ACME user action problem has an invalid status")
		}
		termsURL, err := acmeTermsOfServiceLink(response.Header)
		if err != nil || validateACMEHumanActionURL(problem.Instance) != nil ||
			validateACMEHumanActionURL(termsURL) != nil {
			return errors.New("ACME user action links are invalid")
		}
		result.TermsURL = termsURL
		result.InstanceURL = problem.Instance
	}
	return result
}

func acmeTermsOfServiceLink(header http.Header) (string, error) {
	var found string
	var totalBytes, count int
	for _, value := range header.Values("Link") {
		totalBytes += len(value)
		if totalBytes > maxGenericACMELinkBytes {
			return "", errors.New("ACME Link header is too large")
		}
		links, err := splitACMELinkHeader(value)
		if err != nil {
			return "", err
		}
		for _, link := range links {
			count++
			if count > maxGenericACMELinks {
				return "", errors.New("ACME Link header has too many links")
			}
			target, relations, err := parseACMELink(link)
			if err != nil {
				return "", err
			}
			relationTypes, err := parseACMELinkRelations(relations)
			if err != nil {
				return "", err
			}
			for _, relation := range relationTypes {
				if !strings.EqualFold(relation, "terms-of-service") {
					continue
				}
				if found != "" {
					return "", errors.New("ACME terms link is ambiguous")
				}
				found = target
			}
		}
	}
	if found == "" {
		return "", errors.New("ACME terms link is missing")
	}
	return found, nil
}

func parseACMELinkRelations(relations string) ([]string, error) {
	if strings.Trim(relations, " ") != relations {
		return nil, errors.New("ACME Link relation has invalid spacing")
	}
	for _, character := range relations {
		if (character < 0x21 && character != ' ') || character > 0x7e ||
			strings.ContainsRune("\"\\<>", character) {
			return nil, errors.New("ACME Link relation contains an invalid byte")
		}
	}
	if relations == "" {
		return nil, nil
	}
	var result []string
	for _, relation := range strings.Split(relations, " ") {
		if relation == "" {
			continue
		}
		if !validACMELinkRelationType(relation) {
			return nil, errors.New("ACME Link relation type is invalid")
		}
		result = append(result, relation)
	}
	return result, nil
}

func validACMELinkRelationType(relation string) bool {
	registered := len(relation) > 0 && isACMELinkLetter(relation[0])
	if registered {
		for i := 1; i < len(relation); i++ {
			character := relation[i]
			if !isACMELinkLetter(character) &&
				(character < '0' || character > '9') && character != '.' && character != '-' {
				registered = false
				break
			}
		}
	}
	if registered {
		return true
	}
	parsed, err := url.Parse(relation)
	return err == nil && parsed.IsAbs()
}

func isACMELinkLetter(character byte) bool {
	return (character >= 'a' && character <= 'z') ||
		(character >= 'A' && character <= 'Z')
}

func splitACMELinkHeader(value string) ([]string, error) {
	var links []string
	start := 0
	var inAngle, inQuote, escaped bool
	for i, character := range value {
		switch {
		case escaped:
			escaped = false
		case character == '\\' && inQuote:
			escaped = true
		case character == '"' && !inAngle:
			inQuote = !inQuote
		case character == '<' && !inQuote:
			if inAngle {
				return nil, errors.New("ACME Link header is malformed")
			}
			inAngle = true
		case character == '>' && !inQuote:
			if !inAngle {
				return nil, errors.New("ACME Link header is malformed")
			}
			inAngle = false
		case character == ',' && !inAngle && !inQuote:
			links = append(links, strings.Trim(value[start:i], " \t"))
			start = i + 1
		}
	}
	if inAngle || inQuote || escaped {
		return nil, errors.New("ACME Link header is malformed")
	}
	links = append(links, strings.Trim(value[start:], " \t"))
	return links, nil
}

func parseACMELink(value string) (target, relations string, err error) {
	if !strings.HasPrefix(value, "<") {
		return "", "", errors.New("ACME Link header is malformed")
	}
	closeIndex := strings.IndexByte(value, '>')
	if closeIndex < 2 {
		return "", "", errors.New("ACME Link header is malformed")
	}
	target = value[1:closeIndex]
	remainder := strings.Trim(value[closeIndex+1:], " \t")
	if remainder == "" {
		return target, "", nil
	}
	if !strings.HasPrefix(remainder, ";") {
		return "", "", errors.New("ACME Link header is malformed")
	}
	parameters, err := splitACMELinkParameters(remainder[1:])
	if err != nil {
		return "", "", err
	}
	var relationFound bool
	for _, parameter := range parameters {
		name, rawValue, ok := strings.Cut(parameter, "=")
		name = strings.Trim(name, " \t")
		if !validACMELinkToken(name) {
			return "", "", errors.New("ACME Link parameter is malformed")
		}
		if strings.EqualFold(name, "rel") && relationFound {
			// RFC 8288: later rel parameters cannot change the first relation.
			continue
		}
		if !ok {
			if strings.EqualFold(name, "rel") {
				return "", "", errors.New("ACME Link relation is missing")
			}
			continue
		}
		rawValue = strings.Trim(rawValue, " \t")
		var decodedValue string
		if strings.HasPrefix(rawValue, `"`) {
			unquoted, quoteErr := unquoteACMELinkValue(rawValue)
			if quoteErr != nil {
				return "", "", errors.New("ACME Link parameter is malformed")
			}
			decodedValue = unquoted
		} else {
			if rawValue != "" && !validACMELinkToken(rawValue) {
				return "", "", errors.New("ACME Link parameter is malformed")
			}
			decodedValue = rawValue
		}
		if strings.EqualFold(name, "rel") {
			if decodedValue == "" {
				return "", "", errors.New("ACME Link relation is missing")
			}
			relationFound = true
			relations = decodedValue
		}
	}
	return target, relations, nil
}

func validACMELinkToken(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		character := value[i]
		if (character >= 'a' && character <= 'z') ||
			(character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') ||
			strings.ContainsRune("!#$%&'*+-.^_`|~", rune(character)) {
			continue
		}
		return false
	}
	return true
}

// HTTP quoted-pair escapes one following byte, rather than a Go string
// escape sequence. In particular, \x20 is the three literal bytes x20.
func unquoteACMELinkValue(value string) (string, error) {
	if len(value) < 2 || value[0] != '"' || value[len(value)-1] != '"' {
		return "", errors.New("ACME Link quoted value is malformed")
	}
	var result strings.Builder
	result.Grow(len(value) - 2)
	for i := 1; i < len(value)-1; i++ {
		character := value[i]
		if character == '\\' {
			i++
			if i >= len(value)-1 {
				return "", errors.New("ACME Link quoted value is malformed")
			}
			character = value[i]
		} else if character == '"' {
			return "", errors.New("ACME Link quoted value is malformed")
		}
		if character != '\t' && (character < 0x20 || character == 0x7f) {
			return "", errors.New("ACME Link quoted value contains a control byte")
		}
		result.WriteByte(character)
	}
	return result.String(), nil
}

func splitACMELinkParameters(value string) ([]string, error) {
	var parameters []string
	start := 0
	var inQuote, escaped bool
	for i, character := range value {
		switch {
		case escaped:
			escaped = false
		case character == '\\' && inQuote:
			escaped = true
		case character == '"':
			inQuote = !inQuote
		case character == ';' && !inQuote:
			parameters = append(parameters, strings.Trim(value[start:i], " \t"))
			start = i + 1
		}
	}
	if inQuote || escaped {
		return nil, errors.New("ACME Link parameter is malformed")
	}
	parameters = append(parameters, strings.Trim(value[start:], " \t"))
	return parameters, nil
}

func validateACMEHumanActionURL(value string) error {
	if value == "" || len(value) > maxGenericACMEURLBytes || hasACMEControlByte(value) ||
		strings.ContainsAny(value, " <>\"'\\") {
		return errors.New("ACME human action URL is invalid")
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" ||
		parsed.User != nil || parsed.Opaque != "" || parsed.Fragment != "" ||
		parsed.RawFragment != "" || acmeURLPort(parsed) == 0 {
		return errors.New("ACME human action URL is invalid")
	}
	return nil
}

func hasACMEControlByte(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 || value[i] == 0x7f {
			return true
		}
	}
	return false
}
