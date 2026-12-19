// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

const (
	maxAccountOrderPages      = 32
	maxAccountOrderPageItems  = 64
	maxAccountOrderTotalItems = 2048
	maxAccountOrderLinkBytes  = 4096
)

type acmeOrdersResponse struct {
	Orders *[]string `json:"orders"`
}

// getAccountOrdersPaginated completes the account's orders traversal or
// returns an error without exposing a partial list as a complete result.
func (c *ACMEClient) getAccountOrdersPaginated(ctx context.Context) ([]string, error) {
	if ctx == nil || c == nil || c.acc == nil {
		return nil, errors.New("acme client not configured with account")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.strictResources && !c.acc.IsValid() {
		return nil, errors.New("generic ACME account is not valid")
	}
	base := c.acc.OrdersURL
	if !validACMEAccountOrdersURL(base) || c.validateResourceURL(base) != nil {
		return nil, errors.New("ACME account orders URL is outside the directory origin")
	}
	orders := make([]string, 0)
	seenOrders := make(map[string]struct{})
	seenPages := map[string]struct{}{base: {}}
	pageURL := base
	for page := 0; page < maxAccountOrderPages; page++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		response, err := c.postWithAcceptContext(ctx, nil, pageURL,
			"application/json", withKid(c))
		if err != nil {
			return nil, err
		}
		if response.StatusCode >= http.StatusBadRequest {
			if c.strictResources {
				return nil, c.readGenericACMEProblem(response)
			}
			return nil, readACMEError(response.Body)
		}
		if response.StatusCode != http.StatusOK {
			_ = response.Body.Close()
			return nil, errors.New("ACME account orders returned an unexpected status")
		}
		next, err := nextAccountOrdersURL(response.Header, pageURL)
		if err != nil {
			_ = response.Body.Close()
			return nil, err
		}
		if next != "" {
			if _, exists := seenPages[next]; exists {
				_ = response.Body.Close()
				return nil, errors.New("ACME account orders pagination loop")
			}
			if err := c.validateResourceURL(next); err != nil {
				_ = response.Body.Close()
				return nil, errors.New("ACME account orders next URL is outside approved origins")
			}
		}
		var body acmeOrdersResponse
		if err := readStrictACMEJSON(response, &body); err != nil {
			return nil, err
		}
		if body.Orders == nil || len(*body.Orders) > maxAccountOrderPageItems ||
			len(orders)+len(*body.Orders) > maxAccountOrderTotalItems {
			return nil, errors.New("ACME account orders page is missing or exceeds its limit")
		}
		for _, orderURL := range *body.Orders {
			if err := c.validateResourceURL(orderURL); err != nil {
				return nil, errors.New("ACME account order URL is outside approved origins")
			}
			if _, exists := seenOrders[orderURL]; exists {
				return nil, errors.New("ACME account orders response repeats an order")
			}
			seenOrders[orderURL] = struct{}{}
			orders = append(orders, orderURL)
		}
		if next == "" {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return orders, nil
		}
		seenPages[next] = struct{}{}
		pageURL = next
	}
	return nil, errors.New("ACME account orders pagination limit reached")
}

// nextAccountOrdersURL accepts the RFC 8288 next relation from a bounded
// Link header. The caller checks the resolved URL against approved ACME
// origins before signing a POST-as-GET request to it.
func nextAccountOrdersURL(header http.Header, pageURL string) (string, error) {
	base, err := url.Parse(pageURL)
	if err != nil || !validACMEURL(base) {
		return "", errors.New("ACME account orders page URL is invalid")
	}
	var next string
	var totalBytes, count int
	for _, value := range header.Values("Link") {
		totalBytes += len(value)
		if totalBytes > maxAccountOrderLinkBytes {
			return "", errors.New("ACME account orders Link header is too large")
		}
		links, err := splitACMELinkHeader(value)
		if err != nil {
			return "", err
		}
		for _, link := range links {
			count++
			if count > maxGenericACMELinks {
				return "", errors.New("ACME account orders Link header has too many links")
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
				if !strings.EqualFold(relation, "next") {
					continue
				}
				if next != "" || accountOrdersLinkHasAnchor(link) ||
					len(target) == 0 || len(target) > maxGenericACMEURLBytes ||
					!isPrintableASCIIACMEURL(target) ||
					strings.ContainsAny(target, " \\<>\"#") {
					return "", errors.New("ACME account orders next link is invalid or ambiguous")
				}
				reference, err := url.Parse(target)
				if err != nil {
					return "", errors.New("ACME account orders next URL is invalid")
				}
				resolvedURL := reference
				resolved := target
				if !reference.IsAbs() {
					resolvedURL = base.ResolveReference(reference)
					resolved = resolvedURL.String()
				}
				if len(resolved) > maxGenericACMEURLBytes ||
					!validACMEURL(resolvedURL) ||
					resolvedURL.String() != resolved {
					return "", errors.New("ACME account orders next URL is invalid")
				}
				next = resolved
			}
		}
	}
	return next, nil
}

func accountOrdersLinkHasAnchor(link string) bool {
	closeIndex := strings.IndexByte(link, '>')
	if closeIndex < 0 {
		return true
	}
	remainder := strings.Trim(link[closeIndex+1:], " \t")
	if !strings.HasPrefix(remainder, ";") {
		return false
	}
	parameters, err := splitACMELinkParameters(remainder[1:])
	if err != nil {
		return true
	}
	for _, parameter := range parameters {
		name, _, _ := strings.Cut(parameter, "=")
		if strings.EqualFold(strings.Trim(name, " \t"), "anchor") {
			return true
		}
	}
	return false
}
