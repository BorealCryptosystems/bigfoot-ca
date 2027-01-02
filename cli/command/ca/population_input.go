// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

var errPopulationInput = errors.New("invalid population command input")

func populationInput(action, positional string, v map[string]string, emergency bool) (authority.PopulationRequest, error) {
	var empty authority.PopulationRequest
	in := authority.PopulationRequest{
		Action: action, Group: v["group"], Name: v["name"], Description: v["description"],
		Reason: v["reason"], Fingerprint: v["fingerprint"], From: v["from"], To: v["to"],
		Cursor: v["cursor"], Algorithm: v["algorithm"], Emergency: emergency,
		Operation: decision.Operation(v["operation"]),
	}
	if positional != "" {
		if !validPopulationSelector(positional) {
			return empty, errPopulationInput
		}
		if action == "group.create" {
			in.Name = positional
			if in.Reason == "" {
				in.Reason = "Create certificate group"
			}
		} else {
			in.Group = positional
		}
	}
	if s := v["limit"]; s != "" {
		n, err := strconv.ParseUint(s, 10, 31)
		if err != nil || n == 0 || n > 1000 {
			return empty, errors.New("--limit must be between 1 and 1000")
		}
		in.Limit = int(n)
	}
	if s := v["at"]; s != "" {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil || t.IsZero() || t.Nanosecond() != 0 || strings.HasSuffix(s, "-00:00") ||
			len(s) == 25 && (s[20:22] > "23" || s[23:25] > "59") ||
			t.Format(time.RFC3339) != s && t.Format("2006-01-02T15:04:05-07:00") != s {
			return empty, errors.New("--at must be an RFC 3339 instant with an explicit zone and whole seconds")
		}
		in.At = t.UTC()
	}
	const defaultFileLimit = 8 << 20
	limit := int64(defaultFileLimit)
	if s := v["max-input-bytes"]; s != "" {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n <= 0 || n == math.MaxInt64 || uint64(n) >= uint64(math.MaxInt) {
			return empty, errPopulationInput
		}
		limit = n
	}
	if err := populationFiles(&in, v, limit); err != nil {
		return empty, err
	}
	if err := populationSelection(&in, v, limit); err != nil {
		return empty, err
	}
	if err := checkPopulationInput(&in, v); err != nil {
		return empty, err
	}
	return in, nil
}

func populationFiles(in *authority.PopulationRequest, v map[string]string, limit int64) error {
	if path := v["access"]; path != "" {
		if err := populationJSON(path, limit, &in.Access); err != nil {
			return err
		}
		if in.Access == nil {
			return errPopulationInput
		}
	}
	if path := v["facts"]; path != "" {
		in.Facts = &decision.PopulationFacts{}
		if err := populationJSON(path, limit, in.Facts); err != nil {
			return err
		}
	}
	if path := v["file"]; path != "" {
		switch in.Action {
		case "policy.set":
			in.Policy = &decision.PopulationPolicy{}
			if err := populationJSON(path, limit, in.Policy); err != nil {
				return err
			}
		case "restriction.set":
			in.Restriction = &decision.Restriction{}
			if err := populationJSON(path, limit, in.Restriction); err != nil {
				return err
			}
			if in.Reason == "" && !in.Emergency {
				in.Reason = in.Restriction.Reason
			}
		case "exception.set":
			in.Exception = &decision.Exemption{}
			if err := populationJSON(path, limit, in.Exception); err != nil {
				return err
			}
			if in.Reason == "" {
				in.Reason = in.Exception.Reason
			}
		default:
			return errPopulationInput
		}
	}
	return nil
}

func populationSelection(in *authority.PopulationRequest, v map[string]string, limit int64) error {
	q := decision.SelectionFilter{Thumbprint: strings.ToLower(v["thumbprint"]), Expression: v["filter"]}
	if path := v["input"]; path != "" {
		data, err := issuerReadFile(path, limit)
		if err != nil {
			return err
		}
		if len(data) == 0 {
			return errPopulationInput
		}
		q.CSV = string(data)
		clear(data)
	}
	if v["key-algorithm"] != "" || v["key-size"] != "" {
		if q.Expression != "" || v["key-algorithm"] == "" {
			return errPopulationInput
		}
		family, err := json.Marshal(v["key-algorithm"])
		if err != nil {
			return errPopulationInput
		}
		q.Expression = "family = " + string(family)
		if v["key-size"] != "" {
			size, err := strconv.ParseUint(v["key-size"], 10, 32)
			if err != nil || size == 0 {
				return errPopulationInput
			}
			q.Expression += " AND bits = " + strconv.FormatUint(size, 10)
		}
	}
	if q != (decision.SelectionFilter{}) {
		// Syntax only. The authority freezes the actual reference instant
		// and resolves each element under the caller's read permission.
		if _, err := decision.CompileSelection(q, time.Unix(0, 0)); err != nil {
			return err
		}
	}
	in.Select = q
	return nil
}

func checkPopulationInput(in *authority.PopulationRequest, v map[string]string) error {
	if populationProposal(in.Action) && strings.TrimSpace(in.Reason) == "" {
		return errors.New("--reason is required to prepare this plan")
	}
	if in.Emergency && in.Action != "restriction.set" {
		return errPopulationInput
	}
	if in.Group != "" && !validPopulationSelector(in.Group) || in.To != "" && !validPopulationSelector(in.To) {
		return errPopulationInput
	}
	switch in.Action {
	case "group.create":
		if !registry.ValidGroupName(in.Name) {
			return errPopulationInput
		}
	case "group.show", "group.disable", "group.enable", "group.archive", "group.delete":
		if in.Group == "" {
			return errPopulationInput
		}
	case "group.rename", "group.clone":
		if in.Group == "" || !registry.ValidGroupName(in.Name) || in.Name == in.Group {
			return errPopulationInput
		}
	case "group.update":
		if in.Group == "" || in.Description == "" && in.Access == nil {
			return errPopulationInput
		}
	case "group.move", "group.split":
		if in.To == "" || in.Select == (decision.SelectionFilter{}) || in.From == in.To ||
			in.Action == "group.split" && in.From == "" || in.From != "" && !validPopulationSelector(in.From) {
			return errPopulationInput
		}
	case "group.merge":
		in.Groups = strings.Split(in.From, ",")
		in.From = ""
		if len(in.Groups) < 2 || in.To == "" || !distinctGroupNames(in.Groups, in.To) {
			return errPopulationInput
		}
	case "policy.show", "policy.timeline", "policy.set", "policy.clear":
		if in.Group == "" || in.Action == "policy.set" && in.Policy == nil {
			return errPopulationInput
		}
	case "policy.evaluate":
		if in.Group == "" || in.Operation != decision.Issue && in.Operation != decision.Renew && in.Operation != decision.Rekey ||
			(in.Select.Thumbprint == "") == (in.Facts == nil) {
			return errors.New("supply --group, --operation and exactly one of --thumbprint or --facts")
		}
		if in.Algorithm != "" {
			a, err := decision.ParsePopulationAlgorithm(in.Algorithm)
			if err != nil || in.Operation != decision.Rekey || in.Facts != nil {
				return errPopulationInput
			}
			in.Subject = a
			in.Algorithm = ""
		}
	case "policy.remove-profile":
		in.Groups = strings.Split(v["groups"], ",")
		if in.Algorithm == "" || !distinctGroupNames(in.Groups, "") {
			return errPopulationInput
		}
	case "restriction.set":
		if in.Restriction == nil {
			return errPopulationInput
		}
	case "exception.set":
		if in.Exception == nil {
			return errPopulationInput
		}
	case "restriction.remove", "exception.revoke":
		if in.Name == "" {
			return errPopulationInput
		}
	case "plan.show", "plan.approve", "plan.apply":
		if _, err := issuerParseDigest(in.Fingerprint); err != nil {
			return err
		}
	case "group.search", "group.list", "group.history", "policy.audit", "crypto.summary", "crypto.inventory", "crypto.impact",
		"restriction.list", "exception.list", "plan.list":
	default:
		return errPopulationInput
	}
	return nil
}

func validPopulationSelector(name string) bool {
	id, err := uuid.Parse(name)
	return registry.ValidGroupName(name) || err == nil && id != uuid.Nil && id.String() == name
}

func distinctGroupNames(groups []string, target string) bool {
	seen := map[string]bool{}
	for _, name := range groups {
		if !validPopulationSelector(name) || seen[name] || target == name {
			return false
		}
		seen[name] = true
	}
	return true
}

// populationJSON rejects aliases before decoding so a reviewed object cannot
// acquire fields by merging duplicate JSON members. Never echo file contents.
func populationJSON(path string, limit int64, target any) error {
	data, err := issuerReadFile(path, limit)
	if err != nil {
		return err
	}
	defer clear(data)
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if !utf8.Valid(data) || checkPopulationJSON(d, 0) != nil {
		return errPopulationInput
	}
	if _, err = d.Token(); err != io.EOF {
		return errPopulationInput
	}
	d = json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err = d.Decode(target); err != nil {
		return fmt.Errorf("%w: invalid public JSON file", errPopulationInput)
	}
	return nil
}

func checkPopulationJSON(d *json.Decoder, depth int) error {
	if depth > 16 {
		return errPopulationInput
	}
	t, err := d.Token()
	if err != nil || t == nil {
		return errPopulationInput
	}
	switch val := t.(type) {
	case json.Delim:
		object := val == '{'
		var seen map[string]bool
		if object {
			seen = make(map[string]bool)
		}
		for d.More() {
			if object {
				k, err := d.Token()
				name, ok := k.(string)
				if err != nil || !ok {
					return errPopulationInput
				}
				for _, v := range name {
					if v > 127 {
						return errPopulationInput
					}
				}
				name = strings.ToLower(name)
				if seen[name] {
					return errPopulationInput
				}
				seen[name] = true
			}
			if err = checkPopulationJSON(d, depth+1); err != nil {
				return err
			}
		}
		_, err = d.Token()
		if err != nil {
			return errPopulationInput
		}
	case string:
		if strings.ContainsRune(val, utf8.RuneError) {
			return errPopulationInput
		}
	}
	return nil
}
