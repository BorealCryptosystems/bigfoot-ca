// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package decision

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"time"
	"unicode/utf8"
)

// Check duplicates and nulls before decoding a policy element. Check
// aliases case-insensitively because encoding/json accepts folded fields.
// The individual dates have second resolution and explicit RFC 3339 zones.
func strictPolicyElement(data []byte, out any) error {
	if !utf8.Valid(data) {
		return ErrPopulationRules
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if err := checkPolicyValue(d, "", 0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return ErrPopulationRules
	}
	d = json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return ErrPopulationRules
	}
	return nil
}

// The deepest shape is rules / policy / windows / window / profiles / key.
func checkPolicyValue(d *json.Decoder, field string, depth int) error {
	if depth > 8 {
		return ErrPopulationRules
	}
	v, err := d.Token()
	if err != nil || v == nil {
		return ErrPopulationRules
	}
	switch value := v.(type) {
	case json.Delim:
		switch value {
		case '{':
			seen := make(map[string]bool)
			for d.More() {
				k, err := d.Token()
				name, ok := k.(string)
				if err != nil || !ok {
					return ErrPopulationRules
				}
				if !asciiPolicyName(name) {
					return ErrPopulationRules
				}
				name = strings.ToLower(name)
				if seen[name] {
					return ErrPopulationRules
				}
				seen[name] = true
				if err := checkPolicyValue(d, name, depth+1); err != nil {
					return err
				}
			}
		case '[':
			for d.More() {
				if err := checkPolicyValue(d, "", depth+1); err != nil {
					return err
				}
			}
		default:
			return ErrPopulationRules
		}
		if _, err := d.Token(); err != nil {
			return ErrPopulationRules
		}
	case string:
		if strings.ContainsRune(value, utf8.RuneError) {
			return ErrPopulationRules
		}
		switch field {
		case "start", "end", "deadline", "blockat":
			if !exactPolicyTime(value) {
				return ErrPopulationRules
			}
		}
	case float64:
		if field == "maxseconds" && value <= 0 {
			return ErrPopulationRules
		}
	}
	return nil
}

func asciiPolicyName(name string) bool {
	for _, r := range name {
		if r > 127 {
			return false
		}
	}
	return true
}

func exactPolicyTime(s string) bool {
	const utc = "2006-01-02T15:04:05Z"
	const offset = "2006-01-02T15:04:05-07:00"
	layout := utc
	if len(s) == len(offset) {
		if s[20:22] > "23" || s[23:25] > "59" || s[19:] == "-00:00" {
			return false
		}
		layout = offset
	} else if len(s) != len(utc) {
		return false
	}
	t, err := time.Parse(time.RFC3339, s)
	return err == nil && wholeSecond(t) && t.Format(layout) == s
}

// UnmarshalJSON rejects ambiguous dates and explicit zero durations.
// Policy validation is performed separately against the resolved catalog.
func (w *Window) UnmarshalJSON(data []byte) error {
	type raw Window
	var decoded raw
	if err := strictPolicyElement(data, &decoded); err != nil {
		return err
	}
	*w = Window(decoded)
	w.Start = w.Start.UTC()
	w.End = w.End.UTC()
	w.Deadline = w.Deadline.UTC()
	return nil
}

// UnmarshalJSON decodes one restriction with the same strictness as windows.
func (r *Restriction) UnmarshalJSON(data []byte) error {
	type raw Restriction
	var decoded raw
	if err := strictPolicyElement(data, &decoded); err != nil {
		return err
	}
	*r = Restriction(decoded)
	r.Start = r.Start.UTC()
	r.End = r.End.UTC()
	r.BlockAt = r.BlockAt.UTC()
	return nil
}

// UnmarshalJSON never carries fields forward from an older approved grant.
func (e *Exemption) UnmarshalJSON(data []byte) error {
	type raw Exemption
	var decoded raw
	if err := strictPolicyElement(data, &decoded); err != nil {
		return err
	}
	*e = Exemption(decoded)
	e.Start = e.Start.UTC()
	e.End = e.End.UTC()
	e.Deadline = e.Deadline.UTC()
	return nil
}
