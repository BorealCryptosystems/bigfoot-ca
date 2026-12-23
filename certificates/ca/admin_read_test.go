// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
)

func TestAdminReadValidation(t *testing.T) {
	c := &AdminClient{endpoint: &url.URL{Scheme: "https", Host: "ca.invalid"}}
	for _, id := range []string{"", ".", "..", "a/b", "%2f", "a\\b", "a?b", "a#b", "a\nb"} {
		if _, err := c.GetAdmin(id); err == nil || !strings.Contains(err.Error(), "invalid administrator ID") {
			t.Fatal("ambiguous administrator ID passed validation")
		}
	}
	if _, err := c.GetAdmin("valid-id"); err == nil || !strings.Contains(err.Error(), "credential") {
		t.Fatal("unsigned read permitted")
	}
}

func TestAdminPageSelection(t *testing.T) {
	calls := 0
	rows, err := collectAdminPages([]AdminOption{WithAdminCursor("next"), WithAdminLimit(101)}, func(cursor string, limit int) ([]int, string, error) {
		calls++
		switch {
		case calls == 1 && cursor == "next" && limit == 100:
			return make([]int, 100), "last", nil
		case calls == 2 && cursor == "last" && limit == 1:
			return []int{7}, "ignored", nil
		default:
			t.Fatal("wrong cursor or page size")
			return nil, "", nil
		}
	})
	if err != nil || calls != 2 || len(rows) != 101 || rows[100] != 7 {
		t.Fatal("selection does not respect total limit")
	}
	for _, opts := range [][]AdminOption{nil, {WithAdminLimit(0)}} {
		rows, err := collectAdminPages(opts, func(cursor string, limit int) ([]int, string, error) {
			if cursor == "" {
				return []int{1}, "next", nil
			}
			return []int{2}, "", nil
		})
		if err != nil || !slices.Equal(rows, []int{1, 2}) {
			t.Fatal("default enumeration incomplete")
		}
	}
}

func TestAdminPageRefusals(t *testing.T) {
	for _, opts := range [][]AdminOption{{nil}, {WithAdminLimit(-1)}} {
		if _, err := collectAdminPages(opts, func(string, int) ([]int, string, error) {
			t.Fatal("invalid option reached transport")
			return nil, "", nil
		}); err == nil {
			t.Fatal("invalid option accepted")
		}
	}
	for _, page := range []struct {
		rows []int
		next string
		err  error
	}{
		{nil, "next", nil},
		{[]int{1}, "loop", nil},
		{make([]int, 101), "", nil},
		{nil, "", errors.New("read failed")},
	} {
		calls := 0
		rows, err := collectAdminPages(nil, func(string, int) ([]int, string, error) {
			calls++
			if calls > 2 {
				t.Fatal("cursor cycle")
			}
			return page.rows, page.next, page.err
		})
		if err == nil || rows != nil {
			t.Fatal("invalid response admitted")
		}
	}
}
