// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	_ "embed"
	"html/template"
	"io"
)

//go:embed population_report.html
var populationHTML string

func (r *populationReport) html(w io.Writer) error {
	functions := template.FuncMap{
		"instant": populationInstant,
		"plain":   reportText,
		"primary": func(row []string) []string { return row[:r.Primary] },
		"details": func(row []string) []string { return row[r.Primary:] },
	}
	page, err := template.New("inventory").Funcs(functions).Parse(populationHTML)
	if err != nil {
		return err
	}
	return page.Execute(w, r)
}
