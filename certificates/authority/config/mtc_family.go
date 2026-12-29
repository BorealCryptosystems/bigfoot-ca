// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"strconv"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// These fixed diagnostics may be returned by config check without exposing
// database addresses, credentials or untrusted configuration values.
var (
	ErrMTCLogRange     = errors.New("mtc: a new log family requires logNumber=1 and lastLogNumber>1")
	ErrMTCFamilyBudget = errors.New("mtc: maxActiveLandmarks requires lastLogNumber and must be positive for a log family")
	ErrMTCSharedFamily = errors.New("mtc: log families require a supported nosql transaction scope")
)

// ValidateLogRange checks an explicit family independently of store access.
// Fresh families start at one; a delegated interval does not create a later
// genesis. An omitted range keeps the single-log configuration unchanged.
func (m *MTCConfig) ValidateLogRange() error {
	if m == nil {
		return errors.New("mtc: configuration is absent")
	}
	if m.LastLogNumber == 0 {
		if m.MaxActiveLandmarks != 0 {
			return ErrMTCFamilyBudget
		}
		return nil
	}
	if m.LogNumber != 1 || m.LastLogNumber <= 1 {
		return ErrMTCLogRange
	}
	if m.MaxActiveLandmarks <= 0 {
		return ErrMTCFamilyBudget
	}
	return nil
}

// ValidateLogFamily checks the configured range and required nosql capability.
// It performs no store access and does not qualify a runtime or its providers.
func (m *MTCConfig) ValidateLogFamily(authorityDB *db.Config) error {
	if err := m.ValidateLogRange(); err != nil {
		return err
	}
	if m.LastLogNumber == 0 {
		return nil
	}
	if authorityDB == nil {
		return ErrMTCSharedFamily
	}
	scope, err := nosql.DriverScope(authorityDB.Type)
	if err != nil || scope != database.ExclusiveFileTransactions && scope != database.SharedTransactions {
		return ErrMTCSharedFamily
	}
	return nil
}

// LDPBaseURIForLog derives the endpoint for an explicitly selected journal.
// The caller must also verify its durable catalog membership. This method
// checks configuration bounds only and performs no store or network access.
func (m *MTCConfig) LDPBaseURIForLog(number uint16) (string, error) {
	if m == nil || number == 0 || m.ValidateLogRange() != nil ||
		m.LastLogNumber == 0 && number != m.LogNumber ||
		m.LastLogNumber != 0 && number > m.LastLogNumber {
		return "", errors.New("mtc: LDP log number is outside the configured range")
	}
	if m.LDP == nil {
		return "", nil
	}
	if m.Public == nil || m.Public.PrefixURL == "" {
		return "", errors.New("mtc: LDP requires public distribution")
	}
	return m.Public.PrefixURL + "/" + strconv.FormatUint(uint64(number), 10) + "/ldp", nil
}
