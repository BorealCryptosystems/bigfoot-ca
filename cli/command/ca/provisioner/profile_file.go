// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package provisioner

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
)

func readConfigurationSnapshot(path string) ([]byte, error) {
	original, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !original.Mode().IsRegular() {
		return nil, errors.New("configuration must be a regular file")
	}
	f, err := fileutil.OpenRegularReadOnly(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, original) {
		return nil, errors.New("configuration changed during read")
	}
	data, err := io.ReadAll(io.LimitReader(f, config.MaxConfigurationFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > config.MaxConfigurationFileSize {
		return nil, config.ErrConfigurationTooLarge
	}
	return data, nil
}

func openConfigClient(path string) (*caConfigClient, error) {
	data, err := readConfigurationSnapshot(path)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	cfg, err := config.ParseConfigurationBytes(data, path)
	if err != nil {
		return nil, err
	}
	if cfg.AuthorityConfig.EnableAdmin {
		return nil, errors.New("use the administration API for an admin-managed authority")
	}
	cfg.SkipValidation = true
	client, err := newCaConfigClient(context.Background(), cfg, path)
	if err != nil {
		return nil, err
	}
	client.snapshot = sha256.Sum256(data)
	return client, nil
}

// Writers serialize using an exclusive sibling in the operator-controlled
// directory. The digest is of the bytes actually parsed, not a later reread.
// Following interruption the operator must inspect any remaining lock.
func (client *caConfigClient) saveSnapshot(cfg *config.Config) (err error) {
	path := client.configFile
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.Remove(lock.Name())) }()
	if err := lock.Close(); err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".bigfoot-config-*")
	if err != nil {
		return err
	}
	renamed := false
	defer func() {
		if !renamed {
			err = errors.Join(err, os.Remove(temp.Name()))
		}
	}()
	if err := temp.Close(); err != nil {
		return err
	}
	if err := cfg.Save(temp.Name()); err != nil {
		return err
	}
	data, err := readConfigurationSnapshot(temp.Name())
	if err != nil {
		return err
	}
	defer clear(data)
	if _, err := config.ParseConfigurationBytes(data, path); err != nil {
		return err
	}
	current, err := readConfigurationSnapshot(path)
	if err != nil {
		return err
	}
	defer clear(current)
	if sha256.Sum256(current) != client.snapshot {
		return errors.New("configuration changed since it was loaded")
	}
	if err := os.Rename(temp.Name(), path); err != nil {
		return err
	}
	renamed = true
	client.snapshot = sha256.Sum256(data)
	return nil
}
