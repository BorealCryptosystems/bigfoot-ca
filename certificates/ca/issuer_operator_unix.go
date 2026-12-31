// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package ca

import (
	"errors"
	"golang.org/x/sys/unix"
	"net"
	"os"
	"syscall"
)

func operatorOwns(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid()
}

// Serialize only owners of this private endpoint. Never use this lease
// for replica decisions. A crash can leave the socket inode behind.
func lockIssuerEndpoint(path string) (*os.File, error) {
	file, err := os.OpenFile(path+".owner", os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, ErrIssuerServiceFile
	}
	fail := func() (*os.File, error) { file.Close(); return nil, ErrIssuerServiceFile }
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || !operatorOwns(info) || unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return fail()
	}
	info, err = os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return file, nil
	}
	if err != nil || info.Mode().Type() != os.ModeSocket || !operatorOwns(info) {
		return fail()
	}
	conn, err := net.Dial("unix", path)
	if err == nil {
		conn.Close()
		return fail()
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return fail()
	}
	now, err := os.Lstat(path)
	if err != nil || !os.SameFile(info, now) || os.Remove(path) != nil {
		return fail()
	}
	return file, nil
}
