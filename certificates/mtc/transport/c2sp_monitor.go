// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"path"
	"strconv"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
)

// NewC2SPMirrorHandler serves the C2SP mirror submission and tiled monitoring
// paths. The caller mounts this handler at a configured prefix and supplies
// TLS verification, server deadlines and a separate CA client identity.
// Construction alone does not start a listener or expose the service.
func NewC2SPMirrorHandler(replica *mirror.Replica, roles RoleFingerprints,
	limits Limits,
) (http.Handler, error) {
	if replica == nil || !roles.valid() {
		return nil, errInput
	}
	if fenced, err := replica.FencedProtocol(); err != nil {
		return nil, err
	} else if fenced {
		return nil, errInput
	}
	a, err := newAdmission(roles.Mirror, limits)
	if err != nil {
		return nil, err
	}
	origin, _, _ := replica.Identity()
	hash := sha256.Sum256([]byte(origin))
	monitorPrefix := "/" + hex.EncodeToString(hash[:])
	mux := http.NewServeMux()
	mux.HandleFunc("POST /add-checkpoint", func(w http.ResponseWriter, r *http.Request) {
		handleAddCheckpoint(w, r, replica, a)
	})
	mux.HandleFunc("POST /add-entries", func(w http.ResponseWriter, r *http.Request) {
		handleAddEntries(w, r, replica, a)
	})
	mux.HandleFunc("POST /sign-subtree", func(w http.ResponseWriter, r *http.Request) {
		handleSignSubtree(w, r, replica, a)
	})
	mux.HandleFunc("GET "+monitorPrefix+"/checkpoint", func(w http.ResponseWriter, r *http.Request) {
		if !enterMonitor(w, a) {
			return
		}
		defer a.leaveMonitor()
		note, err := replica.CheckpointNote()
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(note)
	})
	mux.HandleFunc("GET "+monitorPrefix+"/tile/", func(w http.ResponseWriter, r *http.Request) {
		if !enterMonitor(w, a) {
			return
		}
		defer a.leaveMonitor()
		path := strings.TrimPrefix(r.URL.Path, monitorPrefix+"/tile/")
		parts := strings.Split(path, "/")
		var data []byte
		var readErr error
		if len(parts) >= 2 && parts[0] == "entries" {
			index, width, ok := parseTileIndex(parts[1:])
			if !ok {
				http.NotFound(w, r)
				return
			}
			data, readErr = replica.EntryBundle(index, width)
		} else if len(parts) >= 2 {
			level, ok := canonicalUint(parts[0])
			if !ok || level > 63 {
				http.NotFound(w, r)
				return
			}
			index, width, ok := parseTileIndex(parts[1:])
			if !ok {
				http.NotFound(w, r)
				return
			}
			data, readErr = replica.Tile(uint8(level), index, width)
		} else {
			http.NotFound(w, r)
			return
		}
		if readErr != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		_, _ = w.Write(data)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// C2SP tiled resources never redirect, including malformed paths that
		// net/http's ServeMux would otherwise canonicalize automatically.
		if path.Clean(r.URL.Path) != r.URL.Path ||
			strings.HasSuffix(r.URL.Path, "/tile") {
			http.NotFound(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	}), nil
}

func enterMonitor(w http.ResponseWriter, a *admission) bool {
	select {
	case a.monitorSemaphore <- struct{}{}:
		return true
	default:
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return false
	}
}

func (a *admission) leaveMonitor() { <-a.monitorSemaphore }

func tileIndexPath(index uint64) string {
	parts := []string{fmt.Sprintf("%03d", index%1000)}
	for index /= 1000; index != 0; index /= 1000 {
		parts = append(parts, fmt.Sprintf("x%03d", index%1000))
	}
	for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
		parts[i], parts[j] = parts[j], parts[i]
	}
	return strings.Join(parts, "/")
}

func parseTileIndex(parts []string) (uint64, uint16, bool) {
	if len(parts) == 0 {
		return 0, 0, false
	}
	width := uint16(256)
	if len(parts) >= 2 && strings.HasSuffix(parts[len(parts)-2], ".p") {
		parsed, ok := canonicalUint(parts[len(parts)-1])
		if !ok || parsed == 0 || parsed >= 256 {
			return 0, 0, false
		}
		width = uint16(parsed)
		parts = append(append([]string(nil), parts[:len(parts)-2]...),
			strings.TrimSuffix(parts[len(parts)-2], ".p"))
	}
	if len(parts) == 0 || len(parts) > 7 {
		return 0, 0, false
	}
	var digits strings.Builder
	for i, part := range parts {
		if i != len(parts)-1 {
			if len(part) != 4 || part[0] != 'x' {
				return 0, 0, false
			}
			part = part[1:]
		}
		if len(part) != 3 {
			return 0, 0, false
		}
		for _, ch := range part {
			if ch < '0' || ch > '9' {
				return 0, 0, false
			}
		}
		digits.WriteString(part)
	}
	index, err := strconv.ParseUint(digits.String(), 10, 64)
	if err != nil || tileIndexPath(index) != strings.Join(parts, "/") {
		return 0, 0, false
	}
	return index, width, true
}
