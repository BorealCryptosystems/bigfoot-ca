// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/server"
	"github.com/smallstep/nosql"
)

func TestBadgerCompactionStopsOnRunCancellation(t *testing.T) {
	cfg, err := authority.LoadConfiguration("testdata/ca.json")
	if err != nil {
		t.Fatal(err)
	}
	cfg.DB = &db.Config{
		Type:       "badgerv1",
		DataSource: filepath.Join(t.TempDir(), "ca.db"),
	}
	instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = instance.Stop() }()
	store, ok := instance.auth.GetDatabase().(*db.DB)
	if !ok {
		t.Fatal("CA did not open the Badger database")
	}
	if _, ok := store.DB.(nosql.Compactor); !ok {
		t.Fatal("Badger database does not exercise the compactor path")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		instance.runCompactJob(ctx)
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Badger compactor kept the CA run group alive after cancellation")
	}
}

func TestPrepareCAListenersSecondBindFailureKeepsOldPair(t *testing.T) {
	apiListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	acmeListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	serve := func(listener net.Listener) (*server.Server, chan error) {
		srv := server.New(listener.Addr().String(), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}), nil)
		done := make(chan error, 1)
		go func() { done <- srv.Serve(listener) }()
		return srv, done
	}
	api, apiDone := serve(apiListener)
	acme, acmeDone := serve(acmeListener)
	defer func() {
		_ = api.Shutdown()
		_ = acme.Shutdown()
		<-apiDone
		<-acmeDone
	}()
	client := &http.Client{Timeout: 3 * time.Second}
	for _, address := range []string{apiListener.Addr().String(), acmeListener.Addr().String()} {
		deadline := time.Now().Add(3 * time.Second)
		for {
			response, requestErr := client.Get("http://" + address)
			if requestErr == nil {
				response.Body.Close()
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("original listener %s did not start: %v", address, requestErr)
			}
			time.Sleep(time.Millisecond)
		}
	}
	current := &CA{srv: api, acmeSrv: acme}
	next := &CA{
		srv:     server.New("127.0.0.1:0", http.NotFoundHandler(), nil),
		acmeSrv: server.New(occupied.Addr().String(), http.NotFoundHandler(), nil),
	}
	if prepared, err := prepareCAListeners(current, next); err == nil {
		_ = closePreparedCAListeners(prepared)
		t.Fatal("second bind collision accepted")
	}
	for _, address := range []string{apiListener.Addr().String(), acmeListener.Addr().String()} {
		response, err := client.Get("http://" + address)
		if err != nil {
			t.Fatalf("original listener %s stopped after prepare failure: %v", address, err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusNoContent {
			t.Fatalf("original listener %s changed status: %d", address, response.StatusCode)
		}
	}
}

func TestRunSecondBindFailureStopsAPI(t *testing.T) {
	cfg, err := authority.LoadConfiguration("testdata/ca.json")
	if err != nil {
		t.Fatal(err)
	}
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	cfg.ACMEAddress = occupied.Addr().String()
	cfg.ACMEPublicURL = "https://" + cfg.ACMEAddress
	instance, err := New(cfg, WithQuiet(true))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- instance.Run() }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("second bind failure reported success")
		}
	case <-time.After(5 * time.Second):
		_ = instance.Stop()
		t.Fatal("second bind failure left API listener running")
	}
}

func TestSecondCommitFailureStopsBothListeners(t *testing.T) {
	cfg, err := authority.LoadConfiguration("testdata/ca.json")
	if err != nil {
		t.Fatal(err)
	}
	instance, err := New(cfg, WithQuiet(true))
	if err != nil {
		t.Fatal(err)
	}
	apiListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	acmeListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	instance.srv = server.New(apiListener.Addr().String(), http.NotFoundHandler(), nil)
	instance.acmeSrv = server.New(acmeListener.Addr().String(), http.NotFoundHandler(), nil)
	apiDone := make(chan error, 1)
	acmeDone := make(chan error, 1)
	go func() { apiDone <- instance.srv.Serve(apiListener) }()
	go func() { acmeDone <- instance.acmeSrv.Serve(acmeListener) }()
	defer func() {
		_ = instance.Stop()
		<-apiDone
		<-acmeDone
	}()
	client := &http.Client{Timeout: 3 * time.Second}
	for _, address := range []string{apiListener.Addr().String(), acmeListener.Addr().String()} {
		deadline := time.Now().Add(3 * time.Second)
		for {
			response, requestErr := client.Get("http://" + address)
			if requestErr == nil {
				response.Body.Close()
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("listener %s did not start: %v", address, requestErr)
			}
			time.Sleep(time.Millisecond)
		}
	}
	next := &CA{
		srv:     server.New(instance.srv.Addr, http.NotFoundHandler(), nil),
		acmeSrv: server.New(instance.acmeSrv.Addr, http.NotFoundHandler(), nil),
	}
	prepared, err := prepareCAListeners(instance, next)
	if err != nil {
		t.Fatal(err)
	}
	defer closePreparedCAListeners(prepared)
	// Simulate an invalid second replacement after both listeners were prepared.
	next.acmeSrv.RequireTLS = true
	if err := instance.commitPreparedListeners(context.Background(), prepared); err == nil {
		t.Fatal("invalid second commit reported success")
	}
	for _, address := range []string{apiListener.Addr().String(), acmeListener.Addr().String()} {
		connection, err := net.DialTimeout("tcp", address, time.Second)
		if err == nil {
			connection.Close()
			t.Fatalf("listener %s remained reachable after partial commit", address)
		}
	}
}
