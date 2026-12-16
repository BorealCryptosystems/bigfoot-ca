package server

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"
)

func TestReloadSameAddress(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	server := New(addr, bodyHandler("before"), nil)
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- server.Serve(listener)
	}()

	var shutdownOnce sync.Once
	shutdown := func() {
		shutdownOnce.Do(func() {
			if err := server.Shutdown(); err != nil {
				t.Errorf("Shutdown() error = %v", err)
			}
		})
	}
	t.Cleanup(shutdown)

	url := "http://" + addr
	waitForBody(t, url, "before")
	if err := server.Reload(New(addr, bodyHandler("after"), nil)); err != nil {
		t.Fatalf("Reload() error = %v", err)
	}
	waitForBody(t, url, "after")
	if err := server.Reload(New(addr, bodyHandler("final"), nil)); err != nil {
		t.Fatalf("second Reload() error = %v", err)
	}

	shutdown()
	select {
	case err := <-serveDone:
		if err != http.ErrServerClosed {
			t.Errorf("Serve() error = %v, want ErrServerClosed", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve() did not stop after Shutdown()")
	}

	client := &http.Client{Timeout: time.Second}
	if response, err := client.Get(url); err == nil {
		response.Body.Close()
		t.Fatal("listener accepted a request after Shutdown()")
	}
}

func TestReloadInvalidAddressPreservesServer(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	server := New(addr, bodyHandler("before"), nil)
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- server.Serve(listener)
	}()
	t.Cleanup(func() {
		if err := server.Shutdown(); err != nil {
			t.Errorf("Shutdown() error = %v", err)
		}
		select {
		case err := <-serveDone:
			if err != http.ErrServerClosed {
				t.Errorf("Serve() error = %v, want ErrServerClosed", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("Serve() did not stop after Shutdown()")
		}
	})

	url := "http://" + addr
	waitForBody(t, url, "before")
	if err := server.Reload(New("invalid address", bodyHandler("after"), nil)); err == nil {
		t.Fatal("Reload() accepted an invalid new address")
	}
	waitForBody(t, url, "before")
}

func TestReloadDifferentAddressClosesOldListener(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	oldURL := "http://" + listener.Addr().String()
	server := New(listener.Addr().String(), bodyHandler("before"), nil)
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- server.Serve(listener)
	}()
	t.Cleanup(func() {
		if err := server.Shutdown(); err != nil {
			t.Errorf("Shutdown() error = %v", err)
		}
		select {
		case err := <-serveDone:
			if err != http.ErrServerClosed {
				t.Errorf("Serve() error = %v, want ErrServerClosed", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("Serve() did not stop after Shutdown()")
		}
	})

	waitForBody(t, oldURL, "before")
	if err := server.Reload(New("127.0.0.1:0", bodyHandler("after"), nil)); err != nil {
		t.Fatalf("Reload() error = %v", err)
	}
	newURL := "http://" + server.listener.Load().Addr().String()
	waitForBody(t, newURL, "after")

	client := &http.Client{Timeout: time.Second}
	if response, err := client.Get(oldURL); err == nil {
		response.Body.Close()
		t.Fatal("old listener accepted a request after address change")
	}
}

func bodyHandler(body string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, body)
	})
}

func waitForBody(t *testing.T, url, want string) {
	t.Helper()
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	defer client.CloseIdleConnections()
	deadline := time.Now().Add(5 * time.Second)
	var lastError error
	for time.Now().Before(deadline) {
		response, err := client.Get(url)
		if err == nil {
			body, readErr := io.ReadAll(response.Body)
			closeErr := response.Body.Close()
			if readErr == nil && closeErr == nil && response.StatusCode == http.StatusOK && string(body) == want {
				return
			}
			lastError = fmt.Errorf("status %d, body %q, read error %v, close error %v", response.StatusCode, body, readErr, closeErr)
		} else {
			lastError = err
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("GET %s did not return %q: %v", url, want, lastError)
}
