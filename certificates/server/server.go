package server

import (
	"context"
	"crypto/tls"
	stdErrors "errors"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pkg/errors"
)

// ServerShutdownTimeout is the default time to wait before closing
// connections on shutdown.
const ServerShutdownTimeout = 60 * time.Second

// Server is a incomplete component that implements a basic HTTP/HTTPS
// server.
type Server struct {
	*http.Server
	listener     atomic.Pointer[net.TCPListener]
	transitionMu sync.Mutex
	reloadCh     chan reloadRequest
	shutdownCh   chan struct{}
}

type reloadRequest struct {
	listener net.Listener
	ready    chan struct{}
}

// reloadListener stops one HTTP server's Accept loop without closing the TCP
// socket. The next HTTP server can then use the same socket and address.
type reloadListener struct {
	*net.TCPListener
	closed atomic.Bool
}

func (ln *reloadListener) Accept() (net.Conn, error) {
	if ln.closed.Load() {
		return nil, net.ErrClosed
	}
	conn, err := ln.TCPListener.Accept()
	if ln.closed.Load() {
		if conn != nil {
			return nil, stdErrors.Join(net.ErrClosed, conn.Close())
		}
		return nil, net.ErrClosed
	}
	return conn, err
}

func (ln *reloadListener) Close() error {
	if ln.closed.Swap(true) {
		return nil
	}
	return ln.TCPListener.SetDeadline(time.Now())
}

func closeTCPListener(ln *net.TCPListener) error {
	err := ln.Close()
	if stdErrors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// New creates a new HTTP/HTTPS server configured with the passed
// address, http.Handler and tls.Config.
func New(addr string, handler http.Handler, tlsConfig *tls.Config) *Server {
	return &Server{
		reloadCh:   make(chan reloadRequest),
		shutdownCh: make(chan struct{}),
		Server:     newHTTPServer(addr, handler, tlsConfig),
	}
}

// newHTTPServer creates a new http.Server with the TCP address, handler and
// tls.Config.
func newHTTPServer(addr string, handler http.Handler, tlsConfig *tls.Config) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		TLSConfig:         tlsConfig,
		WriteTimeout:      15 * time.Second,
		ReadTimeout:       15 * time.Second,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       15 * time.Second,
		ErrorLog:          log.New(os.Stderr, "", log.Ldate|log.Ltime|log.Llongfile),
	}
}

// ListenAndServe listens on the TCP network address srv.Addr and then calls
// Serve to handle requests on incoming connections.
func (srv *Server) ListenAndServe() error {
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return err
	}

	return srv.Serve(ln)
}

// Serve runs Serve or ServeTLS on the underlying http.Server and listen to
// channels to reload or shutdown the server.
func (srv *Server) Serve(ln net.Listener) error {
	var err error
	srv.listener.Store(ln.(*net.TCPListener))

	for {
		listener := srv.listener.Load()
		if err := listener.SetDeadline(time.Time{}); err != nil {
			return errors.WithStack(err)
		}
		accepting := &reloadListener{TCPListener: listener}
		// Start server
		if srv.TLSConfig == nil || (len(srv.TLSConfig.Certificates) == 0 && srv.TLSConfig.GetCertificate == nil) {
			log.Printf("Serving HTTP on %s ...", srv.Addr)
			err = srv.Server.Serve(accepting)
		} else {
			log.Printf("Serving HTTPS on %s ...", srv.Addr)
			err = srv.Server.ServeTLS(accepting, "", "")
		}

		// log unexpected errors
		if err != http.ErrServerClosed {
			log.Println(errors.Wrap(err, "unexpected error"))
		}

		select {
		case request := <-srv.reloadCh:
			srv.listener.Store(request.listener.(*net.TCPListener))
			close(request.ready)
		case <-srv.shutdownCh:
			if err := closeTCPListener(srv.listener.Load()); err != nil {
				return stdErrors.Join(http.ErrServerClosed, err)
			}
			return http.ErrServerClosed
		}
	}
}

// Shutdown gracefully shuts down the server without interrupting any active
// connections.
func (srv *Server) Shutdown() error {
	srv.transitionMu.Lock()
	defer srv.transitionMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), ServerShutdownTimeout)
	defer cancel()              // release resources if Shutdown ends before the timeout
	defer close(srv.shutdownCh) // close shutdown channel
	err := srv.Server.Shutdown(ctx)
	if listener := srv.listener.Load(); listener != nil {
		err = stdErrors.Join(err, closeTCPListener(listener))
	}
	return err
}

func (srv *Server) reloadShutdown() error {
	ctx, cancel := context.WithTimeout(context.Background(), ServerShutdownTimeout)
	defer cancel() // release resources if Shutdown ends before the timeout
	return srv.Server.Shutdown(ctx)
}

// Reload reloads the current server with the configuration of the passed
// server.
func (srv *Server) Reload(ns *Server) error {
	srv.transitionMu.Lock()
	defer srv.transitionMu.Unlock()
	var err error
	var ln net.Listener
	oldListener := srv.listener.Load()
	if oldListener == nil {
		return errors.New("server is not listening")
	}

	if srv.Addr != ns.Addr {
		// Open new address
		ln, err = net.Listen("tcp", ns.Addr)
		if err != nil {
			return errors.WithStack(err)
		}
	} else {
		ln = oldListener
	}

	// Close old server without sending a signal
	if err := srv.reloadShutdown(); err != nil {
		if ln != oldListener {
			err = stdErrors.Join(err, ln.Close())
		}
		return stdErrors.Join(err, closeTCPListener(oldListener))
	}
	if ln != oldListener {
		if err := closeTCPListener(oldListener); err != nil {
			return stdErrors.Join(err, ln.Close())
		}
	}

	// Update old server
	srv.Server = ns.Server
	request := reloadRequest{listener: ln, ready: make(chan struct{})}
	srv.reloadCh <- request
	<-request.ready
	return nil
}

// Forbidden writes on the http.ResponseWriter a text/plain forbidden
// response.
func (srv *Server) Forbidden(w http.ResponseWriter) {
	header := w.Header()
	header.Set("Content-Type", "text/plain; charset=utf-8")
	header.Set("Content-Length", "11")
	w.WriteHeader(http.StatusForbidden)
	w.Write([]byte("Forbidden.\n"))
}
