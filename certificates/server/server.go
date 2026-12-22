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

	mtctls "github.com/BorealCryptosystems/bigfoot-ca/crypto/mtctls"
	"github.com/pkg/errors"
)

// ServerShutdownTimeout is the default time to wait before closing
// connections on shutdown.
const ServerShutdownTimeout = 60 * time.Second

// ErrReloadNotStarted marks a replacement rejected by TLS validation before
// the old server was shut down. It does not cover a stale prepared listener.
var ErrReloadNotStarted = stdErrors.New("server reload rejected before shutdown")

// Server is a incomplete component that implements a basic HTTP/HTTPS
// server.
type Server struct {
	*http.Server
	// RequireHTTPS forbids cleartext fallback when a listener has no TLS identity.
	RequireHTTPS bool
	// RequireTLS forbids HTTP fallback for a listener using strict client authentication.
	RequireTLS bool
	// RequirePQProfile forbids a reload that drops the selected PQ TLS profile.
	RequirePQProfile bool
	listenerTLS      *mtctls.Config
	listener         atomic.Pointer[net.TCPListener]
	transitionMu     sync.Mutex
	serveStarted     atomic.Bool
	serveReady       chan struct{}
	serveDone        chan struct{}
	reloadCh         chan reloadRequest
	shutdownCh       chan struct{}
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
		serveReady: make(chan struct{}),
		serveDone:  make(chan struct{}),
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
	defer ln.Close()

	return srv.Serve(ln)
}

// Serve runs Serve or ServeTLS on the underlying http.Server and listen to
// channels to reload or shutdown the server.
func (srv *Server) Serve(ln net.Listener) error {
	if err := srv.validateRequiredTLS(); err != nil {
		return err
	}
	if !srv.serveStarted.CompareAndSwap(false, true) {
		return errors.New("server has already started")
	}
	defer close(srv.serveDone)
	var err error
	srv.listener.Store(ln.(*net.TCPListener))
	initialServe := true

	for {
		listener := srv.listener.Load()
		if err := listener.SetDeadline(time.Time{}); err != nil {
			return errors.WithStack(err)
		}
		if initialServe {
			close(srv.serveReady)
			initialServe = false
		}
		accepting := &reloadListener{TCPListener: listener}
		// Start server
		if srv.listenerTLS != nil {
			err = srv.Server.Serve(httpsListener{Listener: accepting, config: srv.listenerTLS})
		} else if srv.RequireHTTPS || srv.RequireTLS || srv.hasTLSIdentity() {
			log.Printf("Serving HTTPS on %s ...", srv.Addr)
			err = srv.Server.ServeTLS(accepting, "", "")
		} else {
			log.Printf("Serving HTTP on %s ...", srv.Addr)
			err = srv.Server.Serve(accepting)
		}

		// An Accept failure outside a coordinated shutdown must reach the CA's
		// supervisor so it can stop every listener. Waiting for a reload here
		// would leave the other listeners serving indefinitely.
		if err != http.ErrServerClosed {
			return errors.Wrap(err, "unexpected server error")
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

// ServeReady closes once the initial service loop has validated its TLS
// requirements and installed the bound listener. It does not attest to a
// successful TLS handshake or future availability.
func (srv *Server) ServeReady() <-chan struct{} {
	return srv.serveReady
}

// ValidateRequiredTLS checks the same preconditions enforced by Serve and
// reload before the caller announces that a listener is available.
func (srv *Server) ValidateRequiredTLS() error {
	return srv.validateRequiredTLS()
}

func (srv *Server) validateRequiredTLS() error {
	if srv.RequireHTTPS && !srv.hasTLSIdentity() {
		return errors.New("HTTPS listener requires a TLS server identity")
	}
	if !srv.RequireTLS {
		if srv.RequirePQProfile {
			return errors.New("PQ TLS profile requires strict HTTPS")
		}
		return nil
	}
	if srv.TLSConfig == nil ||
		(len(srv.TLSConfig.Certificates) == 0 && srv.TLSConfig.GetCertificate == nil) ||
		srv.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert ||
		srv.TLSConfig.ClientCAs == nil ||
		len(srv.TLSConfig.ClientCAs.Subjects()) == 0 ||
		srv.TLSConfig.GetConfigForClient != nil {
		return errors.New("strict HTTPS listener has an invalid TLS configuration")
	}
	if srv.RequirePQProfile && (srv.TLSConfig.MinVersion != tls.VersionTLS13 ||
		srv.TLSConfig.MaxVersion != tls.VersionTLS13 ||
		len(srv.TLSConfig.CurvePreferences) != 1 ||
		srv.TLSConfig.CurvePreferences[0] != tls.SecP384r1MLKEM1024 ||
		!srv.TLSConfig.SessionTicketsDisabled ||
		srv.TLSConfig.VerifyConnection == nil) {
		return errors.New("PQ TLS profile has an invalid TLS configuration")
	}
	return nil
}

func (srv *Server) hasTLSIdentity() bool {
	return srv.TLSConfig != nil &&
		(len(srv.TLSConfig.Certificates) != 0 || srv.TLSConfig.GetCertificate != nil)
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
	prepared, err := srv.PrepareReload(ns)
	if err != nil {
		return err
	}
	defer prepared.Close()
	return srv.CommitReload(prepared)
}

// PreparedReload owns a new socket when the address changes. Close releases a
// prepared socket if the reload is abandoned before commit.
type PreparedReload struct {
	server    *Server
	next      *Server
	listener  net.Listener
	original  *net.TCPListener
	owned     bool
	committed bool
}

// PrepareReload validates the replacement and binds its new address without
// changing the running listener. All replacements can be prepared first.
func (srv *Server) PrepareReload(ns *Server) (*PreparedReload, error) {
	srv.transitionMu.Lock()
	defer srv.transitionMu.Unlock()
	if ns == nil || (srv.RequireHTTPS && !ns.RequireHTTPS) ||
		(srv.RequireTLS && !ns.RequireTLS) ||
		(srv.RequirePQProfile && !ns.RequirePQProfile) ||
		(srv.listenerTLS != nil && ns.listenerTLS == nil) {
		return nil, errors.New("required HTTPS listener or TLS profile cannot be weakened by reload")
	}
	if err := ns.validateRequiredTLS(); err != nil {
		return nil, err
	}
	oldListener := srv.listener.Load()
	if oldListener == nil {
		return nil, errors.New("server is not listening")
	}
	select {
	case <-srv.serveDone:
		return nil, errors.New("server is no longer serving")
	default:
	}
	prepared := &PreparedReload{server: srv, next: ns, original: oldListener}
	if srv.Addr != ns.Addr {
		ln, err := net.Listen("tcp", ns.Addr)
		if err != nil {
			return nil, errors.WithStack(err)
		}
		prepared.listener = ln
		prepared.owned = true
	} else {
		prepared.listener = oldListener
	}
	return prepared, nil
}

// Close releases an uncommitted replacement socket.
func (p *PreparedReload) Close() error {
	if p == nil || !p.owned || p.committed {
		return nil
	}
	p.owned = false
	return p.listener.Close()
}

// CommitReload replaces the listener with a prepared candidate. A failure
// after shutdown begins requires the caller to stop its other listeners.
func (srv *Server) CommitReload(p *PreparedReload) error {
	srv.transitionMu.Lock()
	defer srv.transitionMu.Unlock()
	if p == nil || p.server != srv || p.next == nil || p.committed ||
		srv.listener.Load() != p.original {
		return errors.New("invalid prepared server reload")
	}
	if (srv.RequireHTTPS && !p.next.RequireHTTPS) ||
		(srv.RequireTLS && !p.next.RequireTLS) ||
		(srv.RequirePQProfile && !p.next.RequirePQProfile) ||
		(srv.listenerTLS != nil && p.next.listenerTLS == nil) {
		return srv.reloadValidationRefusal(p,
			errors.New("required HTTPS listener or TLS profile cannot be weakened by reload"))
	}
	if err := p.next.validateRequiredTLS(); err != nil {
		return srv.reloadValidationRefusal(p, err)
	}

	// Close old server without sending a signal
	if err := srv.reloadShutdown(); err != nil {
		return stdErrors.Join(err, closeTCPListener(p.original))
	}
	if p.owned {
		if err := closeTCPListener(p.original); err != nil {
			return err
		}
	}

	// Update old server
	srv.Server = p.next.Server
	srv.listenerTLS = p.next.listenerTLS
	srv.RequireHTTPS = p.next.RequireHTTPS
	srv.RequireTLS = p.next.RequireTLS
	srv.RequirePQProfile = p.next.RequirePQProfile
	request := reloadRequest{listener: p.listener, ready: make(chan struct{})}
	select {
	case srv.reloadCh <- request:
	case <-srv.serveDone:
		return errors.New("server stopped before reload")
	}
	select {
	case <-request.ready:
	case <-srv.serveDone:
		return errors.New("server stopped during reload")
	}
	p.committed = true
	return nil
}

// A validation refusal preserves the old listener only while it is still
// serving and its socket accepts deadline operations. Stale or closed sockets
// are deliberately not classified as a safe pre-commit refusal.
func (srv *Server) reloadValidationRefusal(p *PreparedReload, cause error) error {
	select {
	case <-srv.serveDone:
		return stdErrors.Join(cause, errors.New("original server stopped during reload"))
	default:
	}
	if err := p.original.SetDeadline(time.Time{}); err != nil {
		return stdErrors.Join(cause, errors.Wrap(err, "original reload listener is unavailable"))
	}
	return stdErrors.Join(ErrReloadNotStarted, cause)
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
