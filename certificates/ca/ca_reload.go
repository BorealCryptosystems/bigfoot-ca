package ca

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/server"
	"github.com/coreos/go-systemd/v22/daemon"
	"log"
	"reflect"
	"time"
)

// Reload reloads the configuration of the CA and calls to the server Reload
// method.
func (ca *CA) Reload() (reloadErr error) {
	ca.reloadMu.Lock()
	defer ca.reloadMu.Unlock()
	if ca.opts != nil && ca.opts.issuerService != nil {
		return errors.New("use an approved issuer revision for hot changes")
	}
	if ca.role.isMTC() {
		return errors.New("MTC authority reload requires a full CA restart")
	}
	if err := ca.beginReload(); err != nil {
		return err
	}
	stopAfterCommitFailure := false
	listenersCommitted := false
	defer func() {
		ca.endReload()
		if stopAfterCommitFailure {
			reloadErr = errors.Join(reloadErr, ca.Stop())
		}
	}()
	_, _ = daemon.SdNotify(true, daemon.SdNotifyReloading)

	cfg, err := config.LoadConfiguration(ca.opts.configFile)
	if err != nil {
		return fmt.Errorf("error reloading ca configuration: %w", err)
	}
	if err := cfg.CheckRecoverySuspension(); err != nil {
		return errors.New("recovery requires a complete stop before replacing any data")
	}
	if (cfg.AuthorityConfig != nil && cfg.AuthorityConfig.ExclusiveSQLAdmin) ||
		(ca.config.AuthorityConfig != nil && ca.config.AuthorityConfig.ExclusiveSQLAdmin) {
		return errors.New("exclusive SQL administration requires a full CA restart")
	}
	if cfg.RAOperations != nil || ca.config.RAOperations != nil {
		return errors.New("RA operations configuration requires a full CA restart")
	}
	newRole, err := selectAuthorityRole(cfg, &options{})
	if err != nil {
		return fmt.Errorf("error reloading ca configuration: %w", err)
	}
	if newRole != ca.role {
		return errors.New("error reloading ca: authority role cannot change")
	}
	nextPolicy, err := cfg.ResolveListenerTLS()
	if err != nil {
		return fmt.Errorf("invalid replacement HTTPS policy: %w", err)
	}
	if !ca.listenerSecurity.allowsReload(snapshotListenerSecurity(cfg.TLS, nextPolicy)) {
		return errors.New("error reloading ca: changing explicit TLS policy requires restart")
	}
	if ca.srv.RequireTLS && nextPolicy.ClientAuth != tls.RequireAndVerifyClientCert {
		return errors.New("error reloading ca: strict HTTPS client authentication cannot be disabled by reload")
	}
	if ca.srv.RequirePQProfile && !cfg.PQClientTLSProfile {
		return errors.New("error reloading ca: PQ client TLS profile cannot be disabled by reload")
	}
	if ca.acmePublicURL != cfg.ACMEPublicURL {
		return errors.New("error reloading ca: ACME public origin change requires restart")
	}

	logContinue := func(reason string) {
		log.Println(reason)
		log.Println("Continuing to run with the original configuration.")
		log.Println("You can force a restart by sending a SIGTERM signal and then restarting bigfoot-ca.")
	}

	// Do not allow reload if the database configuration has changed.
	if !reflect.DeepEqual(ca.config.DB, cfg.DB) {
		logContinue("Reload failed because the database configuration has changed.")
		return errors.New("error reloading ca: database configuration cannot change")
	}
	if ca.config.AuthorityConfig != nil && cfg.AuthorityConfig != nil && ca.config.AuthorityConfig.RevocationOnlyIssuerSHA256 != cfg.AuthorityConfig.RevocationOnlyIssuerSHA256 {
		return errors.New("issuer retirement requires all writers to be stopped")
	}
	if !reflect.DeepEqual(ca.config.ACMEPoP, cfg.ACMEPoP) {
		logContinue("Reload failed because ACME PoP configuration changed; restart required.")
		return errors.New("error reloading ca: ACME PoP configuration cannot change")
	}
	if !reflect.DeepEqual(
		config.EffectiveACMEOrderLimits(ca.config.ACMEOrderLimits),
		config.EffectiveACMEOrderLimits(cfg.ACMEOrderLimits),
	) {
		logContinue("Reload failed because ACME order limits changed; restart required.")
		return errors.New("error reloading ca: ACME order limits cannot change")
	}

	newCA, err := New(cfg,
		WithPassword(ca.opts.password),
		WithSSHHostPassword(ca.opts.sshHostPassword),
		WithSSHUserPassword(ca.opts.sshUserPassword),
		WithIssuerPassword(ca.opts.issuerPassword),
		WithLinkedCAToken(ca.opts.linkedCAToken),
		WithQuiet(ca.opts.quiet),
		WithConfigFile(ca.opts.configFile),
		WithDatabase(ca.auth.GetDatabase()),
		WithTLSConfig(ca.opts.tlsConfig),
		withPoPReloadState(ca.acmeDB, ca.pop),
		withListenerRequestGate(ca.listenerGate),
		withDeferredTLSRenewer(),
	)
	if err != nil {
		logContinue("Reload failed because the CA with new configuration could not be initialized.")
		return fmt.Errorf("error reloading ca: %w", err)
	}
	adopted := false
	defer func() {
		if adopted {
			return
		}
		if stopAfterCommitFailure || listenersCommitted {
			if err := ca.shutdownServers(); err != nil {
				ca.retainAuthority()
				reloadErr = errors.Join(reloadErr, err,
					errors.New("rejected reload authority retained after incomplete listener shutdown"))
				return
			}
		}
		if newCA.renewer != nil {
			waitContext, cancel := context.WithTimeout(context.Background(),
				server.ServerShutdownTimeout)
			renewerErr := newCA.renewer.StopAndWait(waitContext)
			cancel()
			if renewerErr != nil {
				ca.retainAuthority()
				reloadErr = errors.Join(reloadErr, renewerErr,
					errors.New("rejected reload authority retained after active TLS renewal"))
				return
			}
		}
		newCA.auth.CloseForReload()
	}()
	if ca.isStopping() {
		return errors.New("CA stopped before reload preparation")
	}
	prepared, err := prepareCAListeners(ca, newCA)
	if err != nil {
		logContinue("Reload failed while preparing listeners.")
		return fmt.Errorf("error preparing CA listeners: %w", err)
	}
	defer closePreparedCAListeners(prepared)
	drainContext, cancelDrain := context.WithTimeout(context.Background(), server.ServerShutdownTimeout)
	defer cancelDrain()
	gateStart := time.Now()
	log.Println("CA reload request admission closing")
	if err := ca.commitPreparedListenersWithRenewer(drainContext, prepared,
		newCA.renewer); err != nil {
		log.Printf("CA reload admission failed after %d ms", time.Since(gateStart).Milliseconds())
		stopAfterCommitFailure = errors.Is(err, errCAListenerCommitFailed)
		return err
	}
	listenersCommitted = true

	ca.lifecycleMu.Lock()
	if ca.stopping {
		ca.lifecycleMu.Unlock()
		return errors.New("CA stopped before reload adoption")
	}
	oldAuth := ca.auth
	oldRenewer := ca.renewer
	ca.auth = newCA.auth
	ca.config = newCA.config
	ca.acmePublicURL = newCA.acmePublicURL
	ca.listenerSecurity = newCA.listenerSecurity
	ca.role = newCA.role
	ca.opts = newCA.opts
	ca.renewer = newCA.renewer
	ca.pop = newCA.pop
	ca.acmeDB = newCA.acmeDB
	adopted = true
	ca.lifecycleMu.Unlock()

	if oldRenewer != nil {
		waitContext, cancel := context.WithTimeout(context.Background(),
			server.ServerShutdownTimeout)
		renewerErr := oldRenewer.StopAndWait(waitContext)
		cancel()
		if renewerErr != nil {
			ca.retainAuthority()
			ca.markStopping()
			stopAfterCommitFailure = true
			return errors.Join(renewerErr,
				errors.New("previous authority retained after active TLS renewal"))
		}
	}
	oldAuth.CloseForReload()
	ca.lifecycleMu.Lock()
	if ca.stopping {
		ca.lifecycleMu.Unlock()
		return errors.New("CA stopped before reload admission reopened")
	}
	if err := ca.rejectExpiredCandidateLocked(); err != nil {
		ca.lifecycleMu.Unlock()
		stopAfterCommitFailure = true
		return err
	}
	if ca.renewer != nil && !ca.renewer.Resume() {
		ca.stopping = true
		ca.listenerGate.closeForever()
		ca.lifecycleMu.Unlock()
		stopAfterCommitFailure = true
		return errors.New("replacement TLS renewal did not start")
	}
	ca.opts.deferTLSRenewer = false
	ca.lifecycleMu.Unlock()
	ca.resumeOrderV3Cleanup()
	ca.lifecycleMu.Lock()
	if ca.stopping {
		ca.lifecycleMu.Unlock()
		return errors.New("CA stopped before reload admission reopened")
	}
	if err := ca.rejectExpiredCandidateLocked(); err != nil {
		ca.lifecycleMu.Unlock()
		stopAfterCommitFailure = true
		return err
	}
	ca.listenerGate.open()
	log.Printf("CA reload request admission reopened after %d ms", time.Since(gateStart).Milliseconds())

	_, _ = daemon.SdNotify(true, daemon.SdNotifyReady)
	ca.lifecycleMu.Unlock()

	return nil
}
