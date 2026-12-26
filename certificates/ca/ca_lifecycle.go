package ca

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/server"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/step"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
	"github.com/coreos/go-systemd/v22/daemon"
	"golang.org/x/sync/errgroup"
	"log"
	"net/http"
	"strings"
)

// Run starts the CA calling to the server ListenAndServe method.
func (ca *CA) Run() error {
	if !ca.opts.quiet {
		authorityInfo := ca.auth.GetInfo()
		log.Printf("Starting %s", step.Version())
		if step.Contexts().GetCurrent() != nil {
			log.Printf("Current context: %s", step.Contexts().GetCurrent().Name)
		}
		log.Printf("Config file: %s", ca.getConfigFileOutput())
		baseURL := fmt.Sprintf("https://%s%s",
			authorityInfo.DNSNames[0],
			ca.config.Address[strings.LastIndex(ca.config.Address, ":"):])
		log.Printf("The primary server URL is %s", baseURL)
		log.Printf("The ACME public origin is %s", ca.config.ACMEPublicURL)
		log.Printf("Root certificates are available at %s/roots.pem", baseURL)
		if len(authorityInfo.DNSNames) > 1 {
			log.Printf("Additional configured hostnames: %s",
				strings.Join(authorityInfo.DNSNames[1:], ", "))
		}
		for _, crt := range authorityInfo.RootX509Certs {
			log.Printf("X.509 Root Fingerprint: %s", x509util.Fingerprint(crt))
		}
		if authorityInfo.SSHCAHostPublicKey != nil {
			log.Printf("SSH Host CA Key: %s\n", bytes.TrimSpace(authorityInfo.SSHCAHostPublicKey))
		}
		if authorityInfo.SSHCAUserPublicKey != nil {
			log.Printf("SSH User CA Key: %s\n", bytes.TrimSpace(authorityInfo.SSHCAUserPublicKey))
		}
	}

	orderCleanupStore, orderCleanupInterval, err :=
		ca.orderV3CleanupConfiguration()
	if err != nil {
		return errors.Join(err, ca.Stop())
	}
	bound, err := ca.bindListeners()
	if err != nil {
		return errors.Join(err, ca.Stop())
	}
	defer closeBoundCAListeners(bound)
	eg, runContext := errgroup.WithContext(context.Background())
	eg.Go(func() error {
		<-runContext.Done()
		_ = ca.shutdownServers()
		return nil
	})
	if ca.mtc != nil {
		eg.Go(func() error {
			return ca.mtc.run(runContext)
		})
	}
	eg.Go(func() error {
		ca.runCompactJob(runContext)
		return nil
	})
	if orderCleanupStore != nil {
		if err := ca.startOrderV3Cleanup(runContext, eg,
			orderCleanupStore, orderCleanupInterval); err != nil {
			eg.Go(func() error { return err })
			_ = eg.Wait()
			return errors.Join(err, ca.Stop())
		}
	}

	for _, listener := range bound {
		listener := listener
		eg.Go(func() error {
			return listener.server.Serve(listener.socket)
		})
	}

	allServing := true
	for _, listener := range bound {
		select {
		case <-listener.server.ServeReady():
		case <-runContext.Done():
			allServing = false
		}
		if !allServing {
			break
		}
	}
	if allServing && runContext.Err() == nil {
		_, _ = daemon.SdNotify(true, daemon.SdNotifyReady)
	}

	err = eg.Wait()

	_, _ = daemon.SdNotify(true, daemon.SdNotifyStopping)

	// if the error is not the usual HTTP server closed error, it is
	// highly likely that an error occurred when starting one of the
	// CA servers, possibly because of a port already being in use or
	// some part of the configuration not being correct. This case is
	// handled by stopping the CA in its entirety.
	if !errors.Is(err, http.ErrServerClosed) {
		log.Println("shutting down due to startup error ...")
		if stopErr := ca.Stop(); stopErr != nil {
			err = fmt.Errorf("failed stopping CA after error occurred: %w: %w", err, stopErr)
		} else {
			err = fmt.Errorf("stopped CA after error occurred: %w", err)
		}
	}

	return err
}

// Stop stops the CA calling to the server Shutdown method.
func (ca *CA) Stop() error {
	reloadDone, renewer := ca.markStopping()
	if renewer != nil {
		renewer.Stop()
	}
	ca.stopOnce.Do(func() {
		ca.stopErr = ca.stop(reloadDone, renewer)
	})
	return ca.stopErr
}

func (ca *CA) stop(reloadDone <-chan struct{}, renewer *TLSRenewer) error {
	close(ca.compactStop)
	cleanupErr := ca.stopOrderV3Cleanup()
	serverErr := ca.shutdownServers()
	if reloadErr := waitForReloadRetirement(reloadDone); reloadErr != nil {
		return errors.Join(serverErr, cleanupErr, reloadErr,
			errors.New("CA database and authority retained after uncertain reload retirement"))
	}
	if ca.hasRetainedAuthority() {
		return errors.Join(serverErr, cleanupErr,
			errors.New("CA database and authority retained after uncertain TLS renewal retirement"))
	}
	if renewer != nil {
		waitContext, cancel := context.WithTimeout(context.Background(),
			server.ServerShutdownTimeout)
		renewerErr := renewer.StopAndWait(waitContext)
		cancel()
		if renewerErr != nil {
			return errors.Join(serverErr, cleanupErr, renewerErr,
				errors.New("CA database and authority retained after active TLS renewal"))
		}
	}
	if ca.mtc != nil || ca.pop != nil {
		// Drain HTTP requests before closing the MTC journal and its workers.
		if cleanupErr != nil {
			return errors.Join(serverErr, cleanupErr,
				errors.New("CA database retained after incomplete order cleanup"))
		}
		if serverErr != nil {
			if ca.pop != nil {
				ca.pop.cancel()
			}
			return errors.Join(serverErr,
				errors.New("CA database retained after incomplete request drainage"))
		}
		if ca.pop != nil {
			if popErr := ca.pop.stop(); popErr != nil {
				return errors.Join(popErr,
					errors.New("CA database retained after incomplete request drainage"))
			}
			if ca.pop.release != nil {
				ca.pop.release()
			}
		}
		var mtcErr error
		if ca.mtc != nil {
			mtcErr = ca.mtc.stop()
		}
		if mtcErr != nil {
			return errors.Join(mtcErr,
				errors.New("CA database retained after incomplete MTC shutdown"))
		}
		classicErr := ca.stopClassicSQLFinalizer()
		if classicErr != nil {
			return errors.Join(serverErr, mtcErr, classicErr,
				errors.New("CA database retained after uncertain SQL finalizer retirement"))
		}
		authErr := ca.auth.Shutdown()
		return errors.Join(serverErr, mtcErr, authErr)
	}

	if cleanupErr != nil {
		return errors.Join(serverErr, cleanupErr,
			errors.New("CA database retained after incomplete order cleanup"))
	}
	if serverErr != nil {
		return errors.Join(serverErr,
			errors.New("CA database retained after incomplete request drainage"))
	}
	if err := ca.stopClassicSQLFinalizer(); err != nil {
		return errors.Join(err,
			errors.New("CA database retained after uncertain SQL finalizer retirement"))
	}
	return ca.auth.Shutdown()
}

func (ca *CA) stopClassicSQLFinalizer() error {
	store, ok := ca.acmeDB.(*acmeNoSQL.DB)
	if !ok {
		return nil
	}
	return store.StopClassicSQLFinalizer(context.Background())
}

func (ca *CA) shutdownServers() error {
	ca.shutdownOnce.Do(func() {
		var eg errgroup.Group
		if ca.insecureSrv != nil {
			eg.Go(func() error {
				return ca.insecureSrv.Shutdown()
			})
		}
		if ca.metricsSrv != nil {
			eg.Go(func() error {
				return ca.metricsSrv.Shutdown()
			})
		}
		if ca.mtcDistributionSrv != nil {
			eg.Go(func() error {
				return ca.mtcDistributionSrv.Shutdown()
			})
		}
		if ca.mtcPublicSrv != nil {
			eg.Go(func() error {
				return ca.mtcPublicSrv.Shutdown()
			})
		}
		if ca.srv != nil {
			eg.Go(func() error {
				return ca.srv.Shutdown()
			})
		}
		if ca.acmeSrv != nil {
			eg.Go(func() error {
				return ca.acmeSrv.Shutdown()
			})
		}
		ca.shutdownErr = eg.Wait()
	})
	return ca.shutdownErr
}
