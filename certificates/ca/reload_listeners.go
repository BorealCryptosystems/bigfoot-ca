// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/server"
)

var errCAListenerCommitFailed = errors.New("CA listener replacement began but did not complete")

type preparedCAListener struct {
	name     string
	server   *server.Server
	prepared *server.PreparedReload
}

func prepareCAListeners(current, next *CA) ([]preparedCAListener, error) {
	listeners := []struct {
		name    string
		current *server.Server
		next    *server.Server
	}{
		{"API", current.srv, next.srv},
		{"ACME", current.acmeSrv, next.acmeSrv},
		{"HTTP", current.insecureSrv, next.insecureSrv},
		{"metrics", current.metricsSrv, next.metricsSrv},
	}
	prepared := make([]preparedCAListener, 0, len(listeners))
	for _, listener := range listeners {
		if (listener.current == nil) != (listener.next == nil) {
			return nil, errors.Join(
				fmt.Errorf("%s listener topology change requires restart", listener.name),
				closePreparedCAListeners(prepared),
			)
		}
		if listener.current == nil {
			continue
		}
		candidate, err := listener.current.PrepareReload(listener.next)
		if err != nil {
			return nil, errors.Join(fmt.Errorf("%s listener: %w", listener.name, err),
				closePreparedCAListeners(prepared))
		}
		prepared = append(prepared, preparedCAListener{listener.name, listener.current, candidate})
	}
	return prepared, nil
}

func closePreparedCAListeners(prepared []preparedCAListener) error {
	var closeErr error
	for _, listener := range prepared {
		closeErr = errors.Join(closeErr, listener.prepared.Close())
	}
	return closeErr
}

func commitCAListeners(prepared []preparedCAListener) error {
	for committed, listener := range prepared {
		if err := listener.server.CommitReload(listener.prepared); err != nil {
			failure := fmt.Errorf("%s listener: %w", listener.name, err)
			if committed == 0 && errors.Is(err, server.ErrReloadNotStarted) {
				return failure
			}
			return errors.Join(errCAListenerCommitFailed, failure)
		}
	}
	return nil
}

func (ca *CA) commitPreparedListeners(ctx context.Context, prepared []preparedCAListener) error {
	return ca.commitPreparedListenersWithRenewer(ctx, prepared, nil)
}

func (ca *CA) commitPreparedListenersWithRenewer(ctx context.Context,
	prepared []preparedCAListener, candidate *TLSRenewer,
) error {
	if err := ca.listenerGate.blockAndDrain(ctx); err != nil {
		return fmt.Errorf("error draining CA requests before reload: %w", err)
	}
	if err := ctx.Err(); err != nil || ca.isStopping() {
		ca.listenerGate.open()
		if err != nil {
			return fmt.Errorf("error draining CA requests before reload: %w", err)
		}
		return errors.New("CA stopped before listener replacement")
	}
	if err := ca.pauseOrderV3Cleanup(ctx); err != nil {
		ca.resumeOrderV3Cleanup()
		ca.listenerGate.open()
		return fmt.Errorf("error pausing ACME maintenance before reload: %w", err)
	}
	rollback := func() {
		if ca.renewer != nil {
			ca.renewer.Resume()
		}
		ca.resumeOrderV3Cleanup()
		ca.listenerGate.open()
	}
	if err := ctx.Err(); err != nil || ca.isStopping() {
		rollback()
		if err != nil {
			return fmt.Errorf("error pausing ACME maintenance before reload: %w", err)
		}
		return errors.New("CA stopped before listener replacement")
	}
	if ca.renewer != nil {
		if err := ca.renewer.PauseAndWait(ctx); err != nil {
			rollback()
			return fmt.Errorf("error pausing TLS renewal before reload: %w", err)
		}
	}
	if err := ctx.Err(); err != nil || ca.isStopping() {
		rollback()
		if err != nil {
			return fmt.Errorf("error pausing TLS renewal before reload: %w", err)
		}
		return errors.New("CA stopped before listener replacement")
	}
	if candidate != nil && !candidate.ValidAt(time.Now()) {
		rollback()
		return errors.New("replacement TLS certificate expired before listener commit")
	}
	if err := commitCAListeners(prepared); err != nil {
		if !errors.Is(err, errCAListenerCommitFailed) {
			rollback()
			return fmt.Errorf("error replacing CA listeners before commit: %w", err)
		}
		ca.markStopping()
		commitErr := fmt.Errorf("error replacing CA listeners: %w", err)
		if ca.reloadActive() {
			return commitErr
		}
		return errors.Join(commitErr, ca.Stop())
	}
	if candidate != nil && !candidate.ValidAt(time.Now()) {
		ca.markStopping()
		commitErr := errors.Join(errCAListenerCommitFailed,
			errors.New("replacement TLS certificate expired during listener commit"))
		if ca.reloadActive() {
			return commitErr
		}
		return errors.Join(commitErr, ca.Stop())
	}
	return nil
}
