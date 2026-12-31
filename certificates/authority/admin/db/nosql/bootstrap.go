// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"encoding/json"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin"
	"github.com/smallstep/linkedca"
	"github.com/smallstep/nosql/database"
	"google.golang.org/protobuf/proto"
)

// AddInitialAdministration prepares the first standalone provisioners and
// administrator in the transaction that publishes a new authority role.
// The caller must prove emptiness under the local store lock or the
// isolated SQL initialization session before publishing the transaction.
// On error the caller must discard the transaction.
func AddInitialAdministration(tx *database.Tx, provisions []*linkedca.Provisioner, subject string) error {
	if tx == nil || subject == "" || len(provisions) == 0 || provisions[0].GetType() != linkedca.Provisioner_JWK {
		return errors.New("invalid initial administration")
	}
	var firstID string
	names := make(map[string]bool)
	for _, prov := range provisions {
		if prov.GetName() == "" || prov.GetDetails().GetData() == nil || prov.Policy != nil || names[prov.Name] {
			return errors.New("invalid or duplicate initial provisioner")
		}
		names[prov.Name] = true
		// The caller publishes only to an empty store during exclusive initialization.
		// Generate the same revision receipt as an ordinary create without
		// mutating the caller's configuration if the transaction aborts.
		prov = proto.Clone(prov).(*linkedca.Provisioner)
		if err := initializeProfileRevision(prov, true); err != nil {
			return err
		}
		id, err := randID()
		if err != nil {
			return err
		}
		details, err := json.Marshal(prov.Details.GetData())
		if err != nil {
			return err
		}
		record := &dbProvisioner{
			ID:           id,
			AuthorityID:  admin.DefaultAuthorityID,
			Type:         prov.Type,
			Name:         prov.Name,
			Claims:       prov.Claims,
			Details:      details,
			X509Template: prov.X509Template,
			SSHTemplate:  prov.SshTemplate,
			CreatedAt:    clock.Now(),
			Webhooks:     linkedcaWebhooksToDB(prov.Webhooks),
		}
		if err := addInitialRecord(tx, provisionersTable, id, record); err != nil {
			return err
		}
		if firstID == "" {
			firstID = id
		}
	}
	id, err := randID()
	if err != nil {
		return err
	}
	return addInitialRecord(tx, adminsTable, id, &dbAdmin{
		ID:            id,
		AuthorityID:   admin.DefaultAuthorityID,
		ProvisionerID: firstID,
		Subject:       subject,
		Type:          linkedca.Admin_SUPER_ADMIN,
		CreatedAt:     clock.Now(),
	})
}

func addInitialRecord(tx *database.Tx, table []byte, id string, record any) error {
	data, err := json.Marshal(record)
	if err != nil {
		return errors.New("cannot encode initial administration")
	}
	tx.Cmp(table, []byte(id), nil)
	tx.Set(table, []byte(id), data)
	return nil
}
