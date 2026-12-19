// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

const maxOrderV3IndexBytes = 184

type orderIndexV3 struct {
	AccountID string
	OrderID   string
	Status    acme.Status
	ExpiresAt time.Time
	Revision  uint64
	CoreHash  [sha256.Size]byte
}

func orderV3StatusCode(status acme.Status) (byte, error) {
	switch status {
	case acme.StatusPending:
		return 1, nil
	case acme.StatusReady:
		return 2, nil
	case acme.StatusProcessing:
		return 3, nil
	case acme.StatusValid:
		return 4, nil
	case acme.StatusInvalid:
		return 5, nil
	default:
		return 0, errors.New("invalid ACME order index status")
	}
}

func orderV3StatusFromCode(code byte) (acme.Status, error) {
	switch code {
	case 1:
		return acme.StatusPending, nil
	case 2:
		return acme.StatusReady, nil
	case 3:
		return acme.StatusProcessing, nil
	case 4:
		return acme.StatusValid, nil
	case 5:
		return acme.StatusInvalid, nil
	default:
		return "", errors.New("invalid ACME order index status")
	}
}

func encodeOrderIndexV3(index orderIndexV3) ([]byte, error) {
	if !validAccountOrderID(index.AccountID) ||
		!validAccountOrderID(index.OrderID) ||
		index.Revision == 0 || index.ExpiresAt.IsZero() ||
		index.ExpiresAt.Unix() < 0 ||
		index.CoreHash == [sha256.Size]byte{} {
		return nil, errors.New("invalid ACME order index identity")
	}
	status, err := orderV3StatusCode(index.Status)
	if err != nil {
		return nil, err
	}
	value := make([]byte, 0, maxOrderV3IndexBytes)
	value = append(value, 3, byte(len(index.AccountID)))
	value = append(value, index.AccountID...)
	value = append(value, byte(len(index.OrderID)))
	value = append(value, index.OrderID...)
	value = append(value, status)
	value = binary.BigEndian.AppendUint64(value,
		uint64(index.ExpiresAt.Unix()))
	value = binary.BigEndian.AppendUint32(value,
		uint32(index.ExpiresAt.Nanosecond()))
	value = binary.BigEndian.AppendUint64(value, index.Revision)
	value = append(value, index.CoreHash[:]...)
	if len(value) > maxOrderV3IndexBytes {
		return nil, errors.New("ACME order index exceeds its bound")
	}
	return value, nil
}

func decodeOrderIndexV3(value []byte) (orderIndexV3, error) {
	if len(value) < 2+1+1+1+8+4+8+sha256.Size ||
		len(value) > maxOrderV3IndexBytes || value[0] != 3 {
		return orderIndexV3{}, errors.New("invalid ACME order index value")
	}
	accountLength := int(value[1])
	if accountLength == 0 || accountLength > maxAccountOrderIDBytes ||
		len(value) < 2+accountLength+1+1+8+4+8+sha256.Size {
		return orderIndexV3{}, errors.New("invalid ACME order index account")
	}
	accountID := string(value[2 : 2+accountLength])
	orderLength := int(value[2+accountLength])
	pos := 3 + accountLength
	if orderLength == 0 || orderLength > maxAccountOrderIDBytes ||
		len(value) != pos+orderLength+1+8+4+8+sha256.Size {
		return orderIndexV3{}, errors.New("invalid ACME order index order")
	}
	orderID := string(value[pos : pos+orderLength])
	pos += orderLength
	status, err := orderV3StatusFromCode(value[pos])
	if err != nil {
		return orderIndexV3{}, err
	}
	pos++
	expiresUnix := binary.BigEndian.Uint64(value[pos : pos+8])
	pos += 8
	expiresNanos := binary.BigEndian.Uint32(value[pos : pos+4])
	pos += 4
	revision := binary.BigEndian.Uint64(value[pos : pos+8])
	pos += 8
	var coreHash [sha256.Size]byte
	copy(coreHash[:], value[pos:])
	if expiresUnix > uint64(1<<63-1) || expiresNanos >= 1e9 {
		return orderIndexV3{}, errors.New("invalid ACME order index expiry")
	}
	index := orderIndexV3{
		AccountID: accountID,
		OrderID:   orderID,
		Status:    status,
		ExpiresAt: time.Unix(int64(expiresUnix), int64(expiresNanos)).UTC(),
		Revision:  revision,
		CoreHash:  coreHash,
	}
	canonical, err := encodeOrderIndexV3(index)
	if err != nil || !bytes.Equal(value, canonical) {
		return orderIndexV3{}, errors.New("noncanonical ACME order index")
	}
	return index, nil
}

func orderIndexV3FromRecords(core orderCoreV3,
	state orderStateV3,
) orderIndexV3 {
	return orderIndexV3{
		AccountID: core.AccountID,
		OrderID:   core.ID,
		Status:    state.Status,
		ExpiresAt: core.ExpiresAt,
		Revision:  state.Revision,
		CoreHash:  state.CoreHash,
	}
}
