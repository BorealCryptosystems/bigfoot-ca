// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"bytes"
	"context"
	"encoding/base64"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"strconv"
	"time"
)

// A quorum on C is an observation even if its supplied N -> C binding
// is unusable. Never count a signature on a larger C as a signature on
// another C, nor promote a witness as the requested target.
func (s *observations) auxiliary(ctx context.Context, d TrustGenerationV1, e GenerationLogEvidence, at time.Time, f generationCheckpointFreshness) error {
	if e.LDP != nil || len(e.Cosigners) == 0 || len(e.Cosigners) > d.Limits.MaxCosignatures {
		return nil
	}
	origin, err := certificate.LogOrigin(d.Instance.CAID, e.Number)
	if err != nil {
		return err
	}
	policy, err := d.policyForLog(e.Number, at)
	if err != nil {
		return err
	}
	local := []byte(origin + "\n" + strconv.FormatUint(e.Size, 10) + "\n" + base64.StdEncoding.EncodeToString(e.Root[:]) + "\n")
	var candidates []GenerationLogEvidence
	for _, v := range e.Cosigners {
		if len(v.Note) > d.Limits.MaxProofBytes || bytes.HasPrefix(v.Note, local) {
			continue
		}
		for _, signer := range policy.Cosigners {
			if !bytes.Equal(signer.ID, v.ID) {
				continue
			}
			name, err := certificate.Name(v.ID)
			if err != nil {
				return err
			}
			c, _, err := cosign.ParseCheckpointNote(v.Note, origin, name, signer.Public)
			if err != nil {
				break
			}
			i := 0
			for i < len(candidates) && (candidates[i].Size != c.Size || candidates[i].Root != c.Root) {
				i++
			}
			if i == len(candidates) {
				candidates = append(candidates, GenerationLogEvidence{Number: e.Number, Size: c.Size, Root: c.Root})
			}
			v.Consistency = nil
			candidates[i].Cosigners = append(candidates[i].Cosigners, v)
			break
		}
	}
	for _, candidate := range candidates {
		o, err := qualify(ctx, d, candidate, at, f)
		if err != nil {
			continue
		}
		if err := s.add(o, e); err != nil {
			return err
		}
	}
	return nil
}
