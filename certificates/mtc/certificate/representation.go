// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

// Representation identifies the two MTC proof encodings. It conveys only
// syntax; neither value implies that the certificate is trusted.
type Representation uint8

const (
	RepresentationUnknown Representation = iota
	RepresentationStandalone
	RepresentationLandmarkRelative
)

// ParseRepresentation chooses the required validation path without trying
// one trust mode after another. A malformed certificate is never classified.
func ParseRepresentation(der []byte, limits Limits) (Representation, error) {
	parsed, err := parse(der, limits)
	if err != nil {
		return RepresentationUnknown, err
	}
	if len(parsed.Proof.Signatures) == 0 {
		return RepresentationLandmarkRelative, nil
	}
	return RepresentationStandalone, nil
}
