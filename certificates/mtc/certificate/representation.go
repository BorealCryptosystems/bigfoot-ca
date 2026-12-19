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

// ParseRepresentation classifies proof syntax by the presence of cosignatures.
// A signed proof may also be landmark-relative, including one carrying GREASE.
// Callers must use trusted landmark context to decide whether that path applies.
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
