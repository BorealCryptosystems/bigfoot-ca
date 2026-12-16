// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package x509util

// DefaultKEMLeafTemplate is the ACME PoP-01 leaf template. A KEM key cannot
// sign, so the default does not assert digitalSignature or TLS identity use.
const DefaultKEMLeafTemplate = `{
	"subject": {{ toJson .Subject }},
	"sans": {{ toJson .SANs }},
	"keyUsage": ["keyEncipherment"]
}`
