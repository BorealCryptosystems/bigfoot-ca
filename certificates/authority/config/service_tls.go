package config

// ServiceTLSConfig selects a separate HTTPS identity for a composite or
// SLH-DSA issuer, or a chain with an RFC 10073 parent signature. Cert
// contains the leaf and optional intermediates in order.
// Key must contain the matching encrypted private key. Root identifies one
// HTTPS trust anchor. A CA may use a classical, ML-DSA or pure SLH-DSA key.
// A self-signed server-only Ed25519 leaf pins the exact Cert instead.
type ServiceTLSConfig struct {
	Cert string `json:"cert"`
	Key  string `json:"key"`
	Root string `json:"root"`
}
