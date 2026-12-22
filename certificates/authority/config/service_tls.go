package config

// ServiceTLSConfig selects a separate HTTPS identity for a composite or
// SLH-DSA issuer. Cert contains the leaf and optional intermediates in order.
// Key must contain the matching encrypted private key. Root identifies one
// HTTPS trust anchor. Classical, ML-DSA and pure SLH-DSA keys are supported.
type ServiceTLSConfig struct {
	Cert string `json:"cert"`
	Key  string `json:"key"`
	Root string `json:"root"`
}
