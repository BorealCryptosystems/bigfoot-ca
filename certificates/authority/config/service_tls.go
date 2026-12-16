package config

// ServiceTLSConfig selects a classical TLS identity independent of the
// composite certificate issuer. Key must contain an encrypted private key.
// Root is the classical trust anchor for the service identity.
type ServiceTLSConfig struct {
	Cert string `json:"cert"`
	Key  string `json:"key"`
	Root string `json:"root"`
}
