//go:build !cgo || (!bigfoot_openssl && (!linux || !amd64))

package brainpool

// Available reports whether this build includes the OpenSSL backend.
func Available() bool                         { return false }
func generate(int, []byte) bool               { return false }
func derivePublic(int, []byte, []byte) bool   { return false }
func checkPoint(int, []byte) bool             { return false }
func agree(int, []byte, []byte, []byte) bool  { return false }
func sign(int, []byte, []byte, []byte) int    { return 0 }
func verify(int, []byte, []byte, []byte) bool { return false }
