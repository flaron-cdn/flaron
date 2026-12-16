package backend

// Credential holds decrypted authentication material for a remote backend.
type Credential struct {
	AccessKeyID string
	Secret      string
}
