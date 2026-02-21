package storage

import "time"

type Token struct {
	ID        string
	Name      string
	CreatedAt time.Time
	ExpiresAt *time.Time
	Revoked   bool
	Patterns  []string
}

// Store is the interface every storage backend must implement.
type Store interface {
	// GetOrCreateSecret returns the persisted JWT signing secret, generating
	// and storing a new 32-byte random secret on first call.
	GetOrCreateSecret() ([]byte, error)
	// GetOrCreateAdminPassword returns the persisted admin UI password as a
	// plaintext hex string, generating and storing a new one on first call.
	// created is true only when the password was just generated.
	GetOrCreateAdminPassword() (password string, created bool, err error)
	CreateToken(*Token) error
	GetToken(id string) (*Token, error)
	ListTokens() ([]*Token, error)
	RevokeToken(id string) error
	DeleteToken(id string) error
}
