package authenticator

import (
	"context"
	"net/http"
	"time"

	"github.com/nats-io/nkeys"
)

type Config struct {
	ListenAddr string

	// NATS decentralized auth: the account signing key signs user JWTs.
	// Load from a file or KMS, never from the repo.
	AccountSigningKeyPath string
	AccountPublicKey      string // account identity (A...)

	TokenTTL     time.Duration // e.g. 15m; short, clients refresh
	ChallengeTTL time.Duration // e.g. 60s

	ChainID int64
}

type Server struct {
	cfg    *Config
	signer nkeys.KeyPair
	issuer *Issuer
	http   *http.Server
}

func NewServer(cfg *Config) (*Server, error) {
	return nil, nil
}

func (s *Server) Run(ctx context.Context) error { /* ListenAndServe + shutdown on ctx */ return nil }
