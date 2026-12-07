package kms

// HashiCorp Vault Transit signer uses a Transit secrets engine key of type
// "ecdsa-secp256k1". The token/policy needs capabilities: read on
// transit/keys/<name> and update on transit/sign/<name> (and /verify not required).
//
// The private key never leaves Vault.

import (
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	vault "github.com/hashicorp/vault/api"

	"github.com/clue-protocol/clue-core/pkg/signer"
)

// VaultConfig configures a HashiCorp Vault Transit signer.
type VaultConfig struct {
	// KeyName is the Transit key name. Required.
	KeyName string
	// MountPath is the Transit mount path (default "transit").
	MountPath string
	// Client is an optional pre-built Vault API client. If nil, one is created
	// from the default Vault config (VAULT_ADDR, VAULT_TOKEN, etc.).
	Client *vault.Client
	// Namespace is the optional Vault namespace (Enterprise).
	Namespace string
}

// SignerVault signs hashes using a HashiCorp Vault Transit key.
type SignerVault struct {
	client *vault.Client
	key    string
	mount  string
	pub    *ecdsa.PublicKey
	addr   common.Address
}

var _ signer.Signer = (*SignerVault)(nil)

// NewVault creates a Vault Transit signer. It fetches and caches the public key
// so Address never hits the network.
func NewVault(ctx context.Context, cfg VaultConfig) (*SignerVault, error) {
	if cfg.KeyName == "" {
		return nil, errors.New("vault: KeyName is required")
	}
	mount := cfg.MountPath
	if mount == "" {
		mount = "transit"
	}
	mount = strings.Trim(mount, "/")

	client := cfg.Client
	if client == nil {
		vcfg := vault.DefaultConfig()
		var err error
		client, err = vault.NewClient(vcfg)
		if err != nil {
			return nil, fmt.Errorf("vault: create client: %w", err)
		}
	}
	if cfg.Namespace != "" {
		client.SetNamespace(cfg.Namespace)
	}

	// Read public key.
	secret, err := client.Logical().ReadWithContext(ctx, fmt.Sprintf("%s/keys/%s", mount, cfg.KeyName))
	if err != nil {
		return nil, fmt.Errorf("vault: read key: %w", err)
	}
	if secret == nil || secret.Data == nil {
		return nil, fmt.Errorf("vault: key %q not found", cfg.KeyName)
	}
	pub, err := vaultPublicKey(secret.Data)
	if err != nil {
		return nil, err
	}

	return &SignerVault{
		client: client,
		key:    cfg.KeyName,
		mount:  mount,
		pub:    pub,
		addr:   crypto.PubkeyToAddress(*pub),
	}, nil
}

func (s *SignerVault) Address(context.Context) (common.Address, error) {
	return s.addr, nil
}

func (s *SignerVault) SignHash(ctx context.Context, hash common.Hash) ([]byte, error) {
	// Transit expects base64 input; for a pre-hashed digest set prehashed=true.
	payload := map[string]interface{}{
		"input":                base64.StdEncoding.EncodeToString(hash[:]),
		"prehashed":            true,
		"marshaling_algorithm": "asn1", // DER; we also handle jws/raw
	}
	secret, err := s.client.Logical().WriteWithContext(ctx, fmt.Sprintf("%s/sign/%s", s.mount, s.key), payload)
	if err != nil {
		return nil, fmt.Errorf("vault: sign: %w", err)
	}
	if secret == nil || secret.Data == nil {
		return nil, errors.New("vault: empty sign response")
	}
	sigVal, _ := secret.Data["signature"].(string)
	if sigVal == "" {
		return nil, errors.New("vault: missing signature in response")
	}
	return parseVaultSignature(hash, sigVal, s.pub)
}

func parseVaultPEMPublicKey(pemStr string) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, errors.New("vault: public key PEM missing block")
	}
	return signer.ParsePKIXPublicKey(block.Bytes)
}

func vaultPublicKey(data map[string]interface{}) (*ecdsa.PublicKey, error) {
	// Expect type ecdsa-secp256k1 and latest version public key in keys.<ver>.public_key (PEM).
	typ, _ := data["type"].(string)
	if typ != "ecdsa-secp256k1" {
		return nil, fmt.Errorf("vault: key type is %q, want %q", typ, "ecdsa-secp256k1")
	}
	keys, _ := data["keys"].(map[string]interface{})
	if len(keys) == 0 {
		return nil, errors.New("vault: key has no versions")
	}
	// Pick the highest numeric key version (Vault also reports latest_version,
	// but its JSON type can vary across client decoders).
	var pubPEM string
	best := -1
	for k, v := range keys {
		ver := atoi(k)
		if ver < 0 {
			continue
		}
		if ver >= best {
			m, ok := v.(map[string]interface{})
			if !ok {
				continue
			}
			pemStr, _ := m["public_key"].(string)
			if pemStr != "" {
				pubPEM = pemStr
				best = ver
			}
		}
	}
	if pubPEM == "" {
		return nil, errors.New("vault: could not find public key")
	}
	return parseVaultPEMPublicKey(pubPEM)
}

func atoi(s string) int {
	n := 0
	if s == "" {
		return -1
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return -1
		}
		n = n*10 + int(c-'0')
	}
	return n
}

func parseVaultSignature(hash common.Hash, sigVal string, pub *ecdsa.PublicKey) ([]byte, error) {
	// Format: "vault:v1:<base64>" (or similar version prefix).
	parts := strings.SplitN(sigVal, ":", 3)
	if len(parts) != 3 {
		return nil, fmt.Errorf("vault: unexpected signature format")
	}
	raw, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil {
		// try RawStdEncoding / URL encodings
		raw, err = base64.RawStdEncoding.DecodeString(parts[2])
		if err != nil {
			raw, err = base64.RawURLEncoding.DecodeString(parts[2])
			if err != nil {
				return nil, fmt.Errorf("vault: decode signature: %w", err)
			}
		}
	}
	// Vault can return DER (asn1) or raw/JWS (64 bytes) depending on marshaling.
	if len(raw) == 64 {
		return signer.SignatureFromRS(hash, raw, pub)
	}
	return signer.SignatureFromDER(hash, raw, pub)
}
