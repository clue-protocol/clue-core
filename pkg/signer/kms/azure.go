package kms

// Azure Key Vault signer uses an Azure Key Vault EC key (curve SECP256K1 / P-256K).
// The identity needs permissions: keys/get, keys/sign (e.g. "Key Vault Crypto User").

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"math/big"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/clue-protocol/clue-core/pkg/signer"
)

// AzureConfig configures an Azure Key Vault signer.
//
// KeyID is the key identifier, e.g.
// "https://my-vault.vault.azure.net/keys/my-key" or a versioned ID
// "https://my-vault.vault.azure.net/keys/my-key/<version>".
type AzureConfig struct {
	KeyID string
	// Client is an optional pre-built azkeys client. If nil, one is created
	// using VaultURL and Credential.
	Client *azkeys.Client
	// VaultURL is the vault URL (e.g. "https://my-vault.vault.azure.net/").
	// Required when Client is nil.
	VaultURL string
	// Credential is the Azure credential used when Client is nil.
	Credential azcore.TokenCredential
}

// SignerAzure signs hashes using an Azure Key Vault EC key.
type SignerAzure struct {
	client  *azkeys.Client
	keyID   string
	version string
	pub     *ecdsa.PublicKey
	addr    common.Address
}

var _ signer.Signer = (*SignerAzure)(nil)

// NewAzure creates an Azure Key Vault signer. It fetches and caches the public
// key so Address never hits the network.
func NewAzure(ctx context.Context, cfg AzureConfig) (*SignerAzure, error) {
	if cfg.KeyID == "" {
		return nil, errors.New("azurekms: KeyID is required")
	}

	client := cfg.Client
	if client == nil {
		if cfg.VaultURL == "" {
			return nil, errors.New("azurekms: VaultURL is required when Client is nil")
		}
		if cfg.Credential == nil {
			return nil, errors.New("azurekms: Credential is required when Client is nil")
		}
		var err error
		client, err = azkeys.NewClient(cfg.VaultURL, cfg.Credential, nil)
		if err != nil {
			return nil, fmt.Errorf("azurekms: create client: %w", err)
		}
	}

	keyName, version := parseAzureKeyID(cfg.KeyID)
	resp, err := client.GetKey(ctx, keyName, version, nil)
	if err != nil {
		return nil, fmt.Errorf("azurekms: get key: %w", err)
	}
	if resp.Key == nil {
		return nil, errors.New("azurekms: get key returned no key material")
	}
	if resp.Key.Kty == nil || (*resp.Key.Kty != azkeys.KeyTypeEC && *resp.Key.Kty != azkeys.KeyTypeECHSM) {
		return nil, fmt.Errorf("azurekms: key type is %v, want EC/EC-HSM", resp.Key.Kty)
	}
	if resp.Key.Crv == nil || *resp.Key.Crv != azkeys.CurveNameP256K {
		return nil, fmt.Errorf("azurekms: key curve is %v, want %v", resp.Key.Crv, azkeys.CurveNameP256K)
	}
	pub, err := jwkToPublicKey(resp.Key)
	if err != nil {
		return nil, err
	}

	return &SignerAzure{
		client:  client,
		keyID:   keyName,
		version: version,
		pub:     pub,
		addr:    crypto.PubkeyToAddress(*pub),
	}, nil
}

func (s *SignerAzure) Address(context.Context) (common.Address, error) {
	return s.addr, nil
}

func (s *SignerAzure) SignHash(ctx context.Context, hash common.Hash) ([]byte, error) {
	alg := azkeys.SignatureAlgorithmES256K
	resp, err := s.client.Sign(ctx, s.keyID, s.version, azkeys.SignParameters{
		Algorithm: &alg,
		Value:     hash[:],
	}, nil)
	if err != nil {
		return nil, fmt.Errorf("azurekms: sign: %w", err)
	}
	if len(resp.Result) == 0 {
		return nil, errors.New("azurekms: empty signature")
	}
	return signatureFromAzureRS(hash, resp.Result, s.pub)
}

// parseAzureKeyID extracts the key name and optional version from a key ID/URL.
// Accepts a bare name, "name/version", or a full key URL.
func parseAzureKeyID(id string) (name, version string) {
	// Strip trailing slash.
	for len(id) > 0 && id[len(id)-1] == '/' {
		id = id[:len(id)-1]
	}
	// If it's a URL, take the segments after "/keys/".
	const marker = "/keys/"
	if idx := indexLast(id, marker); idx >= 0 {
		rest := id[idx+len(marker):]
		name, version = splitOnce(rest, '/')
		if name == "" {
			return id, ""
		}
		return name, version
	}
	// Bare name or name/version.
	name, version = splitOnce(id, '/')
	return name, version
}

func indexLast(s, sub string) int {
	// simple last-index search
	for i := len(s) - len(sub); i >= 0; i-- {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func splitOnce(s string, sep byte) (string, string) {
	for i := 0; i < len(s); i++ {
		if s[i] == sep {
			return s[:i], s[i+1:]
		}
	}
	return s, ""
}

func jwkToPublicKey(k *azkeys.JSONWebKey) (*ecdsa.PublicKey, error) {
	if len(k.X) == 0 || len(k.Y) == 0 {
		return nil, errors.New("azurekms: key missing X/Y coordinates")
	}
	x := new(big.Int).SetBytes(k.X)
	y := new(big.Int).SetBytes(k.Y)
	pub := &ecdsa.PublicKey{Curve: crypto.S256(), X: x, Y: y}
	if !pub.IsOnCurve(x, y) {
		return nil, errors.New("azurekms: public key is not on secp256k1 curve")
	}
	return pub, nil
}

func signatureFromAzureRS(hash common.Hash, sig []byte, pub *ecdsa.PublicKey) ([]byte, error) {
	// Azure returns raw r||s (IEEE P1363) for ECDSA signatures.
	if len(sig) != 64 {
		// Some configurations may return DER; fall back.
		return signer.SignatureFromDER(hash, sig, pub)
	}
	return signer.SignatureFromRS(hash, sig, pub)
}
