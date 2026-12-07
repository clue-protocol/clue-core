package kms

// Package kms GCP signer signs with a Google Cloud KMS asymmetric key
// (EC_SIGN_SECP256K1_SHA256). The service account needs
// cloudkms.cryptoKeyVersions.useToSign and cloudkms.cryptoKeyVersions.viewPublicKey.

import (
	"context"
	"crypto/ecdsa"
	"encoding/pem"
	"errors"
	"fmt"
	"hash/crc32"

	kms "cloud.google.com/go/kms/apiv1"
	kmspb "cloud.google.com/go/kms/apiv1/kmspb"
	"google.golang.org/api/option"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/clue-protocol/clue-core/pkg/signer"
)

// GCPConfig configures a GCP Cloud KMS signer.
//
// KeyName is the full resource name of a CryptoKeyVersion, e.g.
// "projects/my-project/locations/global/keyRings/my-ring/cryptoKeys/my-key/cryptoKeyVersions/1".
// The key must use EC_SIGN_SECP256K1_SHA256.
type GCPConfig struct {
	KeyName string
	// Client is an optional pre-built KMS client. If nil, one is created
	// using Application Default Credentials.
	Client *kms.KeyManagementClient
	// ClientOptions are passed to kms.NewKeyManagementClient when Client is nil.
	ClientOptions []option.ClientOption
}

// SignerGCP signs hashes using a GCP Cloud KMS asymmetric key.
type SignerGCP struct {
	client *kms.KeyManagementClient
	key    string
	pub    *ecdsa.PublicKey
	addr   common.Address
	owned  bool
}

var _ signer.Signer = (*SignerGCP)(nil)

var crc32cTable = crc32.MakeTable(crc32.Castagnoli)

// NewGCP creates a GCP KMS signer. It fetches and caches the public key so
// Address never hits the network.
func NewGCP(ctx context.Context, cfg GCPConfig) (*SignerGCP, error) {
	if cfg.KeyName == "" {
		return nil, errors.New("gcpkms: KeyName is required")
	}

	client := cfg.Client
	owned := false
	if client == nil {
		var err error
		client, err = kms.NewKeyManagementClient(ctx, cfg.ClientOptions...)
		if err != nil {
			return nil, fmt.Errorf("gcpkms: create client: %w", err)
		}
		owned = true
	}

	pk, err := client.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{Name: cfg.KeyName})
	if err != nil {
		if owned {
			_ = client.Close()
		}
		return nil, fmt.Errorf("gcpkms: get public key: %w", err)
	}
	if pk.Algorithm != kmspb.CryptoKeyVersion_EC_SIGN_SECP256K1_SHA256 {
		if owned {
			_ = client.Close()
		}
		return nil, fmt.Errorf("gcpkms: key algorithm is %v, want %v", pk.Algorithm, kmspb.CryptoKeyVersion_EC_SIGN_SECP256K1_SHA256)
	}

	pub, err := parseGCPPEMPublicKey(pk.Pem)
	if err != nil {
		if owned {
			_ = client.Close()
		}
		return nil, fmt.Errorf("gcpkms: parse public key: %w", err)
	}

	return &SignerGCP{
		client: client,
		key:    cfg.KeyName,
		pub:    pub,
		addr:   crypto.PubkeyToAddress(*pub),
		owned:  owned,
	}, nil
}

func (s *SignerGCP) Address(context.Context) (common.Address, error) {
	return s.addr, nil
}

func (s *SignerGCP) SignHash(ctx context.Context, hash common.Hash) ([]byte, error) {
	digestCRC32C := crc32.Checksum(hash[:], crc32cTable)
	req := &kmspb.AsymmetricSignRequest{
		Name: s.key,
		Digest: &kmspb.Digest{
			Digest: &kmspb.Digest_Sha256{
				Sha256: hash[:],
			},
		},
		DigestCrc32C: wrapperspb.Int64(int64(digestCRC32C)),
	}

	resp, err := s.client.AsymmetricSign(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("gcpkms: sign: %w", err)
	}
	if !resp.VerifiedDigestCrc32C {
		return nil, fmt.Errorf("gcpkms: request corrupted in-transit (digest CRC32C not verified)")
	}
	if resp.Name != s.key {
		return nil, fmt.Errorf("gcpkms: response key name mismatch")
	}
	if int64(crc32.Checksum(resp.Signature, crc32cTable)) != resp.SignatureCrc32C.Value {
		return nil, fmt.Errorf("gcpkms: response signature corrupted in-transit")
	}

	return signer.SignatureFromDER(hash, resp.Signature, s.pub)
}

// Close closes the underlying KMS client if this signer created it.
func (s *SignerGCP) Close() error {
	if s.owned && s.client != nil {
		return s.client.Close()
	}
	return nil
}

func parseGCPPEMPublicKey(pemStr string) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, errors.New("gcpkms: public key PEM missing block")
	}
	return signer.ParsePKIXPublicKey(block.Bytes)
}
