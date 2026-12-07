package kms

// Package kms signs with an AWS KMS asymmetric key (ECC_SECG_P256K1,
// SIGN_VERIFY). The principal needs kms:GetPublicKey and kms:Sign.

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/clue-protocol/clue-core/pkg/signer"
)

type AWSConfig struct {
	// KeyID is a key ID, key ARN, alias name or alias ARN. Required.
	KeyID string
	// Region overrides the region of the default AWS config. Optional.
	Region string
	// Client is an optional pre-built KMS client. If nil, one is created
	// from the default AWS credential/config chain.
	Client *kms.Client
}

type SignerAWS struct {
	client *kms.Client
	keyID  string
	pub    *ecdsa.PublicKey
	addr   common.Address
}

var _ signer.Signer = (*SignerAWS)(nil)

// NewAws fetches and caches the key's public key, so Address never hits the network.
func NewAws(ctx context.Context, cfg AWSConfig) (*SignerAWS, error) {
	if cfg.KeyID == "" {
		return nil, errors.New("awskms: KeyID is required")
	}

	client := cfg.Client
	if client == nil {
		var opts []func(*config.LoadOptions) error
		if cfg.Region != "" {
			opts = append(opts, config.WithRegion(cfg.Region))
		}
		awsCfg, err := config.LoadDefaultConfig(ctx, opts...)
		if err != nil {
			return nil, fmt.Errorf("awskms: load aws config: %w", err)
		}
		client = kms.NewFromConfig(awsCfg)
	}

	out, err := client.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: &cfg.KeyID})
	if err != nil {
		return nil, fmt.Errorf("awskms: get public key: %w", err)
	}
	if out.KeySpec != kmstypes.KeySpecEccSecgP256k1 {
		return nil, fmt.Errorf("awskms: key spec is %q, want %q", out.KeySpec, kmstypes.KeySpecEccSecgP256k1)
	}
	if out.KeyUsage != kmstypes.KeyUsageTypeSignVerify {
		return nil, fmt.Errorf("awskms: key usage is %q, want %q", out.KeyUsage, kmstypes.KeyUsageTypeSignVerify)
	}

	pub, err := signer.ParsePKIXPublicKey(out.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("awskms: %w", err)
	}

	return &SignerAWS{
		client: client,
		keyID:  cfg.KeyID,
		pub:    pub,
		addr:   crypto.PubkeyToAddress(*pub),
	}, nil
}

func (s *SignerAWS) Address(context.Context) (common.Address, error) {
	return s.addr, nil
}

func (s *SignerAWS) SignHash(ctx context.Context, hash common.Hash) ([]byte, error) {
	out, err := s.client.Sign(ctx, &kms.SignInput{
		KeyId:            &s.keyID,
		Message:          hash[:],
		MessageType:      kmstypes.MessageTypeDigest,
		SigningAlgorithm: kmstypes.SigningAlgorithmSpecEcdsaSha256,
	})
	if err != nil {
		return nil, fmt.Errorf("awskms: sign: %w", err)
	}
	return signer.SignatureFromDER(hash, out.Signature, s.pub)
}
