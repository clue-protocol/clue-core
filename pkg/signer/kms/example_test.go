package kms_test

import (
	"context"
	"fmt"
	"log"
	"math/big"

	"github.com/clue-protocol/clue-core/pkg/signer"
	"github.com/clue-protocol/clue-core/pkg/signer/kms"
)

func ExampleNewAws() {
	ctx := context.Background()

	s, err := kms.NewAws(ctx, kms.AWSConfig{
		KeyID:  "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012",
		Region: "us-east-1",
	})
	if err != nil {
		log.Fatal(err)
	}

	addr, err := s.Address(ctx)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(addr.Hex())
}

func ExampleNewGCP() {
	ctx := context.Background()

	s, err := kms.NewGCP(ctx, kms.GCPConfig{
		KeyName: "projects/my-project/locations/global/keyRings/my-ring/cryptoKeys/my-key/cryptoKeyVersions/1",
	})
	if err != nil {
		log.Fatal(err)
	}
	defer s.Close()

	auth, err := signer.Transact(ctx, s, big.NewInt(1))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(auth.From.Hex())
}

func ExampleNewAzure() {
	ctx := context.Background()

	s, err := kms.NewAzure(ctx, kms.AzureConfig{
		VaultURL: "https://my-vault.vault.azure.net/",
		KeyID:    "my-eth-key",
		// Credential: azidentity.NewDefaultAzureCredential() in real code.
	})
	if err != nil {
		log.Fatal(err)
	}

	addr, err := s.Address(ctx)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(addr.Hex())
}

func ExampleNewVault() {
	ctx := context.Background()

	s, err := kms.NewVault(ctx, kms.VaultConfig{
		KeyName:   "my-eth-key",
		MountPath: "transit",
	})
	if err != nil {
		log.Fatal(err)
	}

	auth, err := signer.Transact(ctx, s, big.NewInt(1))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(auth.From.Hex())
}
