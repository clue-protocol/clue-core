package signer_test

import (
	"context"
	"fmt"
	"log"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/clue-protocol/clue-core/pkg/signer"
)

// localSigner is a toy in-memory signer used to demonstrate the interface.
// In production, use a KMS/HSM-backed signer so the key never leaves the backend.
type localSigner struct {
	keyAddr common.Address
	sign    func(hash common.Hash) ([]byte, error)
}

func (s localSigner) Address(context.Context) (common.Address, error) { return s.keyAddr, nil }
func (s localSigner) SignHash(_ context.Context, hash common.Hash) ([]byte, error) {
	return s.sign(hash)
}

func ExampleTransact() {
	ctx := context.Background()

	// In real code this would be a KMS/HSM signer (kms.NewAws, kms.NewGCP, hsm.New).
	key, err := crypto.GenerateKey()
	if err != nil {
		log.Fatal(err)
	}
	s := localSigner{
		keyAddr: crypto.PubkeyToAddress(key.PublicKey),
		sign: func(hash common.Hash) ([]byte, error) {
			return crypto.Sign(hash.Bytes(), key)
		},
	}

	auth, err := signer.Transact(ctx, s, big.NewInt(1))
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println(auth.From == crypto.PubkeyToAddress(key.PublicKey))
	// Output:
	// true
}
