package hsm_test

import (
	"context"
	"fmt"
	"log"
	"math/big"

	"github.com/clue-protocol/clue-core/pkg/signer"
	"github.com/clue-protocol/clue-core/pkg/signer/hsm"
)

func ExampleNew() {
	ctx := context.Background()

	s, err := hsm.New(ctx, hsm.Config{
		Module:     "/usr/lib/softhsm/libsofthsm2.so",
		TokenLabel: "my-token",
		PIN:        "1234",
		KeyLabel:   "my-eth-key",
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
