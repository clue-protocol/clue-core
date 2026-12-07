package hw_test

import (
	"context"
	"fmt"
	"log"
	"math/big"

	"github.com/ethereum/go-ethereum/accounts"
	"github.com/ethereum/go-ethereum/accounts/usbwallet"

	"github.com/clue-protocol/clue-core/pkg/signer/hw"
)

func ExampleTransact() {
	// Discover a connected Ledger.
	hub, err := usbwallet.NewLedgerHub()
	if err != nil {
		log.Fatal(err)
	}
	wallets := hub.Wallets()
	if len(wallets) == 0 {
		log.Fatal("no hardware wallet found")
	}
	w := wallets[0]
	if err := w.Open(""); err != nil {
		log.Fatal(err)
	}
	defer w.Close()

	// Derive/use the default account.
	path := accounts.DefaultBaseDerivationPath
	account, err := w.Derive(path, true)
	if err != nil {
		log.Fatal(err)
	}

	s := hw.New(w, account)
	auth, err := hw.Transact(context.Background(), s, big.NewInt(1))
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println(auth.From.Hex())
}
