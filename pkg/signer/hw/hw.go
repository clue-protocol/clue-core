package hw

import (
	"context"
	"errors"
	"math/big"

	"github.com/ethereum/go-ethereum/accounts"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"

	"github.com/clue-protocol/clue-core/pkg/signer"
)

var ErrSignHashUnsupported = errors.New("hw: hardware wallets do not support raw hash signing; use Transact/TransactOpts")

// Signer wraps a go-ethereum accounts.Wallet (e.g. a Ledger/Trezor USB wallet)
// and a selected account. The private key never leaves the device.
//
// Note: USB hardware wallets sign full transactions, not raw hashes. SignHash
// returns ErrSignHashUnsupported; use Transact or TransactOpts to build
// bind.TransactOpts.
type Signer struct {
	wallet  accounts.Wallet
	account accounts.Account
}

var _ signer.Signer = (*Signer)(nil)

func New(wallet accounts.Wallet, account accounts.Account) *Signer {
	return &Signer{wallet: wallet, account: account}
}

func (s *Signer) Address(context.Context) (common.Address, error) {
	return s.account.Address, nil
}

func (s *Signer) SignHash(context.Context, common.Hash) ([]byte, error) {
	return nil, ErrSignHashUnsupported
}

// TransactOpts returns bind.TransactOpts that signs transactions on the
// hardware device. This is the hardware-wallet equivalent of signer.Transact.
func (s *Signer) TransactOpts(chainID *big.Int) (*bind.TransactOpts, error) {
	if chainID == nil {
		return nil, bind.ErrNoChainID
	}
	return &bind.TransactOpts{
		From: s.account.Address,
		Signer: func(from common.Address, tx *types.Transaction) (*types.Transaction, error) {
			if from != s.account.Address {
				return nil, bind.ErrNotAuthorized
			}
			return s.wallet.SignTx(s.account, tx, chainID)
		},
	}, nil
}

// Transact returns bind.TransactOpts that signs transactions on the hardware
// device. It mirrors signer.Transact for hardware wallets.
func Transact(_ context.Context, s *Signer, chainID *big.Int) (*bind.TransactOpts, error) {
	return s.TransactOpts(chainID)
}

// Wallet returns the underlying accounts.Wallet.
func (s *Signer) Wallet() accounts.Wallet { return s.wallet }

// Account returns the selected account.
func (s *Signer) Account() accounts.Account { return s.account }
