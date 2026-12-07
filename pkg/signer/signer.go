package signer

import (
	"context"
	"math/big"

	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
)

type Signer interface {
	Address(ctx context.Context) (common.Address, error)
	SignHash(ctx context.Context, hash common.Hash) ([]byte, error) // 65 bytes: [R || S || V], low-S, V in {0,1}
}

func Transact(ctx context.Context, s Signer, chainID *big.Int) (*bind.TransactOpts, error) {
	if chainID == nil {
		return nil, bind.ErrNoChainID
	}

	addr, err := s.Address(ctx)
	if err != nil {
		return nil, err
	}
	latest := types.LatestSignerForChainID(chainID)

	return &bind.TransactOpts{
		From: addr,
		Signer: func(from common.Address, tx *types.Transaction) (*types.Transaction, error) {
			if from != addr {
				return nil, bind.ErrNotAuthorized
			}
			sig, err := s.SignHash(ctx, latest.Hash(tx))
			if err != nil {
				return nil, err
			}
			return tx.WithSignature(latest, sig)
		},
	}, nil
}
