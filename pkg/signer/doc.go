// Package signer lets Go-Ethereum code sign transactions with keys held in
// external backends (AWS KMS, GCP KMS, Azure Key Vault, HashiCorp Vault, HSMs,
// or USB hardware wallets) through one small Signer interface, so the private
// key never leaves the backend and the result plugs straight into
// bind.TransactOpts.
package signer
