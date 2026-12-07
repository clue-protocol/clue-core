package signer

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

var (
	secp256k1N     = crypto.S256().Params().N
	secp256k1HalfN = new(big.Int).Rsh(secp256k1N, 1)
)

// ParsePKIXPublicKey parses a DER-encoded PKIX/SPKI public key and verifies it
// is on secp256k1.
func ParsePKIXPublicKey(der []byte) (*ecdsa.PublicKey, error) {
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("parse PKIX public key: %w", err)
	}
	pub, ok := key.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("public key is %T, want *ecdsa.PublicKey", key)
	}
	if pub.Curve != crypto.S256() && pub.Params().Name != crypto.S256().Params().Name {
		// Some backends return a curve with the same parameters but a different
		// instance; accept by name but normalize to go-ethereum's curve.
		if pub.Params().N == nil || pub.Params().N.Cmp(secp256k1N) != 0 {
			return nil, errors.New("public key is not on secp256k1")
		}
	}
	pub.Curve = crypto.S256()
	if !pub.IsOnCurve(pub.X, pub.Y) {
		return nil, errors.New("public key is not on secp256k1 curve")
	}
	return pub, nil
}

type ecdsaSignature struct {
	R, S *big.Int
}

// SignatureFromDER converts a DER-encoded ECDSA signature into the 65-byte
// [R || S || V] format expected by go-ethereum, with low-S normalization and
// V in {0,1}. It recovers V by matching the signature against pub.
func SignatureFromDER(hash common.Hash, der []byte, pub *ecdsa.PublicKey) ([]byte, error) {
	var sig ecdsaSignature
	if _, err := asn1.Unmarshal(der, &sig); err != nil {
		return nil, fmt.Errorf("parse DER signature: %w", err)
	}
	if sig.R == nil || sig.S == nil || sig.R.Sign() <= 0 || sig.S.Sign() <= 0 {
		return nil, errors.New("invalid signature values")
	}
	if sig.R.Cmp(secp256k1N) >= 0 || sig.S.Cmp(secp256k1N) >= 0 {
		return nil, errors.New("signature values out of range")
	}

	// Normalize to low-S.
	s := new(big.Int).Set(sig.S)
	if s.Cmp(secp256k1HalfN) > 0 {
		s.Sub(secp256k1N, s)
	}

	rb := leftPad32(sig.R)
	sb := leftPad32(s)

	// Determine recovery id by verifying against the expected public key.
	want := crypto.FromECDSAPub(pub)
	for v := byte(0); v < 2; v++ {
		candidate := make([]byte, 65)
		copy(candidate[0:32], rb)
		copy(candidate[32:64], sb)
		candidate[64] = v
		recovered, err := crypto.SigToPub(hash[:], candidate)
		if err != nil {
			continue
		}
		if crypto.FromECDSAPub(recovered) != nil && bytesEqual(crypto.FromECDSAPub(recovered), want) {
			return candidate, nil
		}
	}
	return nil, errors.New("could not determine signature recovery id")
}

// SignatureFromRS converts a raw 64-byte [R||S] ECDSA signature into the
// 65-byte [R||S||V] format expected by go-ethereum, with low-S normalization
// and V in {0,1}.
func SignatureFromRS(hash common.Hash, rs []byte, pub *ecdsa.PublicKey) ([]byte, error) {
	if len(rs) != 64 {
		return nil, fmt.Errorf("invalid raw signature length: %d", len(rs))
	}
	r := new(big.Int).SetBytes(rs[:32])
	s := new(big.Int).SetBytes(rs[32:])
	if r.Sign() <= 0 || s.Sign() <= 0 {
		return nil, errors.New("invalid signature values")
	}
	if r.Cmp(secp256k1N) >= 0 || s.Cmp(secp256k1N) >= 0 {
		return nil, errors.New("signature values out of range")
	}
	if s.Cmp(secp256k1HalfN) > 0 {
		s.Sub(secp256k1N, s)
	}
	return signatureFromRSValues(hash, r, s, pub)
}

func signatureFromRSValues(hash common.Hash, r, s *big.Int, pub *ecdsa.PublicKey) ([]byte, error) {
	rb := leftPad32(r)
	sb := leftPad32(s)
	want := crypto.FromECDSAPub(pub)
	for v := byte(0); v < 2; v++ {
		candidate := make([]byte, 65)
		copy(candidate[0:32], rb)
		copy(candidate[32:64], sb)
		candidate[64] = v
		recovered, err := crypto.SigToPub(hash[:], candidate)
		if err != nil {
			continue
		}
		if bytesEqual(crypto.FromECDSAPub(recovered), want) {
			return candidate, nil
		}
	}
	return nil, errors.New("could not determine signature recovery id")
}

func leftPad32(v *big.Int) []byte {
	out := make([]byte, 32)
	b := v.Bytes()
	copy(out[32-len(b):], b)
	return out
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
