package hsm

// Package hsm signs with an HSM-backed secp256k1 key over PKCS#11.
//
// The private key never leaves the HSM. The signer locates the key by label
// (and optional ID) on the configured slot/token, fetches the public key once
// at construction, and signs digests using CKM_ECDSA.

import (
	"context"
	"crypto/ecdsa"
	"encoding/asn1"
	"errors"
	"fmt"
	"sync"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/miekg/pkcs11"

	"github.com/clue-protocol/clue-core/pkg/signer"
)

// Config configures a PKCS#11 HSM signer.
type Config struct {
	// Module is the path to the PKCS#11 module/library (e.g. /usr/lib/softhsm/libsofthsm2.so).
	Module string
	// TokenLabel selects the token by label. Either TokenLabel or SlotID must be set.
	TokenLabel string
	// SlotID selects the token slot directly. If non-nil, it takes precedence over TokenLabel.
	SlotID *uint
	// PIN is the user PIN used to log in to the token.
	PIN string
	// KeyLabel is the CKA_LABEL of the private key to use. Required.
	KeyLabel string
	// KeyID is the optional CKA_ID of the private key to use.
	KeyID []byte
}

// Signer signs Ethereum hashes using a PKCS#11 HSM key.
type Signer struct {
	mu      sync.Mutex
	p       *pkcs11.Ctx
	session pkcs11.SessionHandle
	key     pkcs11.ObjectHandle
	pub     *ecdsa.PublicKey
	addr    common.Address
	owned   bool
}

var _ signer.Signer = (*Signer)(nil)

// New opens the PKCS#11 module, logs into the token, locates the key, and
// caches its public key/address.
func New(ctx context.Context, cfg Config) (*Signer, error) {
	_ = ctx
	if cfg.Module == "" {
		return nil, errors.New("hsm: Module is required")
	}
	if cfg.KeyLabel == "" {
		return nil, errors.New("hsm: KeyLabel is required")
	}

	p := pkcs11.New(cfg.Module)
	if p == nil {
		return nil, fmt.Errorf("hsm: failed to load module %q", cfg.Module)
	}
	if err := p.Initialize(); err != nil {
		// If already initialized, keep going.
		if e, ok := err.(pkcs11.Error); !ok || e != pkcs11.CKR_CRYPTOKI_ALREADY_INITIALIZED {
			return nil, fmt.Errorf("hsm: initialize: %w", err)
		}
	}

	slot, err := resolveSlot(p, cfg)
	if err != nil {
		p.Finalize()
		return nil, err
	}

	session, err := p.OpenSession(slot, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	if err != nil {
		p.Finalize()
		return nil, fmt.Errorf("hsm: open session: %w", err)
	}

	if err := p.Login(session, pkcs11.CKU_USER, cfg.PIN); err != nil {
		// Ignore already-logged-in to be tolerant of shared tokens.
		if e, ok := err.(pkcs11.Error); !ok || e != pkcs11.CKR_USER_ALREADY_LOGGED_IN {
			p.CloseSession(session)
			p.Finalize()
			return nil, fmt.Errorf("hsm: login: %w", err)
		}
	}

	priv, err := findObject(p, session, pkcs11.CKO_PRIVATE_KEY, cfg.KeyLabel, cfg.KeyID)
	if err != nil {
		p.Logout(session)
		p.CloseSession(session)
		p.Finalize()
		return nil, err
	}

	pubObj, err := findObject(p, session, pkcs11.CKO_PUBLIC_KEY, cfg.KeyLabel, cfg.KeyID)
	if err != nil {
		p.Logout(session)
		p.CloseSession(session)
		p.Finalize()
		return nil, err
	}

	pub, err := readPublicKey(p, session, pubObj)
	if err != nil {
		p.Logout(session)
		p.CloseSession(session)
		p.Finalize()
		return nil, err
	}

	return &Signer{
		p:       p,
		session: session,
		key:     priv,
		pub:     pub,
		addr:    crypto.PubkeyToAddress(*pub),
		owned:   true,
	}, nil
}

func (s *Signer) Address(context.Context) (common.Address, error) {
	return s.addr, nil
}

func (s *Signer) SignHash(_ context.Context, hash common.Hash) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	mech := []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_ECDSA, nil)}
	if err := s.p.SignInit(s.session, mech, s.key); err != nil {
		return nil, fmt.Errorf("hsm: sign init: %w", err)
	}
	sig, err := s.p.Sign(s.session, hash[:])
	if err != nil {
		return nil, fmt.Errorf("hsm: sign: %w", err)
	}
	return signatureFromRS(hash, sig, s.pub)
}

// Close logs out and closes the PKCS#11 session/module.
func (s *Signer) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.owned || s.p == nil {
		return nil
	}
	_ = s.p.Logout(s.session)
	if err := s.p.CloseSession(s.session); err != nil {
		s.p.Finalize()
		s.p = nil
		return fmt.Errorf("hsm: close session: %w", err)
	}
	if err := s.p.Finalize(); err != nil {
		// ignore already finalized
		if e, ok := err.(pkcs11.Error); !ok || e != pkcs11.CKR_CRYPTOKI_NOT_INITIALIZED {
			s.p = nil
			return fmt.Errorf("hsm: finalize: %w", err)
		}
	}
	s.p = nil
	return nil
}

func resolveSlot(p *pkcs11.Ctx, cfg Config) (uint, error) {
	if cfg.SlotID != nil {
		return *cfg.SlotID, nil
	}
	if cfg.TokenLabel == "" {
		return 0, errors.New("hsm: TokenLabel or SlotID is required")
	}
	slots, err := p.GetSlotList(true)
	if err != nil {
		return 0, fmt.Errorf("hsm: list slots: %w", err)
	}
	for _, slot := range slots {
		info, err := p.GetTokenInfo(slot)
		if err != nil {
			continue
		}
		if trimNull(info.Label) == cfg.TokenLabel {
			return slot, nil
		}
	}
	return 0, fmt.Errorf("hsm: token with label %q not found", cfg.TokenLabel)
}

func findObject(p *pkcs11.Ctx, session pkcs11.SessionHandle, class uint, label string, id []byte) (pkcs11.ObjectHandle, error) {
	tmpl := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, class),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
	}
	if len(id) > 0 {
		tmpl = append(tmpl, pkcs11.NewAttribute(pkcs11.CKA_ID, id))
	}
	if err := p.FindObjectsInit(session, tmpl); err != nil {
		return 0, fmt.Errorf("hsm: find objects init: %w", err)
	}
	objs, _, err := p.FindObjects(session, 2)
	if err != nil {
		p.FindObjectsFinal(session)
		return 0, fmt.Errorf("hsm: find objects: %w", err)
	}
	if err := p.FindObjectsFinal(session); err != nil {
		return 0, fmt.Errorf("hsm: find objects final: %w", err)
	}
	if len(objs) == 0 {
		return 0, fmt.Errorf("hsm: no object found for label %q", label)
	}
	if len(objs) > 1 {
		return 0, fmt.Errorf("hsm: multiple objects found for label %q", label)
	}
	return objs[0], nil
}

func readPublicKey(p *pkcs11.Ctx, session pkcs11.SessionHandle, obj pkcs11.ObjectHandle) (*ecdsa.PublicKey, error) {
	attrs, err := p.GetAttributeValue(session, obj, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_EC_POINT, nil),
	})
	if err != nil {
		return nil, fmt.Errorf("hsm: get public key point: %w", err)
	}
	if len(attrs) == 0 || len(attrs[0].Value) == 0 {
		return nil, errors.New("hsm: empty EC_POINT attribute")
	}

	point := attrs[0].Value
	// Some tokens DER-encode the EC_POINT as an OCTET STRING; others return raw bytes.
	if decoded, err := decodeOctetString(point); err == nil {
		point = decoded
	}

	pub, err := crypto.UnmarshalPubkey(point)
	if err != nil {
		// Try without the 0x04 prefix normalization edge cases by parsing as uncompressed.
		return nil, fmt.Errorf("hsm: parse EC public key: %w", err)
	}
	if pub.Curve != crypto.S256() {
		return nil, errors.New("hsm: public key is not on secp256k1")
	}
	return pub, nil
}

func decodeOctetString(b []byte) ([]byte, error) {
	var out []byte
	if _, err := asn1.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	// Sanity: uncompressed secp256k1 point is 65 bytes.
	if len(out) != 65 && len(out) != 33 {
		return nil, errors.New("unexpected octet string length")
	}
	return out, nil
}

func signatureFromRS(hash common.Hash, rs []byte, pub *ecdsa.PublicKey) ([]byte, error) {
	// Some PKCS#11 modules return DER; others return raw r||s.
	if len(rs) != 64 {
		return signer.SignatureFromDER(hash, rs, pub)
	}
	return signer.SignatureFromRS(hash, rs, pub)
}

func trimNull(s string) string {
	// PKCS#11 label fields are fixed-width and space/null padded.
	for len(s) > 0 {
		c := s[len(s)-1]
		if c == 0 || c == ' ' {
			s = s[:len(s)-1]
			continue
		}
		break
	}
	// Also trim leading nulls just in case.
	for len(s) > 0 && (s[0] == 0) {
		s = s[1:]
	}
	return s
}
