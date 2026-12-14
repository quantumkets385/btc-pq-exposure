package script

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/quantumkets385/btc-pq-exposure/addr"
)

type Type string

const (
	TypeP2PK           Type = "p2pk"
	TypeP2PKH          Type = "p2pkh"
	TypeP2SH           Type = "p2sh"
	TypeP2WPKH         Type = "p2wpkh"
	TypeP2WSH          Type = "p2wsh"
	TypeP2TR           Type = "p2tr"
	TypeBareMultisig   Type = "bare_multisig"
	TypeOpReturn       Type = "op_return"
	TypeWitnessUnknown Type = "witness_unknown"
	TypeUnknown        Type = "unknown"
)

type Exposure string

const (
	ExposureDirect  Exposure = "exposed_direct"
	ExposureSpent   Exposure = "exposed_spent"
	ExposureHidden  Exposure = "hidden"
	ExposureNone    Exposure = "unspendable"
	ExposureUnknown Exposure = "unknown"
)

var (
	ErrEmptyScript = errors.New("empty scriptPubKey")
	ErrInvalidHex  = errors.New("invalid hex scriptPubKey")
)

type Result struct {
	Type         Type
	Exposure     Exposure
	Exposed      bool
	PubKeys      [][]byte
	RequiredSigs int
	TotalKeys    int
	Reason       string
}

type AddressReport struct {
	Address      string
	Network      addr.Network
	ScriptPubKey []byte
	Result
}

func ParseHex(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "0x")
	s = strings.TrimPrefix(s, "0X")
	if s == "" {
		return nil, ErrEmptyScript
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidHex, err)
	}
	return b, nil
}

func ClassifyAddress(raw string, spent bool) (AddressReport, error) {
	d, err := addr.Decode(raw)
	if err != nil {
		return AddressReport{}, err
	}
	res, err := Classify(d.ScriptPubKey, spent)
	if err != nil {
		return AddressReport{}, err
	}
	return AddressReport{
		Address:      d.Canonical,
		Network:      d.Network,
		ScriptPubKey: d.ScriptPubKey,
		Result:       res,
	}, nil
}

func Classify(spk []byte, spent bool) (Result, error) {
	if len(spk) == 0 {
		return Result{}, ErrEmptyScript
	}

	if spk[0] == 0x6a {
		return Result{
			Type:     TypeOpReturn,
			Exposure: ExposureNone,
			Reason:   "OP_RETURN data carrier output",
		}, nil
	}

	// P2PK: <33B or 65B pubkey> OP_CHECKSIG
	if pk, ok := parseP2PK(spk); ok {
		return Result{
			Type:     TypeP2PK,
			Exposure: ExposureDirect,
			Exposed:  true,
			PubKeys:  [][]byte{pk},
			Reason:   "raw secp256k1 public key embedded in P2PK scriptPubKey",
		}, nil
	}

	// P2TR (witness v1): OP_1 OP_PUSHBYTES_32 <32B x-only pubkey>
	if len(spk) == 34 && spk[0] == 0x51 && spk[1] == 0x20 {
		pk := append([]byte(nil), spk[2:34]...)
		return Result{
			Type:     TypeP2TR,
			Exposure: ExposureDirect,
			Exposed:  true,
			PubKeys:  [][]byte{pk},
			Reason:   "32-byte x-only public key embedded directly in Taproot output",
		}, nil
	}

	// P2WPKH (witness v0, 20B): OP_0 OP_PUSHBYTES_20 <hash160>
	if len(spk) == 22 && spk[0] == 0x00 && spk[1] == 0x14 {
		return hashProtected(TypeP2WPKH, spent, "witness v0 key hash"), nil
	}

	// P2WSH (witness v0, 32B): OP_0 OP_PUSHBYTES_32 <sha256>
	if len(spk) == 34 && spk[0] == 0x00 && spk[1] == 0x20 {
		return hashProtected(TypeP2WSH, spent, "witness v0 script hash"), nil
	}

	// P2PKH: OP_DUP OP_HASH160 OP_PUSHBYTES_20 <hash160> OP_EQUALVERIFY OP_CHECKSIG
	if len(spk) == 25 && spk[0] == 0x76 && spk[1] == 0xa9 && spk[2] == 0x14 && spk[23] == 0x88 && spk[24] == 0xac {
		return hashProtected(TypeP2PKH, spent, "P2PKH public key hash"), nil
	}

	// P2SH: OP_HASH160 OP_PUSHBYTES_20 <hash160> OP_EQUAL
	if len(spk) == 23 && spk[0] == 0xa9 && spk[1] == 0x14 && spk[22] == 0x87 {
		return hashProtected(TypeP2SH, spent, "P2SH redeem script hash"), nil
	}

	// Bare M-of-N multisig: OP_M <pk_1> ... <pk_N> OP_N OP_CHECKMULTISIG
	if m, n, pks, ok := parseBareMultisig(spk); ok {
		return Result{
			Type:         TypeBareMultisig,
			Exposure:     ExposureDirect,
			Exposed:      true,
			PubKeys:      pks,
			RequiredSigs: m,
			TotalKeys:    n,
			Reason:       fmt.Sprintf("%d-of-%d raw public keys embedded in bare multisig script", m, n),
		}, nil
	}

	// Future SegWit versions (v2..v16, program 2..40 bytes).
	if len(spk) >= 4 && len(spk) <= 42 && spk[0] >= 0x52 && spk[0] <= 0x60 && int(spk[1]) == len(spk)-2 {
		return Result{
			Type:     TypeWitnessUnknown,
			Exposure: ExposureUnknown,
			Reason:   fmt.Sprintf("witness v%d program (%d bytes)", spk[0]-0x50, spk[1]),
		}, nil
	}

	return Result{
		Type:     TypeUnknown,
		Exposure: ExposureUnknown,
		Reason:   "non-standard scriptPubKey",
	}, nil
}

func hashProtected(typ Type, spent bool, desc string) Result {
	if spent {
		return Result{
			Type:     typ,
			Exposure: ExposureSpent,
			Exposed:  true,
			Reason:   desc + " revealed on-chain by prior spend",
		}
	}
	return Result{
		Type:     typ,
		Exposure: ExposureHidden,
		Exposed:  false,
		Reason:   desc + " remains hidden until first spend",
	}
}

func isValidSECPubKey(pk []byte) bool {
	if len(pk) == 33 && (pk[0] == 0x02 || pk[0] == 0x03) {
		return true
	}
	if len(pk) == 65 && pk[0] == 0x04 {
		return true
	}
	return false
}

func parseP2PK(spk []byte) ([]byte, bool) {
	if len(spk) == 35 && spk[0] == 0x21 && spk[34] == 0xac {
		pk := spk[1:34]
		if isValidSECPubKey(pk) {
			return append([]byte(nil), pk...), true
		}
	}
	if len(spk) == 67 && spk[0] == 0x41 && spk[66] == 0xac {
		pk := spk[1:66]
		if isValidSECPubKey(pk) {
			return append([]byte(nil), pk...), true
		}
	}
	return nil, false
}

func parseBareMultisig(spk []byte) (int, int, [][]byte, bool) {
	if len(spk) < 37 || spk[len(spk)-1] != 0xae {
		return 0, 0, nil, false
	}
	mOp := spk[0]
	nOp := spk[len(spk)-2]
	if mOp < 0x51 || mOp > 0x60 || nOp < 0x51 || nOp > 0x60 {
		return 0, 0, nil, false
	}
	m := int(mOp - 0x50)
	n := int(nOp - 0x50)
	if m > n {
		return 0, 0, nil, false
	}

	off := 1
	end := len(spk) - 2
	pks := make([][]byte, 0, n)
	for off < end {
		pushLen := int(spk[off])
		if pushLen != 33 && pushLen != 65 {
			return 0, 0, nil, false
		}
		off++
		if off+pushLen > end {
			return 0, 0, nil, false
		}
		pk := spk[off : off+pushLen]
		if !isValidSECPubKey(pk) {
			return 0, 0, nil, false
		}
		pks = append(pks, append([]byte(nil), pk...))
		off += pushLen
	}
	if len(pks) != n {
		return 0, 0, nil, false
	}
	return m, n, pks, true
}
