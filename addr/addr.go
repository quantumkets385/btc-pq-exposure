package addr

import (
	"errors"
	"fmt"
	"strings"
)

type Kind string

const (
	KindP2PKH      Kind = "p2pkh"
	KindP2SH       Kind = "p2sh"
	KindP2WPKH     Kind = "p2wpkh"
	KindP2WSH      Kind = "p2wsh"
	KindP2TR       Kind = "p2tr"
	KindWitnessExt Kind = "witness_unknown"
)

type Network string

const (
	Mainnet Network = "mainnet"
	Testnet Network = "testnet"
	Regtest Network = "regtest"
)

var (
	ErrUnsupportedAddress = errors.New("unsupported bitcoin address")
	ErrInvalidPayloadLen  = errors.New("invalid address payload length")
)

type Decoded struct {
	Raw            string
	Canonical      string
	Network        Network
	Kind           Kind
	WitnessVersion int
	Program        []byte
	ScriptPubKey   []byte
}

func Decode(raw string) (Decoded, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Decoded{}, ErrUnsupportedAddress
	}

	low := strings.ToLower(s)
	if strings.HasPrefix(low, "bc1") || strings.HasPrefix(low, "tb1") || strings.HasPrefix(low, "bcrt1") {
		return decodeBech32Address(s)
	}
	return decodeBase58Address(s)
}

func decodeBase58Address(s string) (Decoded, error) {
	ver, hash, err := decodeBase58Check(s)
	if err != nil {
		return Decoded{}, fmt.Errorf("base58check: %w", err)
	}
	if len(hash) != 20 {
		return Decoded{}, ErrInvalidPayloadLen
	}

	var net Network
	var kind Kind
	var spk []byte

	switch ver {
	case 0x00:
		net = Mainnet
		kind = KindP2PKH
		spk = buildP2PKH(hash)
	case 0x05:
		net = Mainnet
		kind = KindP2SH
		spk = buildP2SH(hash)
	case 0x6f:
		net = Testnet
		kind = KindP2PKH
		spk = buildP2PKH(hash)
	case 0xc4:
		net = Testnet
		kind = KindP2SH
		spk = buildP2SH(hash)
	default:
		return Decoded{}, ErrUnsupportedAddress
	}

	return Decoded{
		Raw:            s,
		Canonical:      s,
		Network:        net,
		Kind:           kind,
		WitnessVersion: -1,
		Program:        hash,
		ScriptPubKey:   spk,
	}, nil
}

func decodeBech32Address(s string) (Decoded, error) {
	hrp, ver, prog, err := decodeSegwit(s)
	if err != nil {
		return Decoded{}, fmt.Errorf("segwit: %w", err)
	}

	var net Network
	switch hrp {
	case "bc":
		net = Mainnet
	case "tb":
		net = Testnet
	case "bcrt":
		net = Regtest
	default:
		return Decoded{}, ErrUnsupportedAddress
	}

	var kind Kind
	switch {
	case ver == 0 && len(prog) == 20:
		kind = KindP2WPKH
	case ver == 0 && len(prog) == 32:
		kind = KindP2WSH
	case ver == 1 && len(prog) == 32:
		kind = KindP2TR
	default:
		kind = KindWitnessExt
	}

	return Decoded{
		Raw:            s,
		Canonical:      strings.ToLower(s),
		Network:        net,
		Kind:           kind,
		WitnessVersion: int(ver),
		Program:        prog,
		ScriptPubKey:   buildWitnessScript(ver, prog),
	}, nil
}

func buildP2PKH(hash20 []byte) []byte {
	spk := make([]byte, 25)
	spk[0] = 0x76 // OP_DUP
	spk[1] = 0xa9 // OP_HASH160
	spk[2] = 0x14 // push 20
	copy(spk[3:23], hash20)
	spk[23] = 0x88 // OP_EQUALVERIFY
	spk[24] = 0xac // OP_CHECKSIG
	return spk
}

func buildP2SH(hash20 []byte) []byte {
	spk := make([]byte, 23)
	spk[0] = 0xa9 // OP_HASH160
	spk[1] = 0x14 // push 20
	copy(spk[2:22], hash20)
	spk[22] = 0x87 // OP_EQUAL
	return spk
}

func buildWitnessScript(ver byte, prog []byte) []byte {
	spk := make([]byte, 2+len(prog))
	if ver == 0 {
		spk[0] = 0x00
	} else {
		// OP_1..OP_16 are 0x51..0x60.
		spk[0] = 0x50 + ver
	}
	spk[1] = byte(len(prog))
	copy(spk[2:], prog)
	return spk
}
