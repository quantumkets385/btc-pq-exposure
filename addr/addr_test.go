package addr

import (
	"encoding/hex"
	"errors"
	"testing"
)

func TestDecodeValid(t *testing.T) {
	tests := []struct {
		name       string
		in         string
		wantNet    Network
		wantKind   Kind
		wantVer    int
		wantSpkHex string
	}{
		{
			name:       "mainnet_p2pkh_genesis",
			in:         "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
			wantNet:    Mainnet,
			wantKind:   KindP2PKH,
			wantVer:    -1,
			wantSpkHex: "76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac",
		},
		{
			name:       "mainnet_p2sh",
			in:         "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
			wantNet:    Mainnet,
			wantKind:   KindP2SH,
			wantVer:    -1,
			wantSpkHex: "a914b472a266d0bd89c13706a4132ccfb16f7c3b9fcb87",
		},
		{
			name:       "bip173_p2wpkh",
			in:         "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
			wantNet:    Mainnet,
			wantKind:   KindP2WPKH,
			wantVer:    0,
			wantSpkHex: "0014751e76e8199196d454941c45d1b3a323f1433bd6",
		},
		{
			name:       "bip173_p2wsh_testnet",
			in:         "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
			wantNet:    Testnet,
			wantKind:   KindP2WSH,
			wantVer:    0,
			wantSpkHex: "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262",
		},
		{
			name:       "bip350_p2tr",
			in:         "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
			wantNet:    Mainnet,
			wantKind:   KindP2TR,
			wantVer:    1,
			wantSpkHex: "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
		},
		{
			name:       "bip350_witness_v2_future",
			in:         "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs",
			wantNet:    Mainnet,
			wantKind:   KindWitnessExt,
			wantVer:    2,
			wantSpkHex: "5210751e76e8199196d454941c45d1b3a323",
		},
		{
			name:       "regtest_p2tr",
			in:         "bcrt1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqc8gma6",
			wantNet:    Regtest,
			wantKind:   KindP2TR,
			wantVer:    1,
			wantSpkHex: "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Decode(tc.in)
			if err != nil {
				t.Fatalf("Decode(%q) unexpected error: %v", tc.in, err)
			}
			if got.Network != tc.wantNet {
				t.Fatalf("network: got %q want %q", got.Network, tc.wantNet)
			}
			if got.Kind != tc.wantKind {
				t.Fatalf("kind: got %q want %q", got.Kind, tc.wantKind)
			}
			if got.WitnessVersion != tc.wantVer {
				t.Fatalf("witness version: got %d want %d", got.WitnessVersion, tc.wantVer)
			}
			if gotHex := hex.EncodeToString(got.ScriptPubKey); gotHex != tc.wantSpkHex {
				t.Fatalf("spk: got %s want %s", gotHex, tc.wantSpkHex)
			}
		})
	}
}

func TestDecodeInvalid(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		wantErr error
	}{
		{
			name:    "empty",
			in:      "",
			wantErr: ErrUnsupportedAddress,
		},
		{
			name:    "bad_base58_checksum",
			in:      "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb",
			wantErr: ErrInvalidChecksum,
		},
		{
			name:    "mixed_case_bech32",
			in:      "bc1Qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
			wantErr: ErrMixedCase,
		},
		{
			name:    "bip350_v1_with_bech32_checksum",
			in:      "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd",
			wantErr: ErrInvalidChecksum,
		},
		{
			name:    "bip350_v0_with_bech32m_checksum",
			in:      "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh",
			wantErr: ErrInvalidChecksum,
		},
		{
			name:    "invalid_v0_program_len",
			in:      "bc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqj9pecr",
			wantErr: ErrWitnessVersion,
		},
		{
			name:    "nonzero_padding",
			in:      "bc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqp0n4v93",
			wantErr: ErrInvalidBech32,
		},
		{
			name:    "invalid_v1_40b_program",
			in:      "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y",
			wantErr: ErrWitnessVersion,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Decode(tc.in)
			if err == nil {
				t.Fatalf("Decode(%q) expected error, got nil", tc.in)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Decode(%q) error = %v, want %v", tc.in, err, tc.wantErr)
			}
		})
	}
}
