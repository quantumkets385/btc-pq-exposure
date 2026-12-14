package script

import (
	"encoding/hex"
	"errors"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := ParseHex(s)
	if err != nil {
		t.Fatalf("ParseHex(%q): %v", s, err)
	}
	return b
}

func TestClassifyScript(t *testing.T) {
	// Genesis block coinbase P2PK (uncompressed 65-byte key).
	genesisP2PK := "4104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac"
	compPK := "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
	compPK2 := "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
	bare2of2 := "5221" + compPK + "21" + compPK2 + "52ae"

	tests := []struct {
		name     string
		spkHex   string
		spent    bool
		wantType Type
		wantExp  Exposure
		wantFlag bool
		wantKeys int
	}{
		{
			name:     "p2pk_uncompressed_unspent",
			spkHex:   genesisP2PK,
			spent:    false,
			wantType: TypeP2PK,
			wantExp:  ExposureDirect,
			wantFlag: true,
			wantKeys: 1,
		},
		{
			name:     "p2pk_compressed_unspent",
			spkHex:   "21" + compPK + "ac",
			spent:    false,
			wantType: TypeP2PK,
			wantExp:  ExposureDirect,
			wantFlag: true,
			wantKeys: 1,
		},
		{
			name:     "p2tr_unspent_direct_exposure",
			spkHex:   "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
			spent:    false,
			wantType: TypeP2TR,
			wantExp:  ExposureDirect,
			wantFlag: true,
			wantKeys: 1,
		},
		{
			name:     "p2wpkh_unspent_hidden",
			spkHex:   "0014751e76e8199196d454941c45d1b3a323f1433bd6",
			spent:    false,
			wantType: TypeP2WPKH,
			wantExp:  ExposureHidden,
			wantFlag: false,
		},
		{
			name:     "p2wpkh_spent_exposed",
			spkHex:   "0014751e76e8199196d454941c45d1b3a323f1433bd6",
			spent:    true,
			wantType: TypeP2WPKH,
			wantExp:  ExposureSpent,
			wantFlag: true,
		},
		{
			name:     "p2wsh_unspent_hidden",
			spkHex:   "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262",
			spent:    false,
			wantType: TypeP2WSH,
			wantExp:  ExposureHidden,
			wantFlag: false,
		},
		{
			name:     "p2pkh_spent_exposed",
			spkHex:   "76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac",
			spent:    true,
			wantType: TypeP2PKH,
			wantExp:  ExposureSpent,
			wantFlag: true,
		},
		{
			name:     "p2sh_unspent_hidden",
			spkHex:   "a914b472a266d0bd89c13706a4132ccfb16f7c3b9fcb87",
			spent:    false,
			wantType: TypeP2SH,
			wantExp:  ExposureHidden,
			wantFlag: false,
		},
		{
			name:     "bare_multisig_2_of_2",
			spkHex:   bare2of2,
			spent:    false,
			wantType: TypeBareMultisig,
			wantExp:  ExposureDirect,
			wantFlag: true,
			wantKeys: 2,
		},
		{
			name:     "op_return",
			spkHex:   "6a0b68656c6c6f20776f726c64",
			spent:    false,
			wantType: TypeOpReturn,
			wantExp:  ExposureNone,
			wantFlag: false,
		},
		{
			name:     "witness_v2_unknown",
			spkHex:   "5210751e76e8199196d454941c45d1b3a323",
			spent:    false,
			wantType: TypeWitnessUnknown,
			wantExp:  ExposureUnknown,
			wantFlag: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, err := Classify(mustHex(t, tc.spkHex), tc.spent)
			if err != nil {
				t.Fatalf("Classify error: %v", err)
			}
			if res.Type != tc.wantType {
				t.Fatalf("type: got %q want %q", res.Type, tc.wantType)
			}
			if res.Exposure != tc.wantExp {
				t.Fatalf("exposure: got %q want %q", res.Exposure, tc.wantExp)
			}
			if res.Exposed != tc.wantFlag {
				t.Fatalf("exposed: got %v want %v", res.Exposed, tc.wantFlag)
			}
			if len(res.PubKeys) != tc.wantKeys {
				t.Fatalf("pubkeys: got %d want %d", len(res.PubKeys), tc.wantKeys)
			}
		})
	}
}

func TestClassifyAddress(t *testing.T) {
	rep, err := ClassifyAddress("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", false)
	if err != nil {
		t.Fatalf("ClassifyAddress p2tr: %v", err)
	}
	if !rep.Exposed || rep.Type != TypeP2TR || len(rep.PubKeys) != 1 {
		t.Fatalf("unexpected taproot report: %+v", rep)
	}
	wantXOnly := "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
	if got := hex.EncodeToString(rep.PubKeys[0]); got != wantXOnly {
		t.Fatalf("x-only pubkey: got %s want %s", got, wantXOnly)
	}

	repSafe, err := ClassifyAddress("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", false)
	if err != nil {
		t.Fatalf("ClassifyAddress p2wpkh: %v", err)
	}
	if repSafe.Exposed || repSafe.Exposure != ExposureHidden {
		t.Fatalf("expected hidden p2wpkh, got %+v", repSafe)
	}
}

func TestErrors(t *testing.T) {
	if _, err := Classify(nil, false); !errors.Is(err, ErrEmptyScript) {
		t.Fatalf("expected ErrEmptyScript, got %v", err)
	}
	if _, err := ParseHex("zz"); !errors.Is(err, ErrInvalidHex) {
		t.Fatalf("expected ErrInvalidHex, got %v", err)
	}
}
