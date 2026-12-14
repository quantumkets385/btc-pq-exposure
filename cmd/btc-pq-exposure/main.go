package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/quantumkets385/btc-pq-exposure/script"
)

type cliOutput struct {
	Input        string   `json:"input"`
	Network      string   `json:"network,omitempty"`
	ScriptType   string   `json:"script_type"`
	Exposure     string   `json:"exposure"`
	Exposed      bool     `json:"exposed"`
	ScriptPubKey string   `json:"script_pubkey"`
	PubKeys      []string `json:"pubkeys,omitempty"`
	RequiredSigs int      `json:"required_sigs,omitempty"`
	TotalKeys    int      `json:"total_keys,omitempty"`
	Reason       string   `json:"reason"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("btc-pq-exposure", flag.ContinueOnError)
	fs.SetOutput(stderr)

	addrFlag := fs.String("addr", "", "bitcoin address (base58check, bech32, or bech32m)")
	scriptFlag := fs.String("script", "", "hex-encoded scriptPubKey")
	spentFlag := fs.Bool("spent", false, "mark hash-protected output as previously spent")
	jsonFlag := fs.Bool("json", false, "print output as json")
	selfTest := fs.Bool("self-test", false, "verify built-in bitcoin exposure vectors")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *selfTest {
		if err := runSelfTest(); err != nil {
			fmt.Fprintf(stderr, "self-test failed: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, "self-test passed (5 vectors)")
		return 0
	}

	if (*addrFlag == "" && *scriptFlag == "") || (*addrFlag != "" && *scriptFlag != "") {
		fmt.Fprintln(stderr, "usage: btc-pq-exposure (-addr <address> | -script <hex>) [-spent] [-json] | -self-test")
		return 2
	}

	var out cliOutput
	if *addrFlag != "" {
		rep, err := script.ClassifyAddress(*addrFlag, *spentFlag)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		out = cliOutput{
			Input:        rep.Address,
			Network:      string(rep.Network),
			ScriptType:   string(rep.Type),
			Exposure:     string(rep.Exposure),
			Exposed:      rep.Exposed,
			ScriptPubKey: hex.EncodeToString(rep.ScriptPubKey),
			PubKeys:      encodeKeys(rep.PubKeys),
			RequiredSigs: rep.RequiredSigs,
			TotalKeys:    rep.TotalKeys,
			Reason:       rep.Reason,
		}
	} else {
		spk, err := script.ParseHex(*scriptFlag)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		res, err := script.Classify(spk, *spentFlag)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		out = cliOutput{
			Input:        hex.EncodeToString(spk),
			ScriptType:   string(res.Type),
			Exposure:     string(res.Exposure),
			Exposed:      res.Exposed,
			ScriptPubKey: hex.EncodeToString(spk),
			PubKeys:      encodeKeys(res.PubKeys),
			RequiredSigs: res.RequiredSigs,
			TotalKeys:    res.TotalKeys,
			Reason:       res.Reason,
		}
	}

	if *jsonFlag {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return 0
	}

	if out.Network != "" {
		fmt.Fprintf(stdout, "address:      %s (%s)\n", out.Input, out.Network)
	}
	fmt.Fprintf(stdout, "script_type:  %s\n", out.ScriptType)
	fmt.Fprintf(stdout, "exposure:     %s (exposed=%v)\n", out.Exposure, out.Exposed)
	fmt.Fprintf(stdout, "scriptPubKey: %s\n", out.ScriptPubKey)
	for i, pk := range out.PubKeys {
		fmt.Fprintf(stdout, "pubkey[%d]:    %s\n", i, pk)
	}
	fmt.Fprintf(stdout, "reason:       %s\n", out.Reason)
	return 0
}

func encodeKeys(pks [][]byte) []string {
	if len(pks) == 0 {
		return nil
	}
	out := make([]string, len(pks))
	for i, pk := range pks {
		out[i] = hex.EncodeToString(pk)
	}
	return out
}

func runSelfTest() error {
	// 1. Taproot unspent: direct x-only key exposure.
	r1, err := script.ClassifyAddress("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", false)
	if err != nil || !r1.Exposed || r1.Type != script.TypeP2TR || len(r1.PubKeys) != 1 {
		return fmt.Errorf("p2tr vector mismatch: err=%v rep=%+v", err, r1)
	}
	// 2. P2WPKH unspent: hidden behind HASH160.
	r2, err := script.ClassifyAddress("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", false)
	if err != nil || r2.Exposed || r2.Exposure != script.ExposureHidden {
		return fmt.Errorf("p2wpkh unspent vector mismatch: err=%v rep=%+v", err, r2)
	}
	// 3. P2WPKH spent: revealed by witness.
	r3, err := script.ClassifyAddress("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", true)
	if err != nil || !r3.Exposed || r3.Exposure != script.ExposureSpent {
		return fmt.Errorf("p2wpkh spent vector mismatch: err=%v rep=%+v", err, r3)
	}
	// 4. P2PKH spent: revealed by scriptSig.
	r4, err := script.ClassifyAddress("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", true)
	if err != nil || !r4.Exposed || r4.Type != script.TypeP2PKH {
		return fmt.Errorf("p2pkh vector mismatch: err=%v rep=%+v", err, r4)
	}
	// 5. Genesis P2PK coinbase: direct 65-byte pubkey exposure.
	spk, err := script.ParseHex("4104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac")
	if err != nil {
		return err
	}
	r5, err := script.Classify(spk, false)
	if err != nil || !r5.Exposed || r5.Type != script.TypeP2PK || len(r5.PubKeys[0]) != 65 {
		return fmt.Errorf("p2pk vector mismatch: err=%v res=%+v", err, r5)
	}
	return nil
}
