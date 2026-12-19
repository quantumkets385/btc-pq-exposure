# btc-pq-exposure

Aggregate Bitcoin mainnet secp256k1 public-key exposure measurements at block
`979806` (`2026-12-12T11:41:58Z`) and a zero-dependency Go CLI for offline
address and `scriptPubKey` exposure classification.

A Bitcoin output is quantum-exposed when its raw secp256k1 public key is visible
on-chain: either embedded directly in the locking script (`P2PK`, `P2TR`
`bc1p`, bare `M-of-N` multisig) prior to any spend, or revealed in a witness or
`scriptSig` by a prior spend from a reused hash-protected address (`P2PKH`,
`P2SH`, `P2WPKH`, `P2WSH`).

## Dual-Metric Mainnet Summary (Block 979806, >= 0.002 BTC)

Because exchange cold wallets and custodians concentrate large balances on a
small number of addresses, the table below reports both the full exposed UTXO
set (`>= 0.002 BTC`) and the everyday cohort excluding all `584` addresses
holding `>= 1,000 BTC`. Structured data is in
`results/2026-12-12-mainnet-summary.json`.

| Cohort | Addresses | Address Share | BTC Exposed | BTC Share | Mean BTC | Median BTC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Full exposed set (`>= 0.002 BTC`) | `2,441,274` | `100.00%` | `6,423,098.36` | `100.00%` | `2.6310` | `0.0135` |
| Whales and custody (`>= 1,000 BTC`) | `584` | `0.02%` | `2,846,110.88` | `44.31%` | `4,873.4775` | `-` |
| Everyday exposed (`< 1,000 BTC`) | `2,440,690` | `99.98%` | `3,576,987.48` | `55.69%` | `1.4656` | `0.0135` |
| Canonical single-address set (excl. 586 bare multisig) | `2,440,688` | `99.98%` | `6,423,058.99` | `99.999%` | `2.6317` | `0.0135` |

Excluding `586` bare `M-of-N` multisig outputs (`39.37 BTC`, `0` whales) that
have no single canonical address encoding reconciles the full set
(`2,441,274`) to the canonical single-address set (`2,440,688`).

## Breakdown by Script Type

| Script Type | Addresses | Address Share | Total BTC | BTC Share | Everyday (<1,000 BTC) | Whales (>=1,000 BTC) | Unspent Direct-Key |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `P2WPKH` (`bc1q`) | `895,953` | `36.70%` | `2,160,374.34` | `33.63%` | `998,553.68` | `227` (`1,161,820.66`) | `0` |
| `P2PK` (legacy) | `35,536` | `1.46%` | `1,694,118.47` | `26.38%` | `1,690,885.30` | `1` (`3,233.17`) | `35,421` |
| `P2PKH` (`1...`) | `848,015` | `34.74%` | `977,758.99` | `15.22%` | `458,817.83` | `160` (`518,941.16`) | `0` |
| `P2WSH` (`bc1q`) | `21,478` | `0.88%` | `767,406.69` | `11.95%` | `63,363.68` | `74` (`704,043.01`) | `0` |
| `P2SH` (`3...`) | `199,039` | `8.15%` | `649,776.54` | `10.12%` | `222,927.26` | `108` (`426,849.27`) | `0` |
| `P2TR` (`bc1p`) | `440,667` | `18.05%` | `173,623.95` | `2.70%` | `142,400.35` | `14` (`31,223.60`) | `321,476` |
| `Bare Multisig` | `586` | `0.02%` | `39.37` | `0.00%` | `39.37` | `0` (`0.00`) | `93` |

Across the everyday `< 1,000 BTC` cohort, unspent direct-key outputs (`P2PK` +
unspent `P2TR` + `93` unspent bare multisig: `1,809,119.67 BTC`) exceed
spent-reveal reuse (`1,767,867.81 BTC`). Among `440,667` exposed Taproot
addresses, `321,476` (`72.95%`) have never spent an output.

## Balance Tiers

| Balance Tier (BTC) | Addresses | Address Share | BTC Exposed | BTC Share |
| --- | ---: | ---: | ---: | ---: |
| `0.002 - 0.01` | `1,059,391` | `43.40%` | `4,983.48` | `0.08%` |
| `0.01 - 0.1` | `851,478` | `34.88%` | `29,181.01` | `0.45%` |
| `0.1 - 1` | `381,184` | `15.61%` | `118,822.46` | `1.85%` |
| `1 - 10` | `97,294` | `3.99%` | `257,048.60` | `4.00%` |
| `10 - 100` | `47,614` | `1.95%` | `2,061,030.11` | `32.09%` |
| `100 - 1000` | `3,729` | `0.15%` | `1,105,921.83` | `17.22%` |
| `>= 1000` | `584` | `0.02%` | `2,846,110.88` | `44.31%` |

This repository publishes aggregate statistics and an offline verifier only. It
contains no plaintext address lists.

## Verifier CLI

`btc-pq-exposure` uses the Go standard library only (`go.mod` has zero external
dependencies). It implements Base58Check, Bech32 (BIP-173), Bech32m (BIP-350),
and offline `scriptPubKey` classification for `P2PK`, `P2PKH`, `P2SH`,
`P2WPKH`, `P2WSH`, `P2TR`, and bare `M-of-N` multisig outputs.

```sh
go test -race ./...
go run ./cmd/btc-pq-exposure -self-test
go run ./cmd/btc-pq-exposure -addr bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0
go run ./cmd/btc-pq-exposure -addr bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4 -spent
go run ./cmd/btc-pq-exposure -script 4104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac -json
```

## Ongoing Notes

Live field notes, updated chain measurements, and follow-up Bitcoin post-quantum experiments are posted first on X at [@quantum_ket](https://x.com/quantum_ket).

## License

MIT.
