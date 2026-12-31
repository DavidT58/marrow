module github.com/DavidT58/marrow/native/plutus

go 1.27.5

require (
	github.com/blinklabs-io/plutigo v0.13.5
	github.com/supranational/blst v0.3.14
)

require (
	github.com/bits-and-blooms/bitset v1.25.0 // indirect
	github.com/btcsuite/btcd/btcec/v2 v2.5.1 // indirect
	github.com/btcsuite/btcd/chaincfg/chainhash v1.2.0 // indirect
	github.com/btcsuite/btcd/chainhash/v2 v2.0.0 // indirect
	github.com/consensys/gnark-crypto v0.22.0 // indirect
	github.com/decred/dcrd/crypto/blake256 v1.1.0 // indirect
	github.com/decred/dcrd/dcrec/secp256k1/v4 v4.4.1 // indirect
	github.com/fxamacker/cbor/v2 v2.10.0 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

// scripts/plutus.sh writes .plutigo: the pinned plutigo, checked against go.sum, with plutigo.patch.
replace github.com/blinklabs-io/plutigo v0.13.5 => ./.plutigo
