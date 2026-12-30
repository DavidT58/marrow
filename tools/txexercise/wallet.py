"""Disposable transactions for the private lab, built and signed with the stock cardano-cli of
the network's release, in its era. Keys and transaction files stay in the run's private tmpfs."""

import json
from typing import NamedTuple

import wire


TOKEN = "74657374"  # the asset name "test"
TOKEN_OUTPUT = 2_000_000  # lovelace with the minted token


class Output(NamedTuple):
    ref: str    # "txid#index"
    value: int  # lovelace
    key: str    # the signing key that spends it


class Tx(NamedTuple):
    label: str
    id: str
    cbor: bytes
    path: object  # the signed text envelope, for cardano-cli
    outputs: tuple  # Output, in order; the last one is the change


class Wallet:
    """One address whose outputs the run spends, and a second key that owns nothing."""

    def __init__(self, cli, folder, magic, fee, era):
        self.cli, self.folder, self.magic, self.fee, self.era = cli, folder, magic, fee, era
        folder.mkdir()
        self.built = 0
        self.made = {}  # id: every Tx built
        self.key = self.keys("wallet")
        self.other = self.keys("other")
        self.address = self.address_of(self.key)

    def keys(self, name):
        vkey, skey = self.folder / f"{name}.vkey", self.folder / f"{name}.skey"
        self.cli(self.era, "address", "key-gen", "--verification-key-file", vkey,
                 "--signing-key-file", skey)
        return skey

    def address_of(self, skey):
        return self.cli(self.era, "address", "build", "--payment-verification-key-file",
                        skey.with_suffix(".vkey"), "--testnet-magic", self.magic).strip()

    def build(self, label, inputs, outputs, *, change=None, ttl=None, not_before=None,
              metadata=0, sign_with=None):
        """A transaction that spends `inputs` (Output) into one output of each value of
        `outputs` at the wallet address, then the rest (less the fee) at `change` or the
        wallet address. `metadata` pads it with about that many bytes. `ttl` is the first slot
        in which it is not valid."""
        stem = self.stem()
        rest = sum(entry.value for entry in inputs) - sum(outputs) - self.fee
        if rest <= 0:
            raise ValueError(f"{label}: the inputs do not cover the outputs and the fee")
        argv = [self.era, "transaction", "build-raw"]
        for entry in inputs:
            argv += ["--tx-in", entry.ref]
        for value in outputs:
            argv += ["--tx-out", f"{self.address}+{value}"]
        argv += ["--tx-out", f"{change or self.address}+{rest}", "--fee", str(self.fee)]
        if ttl is not None:
            argv += ["--invalid-hereafter", str(ttl)]
        if not_before is not None:
            argv += ["--invalid-before", str(not_before)]
        if metadata:
            data = stem.with_suffix(".json")
            # A metadata string holds at most 64 bytes: each entry encodes in 66.
            data.write_text(json.dumps({"674": {"pad": ["p" * 64] * (metadata // 66)}}))
            argv += ["--metadata-json-file", str(data)]
        made = [(value, self.key) for value in outputs]
        made.append((rest, self.key if change is None else None))
        return self.signed(label, stem, argv, sign_with or inputs[0].key, made)

    def stem(self):
        self.built += 1
        return self.folder / f"tx{self.built}"

    def signed(self, label, stem, argv, key, outputs):
        """Build the body of `argv`, sign it with `key` and record it; `outputs` are the value
        and key of each of its outputs."""
        body, signed = stem.with_suffix(".body"), stem.with_suffix(".signed")
        self.cli(*argv, "--out-file", body)
        self.cli(self.era, "transaction", "sign", "--tx-body-file", body, "--signing-key-file",
                 key, "--testnet-magic", self.magic, "--out-file", signed)
        cbor = bytes.fromhex(json.loads(signed.read_text())["cborHex"])
        tx_id = wire.txid(cbor)
        self.made[tx_id] = Tx(label, tx_id, cbor, signed, tuple(
            Output(f"{tx_id}#{index}", value, key) for index, (value, key) in enumerate(outputs)))
        return self.made[tx_id]

    def minting(self, source, collateral, policy, script):
        """The arguments that mint one token of the Plutus `script` (a text envelope with policy
        id `policy`), from `source` and backed by `collateral`."""
        token = f"1 {policy}.{TOKEN}"
        return ["--tx-in", source.ref, "--tx-in-collateral", collateral.ref,
                "--tx-out", f"{self.address}+{TOKEN_OUTPUT}+{token}", "--mint", token,
                "--mint-script-file", str(script), "--mint-redeemer-value", "1"]

    def cost(self, source, collateral, policy, script, socket):
        """The (steps, memory) that the script needs, as cardano-cli evaluates it with the
        parameters and UTxO of the node at `socket`."""
        found = self.stem().with_suffix(".cost")
        self.cli(self.era, "transaction", "build", *self.minting(source, collateral, policy, script),
                 "--change-address", self.address, "--testnet-magic", self.magic,
                 "--socket-path", socket, "--calculate-plutus-script-cost", found)
        units = json.loads(found.read_text())[0]["executionUnits"]
        return units["steps"], units["memory"]

    def mint(self, label, source, collateral, policy, script, *, units, fee, pparams):
        """A transaction of `minting` that declares `units` (steps, memory) and pays `fee`."""
        stem = self.stem()
        rest = source.value - TOKEN_OUTPUT - fee
        argv = [self.era, "transaction", "build-raw",
                *self.minting(source, collateral, policy, script),
                "--mint-execution-units", f"({units[0]}, {units[1]})",
                "--tx-out", f"{self.address}+{rest}", "--fee", str(fee),
                "--protocol-params-file", str(pparams)]
        return self.signed(label, stem, argv, source.key,
                           [(TOKEN_OUTPUT, self.key), (rest, self.key)])
