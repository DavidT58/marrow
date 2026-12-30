"""Disposable Conway transactions for the private lab, built and signed with the stock
cardano-cli. Keys and transaction files stay in the run's private tmpfs."""

import json
from typing import NamedTuple

import wire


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

    def __init__(self, cli, folder, magic, fee):
        self.cli, self.folder, self.magic, self.fee = cli, folder, magic, fee
        folder.mkdir()
        self.built = 0
        self.made = {}  # id: every Tx built
        self.key = self.keys("wallet")
        self.other = self.keys("other")
        self.address = self.address_of(self.key)

    def keys(self, name):
        vkey, skey = self.folder / f"{name}.vkey", self.folder / f"{name}.skey"
        self.cli("conway", "address", "key-gen", "--verification-key-file", vkey,
                 "--signing-key-file", skey)
        return skey

    def address_of(self, skey):
        return self.cli("conway", "address", "build", "--payment-verification-key-file",
                        skey.with_suffix(".vkey"), "--testnet-magic", self.magic).strip()

    def build(self, label, inputs, outputs, *, change=None, ttl=None, not_before=None,
              metadata=0, sign_with=None):
        """A transaction that spends `inputs` (Output) into one output of each value of
        `outputs` at the wallet address, then the rest (less the fee) at `change` or the
        wallet address. `metadata` pads it with about that many bytes. `ttl` is the first slot
        in which it is not valid."""
        self.built += 1
        stem = self.folder / f"tx{self.built}"
        rest = sum(entry.value for entry in inputs) - sum(outputs) - self.fee
        if rest <= 0:
            raise ValueError(f"{label}: the inputs do not cover the outputs and the fee")
        argv = ["conway", "transaction", "build-raw"]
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
        body = stem.with_suffix(".body")
        self.cli(*argv, "--out-file", body)
        signed = stem.with_suffix(".signed")
        self.cli("conway", "transaction", "sign", "--tx-body-file", body, "--signing-key-file",
                 sign_with or inputs[0].key, "--testnet-magic", self.magic, "--out-file", signed)
        cbor = bytes.fromhex(json.loads(signed.read_text())["cborHex"])
        tx_id = wire.txid(cbor)
        made = [(value, self.key) for value in outputs]
        made.append((rest, self.key if change is None else None))
        self.made[tx_id] = Tx(label, tx_id, cbor, signed, tuple(
            Output(f"{tx_id}#{index}", value, key) for index, (value, key) in enumerate(made)))
        return self.made[tx_id]
