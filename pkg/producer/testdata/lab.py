#!/usr/bin/env python3
"""A private chain of one pool with disposable keys of the stock cardano-cli, for the real-signer
test of pkg/producer.

    python3 pkg/producer/testdata/lab.py OUT

OUT gets the genesis files and the node configuration (config/), Marrow's manifest
(manifest.json) and the pool's files (testnet/pools-keys/pool1/), with a second KES key and its
certificate of the next issue number (kes2.skey, opcert2.cert) for a rotation. Then run

    MARROW_PRODUCER_LAB=OUT MARROW_SIGNER=... MARROW_HEADERCHECK=... blood test pkg/producer

The network is tools/cluster's: Conway from genesis, k = 10, f = 0.5, epochs of 100 slots, with
KES periods of 50 slots. It reads the pinned stock release and Apex files of MARROW_CACHE.
"""
import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT / "tools" / name) for name in ("cluster", "reference")]
import cluster  # noqa: E402

MAGIC = 42
KES_SLOTS = 50


def main():
    out = Path(sys.argv[1]).resolve()
    out.mkdir(mode=0o700)
    os.umask(0o077)  # the signer refuses keys that others can read
    args = argparse.Namespace(producers=1, magic=MAGIC, conway_epoch=0, k=10, f=0.5, epoch=100, marrow=None)
    lab = cluster.Cluster(args, out, *cluster.pinned_inputs())
    lab.make_genesis()
    shelley = lab.config / "shelley-genesis.json"
    genesis = json.loads(shelley.read_bytes())
    genesis["slotsPerKESPeriod"] = KES_SLOTS
    shelley.write_text(json.dumps(genesis))
    lab.genesis["shelley"] = (shelley, lab.cli("hash", "genesis-file", "--genesis", shelley).strip())
    lab.write_node("relay", [])
    keys = out / "testnet/pools-keys/pool1"
    lab.cli("conway", "node", "key-gen-KES", "--verification-key-file", keys / "kes2.vkey",
            "--signing-key-file", keys / "kes2.skey")
    lab.cli("conway", "node", "issue-op-cert", "--kes-verification-key-file", keys / "kes2.vkey",
            "--cold-signing-key-file", keys / "cold.skey", "--operational-certificate-issue-counter-file",
            keys / "opcert.counter", "--kes-period", "0", "--out-file", keys / "opcert2.cert")
    (out / "manifest.json").write_text(json.dumps(lab.manifest()) + "\n")


if __name__ == "__main__":
    main()
