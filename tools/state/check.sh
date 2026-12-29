#!/bin/sh
# The repeatable M3 reference check, on a build host from the repository root:
#   sh tools/state/check.sh TESTNET_DB MAINNET_DB [OUT_DIR]
# TESTNET_DB and MAINNET_DB are stopped Vector database directories; the lab only reads them.
# It needs the pinned inputs of tools/reference/reference.py (--fetch).
#
# A deeper Babbage point with assets, inline datums and reference scripts (about 2 minutes to
# replay once), not part of this check:
#   python3 tools/reference/reference.py --network vector-testnet --source TESTNET_DB \
#       --chunks 135 --timeout 900 -- python3 tools/state/utxo.py dump --out FILE
# The same commands with --node dingo give the Dingo answer; compare reports the difference.
set -eu
testnet=$1 mainnet=$2 out=${3:-$(mktemp -d)}
mkdir -p "$out"
export PYTHONDONTWRITEBYTECODE=1

python3 -m unittest discover -s tools/state

dump() { # NAME NETWORK SOURCE CHUNKS
    python3 tools/reference/reference.py --network "$2" --source "$3" --chunks "$4" -- \
        python3 tools/state/utxo.py dump --out "$out/$1.tsv"
}
dump testnet-3 vector-testnet "$testnet" 3
dump testnet-3-again vector-testnet "$testnet" 3
dump testnet-15 vector-testnet "$testnet" 15
dump mainnet-5 vector-mainnet "$mainnet" 5

echo "== the same point twice"
python3 tools/state/utxo.py compare "$out/testnet-3.tsv" "$out/testnet-3-again.tsv"
echo "== two points: the expected status is 1"
status=0
python3 tools/state/utxo.py compare --any-point "$out/testnet-3.tsv" "$out/testnet-15.tsv" ||
    status=$?
[ "$status" -eq 1 ]
echo "reference check passed; canonical files in $out"
