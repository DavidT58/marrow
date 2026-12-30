"""The data API checks of `soak.py --api`.

The relay also serves Ogmios on 127.0.0.1:1337 and Blockfrost on 127.0.0.1:3030. While it runs,
every EVERY seconds a round asks three clients about the moving tip: Ogmios over HTTP, one
Ogmios WebSocket (an acquired ledger state and a short chain sync) and Blockfrost over HTTP.
Each answer is compared with the stock nodes' data at the block that it is about: their chains,
block bytes and state answers. The clients read what the soak's own transactions made; nothing
here builds or submits a transaction.

Each question ends with one outcome:
  ok           the stock data
  unavailable  no answer yet: connection refused, Blockfrost 503 or 429, Ogmios -32000
  moved        a chain switch removed the block that the question names
  stale        a tip older than the one that the relay had STALE seconds before the question
  wrong        another value, a block that no stock node had, or parts of two chains
  failed       no reply in time, a reply that does not parse, a closed connection

stale, wrong and failed fail the run. Any outcome but ok ends the round of that client, so a
round of a client is complete only with all its answers. A tip that the reference node never had
(the losing block of a slot battle) is checked as a tip and not for its state.
"""

import collections
import contextlib
import http.client
import itertools
import json
import time

import api_payments  # the ports, requests and answer forms of the built-in APIs
import ogmios  # the WebSocket client of tools/clients
import peers
import utxo

EVERY = 2  # seconds between two rounds
READY_LIMIT = 120  # seconds for a complete round after the start, a restart, a catch-up, the end
GAP_LIMIT = 60  # the longest time without a complete round of a client in a steady phase
MIN_ROUNDS = 3  # complete rounds of each client in a steady phase
STALE = 5.0  # seconds
RECORD_WAIT = 5  # seconds for an observer to record what an answer already names
WALK = 3  # blocks up to the tip that the chain sync reads
PAGE = 100  # rows of a Blockfrost page
CLIENTS = ("ogmios_http", "ogmios_websocket", "blockfrost")
BROKEN = (OSError, http.client.HTTPException, ogmios.ClientError, utxo.Bad, ValueError, KeyError,
          TypeError, IndexError)

RIGHT = "every API answer is current, of one chain and that of the stock data"
READY = "every API client answers completely in time after the start, each restart and at the end"
SERVED = "each steady phase got complete rounds of every API client, without a long gap"


class Miss(Exception):
    """Miss(outcome, why): a question that did not get the stock answer."""


class Ended(Exception):
    """A client's round stops: one of its questions is not ok."""


def units(coin, assets):
    """{unit: quantity}, with Blockfrost's unit names, of the columns of tools/state/utxo.py."""
    found = {"lovelace": coin}
    for entry in assets.split(",") if assets != "-" else ():
        asset, _, quantity = entry.partition("=")
        found[asset.replace(".", "")] = int(quantity)
    return found


def by_hex(found):
    """{ref: (address, units)} of an API answer, with each address as its ledger bytes in hex."""
    return {ref: (utxo.address_bytes(address).hex(), held)
            for ref, (address, held) in found.items()}


class Apis:
    """The API clients of a soak.Soak and what they found."""

    flags = ["--ogmios-port", str(api_payments.OGMIOS_PORT),
             "--blockfrost-port", str(api_payments.BLOCKFROST_PORT)]

    def __init__(self, soak):
        self.soak = soak
        self.addresses, self.rotation = [], None  # set by start(), when the wallets hold funds
        self.rounds, self.label, self.window = 0, None, None
        self.questions = collections.defaultdict(collections.Counter)
        self.outcomes, self.unavailable = collections.Counter(), collections.Counter()
        self.evidence, self.readiness = collections.Counter(), []

    # Rounds

    def start(self):
        self.addresses = [address for address, _ in self.soak.wallets.values()]
        self.rotation = itertools.cycle(self.soak.wallets.items())
        self.ready("start")

    def tick(self):
        if self.rotation and self.soak.every("api", EVERY):
            self.round(self.soak.phase)

    def round(self, label, expect=None):
        """One round of every client, at the relay's tip `expect` when the chain stands still;
        True when each got all its answers."""
        self.label, answered = label, 0
        for client in CLIENTS:
            try:
                compared = getattr(self, client)(expect)
            except Ended:
                continue
            answered += 1
            if compared and self.window is not None:
                entry, now = self.window[client], time.monotonic()
                entry["longest_gap_s"] = max(entry["longest_gap_s"], now - entry["last"])
                entry["last"] = now
                entry["complete_rounds"] += 1
        self.rounds += 1
        return answered == len(CLIENTS)

    def ready(self, label, expect=None):
        """Rounds until every client answers completely, for at most READY_LIMIT seconds."""
        began = time.monotonic()
        done = self.soak.until(
            lambda: self.soak.every("api_ready", 0.5) and self.round(label, expect),
            READY_LIMIT, f"complete API answers ({label})")
        seconds = round(time.monotonic() - began, 1)
        self.soak.verdict(READY, done, {"at": label, "waited_s": seconds,
                                        "unavailable": dict(self.unavailable.most_common(6))})
        self.readiness.append({"at": label, "cycle": len(self.soak.cycles),
                               "complete_after_s": seconds if done else None})

    def begin_steady(self):
        now = time.monotonic()
        self.window = {client: {"last": now, "complete_rounds": 0, "longest_gap_s": 0.0}
                       for client in CLIENTS}

    def end_steady(self):
        now, window, self.window = time.monotonic(), self.window, None
        report = {client: {"complete_rounds": entry["complete_rounds"],
                           "longest_gap_s": round(max(entry["longest_gap_s"],
                                                      now - entry["last"]), 1)}
                  for client, entry in window.items()}
        self.soak.verdict(SERVED, all(
            entry["complete_rounds"] >= MIN_ROUNDS and entry["longest_gap_s"] <= GAP_LIMIT
            for entry in report.values()), report)
        return report

    def brief(self):
        bad = sum(self.outcomes[name] for name in ("stale", "wrong", "failed"))
        return (f"api {self.rounds} rounds, {self.outcomes['unavailable']} unavailable, "
                f"{bad} bad")

    def report(self):
        return {"rounds": self.rounds, "outcomes": dict(self.outcomes),
                "questions": {kind: dict(counts)
                              for kind, counts in sorted(self.questions.items())},
                "unavailable": dict(self.unavailable), "ready": self.readiness,
                "evidence": dict(self.evidence)}

    # Outcomes

    @contextlib.contextmanager
    def ask(self, kind):
        """One question: its outcome is counted, and anything but ok ends the client's round."""
        try:
            yield
        except Miss as miss:
            self.note(kind, *miss.args)
        except ConnectionRefusedError:
            self.note(kind, "unavailable", "connection refused")
        except BROKEN as error:
            self.note(kind, "failed", f"{type(error).__name__}: {error}")
        else:
            self.note(kind, "ok")
            return
        raise Ended

    def note(self, kind, outcome, why=""):
        self.questions[kind][outcome] += 1
        self.outcomes[outcome] += 1
        if outcome == "unavailable":
            self.unavailable[f"{kind}: {why}"] += 1
        self.soak.verdict(RIGHT, outcome not in ("stale", "wrong", "failed"),
                          {"question": kind, "outcome": outcome, "why": why, "round": self.label})

    # The stock data

    def eventually(self, found, limit=RECORD_WAIT):
        """The first true result of `found` within `limit` seconds, else its last one."""
        deadline = time.monotonic() + limit
        while not (result := found()) and time.monotonic() < deadline:
            time.sleep(0.05)
        return result

    def stock(self):
        return [observer for name, observer in self.soak.observers.items() if name != "relay"]

    def newest(self):
        """The greatest block number on the chain of a stock node."""
        return max((chain[-1]["block"] for observer in self.stock()
                    if (chain := observer.snapshot())), default=0)

    def held_before(self, sent):
        """The number of the newest block that the relay had STALE seconds before `sent`."""
        relay = self.soak.observers["relay"]
        return next((facts["block"] for facts in reversed(relay.snapshot())
                     if relay.adopted[facts["hash"]][0] <= sent - STALE), 0)

    def left(self, header_hash):
        """Whether the relay's chain dropped `header_hash`: a switch explains a miss of it."""
        relay = self.soak.observers["relay"]
        return self.eventually(
            lambda: all(facts["hash"] != header_hash for facts in relay.snapshot()))

    def differs(self, why, header_hash):
        """A wrong answer about `header_hash`, unless a chain switch removed that block."""
        raise Miss("moved" if self.left(header_hash) else "wrong", why)

    def tip(self, slot, header_hash, sent, expect):
        """The facts of the stock block that an answer names as the tip."""
        if expect and header_hash != expect["hash"]:
            raise Miss("wrong", f"tip {header_hash}, not the relay's {expect['hash']}")
        facts = self.eventually(lambda: next(
            (found for observer in self.stock() if (found := observer.blocks.get(header_hash))),
            None))
        if not facts or facts["slot"] != slot:
            raise Miss("wrong", f"tip {header_hash} at slot {slot} is no block of a stock node")
        if facts["block"] < (had := self.held_before(sent)):
            raise Miss("stale", f"tip block {facts['block']}, the relay had {had} {STALE} s before")
        self.evidence["tips"] += 1
        return facts

    def chain_to(self, header_hash):
        """The hashes of the blocks from origin to `header_hash` as the reference node had
        them, or None when it never had that block."""
        reference = self.soak.observers["reference"]
        if not self.eventually(lambda: header_hash in reference.wire, 1):
            return None
        chain = [facts["hash"] for facts in reference.snapshot()]
        at = {known: i for i, known in enumerate(chain)}
        side = []  # the blocks that the reference node left, newest first
        while header_hash not in at:
            side.append(header_hash)
            header = peers.block_parts(reference.wire[header_hash])[1][0]
            if (previous := peers.decode(header)[0][0][2]) is None:
                return side[::-1]
            if (header_hash := previous.hex()) not in reference.wire:
                return None
        return chain[:at[header_hash] + 1] + side[::-1]

    def ledger(self, chain):
        """(unspent, made) after the blocks of `chain`: {(txid, index): output columns}."""
        unspent, made = {}, {}
        for header_hash in chain:
            for txid, inputs, outputs in self.soak.transactions(header_hash):
                for spent in inputs:
                    unspent.pop(spent, None)
                for index, output in enumerate(outputs):
                    unspent[txid, index] = made[txid, index] = output
        return unspent, made

    def wallet_outputs(self, chain):
        """{ref: (address, units)} of the wallets' outputs after `chain`: from the stock node's
        state answer at its last block when the soak has it, else from the blocks."""
        if state := self.soak.reference_states.get(chain[-1]):
            self.evidence["states_from_stock_queries"] += 1
            held = ((row[:2], row[2:]) for row in state.rows)
        else:
            self.evidence["states_from_stock_blocks"] += 1
            held = self.ledger(chain)[0].items()
        return {f"{txid}#{index}": (output[0], units(*output[1:3]))
                for (txid, index), output in held if output[0] in self.soak.wallets}

    def same_outputs(self, found, chains, switched=(), address=None):
        """`found` must be the stock outputs after one of `chains` (of `address` only, if
        given); `switched`: the blocks that a chain switch may have removed meanwhile."""
        for chain in chains:
            expected = {ref: value for ref, value in self.wallet_outputs(chain).items()
                        if address in (None, value[0])}
            if found == expected:
                self.evidence["output_sets"] += 1
                self.evidence["outputs"] += len(found)
                return
        differing = sorted(ref for ref in found.keys() | expected.keys()
                           if found.get(ref) != expected.get(ref))
        why = (f"{len(found)} outputs, stock {len(expected)}: " +
               json.dumps({ref: [found.get(ref), expected.get(ref)] for ref in differing[:3]}))
        raise Miss("moved" if any(map(self.left, switched)) else "wrong", why)

    def between(self, before, after, found, address=None):
        """Compare an output answer that came between the tips `before` and `after` with the
        stock outputs of each block from one to the other; False when there is no stock state."""
        chain = self.chain_to(after["hash"])
        if chain is None:
            self.evidence["tips_without_state"] += 1
            return False
        depth = min(max(0, after["block"] - before["block"]), len(chain) - 1)
        chains = [chain[:len(chain) - back] for back in range(depth + 1)]
        if before["hash"] not in chain and (other := self.chain_to(before["hash"])):
            chains.append(other)
        self.same_outputs(found, chains, (before["hash"], after["hash"]), address)
        return True

    # Ogmios

    def result(self, reply, at=None, status=200):
        """The result of a JSON-RPC reply; `at`: the block that the request named."""
        if status == 200 and isinstance(reply, dict) and "result" in reply:
            return reply["result"]
        code = api_payments.error_code(reply)
        if code == -32000:
            raise Miss("unavailable", "-32000")
        why = f"status {status}: {json.dumps(reply)[:600]}"
        if code in (1000, 2000) and at:  # no intersection, no such point to acquire
            self.differs(why, at)
        raise Miss("wrong", why)

    def post(self, method, params=None):
        status, reply = api_payments.ogmios_post(method, params)
        return self.result(reply, status=status)

    def ledger_tip(self, expect):
        sent = time.monotonic()
        point = self.post("queryLedgerState/tip")
        return self.tip(point["slot"], point["id"], sent, expect)

    def ogmios_http(self, expect):
        with self.ask("ogmios.network_tip"):
            sent = time.monotonic()
            point = self.post("queryNetwork/tip")
            self.tip(point["slot"], point["id"], sent, expect)
        with self.ask("ogmios.block_height"):
            sent = time.monotonic()
            height = self.post("queryNetwork/blockHeight")
            if height < (had := self.held_before(sent)):
                raise Miss("stale", f"height {height}, the relay had {had} {STALE} s before")
            if (expect and height != expect["block"]
                    or not self.eventually(lambda: self.newest() >= height)):
                raise Miss("wrong", f"height {height}, the relay's "
                           f"{expect and expect['block']}, the stock nodes' {self.newest()}")
        with self.ask("ogmios.ledger_utxo"):
            before = self.ledger_tip(expect)
            rows = self.post("queryLedgerState/utxo", {"addresses": self.addresses})
            after = self.ledger_tip(expect)
            compared = self.between(before, after, by_hex(api_payments.ogmios_utxo(rows)))
        return compared

    def ogmios_websocket(self, expect):
        with self.ask("ogmios.session"):
            session = ogmios.Session(api_payments.OGMIOS_PORT, timeout=60)
        with session:
            with self.ask("ogmios.acquire"):
                sent = time.monotonic()
                point = self.result(session.call("queryNetwork/tip"))
                tip = self.tip(point["slot"], point["id"], sent, expect)
                acquired = self.result(session.call("acquireLedgerState", {"point": point}),
                                       tip["hash"])
                if acquired != {"acquired": "ledgerState", "point": point}:
                    raise Miss("wrong", f"acquired {acquired}, not {point}")
            with self.ask("ogmios.acquired_state"):
                at = self.result(session.call("queryLedgerState/tip"))
                epoch = self.result(session.call("queryLedgerState/epoch"))
                if at != point or epoch != point["slot"] // self.soak.args.epoch:
                    raise Miss("wrong", f"acquired {point}: tip {at}, epoch {epoch}")
                rows = self.result(session.call("queryLedgerState/utxo",
                                                {"addresses": self.addresses}))
                if chain := self.chain_to(point["id"]):
                    self.same_outputs(by_hex(api_payments.ogmios_utxo(rows)), [chain])
            if chain is None:
                self.evidence["tips_without_state"] += 1
                return False
            with self.ask("ogmios.chain_sync"):
                self.walk(session, chain)
        return True

    def walk(self, session, chain):
        """A chain sync from WALK blocks below the end of `chain`: its blocks and their
        transactions as the stock node has them."""
        chain = chain[-WALK - 1:]
        blocks = self.soak.observers["reference"].blocks
        start = {"slot": blocks[chain[0]]["slot"], "id": chain[0]}
        found = self.result(session.call("findIntersection", {"points": [start]}), chain[0])
        back = self.result(session.call("nextBlock"))
        if (found["intersection"], back["direction"], back.get("point")) != (
                start, "backward", start):
            self.differs(f"chain sync from {start}: {found['intersection']}, then "
                         f"{back['direction']}", chain[0])
        for previous, header_hash in itertools.pairwise(chain):
            step = self.result(session.call("nextBlock"))
            if step["direction"] != "forward" or step["block"]["id"] != header_hash:
                self.differs(f"chain sync: {step['direction']} instead of {header_hash}",
                             header_hash)
            block, facts = step["block"], blocks[header_hash]
            found = [block["slot"], block["height"], block["ancestor"], [
                (tx["id"],
                 sorted(f"{i['transaction']['id']}#{i['index']}" for i in tx["inputs"]),
                 [(utxo.address_bytes(out["address"]).hex(), api_payments.units_of(out["value"]))
                  for out in tx.get("outputs", [])])
                for tx in block.get("transactions", [])]]
            expected = [facts["slot"], facts["block"], previous, [
                (txid, sorted(f"{spent}#{index}" for spent, index in inputs),
                 [(out[0], units(*out[1:3])) for out in outputs])
                for txid, inputs, outputs in self.soak.transactions(header_hash)]]
            if found != expected:
                raise Miss("wrong", f"block {header_hash}: {found} != {expected}")
            self.evidence["chain_sync_blocks"] += 1
            self.evidence["chain_sync_transactions"] += len(expected[3])

    # Blockfrost

    def get(self, path):
        """The JSON of one GET, None for a 404."""
        status, reply = api_payments.blockfrost(path)
        if status in (429, 503):
            raise Miss("unavailable", str(status))
        if status == 404:
            return None
        if status != 200:
            raise Miss("wrong", f"{path}: status {status}: {json.dumps(reply)[:600]}")
        return reply

    def pages(self, path):
        rows = []
        for page in itertools.count(1):
            found = self.get(f"{path}?page={page}") or []  # 404: never had an output
            rows += found
            if len(found) < PAGE:
                return rows

    def latest(self, expect):
        """(/blocks/latest, the facts of its stock block)."""
        sent = time.monotonic()
        if (block := self.get("/blocks/latest")) is None:
            raise Miss("wrong", "404 for /blocks/latest")
        return block, self.tip(block["slot"], block["hash"], sent, expect)

    def blockfrost(self, expect):
        blocks, length = self.soak.observers["reference"].blocks, self.soak.args.epoch
        with self.ask("blockfrost.latest_block"):
            block, tip = self.latest(expect)
            if chain := self.chain_to(tip["hash"]):
                facts = blocks[chain[-1]]
                expected = {"height": facts["block"], "epoch": facts["slot"] // length,
                            "epoch_slot": facts["slot"] % length, "tx_count": len(facts["txs"]),
                            "previous_block": chain[-2] if len(chain) > 1 else None}
                if differing := {key: [block.get(key), want] for key, want in expected.items()
                                 if block.get(key) != want}:
                    raise Miss("wrong", f"latest block {tip['hash']}: {differing}")
        if chain is None:
            self.evidence["tips_without_state"] += 1
            return False
        with self.ask("blockfrost.block_txs"):
            if (listed := self.get(f"/blocks/{tip['hash']}/txs")) != facts["txs"]:
                self.differs(f"/blocks/{tip['hash']}/txs: {listed} != {facts['txs']}", tip["hash"])
        if below := next((h for h in reversed(chain[:-1]) if blocks[h]["txs"]), None):
            self.transaction(chain, below)
        with self.ask("blockfrost.address_utxos"):
            address_hex, (address, _) = next(self.rotation)
            rows = self.pages(f"/addresses/{address}/utxos")
            _, after = self.latest(expect)
            compared = self.between(tip, after, by_hex(api_payments.blockfrost_utxo(rows)),
                                    address_hex)
        return compared

    def transaction(self, chain, header_hash):
        """The last transaction of the block `header_hash` of `chain`: its place and its
        inputs and outputs, against the stock blocks."""
        facts = self.soak.observers["reference"].blocks[header_hash]
        txid, inputs, outputs = self.soak.transactions(header_hash)[-1]
        with self.ask("blockfrost.tx"):
            found = self.get(f"/txs/{txid}") or {}
            got = [found.get(key) for key in ("hash", "block", "block_height", "slot")]
            if got != (want := [txid, header_hash, facts["block"], facts["slot"]]):
                self.differs(f"/txs/{txid}: {got} != {want}", header_hash)
        with self.ask("blockfrost.tx_utxos"):
            found = self.get(f"/txs/{txid}/utxos") or {"inputs": [], "outputs": []}
            made = self.ledger(chain)[1]  # not the genesis outputs: no value to compare then
            spent = by_hex(api_payments.blockfrost_utxo(found["inputs"]))
            known = {f"{t}#{i}": (out[0], units(*out[1:3]))
                     for t, i in inputs if (out := made.get((t, i)))}
            answer = [found.get("hash"), api_payments.blockfrost_inputs(found["inputs"]),
                      {ref: spent.get(ref) for ref in known},
                      by_hex(api_payments.blockfrost_made(txid, found["outputs"]))]
            stock = [txid, sorted((f"{t}#{i}", False, False) for t, i in inputs), known,
                     {f"{txid}#{i}": (out[0], units(*out[1:3])) for i, out in enumerate(outputs)}]
            if answer != stock:
                self.differs(f"/txs/{txid}/utxos: {answer} != {stock}", header_hash)
            self.evidence["transactions"] += 1
