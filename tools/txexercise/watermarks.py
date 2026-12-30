#!/usr/bin/env python3
"""The FIFO mempool watermarks of Dingo v0.103.3 (`plugins.mempool.config.capacity`,
`evictionWatermark`, `rejectionWatermark`) on `marrow serve`, in the closed lab of run.py.

    watermarks.py --marrow PREFIX [--node 10.5.3|10.1.4] [--keep DIR]

The relay has a capacity of 12001 retained bytes, an eviction watermark of 0.5 and a rejection
watermark of 0.9: a payment that takes the usage above 6000 bytes evicts, one that would take it
above 10800 is not admitted. A transaction is charged the CBOR it was submitted with plus the
CBOR of each output it produces. Metadata pads each payment to an exact charge, so the checks
stand on the thresholds to the byte. The stock cardano-cli builds and signs the payments from one
confirmed fan-out. Stock producers make blocks, but every TxSubmission2 path between them and the
relay is held until the end, so none of the relay's transactions reaches a block before that.
A payment over the rejection watermark must get Dingo's immediate infrastructure refusal, not
a ledger failure or a wait for a block.

The lab stops at the first failed check: each step starts from the pool that the one before left.
stdout and exit status as those of run.py.
"""

import json
import signal
import sys
import time

import run  # puts tools/cluster and tools/clients on the path
import cluster  # noqa: E402
import peers  # noqa: E402
import tap  # noqa: E402
import wire  # noqa: E402

CAPACITY = 12_001
EVICTION, REJECTION = 0.5, 0.9
EVICT_ABOVE, REFUSE_ABOVE = int(CAPACITY * EVICTION), int(CAPACITY * REJECTION)  # 6000, 10800
SETTINGS = run.DINGO_SETTINGS.format(capacity=CAPACITY) + (
    f"      evictionWatermark: {EVICTION}\n      rejectionWatermark: {REJECTION}\n")
WAITED = 3  # seconds allowed for a pressure reply
# Raw CBOR reason from Dingo v0.103.3, without the MsgRejectTx envelope.
UNAVAILABLE = b"\x78\x28local transaction submission unavailable"
BURIED = 4  # blocks over the fan-out: deeper than the short forks of this network
INBOUND = 4700  # the taps on the producers' own connections to the relay


class Mismatch(Exception):
    """A check failed: what follows expects the pool that it did not find."""


class Inbound(tap.Tap):
    """A tap on a producer's own connection to the relay. There the relay is the TCP server, also
    when it is the side of TxSubmission2 that has the transactions."""

    def of(self, tag, from_client):
        with self.lock:
            return [(at, message) for at, _, client, mode, message in self.messages
                    if client != from_client and mode == (0 if from_client else 1)
                    and message[0] == tag]


def padding(size):
    """Metadata strings whose CBOR array takes exactly `size` bytes, from 27 on."""
    for count in range(1 + size // 40):
        head = 1 if count < 23 else 2 if count < 255 else 3
        last = size - head - 40 * count - 2
        if 24 <= last <= 64:  # a string header of two bytes
            return ["p" * 38] * count + ["p" * last]
    raise ValueError(f"no metadata of {size} bytes")


def charged(txs):
    """The retained bytes of `txs`."""
    return sum(run.retained_bytes(tx.cbor) for tx in txs)


class Watermarks(run.Exercise):
    def write_node(self, name, ports, initiator_only=False):
        """Also hold what the producers and the reader send on their connections to the relay:
        over those a relay can give its pool to a node that it did not dial."""
        if name in self.producers:
            link = Inbound(INBOUND + self.producers.index(name), ports[0], f"{name}>relay")
            link.hold("client")
            self.taps[link.name] = link
            ports = [INBOUND + self.producers.index(name), *ports[1:]]
        written = super().write_node(name, ports, initiator_only)
        if name == "reader":
            self.taps["reader>relay"].hold("client")
        return written

    def run_argv(self, binary, name, port, config, topology):
        """run.py's launch; the relay's Dingo settings with the watermarks."""
        argv = super().run_argv(binary, name, port, config, topology)
        if binary == self.marrow_bin:
            (self.config / "dingo.yaml").write_text(SETTINGS)
        return argv

    def check(self, name, passed, **facts):
        super().check(name, passed, **facts)
        if not passed:
            raise Mismatch

    def report(self):
        report, checks = super().report()
        checks.pop("producers competed", None)  # no check here needs a fork
        return report, checks

    def drive(self):
        self.zero = time.monotonic() - (time.time() - self.start)
        self.local = run.LocalView("relay-local", str(self.socket("relay")), self.args.magic)
        try:
            self.fund()
            self.confirm_fan_out()
            self.pool_checks()
        except Mismatch:
            pass
        except cluster.NodeExit:
            cluster.log(json.dumps(self.evidence, default=str))
            raise
        except Exception as error:
            super().check("the lab ran to its end", False, error=f"{type(error).__name__}: {error}")
        finally:
            self.local.stop()
            for probe in self.probes.values():
                probe.close()
            if self.snapshot:
                self.snapshot.close()

    def confirm_fan_out(self):
        """Outputs on the chain, so that in the pool only the children below depend on another."""
        self.fan = self.wallet.build("fan-out", [self.funding], [100 * run.ADA] * 11)
        since = 0

        def buried():
            nonlocal since
            if places := self.positions().get(self.fan.id):
                return places[0][0] < len(self.local.snapshot()) - BURIED
            if time.monotonic() - since > 3:  # not given yet, or a fork removed its block
                for producer in self.producers:
                    if not self.has(producer, [self.fan.id])[1][0]:
                        self.send_tx(producer, self.fan)
                since = time.monotonic()
        self.until("the fan-out is buried", buried, 90, 0.1)
        self.until("the relay's pool is empty", lambda: not self.pool("relay")[2], 30)

    def payment(self, label, source, charge):
        """A payment of `source` (wallet.Output) to two outputs, padded to `charge` retained
        bytes."""
        wallet = self.wallet

        def built(size):
            stem = wallet.stem()
            data = stem.with_suffix(".json")
            data.write_text(json.dumps({"674": {"pad": padding(size)}}))
            value = source.value // 2
            rest = source.value - value - wallet.fee
            argv = [self.target.era, "transaction", "build-raw", "--tx-in", source.ref,
                    "--tx-out", f"{wallet.address}+{value}", "--tx-out", f"{wallet.address}+{rest}",
                    "--fee", str(wallet.fee), "--metadata-json-file", str(data)]
            return wallet.signed(label, stem, argv, source.key,
                                 [(value, wallet.key), (rest, wallet.key)])
        least = built(27)
        tx = built(27 + charge - charged([least]))
        if charged([tx]) != charge:
            raise cluster.Failure(f"{label} is charged {charged([tx])} bytes, not {charge}")
        return tx

    def offer(self, tx, wait=30):
        """What the relay does with a payment, including a Dingo capacity refusal."""
        with self.submission("relay") as session:
            session.submit(tx.cbor)
            try:
                answer = session.answer(wait)
            except ConnectionError:
                answer = None
        if answer is None:
            return "no answer", None
        if answer[0]:
            outcome = "accepted"
        else:
            outcome = "unavailable" if answer[1] == UNAVAILABLE else "refused"
        return outcome, run.described(answer)

    def admit(self, *txs):
        for tx in txs:
            outcome, answer = self.offer(tx)
            self.check(f"the relay accepts {tx.label}", outcome == "accepted", outcome=outcome,
                       answer=answer)

    def expect(self, name, pool, passed=True, **facts):
        """Check `passed`, and that a new snapshot of the relay holds exactly `pool`, oldest
        first, with the configured capacity."""
        _, sizes, ids = self.pool("relay")
        found = [self.wallet.made[tx_id] for tx_id in ids]
        self.check(
            name, passed and ids == [tx.id for tx in pool] and sizes[0] == CAPACITY
            and sizes[2] == len(pool), pool=[tx.label for tx in found],
            expected=[tx.label for tx in pool], charged=charged(found), sizes=sizes, **facts)

    def pool_checks(self):
        out, payment = self.fan.outputs, self.payment

        # Oldest first: a, b, c. x would evict its own parent; d spends the same output below the
        # watermark, so only the eviction can have refused x.
        a, b, c = (payment(name, out[i], size)
                   for i, (name, size) in enumerate((("a", 1000), ("b", 1200), ("c", 1400))))
        self.admit(a, b, c)
        self.expect("payments below the eviction watermark stay", [a, b, c])
        x = payment("x, child of a", a.outputs[0], 2600)
        outcome, answer = self.offer(x)
        self.expect("a payment whose parent the eviction would remove is refused and changes "
                    "nothing", [a, b, c], outcome == "refused", outcome=outcome, answer=answer)
        d = payment("d, child of a", a.outputs[0], 900)
        e = payment("e, child of d", d.outputs[0], 800)
        f = payment("f, child of c", c.outputs[0], EVICT_ABOVE - charged([a, b, c, d, e]))
        full = [a, b, c, d, e, f]
        self.admit(d, e, f)
        self.expect("usage equal to the eviction watermark evicts nothing", full)
        outcome, answer = self.offer(c, WAITED)
        self.expect("a pending transaction submitted again evicts nothing", full,
                    outcome=outcome, answer=answer)

        # Rejection comes before eviction, which here would make room for y.
        y = payment("y", out[3], REFUSE_ABOVE + 1 - charged(full))
        outcome, answer = self.offer(y, WAITED)
        self.expect("a payment one byte over the rejection watermark is not admitted and evicts "
                    "nothing", full, outcome == "unavailable", outcome=outcome, answer=answer)
        bigger = payment("larger than the rejection limit alone", out[3], REFUSE_ABOVE + 1)
        outcome, answer = self.offer(bigger, WAITED)
        self.expect("a payment above the standalone limit gets the same answer", full,
                    outcome == "unavailable", outcome=outcome, answer=answer)

        # z needs the pool at 4000 bytes or less: a and b, the oldest, go, and with a its
        # descendants d and e. b goes although a, d and e alone would free enough; c and its child
        # f stay.
        z = payment("z", out[4], 2000)
        held = self.snapshot = self.monitor("relay")
        held.acquire()
        sizes = held.sizes()
        self.admit(z)
        after = [c, f, z]
        self.expect("over the eviction watermark the oldest leave with their descendants, and no "
                    "more", after)
        gone = [a, b, d, e]
        kept = all(held.has(tx.id) for tx in full) and not held.has(z.id) and held.sizes() == sizes
        walked = held.walk()
        held.await_change()
        woken = held.acquired(5)
        now_has = [] if woken is None else [wire.txid(tx) for tx in held.walk()]
        self.check(
            "a snapshot held across the eviction keeps what it had, byte for byte, and "
            "MsgAwaitAcquire then shows the pool after it",
            kept and walked == [tx.cbor for tx in full] and now_has == [tx.id for tx in after]
            and not any(self.has("relay", [tx.id for tx in gone])[1]),
            held_had_all=kept, held_bytes_as_submitted=walked == [tx.cbor for tx in full],
            woken=woken is not None, then_held=[self.wallet.made[i].label for i in now_has])

        # A payment above the eviction watermark, at most the rejection watermark, empties the
        # pool and stays alone; one byte more is not admitted.
        y1 = payment("y1", out[5], REFUSE_ABOVE + 1 - charged(after))
        outcome, answer = self.offer(y1, WAITED)
        self.expect("one byte over the rejection watermark is not admitted, though eviction would "
                    "make room", after, outcome == "unavailable", outcome=outcome, answer=answer)
        w = payment("w", out[6], REFUSE_ABOVE - charged(after))
        self.admit(w)
        self.expect("a payment up to the rejection watermark, larger than the eviction watermark, "
                    "evicts all the others", [w])

        # The next payment evicts w. Then one byte over the eviction watermark evicts the oldest
        # one only, and j reaches the watermark exactly.
        g, h = payment("g", out[7], 1000), payment("h", out[8], 2000)
        i = payment("i", out[9], EVICT_ABOVE + 1 - charged([g, h]))
        j = payment("j", out[10], EVICT_ABOVE - charged([h, i]))
        self.admit(g)
        self.expect("a small payment evicts one that fills the pool past the watermark", [g])
        self.admit(h, i)
        self.expect("one byte over the eviction watermark evicts the oldest only", [h, i])
        self.admit(j)
        self.expect("usage back at the eviction watermark keeps all", [h, i, j])
        self.delivery([h, i, j], [a, b, c, x, d, e, f, y, bigger, z, y1, w, g])

    def delivery(self, survivors, others):
        """The producers, held back until now, learn of exactly the survivors, oldest first, and
        only those reach the chain."""
        links = [self.taps[name] for producer in self.producers
                 for name in (f"relay>{producer}", f"{producer}>relay")]
        quiet = not any(link.announced() for link in links)
        for link in links:
            link.release()
        ids = [tx.id for tx in survivors]
        self.included(ids, 120, resubmit=False)  # the producers must receive them from the relay
        self.until("an empty pool", lambda: self.pool("relay")[1][1:] == (0, 0), 15)
        told = [list(dict.fromkeys(tx for _, tx in link.announced())) for link in links]
        sent = {tx for link in links for _, tx in link.delivered()}
        seen = {tx for view in (self.local, self.observers[run.CONTROL])
                for block in list(view.blocks.values()) for tx in block["txs"]}
        found = self.positions()
        self.check(
            "the producers learn of exactly the surviving payments, oldest first, and no other "
            "one reaches a block",
            quiet and all(t == [tx for tx in ids if tx in t] for t in told)
            and set().union(*told) == set(ids) == sent and not seen & {tx.id for tx in others}
            and all(len(found[tx]) == 1 for tx in ids),
            announced_before_release=not quiet,
            announced={link.name: [self.wallet.made[tx].label for tx in t]
                       for link, t in zip(links, told)},
            others_in_a_block=[tx.label for tx in others if tx.id in seen],
            blocks={tx.label: found[tx.id][0][:2] for tx in survivors})


def main(argv):
    # run.main makes the network and starts itself again inside its namespaces: it takes this
    # script, its help and this class.
    run.__file__, run.__doc__, run.Exercise = __file__, __doc__, Watermarks
    return run.main([*argv, "--mode", "serve"])


if __name__ == "__main__":
    for signum in cluster.SIGNALS:
        signal.signal(signum, cluster.interrupt)
    try:
        sys.exit(main(sys.argv[1:]))
    except cluster.Stop as stop:
        sys.exit(128 + stop.signum)
