"""Fixed-rate readers of the built-in APIs over a change of branch or a restart, and the
verdicts on their reads: api_switch.py --load. The pacing and the records are api_load's.

A read is accepted when one chain at one tip gives the whole answer and that chain is not
older than an answer received before the read was sent; stale when only older chains give it;
mixed when no single chain gives it. A refusal (Blockfrost 429 or 503, Ogmios -32000, or no
answer while the node was down) is unavailable. failed is any other answer, or none at all
while the node was up. missed counts the turns of a reader's schedule that it skipped because
its previous read had not finished."""
import heapq
import http.client
import json
import time

import api_load
import clients_flow
import workload

COUNTS = ("sent", "accepted", "first branch", "replacement", "either", "stale", "mixed",
          "unavailable", "failed", "missed")


class Readers(api_load.Reading):
    """The clients of one surface. Each asks `kinds`, keys of `questions`, in turn, not more
    than `rate` times a second. A question's path is a Blockfrost path or an Ogmios (method,
    params)."""

    def __init__(self, api, questions, rate, kinds=None):
        super().__init__({"api": api, "rate": rate})
        self.questions, self.kinds = questions, kinds or list(questions)

    def start(self, asks):
        """One client for each (name, ask), their first turns spread over one period."""
        for n, (client, ask) in enumerate(asks):
            self.spawn(self.turns, client, ask, n / (len(asks) * self.spec["rate"]))

    def turns(self, client, ask, offset):
        last, asked = -1, 0

        def turn(n):
            nonlocal last, asked
            if n > last + 1:
                now = time.monotonic()
                self.records.append([client, None, now, now, "missed", n - last - 1])
            last = n
            kind = self.kinds[asked % len(self.kinds)]
            asked += 1
            self.attempt(client, kind, lambda: ask(kind))

        self.paced(1 / self.spec["rate"], offset, turn)

    def reply(self, kind, reply):
        """(outcome, value) of an Ogmios reply."""
        if "result" in reply:
            try:
                return "ok", self.questions[kind].read(reply["result"])
            except (KeyError, TypeError, ValueError, IndexError) as error:
                return "wrong", f"unreadable: {error!r}: {reply['result']}"
        if reply.get("error", {}).get("code") == api_load.UNAVAILABLE:
            return "unavailable", None
        return "wrong", reply.get("error")

    def websocket(self):
        """Ogmios on a connection that this client keeps, and opens again after a failure."""
        session = None

        def ask(kind):
            nonlocal session
            session = session or self.connect()
            try:
                return self.reply(kind, session.call(*self.questions[kind].path))
            except api_load.FAILURES:
                session.socket.close()
                session = None
                raise
        return ask

    def exchange(self, persistent):
        """(method, path, body) -> (status, body) over HTTP, on a kept or a new connection."""
        connection = http.client.HTTPConnection("127.0.0.1", self.port,
                                                timeout=api_load.TIMEOUT)

        def send(method, path, body=None):
            try:
                answer = api_load.exchange(connection, method, path, body)
            except api_load.FAILURES:
                connection.close()
                raise
            if not persistent:
                connection.close()
            return answer
        return send

    def post(self):
        """Ogmios over HTTP, a new connection for each request."""
        send = self.exchange(False)

        def ask(kind):
            method, params = self.questions[kind].path
            _, data = send("POST", "/", workload.rpc(method, kind, params))
            return self.reply(kind, json.loads(data))
        return ask

    def get(self, persistent, seen):
        """Blockfrost; `seen` (question, status, body) is what a 200 or 404 answer says."""
        send = self.exchange(persistent)

        def ask(kind):
            question = self.questions[kind]
            status, data = send("GET", "/api/v0" + question.path)
            if status in (429, 503):
                return "unavailable", status
            if status not in (200, 404):
                return "wrong", [status, data[:200].decode(errors="replace")]
            return "ok", seen(question, status, json.loads(data))
        return ask

    def held(self, session):
        """Ogmios on a session that acquired a ledger state, which the reads must keep."""
        def ask(kind):
            got = clients_flow.answer(session, *self.questions[kind].path)
            refused = isinstance(got, dict) and "error" in got
            return self.reply(kind, got if refused else {"result": got})
        return ask


def ogmios_readers(questions, rate):
    """Two clients on kept WebSockets and one that posts, all started."""
    readers = Readers("ogmios", questions, rate)
    readers.start([("websocket-0", readers.websocket()), ("websocket-1", readers.websocket()),
                   ("http", readers.post())])
    return readers


def blockfrost_readers(routes, rate, seen, often):
    """Two persistent clients and one that reconnects, all started; `often`, a route, is
    every other read."""
    kinds = [kind for name in routes if name != often for kind in (often, name)]
    readers = Readers("blockfrost", routes, rate, kinds)
    readers.start([("persistent-0", readers.get(True, seen)),
                   ("persistent-1", readers.get(True, seen)),
                   ("reconnecting", readers.get(False, seen))])
    return readers


def held_reader(session, questions, rate):
    """One client that reads the state that `session` acquired, started."""
    readers = Readers("ogmios", questions, rate)
    readers.start([("held", readers.held(session))])
    return readers


def verdicts(records, truths, older, switched=None, down=None):
    """(counts, the first bad reads) of one surface's records, [client, question, sent,
    received, outcome, value]. truths: {question: [the right answer of each real chain, from
    the oldest]}; only the chains from index `older` on may be answered, and after `switched`
    not the one at `older`. No answer while the node was down, (from, until), is
    unavailable. So is none to the first read of a client after it: a client notices only then
    that the stop closed its kept connection, and a fast start can be over before."""
    counts = dict.fromkeys(COUNTS, 0)
    floor, answered, bad = older, [], []  # answered: (received, its oldest chain)
    asked = set()  # the clients that read since the node stopped
    for client, kind, sent, received, outcome, value in sorted(records, key=lambda r: r[2]):
        if outcome == "missed":
            counts["missed"] += value
            continue
        counts["sent"] += 1
        while answered and answered[0][0] < sent:  # a read that ended before this one began
            floor = max(floor, heapq.heappop(answered)[1])
        if outcome == "ok":
            chains = truths[kind]
            fits = [i for i, truth in enumerate(chains) if truth == value]
            least = max(floor, older + 1) if switched is not None and sent >= switched else floor
            current = [i for i in fits if i >= least]
            outcome = "accepted" if current else "stale" if fits else "mixed"
            if current:
                heapq.heappush(answered, (received, current[0]))
                if len(chains) - older > 1:  # the first branch or the replacement
                    new = [i for i in fits if i >= older]
                    counts["first branch" if new[-1] == older else
                           "replacement" if new[0] > older else "either"] += 1
        elif outcome == "failed" and down and received >= down[0] and (
                sent <= down[1] or client not in asked):
            outcome = "unavailable"
        if down and sent >= down[0]:
            asked.add(client)
        outcome = "failed" if outcome == "wrong" else outcome
        counts[outcome] += 1
        if outcome in ("stale", "mixed", "failed") and len(bad) < 3:
            bad.append({"client": client, "question": kind, "read": outcome, "answer": value})
    return counts, bad
