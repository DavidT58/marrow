"""Name the node-to-client messages between a client and a node socket.

A transparent Unix socket proxy. It records only protocol versions, mini-protocol message
names, local state query names with their codes, and era names; never message content.
"""
import socket
import threading

import minicbor

ERAS = ("Byron", "Shelley", "Allegra", "Mary", "Alonzo", "Babbage", "Conway", "Dijkstra")
# Shelley-based ledger query tags: encodeShelleyQuery of ouroboros-consensus.
SHELLEY_QUERIES = (
    "GetLedgerTip", "GetEpochNo", "GetNonMyopicMemberRewards", "GetCurrentPParams",
    "GetProposedPParamsUpdates", "GetStakeDistribution", "GetUTxOByAddress", "GetUTxOWhole",
    "DebugEpochState", "GetCBOR", "GetFilteredDelegationsAndRewardAccounts", "GetGenesisConfig",
    "DebugNewEpochState", "DebugChainDepState", "GetRewardProvenance", "GetUTxOByTxIn",
    "GetStakePools", "GetStakePoolParams", "GetRewardInfoPools", "GetPoolState",
    "GetStakeSnapshots", "GetPoolDistr", "GetStakeDelegDeposits", "GetConstitution",
    "GetGovState", "GetDRepState", "GetDRepStakeDistr", "GetCommitteeMembersState",
    "GetFilteredVoteDelegatees", "GetAccountState", "GetSPOStakeDistr", "GetProposals",
    "GetRatifyState", "GetFuturePParams", "GetLedgerPeerSnapshot", "QueryStakePoolDefaultVote",
    "GetPoolDistr2", "GetStakeDistribution2", "GetMaxMajorProtocolVersion",
    "GetDRepDelegations", "GetStakePoolState", "GetLeiosCommittee")
# Ouroboros.Consensus.Ledger.Query: the queries outside the block query.
TOP_QUERIES = {1: "GetSystemStart", 2: "GetChainBlockNo", 3: "GetChainPoint",
               4: "DebugLedgerConfig"}
# Message names by (protocol, sent by the client, tag). QUIET ones add nothing to a trace.
MESSAGES = {
    (5, True, 0): "chainsync requestNext", (5, True, 4): "chainsync findIntersect",
    (5, False, 3): "chainsync rollBackward",
    (6, True, 0): "submit tx", (6, False, 1): "submit accepted", (6, False, 2): "submit rejected",
    (7, True, 0): "acquire point", (7, True, 8): "acquire tip",
    (7, True, 10): "acquire immutable tip", (7, True, 6): "reacquire point",
    (7, True, 9): "reacquire tip", (7, True, 11): "reacquire immutable tip",
    (7, True, 5): "release", (7, False, 2): "acquire failure",
    (9, True, 1): "mempool acquire", (9, True, 5): "mempool nextTx",
    (9, True, 7): "mempool hasTx", (9, True, 9): "mempool sizes",
    (9, True, 11): "mempool measures", (9, True, 3): "mempool release",
}
QUIET = {(5, True, 7), (6, True, 3), (7, True, 7), (9, True, 0), (5, False, 1), (5, False, 2),
         (5, False, 5), (5, False, 6), (7, False, 1), (7, False, 4), (9, False, 2),
         (9, False, 6), (9, False, 8), (9, False, 10), (9, False, 12)}


def shelley_query(query):
    tag = query[0]
    name = SHELLEY_QUERIES[tag] if tag < len(SHELLEY_QUERIES) else "unknown"
    if tag == 9:
        return f"GetCBOR({shelley_query(query[1])})"
    return f"{name}[{tag}]"


def query_name(query):
    """The name of a local state query, with its wire codes."""
    if query[0] != 0:
        return f"{TOP_QUERIES.get(query[0], 'unknown')}[top {query[0]}]"
    block = query[1]
    if block[0] == 0:  # QueryIfCurrent [era index, era query]
        era, inner = block[1]
        name = shelley_query(inner) if era else f"byron[{inner[0]}]"
        return f"{ERAS[era]}:{name}"
    if block[0] == 1:  # QueryAnytime GetEraStart, era index
        return f"Anytime:GetEraStart({ERAS[block[2]]})"
    return f"HardFork:{('GetInterpreter', 'GetCurrentEra')[block[1][0]]}[hf {block[1][0]}]"


def name_message(protocol, from_client, message):
    """The label of one message, or None for a message that needs none."""
    parts = minicbor.items(message, 0)
    tag = minicbor.value(message, parts[0][0])
    if protocol == 0:
        if from_client:
            versions = minicbor.value(message, parts[1][0])
            return f"handshake propose {sorted(v & 0x7fff for v in versions)}"
        if tag == 1:
            return f"handshake accept {minicbor.value(message, parts[1][0]) & 0x7fff}"
        return "handshake refused"
    key = (protocol, from_client, tag)
    if key == (7, True, 3):
        return f"query {query_name(minicbor.value(message, parts[1][0]))}"
    if key in ((6, True, 0), (9, True, 7)):  # [tag, [era index, transaction or its id]]
        era = minicbor.value(message, minicbor.items(message, parts[1][0])[0][0])
        return f"{MESSAGES[key]} {ERAS[era]}"
    if key in QUIET:
        return None
    return MESSAGES.get(key) or (f"protocol {protocol} {'client' if from_client else 'node'} "
                                 f"message {tag}")


class Connection:
    def __init__(self):
        self.events, self.lock = [], threading.Lock()
        self.stream = {True: bytearray(), False: bytearray()}
        self.messages = {}

    def feed(self, from_client, data):
        """Split the mux SDUs, then the CBOR messages of each mini-protocol."""
        stream = self.stream[from_client]
        stream += data
        while len(stream) >= 8 and len(stream) >= 8 + (length := int.from_bytes(stream[6:8], "big")):
            protocol = int.from_bytes(stream[4:6], "big") & 0x7fff
            # The bytes of a partial message and where its scan stopped.
            partial = self.messages.setdefault((from_client, protocol), [bytearray(), 0, [1]])
            buffer = partial[0]
            buffer += stream[8:8 + length]
            del stream[:8 + length]
            while buffer:
                end, partial[1], partial[2] = minicbor.scan(buffer, partial[1], partial[2])
                if end is None:
                    break
                message = bytes(buffer[:end])
                del buffer[:end]
                partial[1:] = 0, [1]
                label = name_message(protocol, from_client, message)
                if label:
                    with self.lock:
                        self.events.append(label)

    def summary(self):
        """The events in order, with runs of the same event counted."""
        with self.lock:
            events = list(self.events)
        out = []
        for event in events:
            if out and out[-1][0] == event:
                out[-1][1] += 1
            else:
                out.append([event, 1])
        return [event if count == 1 else f"{event} x{count}" for event, count in out]


class Proxy:
    def __init__(self, path, target):
        self.path, self.target = str(path), str(target)
        self.connections, self.errors = [], []
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(self.path)
        self.server.listen(64)
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                client, _ = self.server.accept()
            except OSError:
                return
            upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                upstream.connect(self.target)
            except OSError as error:
                self.errors.append(f"cannot connect to the target socket: {error.strerror}")
                client.close()
                upstream.close()
                continue
            connection = Connection()
            self.connections.append(connection)
            for source, sink, from_client in ((client, upstream, True), (upstream, client, False)):
                threading.Thread(target=self.pump, args=(source, sink, connection, from_client),
                                 daemon=True).start()

    def pump(self, source, sink, connection, from_client):
        try:
            while data := source.recv(1 << 16):
                try:  # record before forwarding: a reply then always finds its request here
                    connection.feed(from_client, data)
                except (ValueError, IndexError, KeyError, TypeError) as error:
                    self.errors.append(f"cannot decode a node-to-client message: {error!r}")
                sink.sendall(data)
        except OSError:
            pass
        finally:
            try:
                sink.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def mark(self):
        return len(self.connections)

    def since(self, mark):
        """The event lists of the connections opened since `mark`."""
        return [connection.summary() for connection in self.connections[mark:]]

    def close(self):
        self.server.close()
