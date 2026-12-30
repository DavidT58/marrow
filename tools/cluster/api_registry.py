"""Large-registry case of api_epoch.py. No key belongs to an added DRep.

The stock node accepts the private Conway genesis and produces the blocks. Stock Ogmios gives
all the mandates, stakes and delegators at the held point. With the chain still, keep four
Blockfrost scans of the same registry in progress. A fifth scan must get HTTP 429. Ordinary
requests must still work. Drop one scan, start a replacement and compare the complete pages.
"""
import contextlib
import http.client
import json
import select
import time

import api_switch
import cluster
import relay

ADDITIONAL = 16_384
METHOD = "queryLedgerState/delegateRepresentatives"
PATH = "/governance/dreps"
SCANS = 4


def populate(config):
    """More genesis records in the CLI's own format. Keep the two real DReps and delegations."""
    records = config["extraConfig"]["initialDReps"]["data"]
    template = next(iter(records.values()))
    for i in range(ADDITIONAL):
        records[f"keyHash-{i:056x}"] = template


def connection(stack, query):
    client = http.client.HTTPConnection("127.0.0.1", api_switch.BLOCKFROST_PORT, timeout=60)
    stack.callback(client.close)
    client.request("GET", "/api/v0" + PATH + query)
    return client


def answer(client):
    with client.getresponse() as response:
        return response.status, json.loads(response.read())


def readers():
    return int(relay.sync_metrics()["blockfrost_readers"])


def exercise(lab):
    lab.reach(5)
    with lab.quiet() as rest:
        (slot, block), _ = rest
        point = {"slot": slot, "id": block.hex()}
        if not lab.wait(lambda: lab.tip("relay") == rest, 120):
            raise cluster.Failure("the relay did not reach the held point")

        def current():
            status, tip = api_switch.get("/blocks/latest")
            return status == 200 and tip["hash"] == point["id"]

        if not lab.wait(current, 120):
            raise cluster.Failure("the history did not reach the held point")
        asked = [(METHOD, METHOD, {})]
        stock = lab.acquired(lab.stock_ogmios, point, asked)
        if not stock or not isinstance(stock[METHOD], list):
            raise cluster.Failure("stock Ogmios did not answer the full registry")
        rows = [row for row in stock[METHOD] if row["type"] == "registered"]
        if len(rows) != ADDITIONAL + 2:
            raise cluster.Failure(f"stock ledger has {len(rows)} registered DReps")
        target = lab.acquired(api_switch.BuiltIn(), point, asked)
        lab.check("Ogmios returns every DRep of the stock point", target == stock)
        # All registered credentials are genesis keys. First reference is in credential order.
        # The two predefined DReps of Ogmios have no reference on this private chain.
        rows.sort(key=lambda row: row["id"])
        ranked = sorted(rows, key=lambda row: -row["stake"]["ada"]["lovelace"])
        summary = {"slot": slot, "registered": len(rows)}
        lab.points["registry"] = summary

        def compare(label, response, wanted):
            status, page = response
            if not lab.check(f"{label}: a complete page", status == 200 and isinstance(page, list), status):
                return
            lab.check(f"{label}: the Blockfrost contract", not lab.misfits(PATH, status, page))
            received = [(row["hex"].removeprefix("22") if len(row["hex"]) == 58 else row["hex"],
                         row["amount"], row["retired"], row["expired"]) for row in page]
            expected = [(row["id"], str(row["stake"]["ada"]["lovelace"]), False, False) for row in wanted]
            lab.check(f"{label}: stake, identity, status and order", received == expected,
                      [len(received), len(expected)])

        query = "?retired=false&expired=false&order_by=amount&order=desc&count=100&page=2"
        with contextlib.ExitStack() as stack:
            waiting = [connection(stack, query) for _ in range(SCANS + 1)]
            ready = select.select([c.sock for c in waiting], [], [], 10)[0]
            if not ready:
                raise cluster.Failure("no reply to simultaneous scans")
            refused = next(c for c in waiting if c.sock in ready)
            waiting.remove(refused)
            status, body = answer(refused)
            lab.check("one excess scan gets HTTP 429", status == 429 and body.get("status_code") == 429,
                      status)
            summary["full"] = readers()
            lab.check("four history scans run together", summary["full"] == SCANS, summary["full"])
            started = time.monotonic()
            at_tip = current()
            summary["latest_ms"] = round((time.monotonic() - started) * 1000, 3)
            lab.check("a tip read finishes before the large reads", at_tip and readers() == SCANS)
            waiting.pop().close()
            if not lab.wait(lambda: readers() == SCANS - 1, 2):
                raise cluster.Failure("closing one client did not leave three scans")
            replacement = connection(stack, "?retired=false&order=desc&count=100&page=3")
            compare("replacement", answer(replacement), rows[::-1][200:300])
            for i, client in enumerate(waiting):
                compare(f"reader {i + 1}", answer(client), ranked[100:200])
        lab.check("all history readers released", readers() == 0)
        compare("no retirement", api_switch.get(PATH + "?retired=true"), [])
        last = (len(rows) - 1) // 100
        compare("last page", api_switch.get(PATH + f"?expired=false&count=100&page={last + 1}"),
                rows[last * 100:])
    lab.reach(slot + 2)
    lab.check("the relay follows the next blocks", lab.caught_up()[0] > slot)
