"""Opt-in maker attestations for individual settled mainnet XBT fills."""

import hmac
import json
import re
import time
from bisect import bisect_right
from collections import defaultdict
from threading import Lock
from typing import NamedTuple

from basicswap.basicswap_util import BidStates
from basicswap.chainparams import Coins
from basicswap.util import TemporaryError

KIND = 30078  # NIP-78 application-specific data
TOPIC = "basicswap-swap-complete-v2"
HOUR = 3600
HISTORY = 7 * 24 * HOUR
QUOTES = {"BTC": Coins.BTC, "USDC_ARC": Coins.ARC, "XMR": Coins.XMR}


class Fill(NamedTuple):
    settled_at: int
    quote: str
    base_units: int
    quote_units: int
    maker_side: str | None = None


def coordinate(fill_id: str) -> str:
    return f"{TOPIC}:mainnet:{fill_id}"


def maker_fills(cursor, since, until, after):
    """Page by settlement time and bid ID, including ties at a page boundary."""
    rows = cursor.execute(
        """SELECT b.state_time, b.bid_id, o.coin_from, o.coin_to, o.bid_reversed,
                  b.amount, b.amount_to
           FROM bids b JOIN offers o ON o.offer_id=b.offer_id
           WHERE o.was_sent=1 AND b.was_received=1 AND COALESCE(b.was_sent,0)=0
             AND b.state=:done AND b.state_time>=:since AND b.state_time<:until
             AND (b.state_time,b.bid_id)>(:last_time,:last_bid)
             AND b.amount>0 AND b.amount_to>0
             AND ((o.coin_from=:xbt AND o.coin_to IN (:btc,:arc,:xmr))
               OR (o.coin_to=:xbt AND o.coin_from IN (:btc,:arc,:xmr)))
           ORDER BY b.state_time,b.bid_id LIMIT 8""",
        {
            "done": int(BidStates.SWAP_COMPLETED),
            "since": max(since, after[0]),
            "until": until,
            "last_time": after[0],
            "last_bid": after[1],
            "xbt": Coins.XBT,
            "btc": Coins.BTC,
            "arc": Coins.ARC,
            "xmr": Coins.XMR,
        },
    )
    for stamp, bid_id, source, dest, reverse, amount, other in rows:
        if reverse:
            amount, other = other, amount
        if source == Coins.XBT:
            quote_id, base, quoted = dest, amount, other
        else:
            quote_id, base, quoted = source, other, amount
        yield bid_id, Fill(
            stamp,
            next(symbol for symbol, coin in QUOTES.items() if coin == quote_id),
            base,
            quoted,
            "sell" if source == Coins.XBT else "buy",
        )


def make_report(key: bytes, bid_id: bytes, fill: Fill) -> dict:
    if fill.maker_side not in ("buy", "sell"):
        raise ValueError("A maker report requires the XBT side of the offer")
    fill_id = hmac.digest(
        key, TOPIC.encode("ascii") + b"/mainnet/" + bid_id, "sha256"
    ).hex()
    return {
        "kind": KIND,
        "created_at": fill.settled_at,
        "tags": [["d", coordinate(fill_id)], ["t", TOPIC]],
        "content": json.dumps(
            {
                "fill_id": fill_id,
                "settled_at": fill.settled_at,
                "pair": "XBT-" + fill.quote,
                "xbt_units": fill.base_units,
                "quote_units": fill.quote_units,
                "maker_side": fill.maker_side,
            },
            separators=(",", ":"),
        ),
    }


def preferred(candidate, current):
    # NIP-01 addressable events: newest time, then lowest event ID.
    if current is None:
        return True
    event_id, fill = candidate
    old_id, old_fill = current
    return (-fill.settled_at, event_id) < (-old_fill.settled_at, old_id)


class MarketReports:
    def __init__(self, authors):
        if (
            not isinstance(authors, list)
            or len(authors) > 16
            or any(
                not isinstance(key, str)
                or len(key) != 64
                or any(c not in "0123456789abcdef" for c in key)
                for key in authors
            )
        ):
            raise ValueError("market_authors must contain at most 16 hex public keys")
        self.authors = frozenset(authors)
        self.rows = {}
        self.lock = Lock()
        self.next_prune = 0

    def accept(self, event, verify, now):
        if event.get("pubkey") not in self.authors or event.get("kind") != KIND:
            return
        try:
            if len(event["content"]) > 512:
                return
            data = json.loads(event["content"])
            fill_id, stamp, pair = data["fill_id"], data["settled_at"], data["pair"]
            base, quoted = data["xbt_units"], data["quote_units"]
            if (
                not re.fullmatch(r"[0-9a-f]{64}", fill_id)
                or not isinstance(pair, str)
                or not pair.startswith("XBT-")
                or pair[4:] not in QUOTES
                or ("maker_side" in data and data["maker_side"] not in ("buy", "sell"))
                or type(stamp) is not int
                or not now - HISTORY <= stamp <= now
                or type(event["created_at"]) is not int
                or event["created_at"] != stamp
                or event["tags"] != [["d", coordinate(fill_id)], ["t", TOPIC]]
                or any(type(n) is not int or not 0 < n < 2**63 for n in (base, quoted))
                or not verify(event)
            ):
                return
        except (KeyError, TypeError, ValueError):
            return
        key = (event["pubkey"], fill_id)
        row = (event["id"], Fill(stamp, pair[4:], base, quoted, data.get("maker_side")))
        with self.lock:
            if now >= self.next_prune:
                self.rows = self._recent(now)
                self.next_prune = now + 60
            if preferred(row, self.rows.get(key)):
                self.rows[key] = row

    def _recent(self, now):
        return {k: v for k, v in self.rows.items() if v[1].settled_at >= now - HISTORY}

    def snapshot(self, now):
        with self.lock:
            return self._recent(now)


def publish_reports(swap, now):
    """Queue eligible fills on one transport. A restart replays the same event IDs."""
    from .client import signEvent, verifyEvent

    client = next(
        (n["client"] for n in swap.active_networks if n["type"] == "nostr"), None
    )
    if swap.chain != "mainnet" or client is None or not client.numConnected():
        return
    cursor = swap.openDB()
    try:
        # Serialize enqueue with opt-out, which uses the same database lock.
        since = swap.settings.get("market_sided_fill_publish_from")
        if type(since) is not int or not 0 < since < now:
            return
        for bid_id, fill in maker_fills(
            cursor, max(since, now - HISTORY), now, client.market_cursor
        ):
            event = signEvent(client.privkey, make_report(client.privkey, bid_id, fill))
            try:
                client.publishEvent(event)
            except TemporaryError:
                break  # Leave this fill for the next pass when the queue drains.
            client.market_cursor = (fill.settled_at, bid_id)
            client.market_reports.accept(event, verifyEvent, now)
    finally:
        swap.closeDB(cursor, commit=False)


def chart_history(swap, days, reference):
    """Insert a volume-weighted, chart-only composite at the close of each reported hour."""
    if not reference or swap.chain != "mainnet":
        return reference, 0
    now = int(time.time())
    reports = {}
    for net in swap.active_networks:
        if net["type"] == "nostr":
            for key, row in net["client"].market_reports.snapshot(now).items():
                if preferred(row, reports.get(key)):
                    reports[key] = row
    if not reports:
        return reference, 0

    def series(points):
        return sorted((t, p) for t, p in points if p > 0)

    def prior(points, stamp, max_age):
        idx = bisect_right(points, (stamp, float("inf"))) - 1
        if idx >= 0 and stamp - points[idx][0] <= max_age:
            return points[idx][1]

    quotes = {QUOTES[fill.quote] for _, fill in reports.values()}
    fx = swap.lookupHistoricalData(sorted(quotes), days=days)
    fx = {coin: series(points) for coin, points in fx.items()}
    reference = series(reference)
    hourly = defaultdict(lambda: [0, 0.0])
    for _, fill in reports.values():
        close = (fill.settled_at // HOUR + 1) * HOUR
        if close > now or close < now - days * 86400:
            continue
        conversion = prior(
            fx.get(QUOTES[fill.quote], []), fill.settled_at * 1000, 86400000
        )
        if conversion is not None:
            hourly[close * 1000][0] += fill.base_units
            hourly[close * 1000][1] += (
                fill.quote_units * conversion / (10_000 if fill.quote == "XMR" else 1)
            )
    combined = dict(reference)
    details = {}
    venue_hours = swap.xbt_price_history.nonkyc_hours() if hourly else {}
    for stamp, (units, usd_units) in hourly.items():
        if stamp not in venue_hours:
            continue
        venue_price, venue_volume = venue_hours[stamp]
        swap_volume = units / 100_000_000
        vwap = usd_units / units
        weight = swap_volume / (swap_volume + venue_volume)
        combined[stamp] = vwap * weight + venue_price * (1.0 - weight)
        details[stamp] = (vwap, swap_volume, venue_volume)
    return [
        ([t, p, *details[t]] if t in details else [t, p])
        for t, p in sorted(combined.items())
    ], len(details)
