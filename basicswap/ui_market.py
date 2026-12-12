# -*- coding: utf-8 -*-

# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Your side of a swap, and how it compared with the market when it started.

Two parts:

* snapshot: shortly after a bid appears (sent or received), record the USD
  prices of both coins from lookupFiatRates, the same source and cache the
  order book uses for its +/- market figure. Runs in its own thread so a slow
  price source never holds up swap processing.
* your_side: what you give, what you get, who started it, and the deal at the
  start, for the swap list, bid lists and bid page.
"""

import json
import threading
import time

from .chainparams import Coins

KV_PREFIX = "ui_mkt_"
SNAPSHOT_WINDOW = 30 * 60  # only bids this young get a snapshot
CHECK_SECONDS = 20

_running = threading.Lock()


def maybe_snapshot(swap_client, now: int) -> None:
    """Called from the main loop. Starts at most one snapshot thread."""
    if now - getattr(swap_client, "_ui_mkt_last", 0) < CHECK_SECONDS:
        return
    swap_client._ui_mkt_last = now
    if not _running.acquire(blocking=False):
        return

    def run():
        try:
            snapshot_new_bids(swap_client)
        except Exception as e:
            swap_client.log.debug(f"ui market snapshot: {e}")
        finally:
            _running.release()

    threading.Thread(target=run, name="ui-market-snapshot", daemon=True).start()


def snapshot_new_bids(swap_client) -> int:
    now = int(time.time())
    cursor = swap_client.openDB()
    try:
        rows = cursor.execute(
            "SELECT bids.bid_id, offers.coin_from, offers.coin_to FROM bids "
            "JOIN offers ON offers.offer_id = bids.offer_id "
            "WHERE bids.created_at > :since",
            {"since": now - SNAPSHOT_WINDOW},
        ).fetchall()
        todo = [
            (bid_id, int(cf), int(ct))
            for bid_id, cf, ct in rows
            if swap_client.getStringKV(KV_PREFIX + bid_id.hex(), cursor) is None
        ]
    finally:
        swap_client.closeDB(cursor, commit=False)
    if not todo:
        return 0

    coins = []
    for _, cf, ct in todo:
        for c in (cf, ct):
            try:
                coin = Coins(c)
            except ValueError:
                continue
            if coin not in coins:
                coins.append(coin)
    if not coins:
        return 0
    rates = swap_client.lookupFiatRates(coins, saved_ttl=300)
    src = "market (USD)"

    written = 0
    for bid_id, cf, ct in todo:
        pf, pt = rates.get(cf), rates.get(ct)
        if not pf or not pt:
            continue
        snap = {"at": now, "src": src, "px": {str(cf): pf, str(ct): pt}}
        swap_client.setStringKV(KV_PREFIX + bid_id.hex(), json.dumps(snap))
        written += 1
    return written


def _ticker(ci) -> str:
    try:
        return ci.display_ticker()
    except Exception:
        return ci.ticker()


def offer_amounts(bid_amount, bid_amount_to, bid_rate, reversed_, ci_from):
    """Bid amounts in the offer's direction, as js_active computes them."""
    if bid_amount_to is None and bid_rate is not None:
        bid_amount_to = (bid_amount * bid_rate + ci_from.COIN() - 1) // ci_from.COIN()
    if reversed_:
        return bid_amount_to or 0, bid_amount
    return bid_amount, bid_amount_to or 0


def your_side(
    swap_client,
    bid_id_hex: str,
    was_received: bool,
    coin_from,
    coin_to,
    amount_from: int,
    amount_to: int,
    cursor=None,
) -> dict:
    """amount_from/amount_to are in the offer's direction (coin_from is what
    the offer's maker gives). Positive deal_pct means what you got was worth
    more, at the market price when the swap started, than what you gave."""
    ci_from = swap_client.ci(coin_from)
    ci_to = swap_client.ci(coin_to)
    maker = bool(was_received)
    if maker:  # your offer; someone bid on it
        give = (int(coin_from), ci_from, amount_from)
        get = (int(coin_to), ci_to, amount_to)
    else:  # you bid on someone's offer
        give = (int(coin_to), ci_to, amount_to)
        get = (int(coin_from), ci_from, amount_from)

    give_amt = float(give[1].format_amount(give[2]))
    get_amt = float(get[1].format_amount(get[2]))
    out = {
        "role": "maker" if maker else "taker",
        "role_text": (
            "Your offer · they took it" if maker else "Their offer · you took it"
        ),
        "give_amount": give[1].format_amount(give[2]),
        "give_coin": give[1].coin_name(),
        "give_ticker": _ticker(give[1]),
        "get_amount": get[1].format_amount(get[2]),
        "get_coin": get[1].coin_name(),
        "get_ticker": _ticker(get[1]),
        "deal_pct": None,
    }
    if give_amt > 0 and get_amt > 0:
        out["swap_price"] = give_amt / get_amt  # give coin per get coin

    raw = swap_client.getStringKV(KV_PREFIX + bid_id_hex, cursor)
    if raw and give_amt > 0 and get_amt > 0:
        try:
            snap = json.loads(raw)
            px_give = float(snap["px"][str(give[0])])
            px_get = float(snap["px"][str(get[0])])
            out["deal_pct"] = round(
                ((get_amt * px_get) / (give_amt * px_give) - 1) * 100, 2
            )
            out["market_price"] = px_get / px_give  # give coin per get coin
            out["market_at"] = int(snap["at"])
            out["market_src"] = snap.get("src", "")
        except (KeyError, ValueError, TypeError, ZeroDivisionError):
            pass
    return out
