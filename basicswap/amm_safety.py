"""Accounting and state persistence for the packaged BasicSwap market maker."""

import json
from contextlib import contextmanager
import os
import tempfile
import time
from decimal import Decimal
from pathlib import Path

from basicswap.basicswap_util import BidStates, canExpireBidState, isFinalBidState


def amount(value):
    value = Decimal(str(value))
    if not value.is_finite() or value < 0:
        raise ValueError("Invalid AMM amount")
    return value


@contextmanager
def file_lock(path, blocking=True):
    import fcntl
    with open(path, "a") as lock:
        flags = fcntl.LOCK_EX if blocking else fcntl.LOCK_EX | fcntl.LOCK_NB
        fcntl.flock(lock, flags)
        yield


def save_config(path, value):
    with file_lock(str(path) + ".lock"):
        atomic_json(path, value)


def atomic_json(path, value):
    path = Path(path)
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as fp:
        tmp = fp.name
    try:
        with open(tmp, "w") as fp:
            json.dump(value, fp, indent=4, allow_nan=False)
            fp.flush()
            os.fsync(fp.fileno())
        os.replace(tmp, path)
        if os.name == "posix":
            fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
    finally:
        Path(tmp).unlink(missing_ok=True)


def store_state(path, state):
    # An empty path is a new instance only before this worker has persisted state.
    with open(str(path) + ".lock", "ab") as marker:
        if not os.fstat(marker.fileno()).st_size:
            marker.write(b"persisted\n")
            marker.flush()
            os.fsync(marker.fileno())
    state["amm_revision"] = state.get("amm_revision", 0) + 1
    # An intent must reach both copies before a network request is issued.
    atomic_json(str(path) + ".last", state)
    atomic_json(path, state)


def load_state(path):
    candidates = []
    seen = False
    for name in (path, str(path) + ".last"):
        if not os.path.exists(name):
            continue
        seen = True
        try:
            with open(name) as fp:
                value = json.load(fp)
            if not isinstance(value, dict):
                continue
            revision = value.get("amm_revision", 0)
            if revision or name == path:
                candidates.append((revision, value))
        except (OSError, ValueError):
            pass
    marker = Path(str(path) + ".lock")
    if not candidates and (seen or (marker.exists() and marker.stat().st_size)):
        raise ValueError("Cannot reconcile AMM state. Restore verified state before trading.")
    return max(candidates, key=lambda item: item[0])[1] if candidates else {}


def list_rows(api, endpoint, **filters):
    rows = []
    seen = set()
    key = "bid_id" if endpoint == "sentbids" else "offer_id"
    while True:
        page = api(endpoint, dict(filters, offset=len(rows), limit=25))
        if not isinstance(page, list):
            raise ValueError(f"{endpoint} unavailable")
        for row in page:
            if row[key] in seen:
                raise ValueError(f"{endpoint} changed during reconciliation")
            seen.add(row[key])
            rows.append(row)
        if len(page) < 25:
            return rows


def offer_book_rate(api, coin_from, coin_to, strategy):
    rows = list_rows(api, "offers", active="active", include_sent=False,
                     coin_from=coin_from, coin_to=coin_to)
    rates = []
    for row in rows:
        auto_accept = row.get("auto_accept_type", 0)
        if strategy == "accept_all" and auto_accept != 1:
            continue
        if strategy == "accept_known" and auto_accept not in (1, 2):
            continue
        if strategy not in ("accept_all", "accept_known", "none", "", None):
            continue
        rate = amount(row["rate"])
        if rate > 0:
            rates.append(rate)
    return float(min(rates)) if rates else None


def terminal(info):
    state = BidStates(info["bid_state_ind"])
    return (isFinalBidState(state) or state in (BidStates.XMR_SWAP_FAILED_REFUNDED, BidStates.XMR_SWAP_FAILED_SWIPED)
            or (canExpireBidState(state) and info["expired_at"] <= time.time()))


def eligible(api, offer, policy):
    identity = api("identities/" + offer["addr_from"])
    if not isinstance(identity, dict) or (identity and identity.get("address") != offer["addr_from"]):
        return False
    override = int(identity["automation_override"]) if identity else 0
    wins = int(identity["num_sent_bids_successful"]) if identity else 0
    losses = int(identity["num_sent_bids_failed"]) if identity else 0
    if override == 2 or (override != 1 and losses > 3 and losses > wins):
        return False
    if policy == "known_only":
        return override == 1 or wins > 0
    if policy == "auto_accept_only":
        return offer.get("auto_accept_type", offer.get("automation_strat_id")) == 1
    return policy == "all"


def commitments(api, coins, fee_for, multiplier):
    # The detailed API normalizes amounts for reverse adaptor-signature swaps.
    active = []
    for row in list_rows(api, "sentbids", with_available_or_active=True):
        info = api("bids/" + row["bid_id"])
        if not terminal(info):
            pay, receive = coins[info["coin_to"]], coins[info["coin_from"]]
            fee = fee_for(pay["id"], receive["id"], float(amount(info["amt_to"])), multiplier)
            if fee is None:
                raise ValueError("Fee for outstanding bid unavailable")
            active.append(dict(info, bid_id=row["bid_id"], reserved_fee=fee))
    return active


def committed(active, coin, side):
    return sum((amount(bid["amt_" + side]) + (amount(bid["reserved_fee"]) if side == "to" else 0) for bid in active
                if bid["coin_" + side] == coin), Decimal(0))


def offered(rows, coin):
    return sum((amount(row["amount_from"]) for row in rows if row["coin_from"] == coin), Decimal(0))


def bid_size(api, wallet, fee_for, offer, receive, pay, template, active, multiplier, reserved=0,
             spend_limit=None):
    rate = amount(offer["rate"])
    available = amount(offer["amount_from"])
    if not rate or not available:
        return None
    balance = wallet(pay["ticker"])
    field = {"Anon": "anon_balance", "Blind": "blind_balance"}.get(pay.get("variant"), "balance")
    funds = amount(balance[field]) - committed(active, pay["name"], "to") - reserved
    funds -= amount(template.get("min_coin_to_balance", 0))
    if spend_limit is not None:
        funds = min(funds, spend_limit)
    requested = available if template.get("use_balance_bidding") else amount(template["amount"])
    cap = min(available, requested)
    maximum = template.get("max_coin_from_balance", -1)
    if maximum > 0:
        held = wallet(receive["ticker"])
        owned = amount(held["balance"]) + amount(held.get("unconfirmed", 0))
        cap = min(cap, amount(maximum) - owned - committed(active, receive["name"], "from"))
    if funds <= 0 or cap <= 0:
        return None
    fee = fee_for(pay["id"], receive["id"], float(min(funds, cap * rate)), multiplier)
    if fee is None:
        return None
    cap = min(cap, (funds - amount(fee)) / rate)
    if cap <= 0:
        return None
    rounded = amount(api("validateamount", {"coin": receive["ticker"], "amount": format(cap, "f"),
                                            "method": "rounddown"}))
    if (not rounded or rounded > cap or rounded < amount(offer["min_bid_amount"])
            or rounded < amount(template["min_swap_amount"])
            or (not offer["amount_negotiable"] and rounded != available)
            or (not template.get("amount_variable", True) and rounded != requested)):
        return None
    return format(rounded, "f")
