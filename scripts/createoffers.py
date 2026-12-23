#!/usr/bin/env python
# -*- coding: utf-8 -*-

# Copyright (c) 2023-2024 tecnovert
# Copyright (c) 2024-2025 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""
Create offers

{
    "min_seconds_between_offers": Add a random delay between creating offers between min and max, default 60.
    "max_seconds_between_offers": ^, default "min_seconds_between_offers" * 4
    "min_seconds_between_bids": Add a random delay between creating bids between min and max, default 60.
    "max_seconds_between_bids": ^, default "min_seconds_between_bids" * 4
    "wallet_port_override": Used for testing.
    "prune_state_delay": Seconds between pruning old state data, set to 0 to disable pruning.
    "main_loop_delay": Seconds between main loop iterations.
    "rate_max_age_seconds": Oldest oracle price in seconds the AMM uses (60-3600, default 120); older prices make the node fetch.
    "prune_state_after_seconds": Seconds to keep old state data for.
    "auth": Basicswap API auth string, e.g., "admin:password". Ignored if client auth is not enabled.
    "offers": [
        {
            "name": Offer template name, eg "Offer 0", will be automatically renamed if not unique.
            "coin_from": Coin you send.
            "coin_to": Coin you receive.
            "amount": Amount to create the offer for.
            "minrate": Rate below which the offer won't drop.
            "ratetweakpercent": modify the offer rate from the fetched value, can be negative.
            "amount_variable": bool, bidder can set a different amount
            "address": Address offer is sent from. "static" creates one address on the first post and saves it to the template, "auto" (default) generates a new address per offer.
            "min_coin_from_amt": Won't generate offers if the wallet would drop below min_coin_from_amt.
            "offer_valid_seconds": Seconds that the generated offers will be valid for.
            "automation_strategy": Auto accept bids setting - "accept_all", "accept_known", or "none" (default: "accept_all")
            "adjust_rates_based_on_market": Per-offer setting to adjust rates based on existing market offers (default: false)
            "amount_step": REQUIRED - Offer size increment for privacy. Must be between coin_from's minimum amount and "amount".
                          This prevents revealing exact wallet balance by creating stepped offers.
                          Example: 150 LTC balance, 100 LTC offer, 5 LTC increment, 76 LTC min balance = creates 70 LTC offer.
                          Without this, partial fills would reveal your exact remaining balance.

            # Optional
            "enabled": Set to false to ignore offer template.
            "swap_type": Type of swap, defaults to "adaptor_sig"
            "lock_hours": Contract lock period in hours. One of 4, 8, 12 or 24 (default: 4).
            "min_swap_amount": Sets "amt_bid_min" on the offer, minimum purchase quantity when offer amount is variable.
            "revoke_drift_percent": Revoke and repost a live offer when its rate differs from the current template rate by more than this percent (minimum 0.5), 0 disables (default: the larger of "ratetweakpercent" and 1, or 0 for "static", "only" and "minrate" rate modes).
        },
        ...
    ],
    "bids": [
        {
            "name": Bid template name, must be unique, eg "Bid 0", will be automatically renamed if not unique.
            "coin_from": Coin you receive.
            "coin_to": Coin you send.
            "amount": amount to bid.
            "max_rate": Maximum rate for bids.
            "min_coin_to_balance": Won't send bids if wallet amount of "coin_to" would drop below.
            "offers_to_bid_on": Which offers to bid on - "all", "auto_accept_only", or "known_only" (default: "all")

            # Optional
            "enabled": Set to false to ignore bid template.
            "max_concurrent": Maximum number of bids to have active at once, default 1.
            "amount_variable": Can send bids below the set "amount" where possible if true.
            "max_coin_from_balance": Won't send bids if wallet amount of "coin_from" would be above.
            "address": Address bid is sent from. "auto" (default) reuses the address last bid from to the offer's maker, or a new address if none; -1 always uses a new address.
            "use_balance_bidding": If true, calculates bid amount as (wallet_balance - offer_min_amount) instead of using template amount.
        },
        ...
    ]
}

"""

from decimal import Decimal
from basicswap import amm_safety as safety
from basicswap.util import format_amount, make_int
from basicswap.basicswap_util import BidStates

import argparse
import json
import math
import os
import random
import shutil
import signal
import sys
import threading
import time
import traceback
import uuid
import urllib
import urllib.error
import base64
from urllib.request import urlopen

__version__ = "0.5.3"

delay_event = threading.Event()
shutdown_in_progress = False
coins_map = {}
read_json_api = None
read_json_api_wallet = None
_wallet_info_cache = {}
_fee_reserve_cache = {}


def revoke_offer(offer_id, args, refuse_if_negotiating: bool = False) -> bool:
    result = read_json_api(
        f"revokeoffer/{offer_id}", {"refuse_if_negotiating": refuse_if_negotiating}
    )
    if args.debug:
        print("revokeoffer", result)
    error = result.get("error") if isinstance(result, dict) else None
    if error:
        print(f"Offer {offer_id} not revoked: {error}")
        return False
    return isinstance(result, dict) and result.get("revoked_offer") == offer_id


def get_wallet_info(coin_ticker):
    if coin_ticker not in _wallet_info_cache:
        _wallet_info_cache[coin_ticker] = read_json_api_wallet(f"wallets/{coin_ticker}")
    return _wallet_info_cache[coin_ticker]


def get_fee_reserve(coin_from_id, coin_to_id, amount, multiplier):
    key = (coin_from_id, coin_to_id, amount)
    if key not in _fee_reserve_cache:
        est = read_json_api(
            "offerfeeestimate",
            {"coin_from": coin_from_id, "coin_to": coin_to_id, "amount": amount},
        )
        fee = est.get("fee") if isinstance(est, dict) else None
        _fee_reserve_cache[key] = None if fee is None else float(fee) * multiplier
    return _fee_reserve_cache[key]


DEFAULT_CONFIG_FILE: str = "createoffers.json"
DEFAULT_STATE_FILE: str = "createoffers_state.json"

# Contract lock period options offered in the AMM GUI, in hours.
VALID_LOCK_HOURS: tuple = (4, 8, 12, 24)
DEFAULT_LOCK_HOURS: int = 4
MIN_REVOKE_DRIFT_PERCENT: float = 0.5

def post_req(url: str, json_data=None, auth_header_val=None):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    if auth_header_val:
        req.add_header("Authorization", auth_header_val)
    if json_data is not None:
        req.add_header("Content-Type", "application/json; charset=utf-8")
        post_bytes = json.dumps(json_data).encode("utf-8")
        req.add_header("Content-Length", len(post_bytes))
    else:
        post_bytes = None
    return urlopen(req, data=post_bytes, timeout=300)


def make_json_api_func(host: str, port: int, auth_string: str = None):
    host = host
    port = port
    _auth_header_val = None
    _auth_required_confirmed = False
    if auth_string:
        try:
            if auth_string and ":" in auth_string:
                try:
                    auth_bytes = auth_string.encode("utf-8")
                    _auth_header_val = "Basic " + base64.b64encode(auth_bytes).decode(
                        "ascii"
                    )
                except UnicodeError:
                    print("Warning: Could not encode API credentials.")
                    _auth_header_val = None
            elif auth_string:
                print(
                    "Warning: Auth string is not in 'username:password' format. Ignoring."
                )
        except Exception as e:
            print(f"Error processing authentication: {e}")

    def api_func(path=None, json_data=None, timeout=300):
        nonlocal _auth_required_confirmed
        url = f"http://{host}:{port}/json"
        if path is not None:
            url += "/" + path

        current_auth_header = _auth_header_val if _auth_required_confirmed else None

        try:
            if json_data is not None:
                response_obj = post_req(
                    url, json_data, auth_header_val=current_auth_header
                )
            else:
                headers = {"User-Agent": "Mozilla/5.0"}
                if current_auth_header:
                    headers["Authorization"] = current_auth_header
                req = urllib.request.Request(url, headers=headers)
                response_obj = urlopen(req, timeout=timeout)

            response_bytes = response_obj.read()
            return json.loads(response_bytes)

        except urllib.error.HTTPError as e:
            if e.code == 401 and not _auth_required_confirmed:
                if _auth_header_val:
                    print(
                        "Server requires authentication, retrying with credentials..."
                    )
                    _auth_required_confirmed = True
                    try:
                        if json_data is not None:
                            response_obj = post_req(
                                url, json_data, auth_header_val=_auth_header_val
                            )
                        else:
                            headers = {
                                "User-Agent": "Mozilla/5.0",
                                "Authorization": _auth_header_val,
                            }
                            req = urllib.request.Request(url, headers=headers)
                            response_obj = urlopen(req, timeout=timeout)
                        response_bytes = response_obj.read()
                        return json.loads(response_bytes)
                    except urllib.error.HTTPError as retry_e:
                        if retry_e.code == 401:
                            raise ValueError(
                                "Authentication failed: Invalid credentials provided in 'auth' key."
                            )
                        else:
                            print(f"Error during authenticated API request: {retry_e}")
                            raise retry_e
                    except Exception as retry_e:
                        print(f"Error during authenticated API request: {retry_e}")
                        raise retry_e
                else:
                    raise ValueError(
                        "Server requires authentication (401), but no 'auth' key found or properly formatted in config file."
                    )
            else:
                if e.code == 401 and _auth_required_confirmed:
                    raise ValueError(
                        "Authentication failed: Invalid credentials provided in 'auth' key."
                    )
                else:
                    raise e
        except Exception as e:
            print(f"Error during API connection: {e}")
            raise

    return api_func


def signal_handler(sig, _) -> None:
    global shutdown_in_progress
    os.write(
        sys.stdout.fileno(), f"Signal {sig} detected, ending program.\n".encode("utf-8")
    )
    shutdown_in_progress = True
    delay_event.set()


def findCoin(coin: str, known_coins) -> str:
    if coin.lower() in ["particl anon", "particl_anon", "part_anon"]:
        return "Particl Anon"
    if coin.lower() in ["particl blind", "particl_blind", "part_blind"]:
        return "Particl Blind"
    if coin.lower() in ["particl", "part"]:
        return "Particl"

    # Regular coin lookup
    for known_coin in known_coins:
        if (
            known_coin["name"].lower() == coin.lower()
            or known_coin["ticker"].lower() == coin.lower()
        ):
            if known_coin["active"] is False:
                raise ValueError(f"Inactive coin {coin}")
            return known_coin["name"]

    print(f"Warning: Unknown coin {coin}, using as-is")
    return coin


def coinMinAmount(coin_name: str) -> float:
    if coin_name not in coins_map:
        raise ValueError(f"Unknown coin {coin_name}")
    return float(coins_map[coin_name]["min_amount"])


def readConfig(args, known_coins):
    with safety.file_lock(args.configfile + ".lock"):
        config = read_config_locked(args, known_coins)
        with open(args.configfile, "rb") as fp:
            args.config_snapshot = fp.read()
        return config


def read_config_locked(args, known_coins):
    config_path: str = args.configfile
    num_changes: int = 0

    with open(config_path) as fs:
        config = json.load(fs)

    if "offers" not in config:
        config["offers"] = []
    if "bids" not in config:
        config["bids"] = []

    if "min_seconds_between_offers" not in config:
        config["min_seconds_between_offers"] = 15
        print("Set min_seconds_between_offers", config["min_seconds_between_offers"])
        num_changes += 1
    if "max_seconds_between_offers" not in config:
        config["max_seconds_between_offers"] = config["min_seconds_between_offers"] * 4
        print("Set max_seconds_between_offers", config["max_seconds_between_offers"])
        num_changes += 1

    if "min_seconds_between_bids" not in config:
        config["min_seconds_between_bids"] = 15
        print("Set min_seconds_between_bids", config["min_seconds_between_bids"])
        num_changes += 1
    if "max_seconds_between_bids" not in config:
        config["max_seconds_between_bids"] = config["min_seconds_between_bids"] * 4
        print("Set max_seconds_between_bids", config["max_seconds_between_bids"])
        num_changes += 1

    offer_templates = config["offers"]
    offer_templates_map = {}
    offer_ids_map = {}
    num_enabled = 0
    for i, offer_template in enumerate(offer_templates):
        num_enabled += 1 if offer_template.get("enabled", True) else 0
        if "name" not in offer_template:
            print("Naming offer template", i)
            offer_template["name"] = f"Offer {i}"
            num_changes += 1
        if offer_template["name"] in offer_templates_map:
            print("Renaming offer template", offer_template["name"])
            original_name = offer_template["name"]
            offset = 2
            while f"{original_name}_{offset}" in offer_templates_map:
                offset += 1
            offer_template["name"] = f"{original_name}_{offset}"
            num_changes += 1
        offer_templates_map[offer_template["name"]] = offer_template

        if not offer_template.get("id"):
            offer_template["id"] = f"offer_{uuid.uuid4().hex[:12]}"
            num_changes += 1
        elif offer_template["id"] in offer_ids_map:
            print("Reassigning duplicate id for offer template", offer_template["name"])
            offer_template["id"] = f"offer_{uuid.uuid4().hex[:12]}"
            num_changes += 1
        offer_ids_map[offer_template["id"]] = offer_template

        if "enabled" not in offer_template:
            offer_template["enabled"] = True
            num_changes += 1
        elif offer_template["enabled"] is not True:
            continue
        try:
            offer_template["coin_from"] = findCoin(
                offer_template["coin_from"], known_coins
            )
            offer_template["coin_to"] = findCoin(offer_template["coin_to"], known_coins)
            min_swap_size = coinMinAmount(offer_template["coin_from"])
        except ValueError as e:
            print(f"Skipping offer template {offer_template['name']}: {e}")
            continue
        if "amount" not in offer_template:
            offer_template["amount"] = 0
            print(f"{offer_template['name']} Offer amount missing. Skipping offer")
            num_changes += 1
            continue
        elif (
            offer_template["amount"] is None
            or float(offer_template["amount"]) < min_swap_size
        ):
            print(f"{offer_template['name']} Offer amount invalid. Skipping offer")
            continue
        amount = float(offer_template["amount"])
        if "minrate" not in offer_template or offer_template["minrate"] is None:
            offer_template["minrate"] = 0
            print(f"{offer_template['name']} Offer minrate missing. Setting to 0")
            num_changes += 1
        if "amount_step" not in offer_template:
            print(
                f"Adding mandatory amount_step for {offer_template['name']} (privacy feature)"
            )
            offer_template["amount_step"] = min_swap_size
            num_changes += 1
        amount_step = float(offer_template["amount_step"])
        if not math.isfinite(amount_step) or amount_step <= 0:
            print(
                f"Invalid amount_step for {offer_template['name']}: must be positive, setting to {min_swap_size}"
            )
            offer_template["amount_step"] = min_swap_size
            num_changes += 1
        elif amount_step > amount:
            print(
                f"Invalid amount_step for {offer_template['name']}: must be <= amount ({amount}), setting to {amount}"
            )
            offer_template["amount_step"] = amount
            num_changes += 1
        if (
            "min_swap_amount" not in offer_template
            or float(offer_template["min_swap_amount"]) < min_swap_size
        ):
            print("Setting min_swap_amount for", offer_template["name"])
            offer_template["min_swap_amount"] = min_swap_size
            num_changes += 1
        elif float(offer_template["min_swap_amount"]) > amount:
            print(
                f"min_swap_amount cannot be larger than offer amount ({amount}) Setting min_swap_amount for",
                offer_template["name"],
                f"to {amount}",
            )
            offer_template["min_swap_amount"] = amount
            num_changes += 1
        if "min_coin_from_amt" not in offer_template:
            print("Setting min_coin_from_amt for", offer_template["name"])
            offer_template["min_coin_from_amt"] = 0
            num_changes += 1
        if "address" not in offer_template:
            print("Setting address to auto for offer", offer_template["name"])
            offer_template["address"] = "auto"
            num_changes += 1
        if "ratetweakpercent" not in offer_template:
            print("Setting ratetweakpercent to 0 for offer", offer_template["name"])
            offer_template["ratetweakpercent"] = 0
            num_changes += 1
        revoke_drift_percent = offer_template.get("revoke_drift_percent")
        if (
            revoke_drift_percent is not None
            and 0 < float(revoke_drift_percent) < MIN_REVOKE_DRIFT_PERCENT
        ):
            print(
                f"Setting revoke_drift_percent to {MIN_REVOKE_DRIFT_PERCENT} for offer",
                offer_template["name"],
            )
            offer_template["revoke_drift_percent"] = MIN_REVOKE_DRIFT_PERCENT
            num_changes += 1
        if "amount_variable" not in offer_template:
            print("Setting amount_variable to True for offer", offer_template["name"])
            offer_template["amount_variable"] = True
            num_changes += 1
        valid_offer_modes = ("legacy", "one_time", "fixed_total", "standing")
        if offer_template.get("offer_mode", "standing") not in valid_offer_modes:
            print(
                f"Invalid offer_mode for {offer_template['name']}, setting to standing"
            )
            offer_template["offer_mode"] = "standing"
            num_changes += 1
        elif "offer_mode" not in offer_template:
            offer_template["offer_mode"] = "standing"
            num_changes += 1
        if offer_template["offer_mode"] == "fixed_total":
            total_to_sell = offer_template.get("total_to_sell", amount)
            if float(total_to_sell) < amount:
                print(
                    f"total_to_sell for {offer_template['name']} must be >= amount, "
                    f"setting to {amount}"
                )
                offer_template["total_to_sell"] = amount
                num_changes += 1
        if (
            "lock_hours" not in offer_template
            or int(offer_template["lock_hours"]) not in VALID_LOCK_HOURS
        ):
            print(
                f"Setting lock_hours to {DEFAULT_LOCK_HOURS} for offer",
                offer_template["name"],
            )
            offer_template["lock_hours"] = DEFAULT_LOCK_HOURS
            num_changes += 1
    config["num_enabled_offers"] = num_enabled

    bid_templates = config["bids"]
    bid_templates_map = {}
    bid_ids_map = {}
    num_enabled = 0
    for i, bid_template in enumerate(bid_templates):
        num_enabled += 1 if bid_template.get("enabled", True) else 0
        if "name" not in bid_template:
            print("Naming bid template", i)
            bid_template["name"] = f"Bid {i}"
            num_changes += 1
        if bid_template["name"] in bid_templates_map:
            print("Renaming bid template", bid_template["name"])
            original_name = bid_template["name"]
            offset = 2
            while f"{original_name}_{offset}" in bid_templates_map:
                offset += 1
            bid_template["name"] = f"{original_name}_{offset}"
            num_changes += 1
        bid_templates_map[bid_template["name"]] = bid_template

        if not bid_template.get("id"):
            bid_template["id"] = f"bid_{uuid.uuid4().hex[:12]}"
            num_changes += 1
        elif bid_template["id"] in bid_ids_map:
            print("Reassigning duplicate id for bid template", bid_template["name"])
            bid_template["id"] = f"bid_{uuid.uuid4().hex[:12]}"
            num_changes += 1
        bid_ids_map[bid_template["id"]] = bid_template

        if "address" not in bid_template:
            print("Setting address to auto for bid", bid_template["name"])
            bid_template["address"] = "auto"
            num_changes += 1

        if "maxrate" in bid_template:
            print("Renaming maxrate to max_rate for bid template", bid_template["name"])
            bid_template["max_rate"] = bid_template.pop("maxrate")
            num_changes += 1

        if bid_template.get("max_rate") is None:
            print(
                f"Bid template {bid_template['name']} has no max_rate set, it will not bid"
            )

        if bid_template.get("enabled", True) is False:
            continue
        try:
            bid_template["coin_from"] = findCoin(bid_template["coin_from"], known_coins)
            bid_template["coin_to"] = findCoin(bid_template["coin_to"], known_coins)
            min_swap_size = coinMinAmount(bid_template["coin_from"])
        except ValueError as e:
            print(f"Skipping bid template {bid_template['name']}: {e}")
            continue
        if bid_template.get("min_swap_amount", 0.0) < min_swap_size:
            print("Setting min_swap_amount for bid template", bid_template["name"])
            bid_template["min_swap_amount"] = min_swap_size
    config["num_enabled_bids"] = num_enabled

    config["main_loop_delay"] = config.get("main_loop_delay", 60)
    if config["main_loop_delay"] < 10:
        print("Setting main_loop_delay to 10")
        config["main_loop_delay"] = 10
        num_changes += 1
    if config["main_loop_delay"] > 1000:
        print("Setting main_loop_delay to 1000")
        config["main_loop_delay"] = 1000
        num_changes += 1
    config["rate_max_age_seconds"] = config.get("rate_max_age_seconds", 120)
    if config["rate_max_age_seconds"] < 60:
        print("Setting rate_max_age_seconds to 60")
        config["rate_max_age_seconds"] = 60
        num_changes += 1
    if config["rate_max_age_seconds"] > 3600:
        print("Setting rate_max_age_seconds to 3600")
        config["rate_max_age_seconds"] = 3600
        num_changes += 1
    config["prune_state_delay"] = config.get("prune_state_delay", 120)
    config["fee_reserve_mult"] = config.get("fee_reserve_mult", 4)

    # Add market-based rate adjustment option (default: false)
    # When enabled, the script will analyze existing offers on the orderbook
    # and adjust rates based on your ratetweakpercent
    if "adjust_rates_based_on_market" not in config:
        config["adjust_rates_based_on_market"] = False
        print("Setting global adjust_rates_based_on_market to False")
        num_changes += 1

    seconds_in_day: int = 86400
    config["prune_state_after_seconds"] = config.get(
        "prune_state_after_seconds", seconds_in_day * 7
    )
    if config["prune_state_after_seconds"] < seconds_in_day:
        print(f"Setting prune_state_after_seconds to {seconds_in_day}")
        config["prune_state_after_seconds"] = seconds_in_day
        num_changes += 1

    if num_changes > 0:
        writeConfig(config_path, config)

    return config


def writeConfig(config_path: str, config) -> None:
    shutil.copyfile(config_path, config_path + ".last")
    safety.atomic_json(config_path, config)


def saveTemplateAddress(args, template_id: str, address: str) -> None:
    # A template may have changed while the node was creating the address.
    with safety.file_lock(args.configfile + ".lock"):
        with open(args.configfile, "rb") as fp:
            snapshot = fp.read()
        if snapshot != args.config_snapshot:
            raise ValueError("Template settings changed before saving address")
        config = json.loads(snapshot)
        template = next(t for t in config["offers"] if t["id"] == template_id)
        template["address"] = address
        writeConfig(args.configfile, config)
        with open(args.configfile, "rb") as fp:
            args.config_snapshot = fp.read()


def write_state(statefile, script_state):
    safety.store_state(statefile, script_state)


def submit(args, state, template, endpoint, payload):
    if state.get("pending_action"):
        raise ValueError("An unacknowledged AMM submission needs reconciliation")
    state["pending_action"] = {"template": template["id"], "endpoint": endpoint,
                               "offer_id": payload.get("offer_id"), "time": int(time.time())}
    write_state(args.statefile, state)
    if hasattr(args, "config_snapshot"):
        with open(args.configfile, "rb") as fp:
            if fp.read() != args.config_snapshot:
                finish_submission(args, state)
                raise ValueError("Template settings changed before submission")
    response = read_json_api(endpoint, payload)
    if (endpoint == "offers/new" and isinstance(response, dict)
            and response.get("code") == "invalid_offer_amount" and "offer_id" not in response):
        finish_submission(args, state)
        raise ValueError(response["error"])
    key = "offer_id" if endpoint == "offers/new" else "bid_id"
    if not isinstance(response, dict) or not response.get(key):
        raise ValueError(f"{endpoint} outcome uncertain. Check the order book before retrying.")
    # Caller records the ID and clears the intent in the same durable write.
    return response[key]


def finish_submission(args, state):
    del state["pending_action"]
    write_state(args.statefile, state)


# A lost offers/new or bids/new reply must not stop the worker forever.
PENDING_GRACE_SECONDS = 600


def _recorded_ids(script_state, bucket, id_key):
    found = set()
    for records in (script_state.get(bucket) or {}).values():
        for rec in records or []:
            if isinstance(rec, dict) and rec.get(id_key):
                found.add(rec[id_key])
    return found


def _template_by_id(config, template_id):
    for key in ("offers", "bids"):
        for item in config.get(key) or []:
            if item.get("id") == template_id:
                return item
    return None


def _choose_created(rows, known, id_key, started, template, pinned_id=None, offer_id=None):
    if pinned_id:
        for row in rows:
            if row.get(id_key) == pinned_id:
                return row
    candidates = []
    for row in rows:
        ident = row.get(id_key)
        if not ident or ident in known:
            continue
        if offer_id and row.get("offer_id") != offer_id:
            continue
        created = int(row.get("created_at") or 0)
        if created and created < started - 30:
            continue
        if template and (
            row.get("coin_from") != template.get("coin_from")
            or row.get("coin_to") != template.get("coin_to")
        ):
            continue
        candidates.append(row)
    if not candidates:
        return None
    return min(candidates, key=lambda row: abs(int(row.get("created_at") or started) - started))


def reconcile_pending(args, config, script_state):
    """Adopt a submit that actually landed, or drop the flag after 10 minutes.

    submit() stores pending_action before the API call. A timeout or a reply
    with no id used to leave that flag set, and every later loop refused to post.
    """
    pending = script_state.get("pending_action")
    if not pending:
        return False
    endpoint = pending.get("endpoint")
    started = int(pending.get("time") or 0)
    age = int(time.time()) - started
    template = _template_by_id(config, pending.get("template"))
    adopted_id = None
    rows = None
    try:
        if endpoint == "offers/new":
            rows = safety.list_rows(read_json_api, "sentoffers", active="active")
            chosen = _choose_created(
                rows,
                _recorded_ids(script_state, "offers", "offer_id"),
                "offer_id",
                started,
                template,
                pinned_id=pending.get("offer_id"),
            )
            if chosen:
                adopted_id = chosen["offer_id"]
                tid = pending.get("template")
                script_state.setdefault("offers", {}).setdefault(tid, []).append(
                    {"offer_id": adopted_id, "time": int(chosen.get("created_at") or time.time())}
                )
        elif endpoint == "bids/new":
            rows = safety.list_rows(read_json_api, "sentbids", active="active")
            chosen = _choose_created(
                rows,
                _recorded_ids(script_state, "bids", "bid_id"),
                "bid_id",
                started,
                template,
                offer_id=pending.get("offer_id"),
            )
            if chosen:
                adopted_id = chosen["bid_id"]
                tid = pending.get("template")
                script_state.setdefault("bids", {}).setdefault(tid, []).append(
                    {
                        "bid_id": adopted_id,
                        "offer_id": chosen.get("offer_id"),
                        "time": int(chosen.get("created_at") or time.time()),
                        "active": True,
                    }
                )
        else:
            rows = []
    except Exception as exc:
        # "AMM process" is on the page_amm keyword list, so these reach basicswap.log.
        print(f"AMM process: could not check the unconfirmed submission: {exc}")
        if age >= PENDING_GRACE_SECONDS:
            print(
                f"AMM process: no {endpoint} could be checked after {age} seconds. "
                "Clearing the submission flag."
            )
            finish_submission(args, script_state)
            return False
        return True
    if adopted_id:
        print(f"AMM process: adopted {endpoint} {adopted_id} after an uncertain reply")
        finish_submission(args, script_state)
        return False
    if rows is not None and age >= PENDING_GRACE_SECONDS:
        print(
            f"AMM process: no {endpoint} appeared after {age} seconds. "
            "Clearing the submission flag."
        )
        finish_submission(args, script_state)
        return False
    remaining = max(0, PENDING_GRACE_SECONDS - age)
    print(
        f"AMM process: submission is unconfirmed. Waiting {remaining}s before continuing."
    )
    return True


def prebid_sales(args, state, template):
    records = state.get("prebids", {}).get(template["id"], [])
    for record in records:
        if "sold" in record:
            continue
        info = read_json_api("bids/" + record["bid_id"])
        if not safety.terminal(info):
            return None
        if info["bid_state_ind"] in (BidStates.BID_ERROR, BidStates.XMR_SWAP_FAILED_SWIPED,
                                     BidStates.XMR_SWAP_FAILED_SWIPED_MERCY_UNUSED):
            print(f"Pre-bid {record['bid_id']} needs reconciliation before this sale resumes")
            return None
        record["sold"] = str(safety.amount(info["amt_to"])) if info["bid_state_ind"] == BidStates.SWAP_COMPLETED else "0"
        write_state(args.statefile, state)
    return sum((safety.amount(record["sold"]) for record in records), Decimal(0))


def attempt_prebid(args, config, state, template, rate, budget, sell, buy):
    if not template.get("attempt_bids_first") or config.get("test_mode"):
        return False
    percentage = min(safety.amount(template.get("max_bid_percentage", 50)), 100)
    allowance = safety.amount(budget) * percentage / 100
    if not allowance:
        return False
    target = safety.amount(rate)
    ceiling = (1 + safety.amount(template.get("bid_rate_tolerance", 2)) / 100) / target
    floor = safety.amount(template.get("minrate", 0))
    if floor:
        ceiling = min(ceiling, 1 / floor)
    offers = safety.list_rows(read_json_api, "offers", active="active", include_sent=False,
                              coin_from=buy["id"], coin_to=sell["id"], with_extra_info=True)
    active = safety.commitments(read_json_api, coins_map, get_fee_reserve, config["fee_reserve_mult"])
    strategy = template.get("bid_strategy", "balanced")
    policy = {"balanced": "all", "aggressive": "all", "conservative": "auto_accept_only",
              "auto_accept_only": "auto_accept_only"}.get(strategy)
    for offer in sorted(offers, key=lambda item: safety.amount(item["rate"])):
        price = safety.amount(offer["rate"])
        if not price or price > ceiling or any(b["offer_id"] == offer["offer_id"] for b in active):
            continue
        if not safety.eligible(read_json_api, offer, policy):
            continue
        limits = {"amount": allowance / price, "min_swap_amount": buy["min_amount"],
                  "min_coin_to_balance": template["min_coin_from_amt"]}
        size = safety.bid_size(read_json_api, get_wallet_info, get_fee_reserve, offer, buy, sell,
                               limits, active, config["fee_reserve_mult"])
        if size is None:
            continue
        data = {"offer_id": offer["offer_id"], "amount_from": size}
        if "bid_valid_seconds" in template:
            data["valid_for_seconds"] = template["bid_valid_seconds"]
        bid_id = submit(args, state, template, "bids/new", data)
        state.setdefault("prebids", {}).setdefault(template["id"], []).append({"bid_id": bid_id})
        finish_submission(args, state)
        # Wait for settlement before advertising the unused portion of this sale.
        return True
    return False


def withdraw_inactive(args, state, config, sent):
    enabled = {t["id"] for t in config["offers"] if t.get("enabled", True)}
    owned = set(state.get("retired_offers", []))
    for key, rows in state.get("offers", {}).items():
        if key not in enabled:
            owned.update(row["offer_id"] for row in rows)
    for row in sent:
        if row["offer_id"] in owned:
            revoke_offer(row["offer_id"], args, refuse_if_negotiating=True)


def get_adjust_rates_mode(offer_template, config) -> str:
    if "adjust_rates_based_on_market" in offer_template:
        value = offer_template["adjust_rates_based_on_market"]
    else:
        value = config.get("adjust_rates_based_on_market", False)
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def get_template_rate(offer_template, coin_from_data, coin_to_data, config, args):
    coin_from_data_name = offer_template["coin_from"]

    coin_from_id_for_rates = coin_from_data["id"]
    coin_to_id_for_rates = coin_to_data["id"]

    if (
        "ticker" in coin_from_data
        and coin_from_data["ticker"] == "PART"
        and "variant" in coin_from_data
    ):
        coin_from_id_for_rates = 1  # PART coin ID
        print(
            f"Using base PART (ID: {coin_from_id_for_rates}) for rate lookup instead of {coin_from_data_name}"
        )

    if (
        "ticker" in coin_to_data
        and coin_to_data["ticker"] == "PART"
        and "variant" in coin_to_data
    ):
        coin_to_id_for_rates = 1  # PART coin ID
        print(
            f"Using base PART (ID: {coin_to_id_for_rates}) for rate lookup instead of {coin_to_data['ticker']}"
        )

    is_part_to_part = False

    if "ticker" in coin_from_data and "ticker" in coin_to_data:
        if coin_from_data["ticker"] == "PART" and coin_to_data["ticker"] == "PART":
            is_part_to_part = True

    if coin_from_id_for_rates == 1 and coin_to_id_for_rates == 1:  # Both PART
        is_part_to_part = True

    adjust_rates_value = get_adjust_rates_mode(offer_template, config)

    if args.debug:
        print(f"Adjust rates mode for {offer_template['name']}: {adjust_rates_value}")

    if adjust_rates_value in ("minrate", "static", "true", "only"):
        if float(offer_template.get("minrate") or 0) <= 0.0:
            print(
                f"Skipping {offer_template['name']} - minrate must be > 0 for {adjust_rates_value} mode"
            )
            return None

    oracle_rate = None
    # Get oracle rates if needed (for "true", "false", "all", and unknown modes)
    if is_part_to_part:
        use_rate = 1.0
        print("Using fixed rate 1.0 for PART to PART (or variants)")
        offer_template["adjust_rates_based_on_market"] = "static"

    elif adjust_rates_value not in ["only", "minrate", "static"]:
        try:
            rates = read_json_api(
                "rates",
                {
                    "coin_from": coin_from_id_for_rates,
                    "coin_to": coin_to_id_for_rates,
                    "max_age": config.get("rate_max_age_seconds", 120),
                },
            )

            if not isinstance(rates, dict):
                if args.debug:
                    print(
                        f"Invalid rates response type: {type(rates)}, content: {rates}"
                    )
                else:
                    print(f"Skipping {offer_template['name']} - invalid rates response")

            if args.debug:
                print("Rates response:", rates)

            use_rate = None

            if (
                "oracle" in rates
                and isinstance(rates["oracle"], dict)
                and "rate_inferred" in rates["oracle"]
            ):
                oracle_rate = float(rates["oracle"]["rate_inferred"])
                use_rate = oracle_rate
                print(f"Using oracle rate: {use_rate}")
            else:
                print(
                    f"No oracle rate available for {coin_from_data_name} to {coin_to_data['ticker']}"
                )
        except Exception as e:
            if args.debug:
                print(
                    f"Error getting rates for {coin_from_data_name} to {coin_to_data['ticker']}: {e}"
                )

    # Fetch Orderbook data if needed (for "true", "only", "all", and "minrate" modes)
    market_rate = None
    if adjust_rates_value in ["true", "only", "all", "minrate"]:
        try:
            market_rate = safety.offer_book_rate(
                read_json_api, coin_from_data["id"], coin_to_data["id"],
                offer_template.get("automation_strategy", "accept_all"),
            )
        except Exception as e:
            print(f"Order book lookup failed for {offer_template['name']}: {e}")

    if adjust_rates_value == "false":
        #  Use oracle only, fail if unavailable
        if is_part_to_part:
            use_rate = 1
        elif oracle_rate:
            print(f"Using oracle rate only: {oracle_rate}")
            use_rate = oracle_rate
        else:
            print(f"Oracle rate unavailable. Skipping {offer_template['name']}")
            return None

    elif adjust_rates_value == "true":
        # Use higher of oracle + orderbook, fail if both unavailable
        if all((oracle_rate, market_rate)):
            # Use the higher rate between oracle and market
            use_rate = max(oracle_rate, market_rate)
            print(
                f"Using higher base rate - Oracle: {oracle_rate}, Market: {market_rate}, Selected: {use_rate}"
            )
        elif market_rate:
            # Fallback to Orderbook data if no oracle rate
            use_rate = market_rate
            print(f"Oracle unavailable. using orderbook: {use_rate}")
        elif oracle_rate:
            # Fallback to oracle if no Orderbook data
            use_rate = oracle_rate
            print(f"Using oracle rate only: {oracle_rate}")
        else:
            print(f"Rates unavailable. Skipping {offer_template['name']}")
            return None

    elif adjust_rates_value == "all":
        # Use higher of oracle + orderbook, fail if either unavailable
        if all((oracle_rate, market_rate)):
            # Use the higher rate between oracle and market
            use_rate = max(oracle_rate, market_rate)
            print(
                f"Using higher rate - Oracle: {oracle_rate}, Market: {market_rate}, Selected: {use_rate}"
            )
        else:
            print(
                f"ERROR: Failed to obtain market data available in 'all' mode for {offer_template['name']}"
            )
            print(
                f"Skipping {offer_template['name']} - 'all' mode requires external rates from all sources"
            )
            return None

    elif adjust_rates_value in ["minrate", "only"]:
        # Use orderbook, fallback to minrate if no market rates
        if market_rate:
            use_rate = market_rate
            print(f"Using market rate: {use_rate}")
        elif adjust_rates_value == "minrate":
            use_rate = offer_template["minrate"]
            print(f"No market data available. Using minrate: {use_rate}")
        elif adjust_rates_value == "only":
            print(
                f"Skipping {offer_template['name']}, market-only requires existing offers"
            )
            return None

    elif adjust_rates_value == "static":
        # Use static / fixed rate + tweak
        use_rate = offer_template["minrate"]
        print(f"Using minrate as base: {use_rate}")

    else:
        # Unknown mode, default to oracle
        print(
            f"Unknown adjust_rates_based_on_market value: {adjust_rates_value}, defaulting to oracle"
        )
        if oracle_rate:
            use_rate = oracle_rate
            print(f"Using oracle rate only: {oracle_rate}")
        else:
            print(f"Oracle rate unavailable. Skipping {offer_template['name']}")
            return None

    # Apply ratetweakpercent
    tweak = (offer_template["ratetweakpercent"] / 100.0) + 1.0
    print(
        f"Using ratetweakpercent {offer_template['ratetweakpercent']}% for adjustment, tweak factor: {tweak}"
    )
    # tweak market_rate, oracle_rate and static type only. Dont tweak minrate when it's a fallback
    if use_rate in [oracle_rate, market_rate] or adjust_rates_value == "static":
        use_rate = use_rate * tweak
    # Ensure we don't go below minimum rate
    if use_rate < offer_template["minrate"]:
        print(
            f"Calculated rate {use_rate} is below minimum rate {offer_template['minrate']}, using minimum"
        )
        use_rate = offer_template["minrate"]

    return use_rate


def process_offers(args, config, script_state) -> None:
    if shutdown_in_progress:
        return

    offer_templates = config["offers"]
    if not offer_templates and not script_state.get("retired_offers"):
        return
    if args.debug:
        print(
            "Processing {} offer template{}".format(
                config["num_enabled_offers"],
                "s" if config["num_enabled_offers"] != 1 else "",
            )
        )

    random.shuffle(offer_templates)

    try:
        sent_offers = safety.list_rows(read_json_api, "sentoffers", active="active")
        withdraw_inactive(args, script_state, config, sent_offers)
    except Exception as e:
        print(f"Cannot reconcile active offers: {e}")
        return
    if script_state.get("pending_action"):
        print("AMM paused: unresolved submission in worker state")
        return

    for offer_template in offer_templates:
        if offer_template.get("enabled", True) is False:
            continue
        offers_found = 0

        try:
            coin_from_data = coins_map[offer_template["coin_from"]]
            coin_to_data = coins_map[offer_template["coin_to"]]
        except KeyError as e:
            print(f"Skipping {offer_template['name']} - coin not available")
            if args.debug:
                print(f"Error: {e}")
            continue

        if coin_from_data.get("active") is False or coin_to_data.get("active") is False:
            print(f"Skipping {offer_template['name']} - coin inactive")
            continue

        coin_ticker = coin_from_data["ticker"]

        try:
            wallet_from = get_wallet_info(coin_ticker)
            if coin_ticker == "PART":
                if "variant" in coin_from_data:
                    coin_variant = coin_from_data["variant"]
                    if coin_variant == "Anon":
                        wallet_balance = float(wallet_from["anon_balance"])
                        if args.debug:
                            print(f"Using anon balance: {wallet_balance}")
                    elif coin_variant == "Blind":
                        wallet_balance = float(wallet_from["blind_balance"])
                        if args.debug:
                            print(f"Using blind balance: {wallet_balance}")
                    else:
                        raise ValueError(
                            f"{coin_ticker} variant {coin_variant} not handled"
                        )
                else:
                    wallet_balance = float(wallet_from["balance"])
                    if args.debug:
                        print(f"Using regular balance: {wallet_balance}")
            else:
                wallet_balance = float(wallet_from["balance"])
                if args.debug:
                    print(f"Using balance for {coin_ticker}: {wallet_balance}")
        except (KeyError, TypeError, ValueError) as e:
            print(f"Skipping {offer_template['name']} - wallet balance unavailable")
            if args.debug:
                print(f"coin_ticker {coin_ticker}, error: {e}")
                print(f"Wallet data: {wallet_from}")
            continue

        created_offers = script_state.get("offers", {})
        prev_template_offers = created_offers.get(offer_template["id"], [])

        pre_sold = prebid_sales(args, script_state, offer_template)
        if pre_sold is None:
            continue
        template_offer_mode = offer_template.get("offer_mode", "standing")
        template_fixed_remaining = None
        template_in_flight = Decimal(0)
        if template_offer_mode in ("one_time", "fixed_total"):
            tracking_states = script_state.setdefault("template_tracking", {})
            template_tracking = tracking_states.setdefault(
                offer_template["id"], {"exhausted": False, "sold_by_offer": {}}
            )
            if template_tracking.get("exhausted"):
                if args.debug:
                    print(
                        f"Template {offer_template['name']} exhausted "
                        f"({template_offer_mode}), not reposting"
                    )
                continue

            sold_by_offer = template_tracking.setdefault("sold_by_offer", {})
            sold_by_offer_snapshot = dict(sold_by_offer)
            template_exhausted = template_offer_mode == "one_time" and pre_sold > 0
            complete = True
            for prev_offer_id in set(sold_by_offer).union(row["offer_id"] for row in prev_template_offers):
                if not prev_offer_id:
                    continue
                try:
                    offer_info = read_json_api(f"sentoffers/{prev_offer_id}")
                    if isinstance(offer_info, list) and len(offer_info) == 1:
                        offer_info = offer_info[0]
                    if not offer_info.get("is_expired") and not offer_info.get("is_revoked") and prev_offer_id not in {row["offer_id"] for row in sent_offers}:
                        raise ValueError("Active offer missing from listing")
                    if offer_info["offer_id"] != prev_offer_id:
                        raise ValueError("Offer ID mismatch")
                    filled = safety.amount(offer_info["tracking_filled_amount"])
                    if filled < safety.amount(sold_by_offer.get(prev_offer_id, 0)):
                        raise ValueError("Reported fill decreased")
                    sold_by_offer[prev_offer_id] = int(filled) if filled == int(filled) else str(filled)
                    template_in_flight += safety.amount(offer_info["tracking_in_flight_amount"])
                    if template_offer_mode == "one_time" and offer_info.get(
                        "tracking_exhausted"
                    ):
                        template_exhausted = True
                except Exception as e:
                    print(f"Cannot reconcile {prev_offer_id}: {e}")
                    complete = False
            if not complete:
                continue

            if sold_by_offer != sold_by_offer_snapshot:
                write_state(args.statefile, script_state)

            total_sold = sum((safety.amount(v) for v in sold_by_offer.values()), pre_sold)
            if template_offer_mode == "fixed_total":
                total = safety.amount(offer_template.get("total_to_sell", offer_template["amount"]))
                template_fixed_remaining = max(Decimal(0), total - total_sold - template_in_flight)
            if template_offer_mode == "one_time" and template_in_flight > 0:
                continue

            if template_exhausted:
                template_tracking["exhausted"] = True
                write_state(args.statefile, script_state)
                print(
                    f"Template {offer_template['name']} exhausted "
                    f"({template_offer_mode}), not reposting"
                )
                continue

        template_offer_ids = set()
        for prev_offer in prev_template_offers:
            if "offer_id" in prev_offer:
                template_offer_ids.add(prev_offer["offer_id"])

        use_rate = None
        oracle_priced: bool = get_adjust_rates_mode(offer_template, config) not in (
            "static",
            "only",
            "minrate",
        )
        default_drift_percent = (
            max(offer_template["ratetweakpercent"], 1.0) if oracle_priced else 0.0
        )
        revoke_drift_percent = float(
            offer_template.get("revoke_drift_percent", default_drift_percent)
        )
        if revoke_drift_percent > 0 and any(
            offer.get("offer_id") in template_offer_ids for offer in sent_offers
        ):
            use_rate = get_template_rate(
                offer_template, coin_from_data, coin_to_data, config, args
            )

        matching_sent_offers = []
        for offer in sent_offers:
            offer_id = offer.get("offer_id")
            if not offer_id:
                continue

            if offer_id in template_offer_ids:
                matching_sent_offers.append(offer)
                offers_found += 1

                offer_amount_from = float(offer.get("amount_from", 0))
                offer_rate = float(offer.get("rate", 0))
                min_coin_from_amt = float(offer_template.get("min_coin_from_amt", 0))

                if offer_amount_from > wallet_balance:
                    print(
                        f"Revoking offer {offer_id}, offer amount {offer_amount_from:.8f} > wallet balance {wallet_balance:.8f}"
                    )
                    if revoke_offer(offer_id, args, refuse_if_negotiating=True):
                        print("Offer revoked, will repost with accurate amount")
                        continue
                elif template_fixed_remaining is not None and (
                    float(offer.get("tracking_filled_amount", 0))
                    + float(offer.get("tracking_in_flight_amount", 0))
                    > 0
                    or template_fixed_remaining != safety.amount(offer["tracking_remaining"])
                ):
                    print(
                        f"Revoking offer {offer_id}, budget changed, "
                        f"reposting with remaining {template_fixed_remaining:.8f}"
                    )
                    if revoke_offer(offer_id, args, refuse_if_negotiating=True):
                        continue
                elif wallet_balance <= min_coin_from_amt:
                    print(
                        "Revoking offer {}, wallet from balance below minimum".format(
                            offer_id
                        )
                    )
                    if revoke_offer(offer_id, args, refuse_if_negotiating=True):
                        print("Offer revoked successfully")
                elif (
                    use_rate is not None
                    and use_rate > 0 and offer_rate > 0
                    and abs(offer_rate / use_rate - 1) * 100 > revoke_drift_percent
                    and (
                        offer_rate < use_rate
                        or script_state.get("delay_next_offer_before", 0)
                        <= int(time.time())
                    )
                ):
                    print(
                        f"Revoking offer {offer_id}, rate {offer['rate']} is more than "
                        f"{revoke_drift_percent}% {'below' if offer_rate < use_rate else 'above'} "
                        f"{use_rate:.8f}"
                    )
                    if revoke_offer(offer_id, args, refuse_if_negotiating=True):
                        continue
        if len(matching_sent_offers) > 1:
            matching_sent_offers.sort(key=lambda item: item["created_at"], reverse=True)
            for old in matching_sent_offers[1:]:
                revoke_offer(old["offer_id"], args, refuse_if_negotiating=True)

        if offers_found > 0:
            continue

        try:
            max_offer_amount: float = float(offer_template["amount"])
            min_offer_amount: float = float(
                offer_template.get("amount_step", max_offer_amount)
            )
            offer_ceiling: float = max_offer_amount
            if template_fixed_remaining is not None:
                if template_fixed_remaining < safety.amount(coin_from_data["min_amount"]):
                    continue
                offer_ceiling = min(max_offer_amount, float(template_fixed_remaining))
            fee_reserve = get_fee_reserve(
                coin_from_data["id"],
                coin_to_data["id"],
                offer_ceiling,
                config["fee_reserve_mult"],
            )
            if fee_reserve is None:
                print(
                    "Error: fee estimate unavailable for {}, skipping template".format(
                        offer_template["name"]
                    )
                )
                continue
            min_wallet_from_amount: float = max(
                float(offer_template["min_coin_from_amt"]), fee_reserve
            )
            committed = safety.committed(safety.commitments(read_json_api, coins_map, get_fee_reserve, config["fee_reserve_mult"]), coin_from_data["name"], "to")
            reserved = safety.offered(sent_offers, coin_from_data["name"])
            spendable_balance = wallet_balance - float(template_in_flight + committed + reserved)

            min_viable_amount: float = min(min_offer_amount, offer_ceiling)

            if spendable_balance - min_viable_amount <= min_wallet_from_amount:
                print(
                    "Skipping template {}, wallet from balance below minimum".format(
                        offer_template["name"]
                    )
                )
                continue
        except (TypeError, ValueError) as e:
            print(f"Error processing amounts for {offer_template['name']}: {e}")
            print("Skipping template due to invalid amount values")
            continue

        offer_amount: float = offer_ceiling
        if spendable_balance - offer_ceiling <= min_wallet_from_amount:
            available_balance: float = spendable_balance - min_wallet_from_amount
            try:
                min_steps: int = int(available_balance / min_offer_amount)
                offer_amount = min_offer_amount * min_steps
            except (TypeError, ValueError) as e:
                print(f"Error calculating steps: {e}. Using max available amount.")
                offer_amount = min(offer_ceiling, available_balance)

        delay_next_offer_before = script_state.get("delay_next_offer_before", 0)
        if delay_next_offer_before > int(time.time()):
            if args.debug:
                print(
                    "Delaying offers until {}".format(
                        time.ctime(delay_next_offer_before)
                    )
                )
            break

        if use_rate is None:
            use_rate = get_template_rate(
                offer_template, coin_from_data, coin_to_data, config, args
            )
            if use_rate is None:
                continue

        min_swap_amount = float(offer_template.get("min_swap_amount", 0))
        if offer_amount < min_swap_amount:
            print(
                f"Skipping template {offer_template['name']}, balance allows {offer_amount} {coin_from_data['ticker']}, below min_swap_amount {min_swap_amount}"
            )
            continue

        coin_from_max = float(coin_from_data["max_amount"])
        coin_to_max = float(coin_to_data["max_amount"])
        if offer_amount > coin_from_max or offer_amount * use_rate > coin_to_max:
            amount_limit = coin_from_max
            if use_rate > 0:
                amount_limit = min(amount_limit, coin_to_max / use_rate)
            steps = int(amount_limit / min_offer_amount)
            if (
                min_offer_amount * steps > coin_from_max
                or min_offer_amount * steps * use_rate > coin_to_max
            ):
                steps -= 1
            if steps <= 0:
                print(
                    f"Skipping template {offer_template['name']}, one amount_step exceeds the {coin_from_data['ticker']} or {coin_to_data['ticker']} maximum at rate {use_rate}"
                )
                continue
            offer_amount = min_offer_amount * steps
            print(
                f"Reduced offer for {offer_template['name']} to {offer_amount} {coin_from_data['ticker']} to stay within the {coin_from_data['ticker']} and {coin_to_data['ticker']} maximums"
            )
            if min_swap_amount > offer_amount:
                print(
                    f"Lowering min_swap_amount for {offer_template['name']} to the reduced offer amount {offer_amount}"
                )
                min_swap_amount = offer_amount

        if args.debug:
            print(
                "Creating offer for: {} at rate: {}".format(
                    offer_template["name"], use_rate
                )
            )
        else:
            print(
                "Creating offer for: {} {} -> {} at rate: {}".format(
                    offer_amount,
                    coin_from_data["ticker"],
                    coin_to_data["ticker"],
                    use_rate,
                )
            )
        if offer_template["address"] == "static":
            offer_template["address"] = read_json_api(
                "smsgaddresses/new", {"addressnote": f"AMM {offer_template['name']}"}
            )["new_address"]
            print(
                f"Created static address {offer_template['address']} for {offer_template['name']}"
            )
            saveTemplateAddress(
                args, offer_template["id"], offer_template["address"]
            )
        template_from_addr = offer_template["address"]

        coin_from_id = coin_from_data["id"]
        coin_to_id = coin_to_data["id"]

        if args.debug:
            print(f"Using coin IDs for API: {coin_from_id} -> {coin_to_id}")

        # Get automation strategy (auto accept bids setting)
        automation_strategy = offer_template.get(
            "automation_strategy", "accept_all"
        )  # accept_all, accept_known, none
        automation_strat_id = 1  # Default to "Accept All" strategy (ID 1)
        if automation_strategy == "accept_all":
            automation_strat_id = 1  # Accept All strategy (ID 1)
        elif automation_strategy == "accept_known":
            automation_strat_id = 2  # Accept Known strategy (ID 2)
        elif automation_strategy == "none":
            automation_strat_id = -1  # No automation

        offer_data = {
            "addr_from": (-1 if template_from_addr == "auto" else template_from_addr),
            "coin_from": coin_from_id,
            "coin_to": coin_to_id,
            "amt_from": offer_amount,
            "amt_var": offer_template["amount_variable"],
            "valid_for_seconds": offer_template.get(
                "offer_valid_seconds", config.get("offer_valid_seconds", 3600)
            ),
            "rate": use_rate,
            "swap_type": offer_template.get("swap_type", "adaptor_sig"),
            "lockhrs": offer_template.get("lock_hours", DEFAULT_LOCK_HOURS),
            "automation_strat_id": automation_strat_id,
        }

        if "min_swap_amount" in offer_template:
            offer_data["amt_bid_min"] = min_swap_amount

        if oracle_priced and revoke_drift_percent > 0:
            offer_data["rate_check_tweak"] = offer_template["ratetweakpercent"]
            offer_data["rate_check_drift"] = revoke_drift_percent

        offer_mode = offer_template.get("offer_mode", "standing")
        offer_data["offer_mode"] = offer_mode
        if offer_mode == "fixed_total":
            offer_data["total_to_sell"] = (
                format(template_fixed_remaining, "f")
                if template_fixed_remaining is not None
                else offer_template.get("total_to_sell", offer_amount)
            )
        if offer_mode == "standing":
            min_coin_from_amt = offer_template.get("min_coin_from_amt", 0)
            if float(min_coin_from_amt) > 0:
                offer_data["min_wallet_reserve"] = min_coin_from_amt

        if args.debug:
            print(
                f"Offer data: {offer_amount} {coin_from_data['ticker']} -> {coin_to_data['ticker']} at {use_rate}"
            )

        if template_fixed_remaining is not None:
            offer_data["amt_from"] = format(min(safety.amount(offer_amount), template_fixed_remaining), "f")
        if config.get("test_mode"):
            print(f"Would create offer for {offer_template['name']}")
            continue
        if attempt_prebid(args, config, script_state, offer_template, use_rate, offer_amount,
                          coin_from_data, coin_to_data):
            continue
        # Match the daemon's rate rounding and integer division in the receiving coin.
        from_places = coin_from_data["decimal_places"]
        to_places = coin_to_data["decimal_places"]
        units = make_int(offer_data["amt_from"], from_places, r=1)
        rate = make_int(offer_data["rate"], to_places, r=1)
        received = units * rate // (10 ** from_places)
        if received < make_int(coin_to_data["min_amount"], to_places):
            print(
                f"Skipping {offer_template['name']}: this offer would receive "
                f"{format_amount(received, to_places)} {coin_to_data['ticker']}. "
                f"The minimum is {coin_to_data['min_amount']} {coin_to_data['ticker']}."
            )
            continue
        try:
            offer_id = submit(args, script_state, offer_template, "offers/new", offer_data)
            if "offers" not in script_state:
                script_state["offers"] = {}
            template_id = offer_template["id"]
            if template_id not in script_state["offers"]:
                script_state["offers"][template_id] = []
            script_state["offers"][template_id].append(
                {"offer_id": offer_id, "time": int(time.time())}
            )
        except Exception as e:
            print(f"Error creating offer: {e}")
            continue

        max_seconds_between_offers = config["max_seconds_between_offers"]
        min_seconds_between_offers = config["min_seconds_between_offers"]
        time_between_offers = min_seconds_between_offers
        if max_seconds_between_offers > min_seconds_between_offers:
            time_between_offers = random.randint(
                min_seconds_between_offers, max_seconds_between_offers
            )

        next_offer_time = int(time.time()) + time_between_offers
        script_state["delay_next_offer_before"] = next_offer_time

        if args.debug:
            print(
                f"Next offer will be created after {time_between_offers} seconds (at {time.ctime(next_offer_time)})"
            )

        finish_submission(args, script_state)
        sent_offers.append({"offer_id": offer_id, "amount_from": offer_amount, "coin_from": coin_from_data["name"], "coin_to": coin_to_data["name"]})


def process_bids(args, config, script_state) -> None:
    if shutdown_in_progress:
        return

    if script_state.get("pending_action"):
        return
    bid_templates = config["bids"]
    if len(bid_templates) < 1:
        return
    random.shuffle(bid_templates)

    if args.debug:
        print(
            "Processing {} bid template{}".format(
                config["num_enabled_bids"],
                "s" if config["num_enabled_bids"] != 1 else "",
            )
        )
    for bid_template in bid_templates:
        if bid_template.get("enabled", True) is False:
            continue
        delay_next_bid_before = script_state.get("delay_next_bid_before", 0)
        if delay_next_bid_before > int(time.time()):
            if args.debug:
                print(
                    "Delaying bids until {}".format(time.ctime(delay_next_bid_before))
                )
            break

        # Check bids in progress
        max_concurrent = bid_template.get("max_concurrent", 1)
        if "bids" not in script_state:
            script_state["bids"] = {}
        template_id = bid_template["id"]
        if template_id not in script_state["bids"]:
            script_state["bids"][template_id] = []
        previous_bids = script_state["bids"][template_id]

        bids_in_progress: int = 0
        for previous_bid in previous_bids:
            if not previous_bid["active"]:
                continue
            previous_bid_id = previous_bid["bid_id"]
            previous_bid_info = read_json_api(f"bids/{previous_bid_id}")
            if safety.terminal(previous_bid_info):
                previous_bid["active"] = False
                write_state(args.statefile, script_state)
                continue
            bids_in_progress += 1

        if bids_in_progress >= max_concurrent:
            if args.debug:
                print("Max concurrent bids reached for template")
            continue

        # Bidder sends coin_to and receives coin_from
        try:
            coin_from_data = coins_map[bid_template["coin_from"]]
            coin_to_data = coins_map[bid_template["coin_to"]]
        except KeyError as e:
            if args.debug:
                print(f"Coin not found in coins_map for bid: {e}")
            else:
                print(f"Skipping {bid_template['name']} - coin not available")
            continue

        if coin_from_data.get("active") is False or coin_to_data.get("active") is False:
            print(f"Skipping {bid_template['name']} - coin inactive")
            continue

        received_offers = safety.list_rows(
            read_json_api, "offers", active="active", include_sent=False,
            coin_from=coin_from_data["id"], coin_to=coin_to_data["id"],
            with_extra_info=True, sort_by="rate", sort_dir="asc",
        )
        active = safety.commitments(read_json_api, coins_map, get_fee_reserve, config["fee_reserve_mult"])
        reserved = safety.offered(safety.list_rows(read_json_api, "sentoffers", active="active"), coin_to_data["name"])
        for offer in received_offers:
            offer_id = offer["offer_id"]
            ceiling = bid_template.get("max_rate")
            if ceiling is None or safety.amount(offer["rate"]) > safety.amount(ceiling):
                continue
            if any(b["offer_id"] == offer_id for b in active):
                continue
            policy = bid_template.get("offers_to_bid_on", "auto_accept_only")
            if not safety.eligible(read_json_api, offer, policy):
                continue
            bid_amount = safety.bid_size(read_json_api, get_wallet_info, get_fee_reserve, offer,
                                         coin_from_data, coin_to_data, bid_template, active,
                                         config["fee_reserve_mult"], reserved)
            if bid_amount is None:
                continue
            bid_data = {
                "offer_id": offer["offer_id"],
                "amount_from": bid_amount,
            }

            if "address" in bid_template:
                addr_from = bid_template["address"]
                if addr_from != "auto":
                    bid_data["addr_from"] = str(addr_from)

            if config.get("test_mode", False):
                print("Would create bid: {}".format(bid_data))
                break
            bid_id = submit(args, script_state, bid_template, "bids/new", bid_data)
            script_state["bids"][template_id].append(
                {"bid_id": bid_id, "time": int(time.time()), "active": True}
            )

            max_seconds_between_bids = config["max_seconds_between_bids"]
            min_seconds_between_bids = config["min_seconds_between_bids"]
            if max_seconds_between_bids > min_seconds_between_bids:
                time_between_bids = random.randint(
                    min_seconds_between_bids, max_seconds_between_bids
                )
            else:
                time_between_bids = min_seconds_between_bids
            next_bid_time = int(time.time()) + time_between_bids
            script_state["delay_next_bid_before"] = next_bid_time

            if args.debug:
                print(
                    f"Next bid will be created after {time_between_bids} seconds (at {time.ctime(next_bid_time)})"
                )

            finish_submission(args, script_state)
            break


def reconcile_state_keys(config, script_state):
    """Re-key state to template ids and drop state for templates the config no longer has.

    Migrates legacy name-keyed state to id keys, and clears entries whose template
    was deleted or whose id was regenerated (a reset), so a reused name starts clean.
    """
    changed: bool = False
    sections = (
        (config.get("offers", []), ("offers", "template_tracking")),
        (config.get("bids", []), ("bids",)),
    )
    for templates, section_names in sections:
        name_to_id = {}
        valid_ids = set()
        for template in templates:
            template_id = template.get("id")
            if not template_id:
                continue
            valid_ids.add(template_id)
            name = template.get("name")
            if name:
                name_to_id[name] = template_id

        for section_name in section_names:
            section = script_state.get(section_name)
            if not isinstance(section, dict):
                continue
            for key in list(section.keys()):
                if key in valid_ids:
                    continue
                target_id = name_to_id.get(key)
                if target_id is not None and target_id not in section:
                    section[target_id] = section.pop(key)
                    changed = True
                else:
                    if section_name == "offers":
                        retired = script_state.setdefault("retired_offers", [])
                        retired.extend(row["offer_id"] for row in section[key] if row["offer_id"] not in retired)
                    del section[key]
                    changed = True
    return changed


def prune_script_state(now, args, config, script_state):
    if shutdown_in_progress:
        return

    if args.debug:
        print("Pruning script state.")

    removed_offers: int = 0
    removed_bids: int = 0

    max_ttl: int = config["prune_state_after_seconds"]
    if "bids" in script_state:
        for template_id, template_group in script_state["bids"].items():
            bids_to_remove = []
            for bid in template_group:
                if not bid["active"] and now - bid["time"] > max_ttl:
                    bids_to_remove.append(bid["bid_id"])

            for bid_id in bids_to_remove:
                for i, bid in enumerate(template_group):
                    if bid_id == bid["bid_id"]:
                        del template_group[i]
                        removed_bids += 1
                        break

    if removed_offers > 0 or removed_bids > 0:
        print(
            "Pruned {} offer{} and {} bid{} from script state.".format(
                removed_offers,
                "s" if removed_offers != 1 else "",
                removed_bids,
                "s" if removed_bids != 1 else "",
            )
        )
    script_state["time_last_pruned_state"] = now
    write_state(args.statefile, script_state)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version="%(prog)s {version}".format(version=__version__),
    )
    parser.add_argument(
        "--host",
        dest="host",
        help="RPC host (default=127.0.0.1)",
        type=str,
        default="127.0.0.1",
        required=False,
    )
    parser.add_argument(
        "--port",
        dest="port",
        help="RPC port (default=12700)",
        type=int,
        default=12700,
        required=False,
    )
    parser.add_argument(
        "--oneshot",
        dest="oneshot",
        help="Exit after one iteration (default=false)",
        required=False,
        action="store_true",
    )
    parser.add_argument(
        "--debug",
        dest="debug",
        help="Print extra debug messages (default=false)",
        required=False,
        action="store_true",
    )
    parser.add_argument(
        "--configfile",
        dest="configfile",
        help=f"config file path (default={DEFAULT_CONFIG_FILE})",
        type=str,
        default=DEFAULT_CONFIG_FILE,
        required=False,
    )
    parser.add_argument(
        "--statefile",
        dest="statefile",
        help=f"state file path (default={DEFAULT_STATE_FILE})",
        type=str,
        default=DEFAULT_STATE_FILE,
        required=False,
    )
    args = parser.parse_args()
    return run(args)


def run(args):
    with safety.file_lock(args.statefile + ".lock", blocking=False):
        return run_worker(args)


def run_worker(args):
    global read_json_api, read_json_api_wallet, shutdown_in_progress

    if not os.path.exists(args.configfile):
        print(f'Error: Config file "{args.configfile}" not found.')
        return 1

    try:
        with open(args.configfile) as fs:
            initial_config = json.load(fs)
    except Exception as e:
        print(f"Error reading config file {args.configfile}: {e}")
        return 1

    auth_info = os.environ.get("BSX_API_AUTH") or initial_config.get("auth")

    read_json_api = make_json_api_func(args.host, args.port, auth_info)
    wallet_api_port_override = initial_config.get("wallet_port_override")
    if wallet_api_port_override:
        read_json_api_wallet_auth = make_json_api_func(
            args.host, int(wallet_api_port_override), auth_info
        )
    else:
        read_json_api_wallet_auth = read_json_api_wallet

    try:
        print("Checking API connection...")
        known_coins = read_json_api("coins")

        if not isinstance(known_coins, list):
            print(f"Error: Invalid coins response type: {type(known_coins)}")
            print("Please ensure BasicSwap is running and accessible.")
            return 1

        for known_coin in known_coins:
            if isinstance(known_coin, dict) and "name" in known_coin:
                coins_map[known_coin["name"]] = known_coin
            elif args.debug:
                print(f"Skipping invalid coin data: {known_coin}")

        print("API connection successful.")
    except ValueError as e:
        print(f"\nError: {e}")
        print(
            'Please ensure the \'auth\' key in your config file is correct (e.g., "auth": "username:password")'
        )
        return 1
    except urllib.error.URLError as e:
        print(
            f"\nError: Could not connect to Basicswap API at http://{args.host}:{args.port}"
        )
        print(f"Reason: {e.reason}")
        print("Please ensure Basicswap is running and accessible.")
        return 1
    except Exception as e:
        print(f"\nError during initial API connection: {e}")
        if args.debug:
            traceback.print_exc()
        return 1

    try:
        script_state = safety.load_state(args.statefile)
    except ValueError as exc:
        print(exc)
        return 1

    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    last_summary_time = 0
    summary_interval = 600

    try:
        while not delay_event.is_set():
            _wallet_info_cache.clear()
            _fee_reserve_cache.clear()

            # Read config each iteration so it can be modified without restarting
            config = readConfig(args, known_coins)

            # Hot-reload auth so a password change needs no restart.
            new_auth = os.environ.get("BSX_API_AUTH") or config.get("auth")
            if new_auth != auth_info:
                auth_info = new_auth
                read_json_api = make_json_api_func(args.host, args.port, auth_info)
                if wallet_api_port_override:
                    read_json_api_wallet_auth = make_json_api_func(
                        args.host, int(wallet_api_port_override), auth_info
                    )

            # override wallet api calls for testing
            if "wallet_port_override" in config:
                wallet_api_port = int(config["wallet_port_override"])
                print(f"Overriding wallet api port: {wallet_api_port}")
                read_json_api_wallet = read_json_api_wallet_auth
            else:
                read_json_api_wallet = read_json_api

            # Skip processing if shutdown is in progress
            if not shutdown_in_progress:
                try:
                    if reconcile_state_keys(config, script_state):
                        write_state(args.statefile, script_state)

                    reconcile_pending(args, config, script_state)

                    process_offers(args, config, script_state)

                    process_bids(args, config, script_state)

                    now = int(time.time())
                    prune_state_delay = config["prune_state_delay"]
                    if prune_state_delay > 0:
                        if (
                            now - script_state.get("time_last_pruned_state", 0)
                            > prune_state_delay
                        ):
                            prune_script_state(now, args, config, script_state)

                except Exception as e:
                    error_msg = str(e)

                    if (
                        any(
                            keyword in error_msg.lower()
                            for keyword in ["balance", "insufficient", "not enough"]
                        )
                        and not args.debug
                    ):

                        current_time = int(time.time())
                        if (
                            not hasattr(process_offers, "_last_balance_error")
                            or current_time
                            - getattr(process_offers, "_last_balance_error", 0)
                            > 3600
                        ):
                            print(
                                "AMM Info: Insufficient balance for some offers (use --debug for details)"
                            )
                            process_offers._last_balance_error = current_time
                    else:
                        print(f"AMM Error: {error_msg}")

                    if args.debug:
                        print(f"Full error details: {e}")
                        traceback.print_exc()

            if args.oneshot or shutdown_in_progress:
                break

            current_time = int(time.time())
            if args.debug and current_time - last_summary_time > summary_interval:
                active_offers = sum(
                    len(template_group)
                    for template_group in script_state.get("offers", {}).values()
                )
                active_bids = sum(
                    len(template_group)
                    for template_group in script_state.get("bids", {}).values()
                )
                print(
                    f"AMM Summary: {active_offers} active offers, {active_bids} active bids, next check in {config['main_loop_delay']}s"
                )
                last_summary_time = current_time

            delay_event.wait(config["main_loop_delay"])

        print("Done.")
        return 0
    except KeyboardInterrupt:
        print("\nExiting due to keyboard interrupt.")
        return 0
    except Exception as e:
        print(f"Fatal error: {e}")
        if args.debug:
            traceback.print_exc()
        return 1


if __name__ == "__main__":
    main()
