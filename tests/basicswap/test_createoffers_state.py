# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import importlib.util
import os
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

_SCRIPT_PATH = os.path.join(
    os.path.dirname(__file__), "..", "..", "scripts", "createoffers.py"
)
_spec = importlib.util.spec_from_file_location("createoffers", _SCRIPT_PATH)
createoffers = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(createoffers)

reconcile_state_keys = createoffers.reconcile_state_keys


class LockSubmissionTest(unittest.TestCase):
    def test_rejection_continues_but_uncertain_outcome_survives_restart(self):
        for first_reply, rejected in (
            ({"error": "Lock too short", "code": "invalid_offer_lock"}, True),
            (TimeoutError("Reply lost"), False),
            ({"error": "Unknown outcome"}, False),
            ({"code": "invalid_offer_lock"}, False),
            ({"error": "Conflicting reply", "code": "invalid_offer_lock", "offer_id": "maybe"}, False),
        ):
            with self.subTest(reply=first_reply), tempfile.TemporaryDirectory() as tmp:
                posted = []
                def api(endpoint, data):
                    if endpoint in ("sentoffers", "sentbids"):
                        return []
                    if endpoint == "rates":
                        return {"oracle": {"rate_inferred": "0.008"}}
                    self.assertEqual(endpoint, "offers/new")
                    posted.append(data["lockhrs"])
                    if len(posted) == 1:
                        if isinstance(first_reply, Exception):
                            raise first_reply
                        return first_reply
                    return {"offer_id": "accepted"}

                coins = {name: dict(id=i, name=name, ticker=name, min_amount="0.001",
                                    max_amount="1000000", decimal_places=8)
                         for name, i in (("USDC", 21), ("XBT", 23))}
                offers = [dict(id=str(h), name=str(h), coin_from="USDC", coin_to="XBT",
                               lock_hours=h, amount=1, minrate=0.001, ratetweakpercent=0,
                               min_coin_from_amt=0, address="auto", amount_variable=True,
                               adjust_rates_based_on_market="false") for h in (4, 8)]
                config = dict(offers=offers, fee_reserve_mult=1,
                              min_seconds_between_offers=1, max_seconds_between_offers=1)
                args = SimpleNamespace(debug=False, statefile=os.path.join(tmp, "state"))
                with (
                    patch.dict(createoffers.coins_map, coins),
                    patch.object(createoffers.random, "shuffle"),
                    patch.object(createoffers, "read_json_api", side_effect=api),
                    patch.object(createoffers, "get_wallet_info", return_value={"balance": 5}),
                    patch.object(createoffers, "get_fee_reserve", return_value=0.01),
                ):
                    createoffers.process_offers(args, config, {})
                    saved = createoffers.safety.load_state(args.statefile)
                    if rejected:
                        self.assertEqual(posted, [4, 8])
                        self.assertNotIn("pending_action", saved)
                        self.assertEqual(saved["offers"]["8"][0]["offer_id"], "accepted")
                    else:
                        self.assertEqual(saved["pending_action"]["template"], "4")
                        createoffers.process_offers(args, config, saved)
                        self.assertEqual(posted, [4])


class ReconcileStateKeysTest(unittest.TestCase):
    def test_migrates_legacy_name_keys_to_id(self):
        config = {"offers": [{"id": "offer_1", "name": "Foo"}]}
        state = {
            "offers": {"Foo": [{"offer_id": "aa"}]},
            "template_tracking": {"Foo": {"sold_by_offer": {"aa": 5}}},
        }
        changed = reconcile_state_keys(config, state)
        self.assertTrue(changed)
        self.assertEqual(state["offers"], {"offer_1": [{"offer_id": "aa"}]})
        self.assertEqual(
            state["template_tracking"], {"offer_1": {"sold_by_offer": {"aa": 5}}}
        )

    def test_keeps_valid_id_keys_untouched(self):
        config = {"offers": [{"id": "offer_1", "name": "Foo"}]}
        state = {"offers": {"offer_1": [{"offer_id": "aa"}]}}
        changed = reconcile_state_keys(config, state)
        self.assertFalse(changed)
        self.assertEqual(state["offers"], {"offer_1": [{"offer_id": "aa"}]})

    def test_drops_state_for_reset_or_deleted_template(self):
        # A regenerated id (reset) or removed template leaves state matching neither
        # a current id nor a current name -> dropped.
        config = {"offers": [{"id": "offer_new", "name": "Foo"}]}
        state = {"template_tracking": {"offer_old": {"sold_by_offer": {"aa": 5}}}}
        changed = reconcile_state_keys(config, state)
        self.assertTrue(changed)
        self.assertEqual(state["template_tracking"], {})

    def test_migration_does_not_clobber_existing_id_entry(self):
        config = {"offers": [{"id": "offer_1", "name": "Foo"}]}
        state = {
            "offers": {
                "offer_1": [{"offer_id": "new"}],
                "Foo": [{"offer_id": "stale"}],
            }
        }
        reconcile_state_keys(config, state)
        self.assertEqual(state["offers"], {"offer_1": [{"offer_id": "new"}]})

    def test_reconciles_bids(self):
        config = {"bids": [{"id": "bid_1", "name": "B"}]}
        state = {"bids": {"B": [{"bid_id": "aa", "active": True}]}}
        changed = reconcile_state_keys(config, state)
        self.assertTrue(changed)
        self.assertEqual(state["bids"], {"bid_1": [{"bid_id": "aa", "active": True}]})


class OfferBookRateTest(unittest.TestCase):
    def test_offer_uses_book_price_with_adjustment(self):
        coins = {
            name: dict(id=coin_id, name=name, ticker=name, min_amount="0.001",
                       max_amount="1000000", decimal_places=8)
            for name, coin_id in (("USDC", 21), ("XBT", 23))
        }
        template = dict(id="maker", name="maker", coin_from="USDC", coin_to="XBT",
                        amount=1, minrate=0.001, ratetweakpercent=2,
                        min_coin_from_amt=0, address="auto", amount_variable=True)
        config = dict(offers=[template], fee_reserve_mult=1, min_seconds_between_offers=1,
                      max_seconds_between_offers=1)

        def api(endpoint, data):
            if endpoint in ("sentoffers", "sentbids"):
                return []
            if endpoint == "offers":
                return [dict(offer_id="other", auto_accept_type=1, rate="0.008")]
            if endpoint == "rates":
                return {"oracle": {"rate_inferred": "0.006"}}
            self.fail(f"Unexpected API request: {endpoint}")

        for mode in ("all", "true", "only", "minrate"):
            with (
                self.subTest(mode=mode),
                patch.dict(createoffers.coins_map, coins),
                patch.object(createoffers, "read_json_api", api),
                patch.object(createoffers, "get_wallet_info", return_value={"balance": 3}),
                patch.object(createoffers, "get_fee_reserve", return_value=0.01),
                patch.object(createoffers, "submit", return_value="new") as submit,
                patch.object(createoffers, "finish_submission"),
            ):
                template["adjust_rates_based_on_market"] = mode
                createoffers.process_offers(SimpleNamespace(debug=False), config, {})
                submit.assert_called_once()
                self.assertAlmostEqual(submit.call_args.args[-1]["rate"], 0.00816)

    def test_usdc_xbt_match_after_initial_page(self):
        rows = [dict(offer_id=str(i), auto_accept_type=0, rate="0.001") for i in range(25)]
        rows.append(dict(offer_id="later", auto_accept_type=1, rate="0.007"))

        def api(endpoint, filters):
            self.assertEqual(endpoint, "offers")
            self.assertEqual((filters["coin_from"], filters["coin_to"]), (21, 23))
            self.assertFalse(filters["include_sent"])
            start = filters["offset"]
            return rows[start:start + filters["limit"]]

        self.assertEqual(createoffers.safety.offer_book_rate(api, 21, 23, "accept_all"), 0.007)
        rows.pop()
        self.assertIsNone(createoffers.safety.offer_book_rate(api, 21, 23, "accept_all"))


if __name__ == "__main__":
    unittest.main()
