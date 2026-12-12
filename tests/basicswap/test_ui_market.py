#!/usr/bin/env python3

# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Tests for ui_market.your_side(): swap direction, role and deal math."""

import json
import unittest

from basicswap.chainparams import Coins
from basicswap.ui_market import KV_PREFIX, offer_amounts, your_side


class FakeCI:
    def __init__(self, name, ticker):
        self._name, self._ticker = name, ticker

    def COIN(self):
        return 100_000_000

    def format_amount(self, v):
        return f"{v / 100_000_000:.8f}"

    def coin_name(self):
        return self._name

    def display_ticker(self):
        return self._ticker


class FakeClient:
    def __init__(self, kv=None):
        self.kv = kv or {}
        self.cis = {
            int(Coins.BTC): FakeCI("Bitcoin", "BTC"),
            int(Coins.BTCB2): FakeCI("Bitcoin Blake2b", "XBT"),
        }

    def ci(self, c):
        return self.cis[int(c)]

    def getStringKV(self, key, cursor=None):
        return self.kv.get(key)


def snap(btc_usd, xbt_usd):
    return json.dumps(
        {"at": 1, "px": {str(int(Coins.BTC)): btc_usd, str(int(Coins.BTCB2)): xbt_usd}}
    )


class TestYourSide(unittest.TestCase):
    def test_taker_buys_xbt_above_market(self):
        # Their offer sells 0.5 XBT for 0.0014331 BTC; market 0.00279026 BTC/XBT.
        sc = FakeClient({KV_PREFIX + "aa": snap(100000.0, 279.026)})
        y = your_side(sc, "aa", False, Coins.BTCB2, Coins.BTC, 50_000_000, 143_310)
        self.assertEqual(y["role"], "taker")
        self.assertEqual((y["give_ticker"], y["get_ticker"]), ("BTC", "XBT"))
        self.assertEqual(
            (y["give_amount"], y["get_amount"]), ("0.00143310", "0.50000000")
        )
        self.assertAlmostEqual(y["deal_pct"], -2.65, places=2)

    def test_maker_sells_btc_for_xbt_below_market(self):
        # Our offer: 0.001 BTC for 0.35640326 XBT; market 0.00281563 BTC/XBT.
        sc = FakeClient({KV_PREFIX + "bb": snap(100000.0, 281.563)})
        y = your_side(sc, "bb", True, Coins.BTC, Coins.BTCB2, 100_000, 35_640_326)
        self.assertEqual(y["role"], "maker")
        self.assertEqual((y["give_ticker"], y["get_ticker"]), ("BTC", "XBT"))
        self.assertAlmostEqual(y["deal_pct"], 0.35, places=2)
        self.assertAlmostEqual(y["market_price"], 0.00281563, places=8)

    def test_no_snapshot(self):
        y = your_side(FakeClient(), "cc", True, Coins.BTC, Coins.BTCB2, 1, 1)
        self.assertIsNone(y["deal_pct"])

    def test_offer_amounts(self):
        ci = FakeCI("Bitcoin", "BTC")
        self.assertEqual(offer_amounts(10, 20, None, False, ci), (10, 20))
        self.assertEqual(offer_amounts(10, 20, None, True, ci), (20, 10))
        self.assertEqual(
            offer_amounts(100_000_000, None, 50_000_000, False, ci),
            (100_000_000, 50_000_000),
        )


if __name__ == "__main__":
    unittest.main()
