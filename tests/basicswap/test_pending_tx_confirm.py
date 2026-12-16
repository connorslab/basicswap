#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import logging
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

from basicswap.chainparams import Coins
from basicswap.db import DBMethods
from basicswap.interface.btc.btc import BTCInterface
from basicswap.wallet_backend import ElectrumBackend
from basicswap.wallet_manager import WalletManager, tx_is_confirmed


class TestPendingTxConfirmed(unittest.TestCase):
    def test_block_fields_count_as_confirmed(self):
        self.assertTrue(tx_is_confirmed({"confirmations": 7}))
        self.assertTrue(tx_is_confirmed({"height": 986200}))
        self.assertTrue(tx_is_confirmed({"blockhash": "ab" * 32}))

    def test_mempool_and_failed_lookups_stay_pending(self):
        self.assertFalse(tx_is_confirmed(None))
        self.assertFalse(tx_is_confirmed("rawhex"))
        self.assertFalse(tx_is_confirmed({}))
        self.assertFalse(tx_is_confirmed({"confirmations": 0, "height": 0}))
        self.assertFalse(tx_is_confirmed({"blockhash": "abc"}))
        self.assertFalse(tx_is_confirmed({"confirmations": "nope"}))

    def test_conflicting_or_invalid_fields_stay_pending(self):
        for field in (0, -1, "0", False, 1.5, None):
            self.assertFalse(
                tx_is_confirmed({"confirmations": field, "blockhash": "ab" * 32})
            )
        for value in ("0" * 64, "z" * 64):
            self.assertFalse(tx_is_confirmed({"blockhash": value}))


class TestPendingLedger(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        db = self.db = DBMethods()
        db.mxDB = threading.RLock()
        db.sqlite_file = folder.name + "/test.sqlite"
        conn = sqlite3.connect(db.sqlite_file)
        conn.execute("""CREATE TABLE wallet_pending_txs (
            record_id INTEGER PRIMARY KEY, coin_type INTEGER, txid TEXT,
            tx_type TEXT, amount INTEGER, fee INTEGER, addresses TEXT, bid_id BLOB,
            first_seen INTEGER, confirmed_at INTEGER, UNIQUE(coin_type, txid))""")
        conn.close()
        self.wm = WalletManager(db, logging.getLogger(__name__))
        self.backend = Mock()

    def test_confirm_and_prune_only_matching_rows(self):
        wm = self.wm
        btc, xbt = Coins.BTC, Coins.BTCB2
        a, b, c = ("aa" * 32, "bb" * 32, "cc" * 32)
        for coin, txid in ((btc, a), (btc, b), (btc, c), (xbt, a)):
            self.assertTrue(wm.addPendingTx(coin, txid))
        self.backend.getTransactionBatch.return_value = {
            a: {"height": 10},
            b: {"confirmations": 2},
            c: {"confirmations": 0},
        }
        with patch("time.time", return_value=100):
            wm.settlePendingTxs(btc, self.backend)
        self.assertEqual([row["txid"] for row in wm.getPendingTxs(btc)], [c])
        self.assertEqual(len(wm.getPendingTxs(xbt)), 1)
        self.assertFalse(wm.markTxConfirmed(btc, a))
        self.assertTrue(wm.markTxConfirmed(xbt, a))
        self.assertEqual(wm.cleanupConfirmedTxs(), 2)
        self.assertEqual(len(wm.getPendingTxs(btc, include_confirmed=True)), 1)
        self.assertEqual(len(wm.getPendingTxs(xbt, include_confirmed=True)), 1)

    def test_wallet_refresh_reports_only_unconfirmed_sends(self):
        ci = BTCInterface.__new__(BTCInterface)
        ci._connection_type = "electrum"
        ci._backend = self.backend
        ci._wallet_manager = self.wm
        ci._log = logging.getLogger(__name__)
        ci._conf_target = 2
        ci._sc = Mock(_check_electrum_legacy_funds=False)
        a, b = "aa" * 32, "bb" * 32
        self.assertTrue(self.wm.addPendingTx(Coins.BTC, a, amount=100))
        self.assertTrue(self.wm.addPendingTx(Coins.BTC, b, amount=50))
        self.backend.getTransactionBatch.return_value = {
            a: {"confirmations": 1},
            b: None,
        }
        with patch.object(self.wm, "getAllAddresses", return_value=[]):
            ci.refreshElectrumWalletInfo(full_scan=True)
        self.assertEqual(ci._cached_wallet_info["pending_tx_count"], 1)
        self.assertEqual(ci._cached_wallet_info["pending_outgoing"], 50 / ci.COIN())
        self.backend.setBackgroundMode.assert_called_with(False)

    def test_failed_batch_does_not_starve_later_sends(self):
        txids = [f"{i:064x}" for i in range(11)]
        for txid in txids:
            self.assertTrue(self.wm.addPendingTx(Coins.LTC, txid))

        def lookup(ids, *, fresh):
            if not fresh or self.db._db_lock_held():
                return {}
            if len(ids) == 10:
                raise TimeoutError()
            return {txids[-1]: {"height": 5}}

        self.backend.getTransactionBatch.side_effect = lookup
        for _ in range(3):
            self.wm.settlePendingTxs(Coins.LTC, self.backend)
        calls = self.backend.getTransactionBatch.call_args_list
        self.assertEqual(
            [c.args[0] for c in calls], [txids[:10], txids[10:], txids[:10]]
        )
        self.assertEqual(len(self.wm.getPendingTxs(Coins.LTC)), 10)

    def test_fresh_batch_skips_cache_and_defers_timeout(self):
        backend = ElectrumBackend.__new__(ElectrumBackend)
        backend._log = logging.getLogger(__name__)
        backend._server = Mock(_stopping=False)
        backend._background_mode = True
        backend._server.call_batch_background.side_effect = TimeoutError()
        txid = "ab" * 32
        backend._tx_detail_cache = {txid: {"blockhash": "cd" * 32}}
        self.assertEqual(backend.getTransactionBatch([txid], fresh=True), {})
        backend._server.call_batch_background.assert_called_once()
        backend._server.call_background.assert_not_called()


if __name__ == "__main__":
    unittest.main()
