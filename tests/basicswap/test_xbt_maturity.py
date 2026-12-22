import unittest
from threading import Lock
from unittest.mock import Mock, patch

from basicswap.chainparams import Coins
from basicswap.contrib.test_framework.messages import (
    CTransaction,
    COutPoint,
    CTxIn,
    CTxOut,
)
from basicswap.interface.btcb2.wallet import mature_reward
from basicswap.interface.btcb2.btcb2 import BTCB2Interface
from basicswap.util import TemporaryError
from basicswap.wallet_backend import make_electrum_backend


class TestRewardMaturity(unittest.TestCase):
    def test_knots_boundaries(self):
        for height, mtp, maturity in (
            (979918, 0, 6480),
            (979919, 1819756799, 25920),
            (998000, 1819756800, 100),
        ):
            for depth in (maturity - 1, maturity, maturity + 1):
                with self.subTest(height=height, depth=depth):
                    self.assertEqual(
                        mature_reward("mainnet", height, depth, lambda: mtp),
                        depth > maturity,
                    )

    def setUp(self):
        self.ci = ci = BTCB2Interface.__new__(BTCB2Interface)
        ci._network = "mainnet"
        ci._connection_type = "electrum"
        ci._header_sync_lock = Lock()
        ci._log = Mock()
        with patch(
            "basicswap.interface.electrumx.ElectrumServer.__init__", return_value=None
        ):
            self.backend = make_electrum_backend(ci, Coins.BTCB2, ci._log)
        ci.setBackend(self.backend)
        self.height = 980000
        self.tip = self.height + 1000
        sync = Mock()
        sync.bc_mgr.get_best_chain.return_value.height.side_effect = lambda: self.tip
        ci._headerChainElectrum = Mock(return_value=sync)
        ci._verifyTxMerkleElectrum = Mock(return_value=True)
        ci._readHeaderElectrum = Mock(return_value={"timestamp": 1819756799})
        self.backend.getBlockHeight = lambda: self.tip
        self.backend._addressToScripthash = lambda _: "hash"
        self.backend._server.get_balance_batch = Mock(
            return_value=[{"confirmed": 30100, "unconfirmed": -50}]
        )
        self.backend._server._stopping = False
        self.rows = []
        raws = {}
        for prev, value in (
            (COutPoint(0, 0xFFFFFFFF), 30000),
            (COutPoint(123, 1), 100),
        ):
            tx = CTransaction()
            tx.vin = [CTxIn(prev, b"abc", 0xFFFFFFFF)]
            tx.vout = [CTxOut(value, b"abc")]
            txid = ci.getTxid(tx).hex()
            raws[txid] = tx.serialize().hex()
            self.rows.append(
                dict(tx_hash=txid, tx_pos=0, value=value, height=self.height)
            )
        self.backend.getTransactionRaw = raws.get
        self.backend._split_batch_call = lambda hashes, _: [self.rows for sh in hashes]
        wm = ci._wallet_manager = Mock()
        wm.getSignableAddresses.return_value = {"addr": "hash"}
        wm.getInternalAddresses.return_value = []
        wm.getAllAddresses.return_value = ["addr"]
        wm.isUTXOLocked.return_value = False
        wm.getPendingTxs.return_value = []

    def test_incomplete_first_balance_does_not_prime_cache(self):
        self.ci._wallet_manager.getCachedTotalBalance.return_value = 0
        for reply in (
            [],
            [{}],
            [{"confirmed": 0}],
            [{"confirmed": 0, "unconfirmed": None}],
        ):
            with self.subTest(reply=reply):
                self.backend._server.get_balance_batch.return_value = reply
                with self.assertRaises(TemporaryError):
                    self.ci._queryElectrumWalletInfo()
                self.assertTrue(self.ci.getWalletInfo()["syncing"])

    def test_mixed_wallet_and_reorg(self):
        ci = self.ci
        for depth, available, immature in [
            (25920, 100, 30000),
            (25921, 30100, 0),
            (25920, 100, 30000),
        ]:
            self.tip = self.height + depth - 1
            self.assertEqual(ci.getSpendableBalance(), available)
            self.assertEqual(
                sum(
                    row["value"]
                    for row in self.backend.getBatchUnspent(["hash"])["hash"]
                ),
                available,
            )
            ci._queryElectrumWalletInfo()
            info = ci.getWalletInfo()
            self.assertEqual(ci.make_int(info["immature_balance"]), immature)
            self.assertEqual(ci.make_int(info["balance"]), available)
            self.assertEqual(ci.make_int(info["unconfirmed_balance"]), -50)
            self.assertEqual(
                ci._electrumProofAddress(ci._wallet_manager, 200) is None,
                bool(immature),
            )

    def test_mtp_is_from_the_eleven_preceding_headers(self):
        self.ci._readHeaderElectrum.side_effect = lambda sync, h: {
            "timestamp": 1819756800 if h < self.height - 5 else 1819756799
        }
        self.assertEqual(self.ci.getSpendableBalance(), 30100)
        self.assertEqual(
            [c.args[1] for c in self.ci._readHeaderElectrum.call_args_list],
            list(range(self.height - 11, self.height)),
        )

    def test_failed_proof_and_missing_transaction(self):
        self.ci._verifyTxMerkleElectrum.return_value = None
        with self.assertRaises(TemporaryError):
            self.ci.getSpendableBalance()
        self.rows[0]["tx_hash"] = "ff" * 32
        with self.assertRaises(TemporaryError):
            self.ci.getSpendableBalance()
