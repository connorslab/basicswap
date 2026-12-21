# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import unittest
from unittest.mock import MagicMock

from basicswap.basicswap import BasicSwap
from basicswap.basicswap_util import SwapTypes
from basicswap.interface.btc.btc import BTCInterface
from basicswap.util import BalanceError, TemporaryError
from tests.basicswap.util.common import REQUIRED_SETTINGS

FEE = 376


class ElectrumWalletCanSendTest(unittest.TestCase):
    """A light wallet must hold the lock tx's amount and fee before a bid,
    offer or reverse bid accept is sent, as a node wallet must."""

    def setUp(self):
        settings = dict(REQUIRED_SETTINGS)
        settings.update(
            {"rpcport": 0, "rpcauth": "none", "connection_type": "electrum"}
        )
        self.ci = BTCInterface(settings, "regtest")
        self.ci._log = MagicMock()
        self.ci._backend = MagicMock()
        wm = self.ci._wallet_manager = MagicMock()
        wm.getSignableAddresses.return_value = {
            "deposit": "external",
            "change": "internal",
        }
        wm.getInternalAddresses.return_value = ["change"]
        wm.isUTXOLocked.return_value = False
        self.ci.getWalletManager = lambda: wm
        self.utxos = []
        self.ci._backend.getBatchUnspent.side_effect = lambda scripthashes: {
            "external": self.utxos
        }
        self.client = MagicMock(
            xmr_based_coins=set(),
            scriptless_coins=set(),
            evm_contract_coins=set(),
            debug_logs=False,
        )

    def check(self, amount, swap_type=SwapTypes.XMR_SWAP, for_offer=False):
        BasicSwap.ensureWalletCanSend(
            self.client, self.ci, swap_type, amount, FEE, for_offer=for_offer
        )

    def utxo(self, value, confirmations=3, n=0):
        return {
            "txid": "ab" * 32,
            "vout": n,
            "value": value,
            "confirmations": confirmations,
        }

    def test_empty_wallet_refuses_bid(self):
        for swap_type in (SwapTypes.XMR_SWAP, SwapTypes.SELLER_FIRST):
            with self.assertRaises(BalanceError) as e:
                self.check(10_000_000, swap_type)
            msg = str(e.exception)
            self.assertIn("Not enough rtBTC in this node's wallet for this bid", msg)
            self.assertIn("have 0.00000000, need 0.10000376", msg)
            self.assertIn("Deposit to the wallet's address first.", msg)

    def test_empty_wallet_refuses_offer(self):
        with self.assertRaises(BalanceError) as e:
            self.check(10_000_000, for_offer=True)
        self.assertIn("for this offer", str(e.exception))

    def test_amount_and_fee_must_be_covered(self):
        self.utxos = [self.utxo(6_000_000), self.utxo(4_000_376, n=1)]
        self.check(10_000_000)
        with self.assertRaises(BalanceError):
            self.check(10_000_001)

    def test_only_spendable_outputs_count(self):
        self.utxos = [self.utxo(20_000_000, confirmations=0)]
        with self.assertRaises(BalanceError):
            self.check(10_000_000)

        self.utxos = [self.utxo(20_000_000)]
        self.ci._wallet_manager.isUTXOLocked.return_value = True
        with self.assertRaises(BalanceError):
            self.check(10_000_000)

        self.ci._wallet_manager.isUTXOLocked.return_value = False
        self.check(10_000_000)

    def test_unavailable_electrum_is_temporary(self):
        self.ci._backend.getBatchUnspent.side_effect = ConnectionError("offline")
        with self.assertRaises(TemporaryError):
            self.check(10_000_000)


if __name__ == "__main__":
    unittest.main()
