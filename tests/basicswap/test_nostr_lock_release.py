import sqlite3
import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from basicswap.basicswap import BasicSwap, Concepts, MessageTypes, TxLockTypes
from basicswap.basicswap_util import BidStates, SwapTypes, TxTypes
from basicswap.chainparams import Coins


class TestNostrLockRelease(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.execute(
            "CREATE TABLE message_links(linked_type, linked_id, msg_type, created_at)"
        )
        self.cursor = self.db.cursor()
        self.bid = SimpleNamespace(
            bid_id=b"b" * 28,
            offer_id=b"o" * 28,
            was_sent=False,
            was_received=True,
            in_progress=True,
            state=BidStates.XMR_SWAP_LOCK_RELEASED,
            txns={},
            bid_addr="taker",
            message_nets="nostr",
            xmr_b_lock_tx=SimpleNamespace(chain_height=90),
            xmr_a_lock_tx=SimpleNamespace(block_height=20, block_time=100),
        )
        self.offer = SimpleNamespace(
            was_sent=True,
            swap_type=SwapTypes.XMR_SWAP,
            coin_from=Coins.BTCB2,
            coin_to=Coins.BTC,
            addr_from="maker",
            smsg_payload_version=1,
            lock_type=TxLockTypes.SEQUENCE_LOCK_TIME,
        )
        self.swap = SimpleNamespace(al_lock_spend_tx_esig=b"stored release")
        self.node = Mock()
        self.node.coinALockRemaining.side_effect = BasicSwap.coinALockRemaining.__get__(self.node)
        self.node.holdLateCompletion.return_value = False
        self.node.canResendLockRelease.side_effect = (
            lambda *args: BasicSwap.canResendLockRelease(self.node, *args)
        )
        self.node.openDB.return_value = self.cursor
        self.node.getTime.return_value = 2000
        self.node.is_reverse_ads_bid.return_value = False
        self.node.getMessageRoute.return_value = None
        self.node.getXmrBidFromSession.return_value = self.bid, self.swap
        self.node.getXmrOfferFromSession.return_value = self.offer, SimpleNamespace(
            lock_time_1=3000
        )
        self.relay = Mock()
        self.relay.numConnected.return_value = 1
        self.node.getActiveNetwork.return_value = {"client": self.relay}
        self.ci = self.node.ci.return_value
        self.ci.csvLockRemaining.return_value = 1000
        self.ci.getChainHeight.return_value = 100
        self.ci.blocks_confirmed = 2
        self.node._sc_lock_release_min_margin = 600
        self.node.sendMessage.return_value = b"m" * 28
        self.record(1000)
        self.node.addMessageLink.side_effect = lambda *args, **kwargs: self.record(
            self.node.getTime()
        )

    def record(self, timestamp):
        self.db.execute(
            "INSERT INTO message_links VALUES(?,?,?,?)",
            (
                int(Concepts.BID),
                self.bid.bid_id,
                int(MessageTypes.XMR_BID_LOCK_RELEASE_LF),
                timestamp,
            ),
        )

    def eligible(self):
        return self.node.canResendLockRelease(
            self.bid, self.offer, self.swap, self.cursor
        )

    def send(self):
        return BasicSwap.sendXmrBidLockRelease(
            self.node, self.bid.bid_id, self.cursor, resend=True
        )

    def test_same_payload_once_and_cooldown(self):
        self.assertTrue(self.send())
        args = self.node.sendMessage.call_args
        self.assertEqual(args.args[:2], ("maker", "taker"))
        self.assertIn(self.swap.al_lock_spend_tx_esig.hex(), args.args[2])
        self.assertIs(args.kwargs["nostr_only"], True)
        self.assertFalse(self.eligible())
        with self.assertRaises(ValueError):
            self.send()
        self.node.sendMessage.assert_called_once()
        self.node.saveBidInSession.assert_not_called()
        self.assertEqual(self.bid.state, BidStates.XMR_SWAP_LOCK_RELEASED)

    def test_ineligible_routes_roles_and_refund(self):
        self.bid.state = BidStates.SWAP_COMPLETED
        self.assertFalse(self.eligible())
        self.bid.state = BidStates.XMR_SWAP_LOCK_RELEASED
        self.bid.txns[TxTypes.XMR_SWAP_A_LOCK_REFUND] = object()
        self.assertFalse(self.eligible())
        self.bid.txns.clear()
        self.bid.message_nets = "smsg"
        self.assertFalse(self.eligible())
        self.bid.message_nets = "nostr"
        self.node.is_reverse_ads_bid.return_value = True
        self.assertFalse(self.eligible())
        self.bid.was_sent, self.bid.was_received, self.offer.was_sent = (
            True,
            False,
            False,
        )
        self.assertTrue(self.eligible())
        self.db.execute("DELETE FROM message_links")
        self.assertFalse(self.eligible())

    def test_recheck_relay_depth_and_refund_margin(self):
        self.relay.numConnected.return_value = 0
        with self.assertRaises(ValueError):
            self.send()
        self.relay.numConnected.return_value = 1
        self.ci.csvLockRemaining.return_value = 599
        self.assertFalse(self.send())
        self.ci.csvLockRemaining.return_value = 600
        self.bid.xmr_b_lock_tx.chain_height = 100
        with self.assertRaisesRegex(Exception, "not confirmed deeply enough"):
            self.send()
        self.node.sendMessage.assert_not_called()
