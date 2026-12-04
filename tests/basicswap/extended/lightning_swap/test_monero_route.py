"""Opt-in XBT Lightning / Monero round trip through an owned XBT wallet."""

import logging
import os
import unittest
from decimal import Decimal
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from basicswap.basicswap_util import BidStates
from basicswap.interface.xbt.core import XBT_RPC_PORT
from basicswap.interface.xbt.xbt import XBTInterface
from tests.basicswap.test_electrum import (
    wait_for_bid_state,
    wait_for_bid_states,
    wait_for_offer,
)
from tests.basicswap.test_persistent import BaseTestWithPrepare
from tests.basicswap.util.common import (
    PORT_OFS,
    REQUIRED_SETTINGS,
    UI_PORT,
    post_json_api,
    read_json_api,
    wait_for_balance,
)

logger = logging.getLogger(__name__)


@unittest.skipUnless(
    os.getenv("TEST_LN_XMR_ROUTE") == "1", "requires the private regtest fixture"
)
class TestMoneroRoute(BaseTestWithPrepare):
    __test__ = True
    test_coins_list = ["bitcoinblake2b", "monero"]

    @classmethod
    def modifyConfig(cls, test_path, i):
        super().modifyConfig(test_path, i)
        # The peers independently inspect confirmed funding and claim witnesses,
        # including transactions outside their own descriptor wallets.
        conf = Path(test_path) / f"client{i}" / "bitcoinblake2b" / "bitcoin.conf"
        with conf.open("a") as f:
            f.write("\ntxindex=1\n")

    @classmethod
    def setUpClass(cls):
        # The upstream fixture creates three wallets from public test seeds.
        # Require a fresh directory before its setup code touches any node.
        root = Path(os.environ["TEST_PATH"])
        if {p.name for p in root.iterdir()} != {"bin"}:
            raise ValueError("TEST_PATH must be fresh and contain only bin")
        if not os.environ.get("XBT_LND_BINDIR"):
            raise ValueError("Set XBT_LND_BINDIR to the Blake2b lnd/lncli directory")
        super().setUpClass()

    def xbt_xmr_trade(self, maker, bidder, xbt, xmr, xbt_destination=None):
        # Script-chain XBT always occupies the same protocol role. Swap which
        # wallet owns the offer to reverse the user's economic direction.
        offer = post_json_api(
            maker,
            "offers/new",
            {
                "addr_from": "-1",
                "coin_from": "XBT",
                "coin_to": "XMR",
                "amt_from": xbt,
                "amt_to": xmr,
                "lockhrs": "24",
                "swap_type": "adaptor_sig",
            },
        )["offer_id"]
        wait_for_offer(self.delay_event, bidder, offer)
        bid_args = {"offer_id": offer, "amount_from": xbt}
        if xbt_destination:
            bid_args["destination_address"] = xbt_destination
        bid = post_json_api(bidder, "bids/new", bid_args)["bid_id"]
        wait_for_bid_state(self.delay_event, maker, bid, BidStates.BID_RECEIVED)
        post_json_api(maker, f"bids/{bid}", {"accept": True})
        wait_for_bid_states(
            self.delay_event,
            bid,
            maker,
            BidStates.SWAP_COMPLETED,
            bidder,
            BidStates.SWAP_COMPLETED,
            320,
        )
        return bid

    def confirmed_output(self, wallet_rpc, address):
        for _ in range(30):
            outputs = wallet_rpc("listunspent", [1, 9999999, [address]])
            if outputs:
                self.assertEqual(len(outputs), 1)
                return outputs[0]
            if self.delay_event.wait(1):
                break
        self.fail("Wallet did not see the confirmed intermediate XBT output")

    def test_round_trip(self):
        from .test_regtest import XbtLightningLab, run_leg

        miner = partial(type(self).callxbtrpc, 0)
        user = partial(type(self).callxbtrpc, 2)
        self.assertEqual(user("listunspent"), [])
        user_port = UI_PORT + 2
        self.assertEqual(Decimal(read_json_api(user_port, "wallets/xmr")["balance"]), 0)
        address = user("getnewaddress", ["ln-handoff", "bech32"])
        port = XBT_RPC_PORT + PORT_OFS
        chain = SimpleNamespace(
            rpc=miner,
            wallet_rpc=miner,
            ci=XBTInterface(
                {
                    "rpcport": port,
                    "rpcauth": "test_xbt_0:test_xbt_pwd_0",
                    **REQUIRED_SETTINGS,
                },
                "regtest",
            ),
            mine=lambda n: miner("generatetoaddress", [n, self.xbt_addr]),
        )

        with (
            TemporaryDirectory() as tmp,
            XbtLightningLab(
                tmp,
                port,
                "test_xbt_0",
                "test_xbt_pwd_0",
                chain.mine,
                miner,
                activation_height=1,
            ) as lab,
        ):
            lab.prepare_channel()
            incoming = run_leg(
                chain, lab.alice, lab.bob, 300_000, claim_destination=address
            )
            # If the user stops here or cannot get a Monero bid, this output is
            # already theirs. It is the only spendable input for their XBT offer.
            handoff = self.confirmed_output(user, address)
            self.assertEqual(
                (handoff["txid"], handoff["vout"]),
                (incoming["claim_txid"], incoming["claim_vout"]),
            )
            buy = self.xbt_xmr_trade(user_port, UI_PORT + 1, "0.0024", "0.5")
            buy_info = read_json_api(user_port, f"bids/{buy}", {"show_extra": True})
            lock = next(
                t["txid"] for t in buy_info["txns"] if t["type"] == "Chain A Lock"
            )
            self.assertIn(
                (incoming["claim_txid"], incoming["claim_vout"]),
                [
                    (i["txid"], i["vout"])
                    for i in user("getrawtransaction", [lock, True])["vin"]
                ],
            )
            wait_for_balance(
                self.delay_event,
                f"http://127.0.0.1:{user_port}/json/wallets/xmr",
                "balance",
                0.3,
                iterations=90,
                delay_time=2,
            )

            payout = user("getnewaddress", ["xmr-handoff", "bech32"])
            sell = self.xbt_xmr_trade(UI_PORT, user_port, "0.0018", "0.15", payout)
            received = self.confirmed_output(user, payout)
            sell_info = read_json_api(user_port, f"bids/{sell}", {"show_extra": True})
            claim = next(
                t["txid"]
                for t in sell_info["txns"]
                if t["type"] == "Chain A Lock Spend"
            )
            self.assertEqual(received["txid"], claim)
            outpoint = {k: received[k] for k in ("txid", "vout")}

            def fund_from_payout(htlc_address, amount_sat):
                amount = format(Decimal(amount_sat) / 100_000_000, "f")
                template = user(
                    "createrawtransaction", [[outpoint], {htlc_address: amount}]
                )
                funded = user("fundrawtransaction", [template, {"add_inputs": False}])
                signed = user("signrawtransactionwithwallet", [funded["hex"]])
                self.assertTrue(signed["complete"])
                # Submit to the miner that will confirm the output, so the
                # test doesn't race transaction gossip between the three nodes.
                return miner("sendrawtransaction", [signed["hex"]])

            outgoing = run_leg(
                chain, lab.bob, lab.alice, 150_000, fund_contract=fund_from_payout
            )
            funding = miner("getrawtransaction", [outgoing["fund_txid"], True])
            self.assertEqual(
                [{k: vin[k] for k in outpoint} for vin in funding["vin"]], [outpoint]
            )
            logger.info(
                "LN to XMR: %s, bid %s; XMR to LN: bid %s, %s",
                incoming["claim_txid"],
                buy,
                sell,
                outgoing["fund_txid"],
            )
