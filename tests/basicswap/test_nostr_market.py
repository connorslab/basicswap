import json
import logging
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from basicswap.basicswap_util import BidStates, TxTypes
from basicswap.chainparams import Coins
from basicswap.network.nostr import market
from basicswap.network.nostr.client import NostrClient, signEvent, verifyEvent
from tests.basicswap.util.nostr_relay import MiniNostrRelay

HOUR = 1800000000
NOW = HOUR + 3601


class TestMarketReports(unittest.TestCase):
    def setUp(self):
        self.client = NostrClient([], bytes.fromhex("01" * 32), logging.getLogger())
        self.client.market_reports = market.MarketReports([self.client.pubkey])

    def test_reporting_preference_persists_consent_boundary(self):
        from basicswap import config as cfg
        from basicswap.basicswap import BasicSwap

        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / cfg.CONFIG_FILENAME
            config.write_text("{}")
            node = SimpleNamespace(
                active_networks=[{"type": "nostr", "client": self.client}],
                settings={
                    "market_publish_from": HOUR,
                    "market_fill_publish_from": HOUR,
                },
                chain="mainnet",
                data_dir=directory,
                log=logging.getLogger(),
                mxDB=threading.RLock(),
                getTime=lambda: NOW,
            )

            def apply(value):
                BasicSwap.editGeneralSettings(node, {"report_individual_fills": value})
                return json.loads(config.read_text()).get(
                    "market_sided_fill_publish_from"
                )

            self.assertIsNone(apply(False))
            self.assertEqual(apply(True), NOW + 1)
            node.getTime = lambda: NOW + 3600
            self.assertEqual(apply(True), NOW + 1)
            BasicSwap.editGeneralSettings(node, {})
            self.assertEqual(node.settings["market_sided_fill_publish_from"], NOW + 1)
            self.assertIsNone(apply(False))
            self.assertEqual(apply(True), NOW + 3601)
            self.assertNotIn("market_xbt_reference_from", node.settings)
            BasicSwap.editGeneralSettings(
                node, {"report_individual_fills": True, "share_xbt_reference": True}
            )
            self.assertEqual(node.settings["market_xbt_reference_from"], NOW + 3601)
            apply(False)
            self.assertNotIn("market_xbt_reference_from", node.settings)

    def test_private_key_consent_survives_preference_changes(self):
        from basicswap import config as cfg
        from basicswap.basicswap import BasicSwap

        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / cfg.CONFIG_FILENAME
            config.write_text("{}")
            node = SimpleNamespace(
                active_networks=[], settings={}, chain="mainnet", data_dir=directory,
                log=logging.getLogger(), mxDB=threading.RLock(), getTime=lambda: NOW,
            )
            def save(private, enabled=True):
                BasicSwap.editGeneralSettings(node, {
                    "report_individual_fills": enabled, "per_swap_reporting_key": private,
                })
                return json.loads(config.read_text())["market_per_swap_key_changes"]

            self.assertEqual(save(True), [NOW + 1])
            self.assertNotIn("market_xbt_reference_from", node.settings)
            self.assertNotIn("market_taker_from", node.settings)
            self.assertEqual(save(True), [NOW + 1])
            node.getTime = lambda: NOW + 30
            self.assertEqual(save(False), [NOW + 1, NOW + 31])
            self.assertEqual(save(True), [NOW + 1])
            self.assertEqual(save(False, enabled=False), [NOW + 1, NOW + 31])
            self.assertNotIn("market_sided_fill_publish_from", node.settings)

    def test_per_swap_signer_on_publish_and_replay(self):
        offer = b"o" * 28
        rows = []
        for i, (stamp, role) in enumerate([
            (HOUR - 1, "maker"), (HOUR, "maker"), (HOUR, "maker"),
            (HOUR, None), (HOUR + 10, "maker"),
        ]):
            rows.append((bytes([i]) * 28, market.Fill(stamp, "BTC", 100, 2, "sell"),
                         role, offer))
        swap = SimpleNamespace(
            chain="mainnet", settings={"market_sided_fill_publish_from": HOUR - 2,
                "market_per_swap_key_changes": [HOUR, HOUR + 10]},
            active_networks=[{"type": "nostr", "client": self.client}],
            openDB=lambda: None, closeDB=lambda cursor, commit: None,
        )
        with patch.object(self.client, "numConnected", return_value=1), patch.object(
            market, "participant_fills", return_value=rows
        ):
            def publish():
                self.client.market_cursor = (0, b"")
                self.client._pending_publishes.clear()
                market.publish_reports(swap, NOW)
                return [json.loads(p.event_json)[1]
                        for p in self.client._pending_publishes.values()]

            events = publish()
            self.assertEqual([e["id"] for e in events], [e["id"] for e in publish()])
            for e in events:
                self.assertTrue(verifyEvent(e))
                self.assertNotIn("xbt_reference", json.loads(e["content"]))
                market.report_scope(e, json.loads(e["content"]))
            authors = [e["pubkey"] for e in events]
            self.assertEqual(len(set(authors[1:3] + [self.client.pubkey])), 3)
            for i in (0, 3, 4):
                self.assertEqual(authors[i], self.client.pubkey)
            swap.settings["market_legacy_rotation_from"] = HOUR
            swap.settings["market_xbt_reference_from"] = HOUR
            ref = {"txid":"11"*32, "vout":0, "spend":"22"*32}
            with patch.object(market,"xbt_reference",return_value=ref):
                fresh = publish()
                self.assertEqual([e["id"] for e in fresh],[e["id"] for e in publish()])
                self.assertEqual(len({e["pubkey"] for e in fresh[1:4]}),3)
                self.assertNotEqual(fresh[3]["pubkey"],self.client.pubkey)
                self.assertNotIn("xbt_reference", json.loads(fresh[0]["content"]))
                for e in fresh[1:]:
                    self.assertEqual(json.loads(e["content"])["xbt_reference"],ref)

    def test_arc_redemption_saves_xbt_reference(self):
        from basicswap.protocols import evm_xmr_swap_1 as protocol

        lock = SimpleNamespace(txid=b"l" * 32, vout=2, spend_txid=None)
        bid = SimpleNamespace(
            bid_id=b"b" * 28, offer_id=b"o" * 28, xmr_b_lock_tx=lock, setState=Mock()
        )
        swap = SimpleNamespace(xmr_pkbs=b"", b_lock_tx_id=lock.txid)
        client = Mock()
        client.getXmrBidFromSession.return_value = bid, swap
        coin = Mock()
        coin.coin_type.return_value = Coins.BTCB2
        spend = b"s" * 32
        with sqlite3.connect(":memory:") as db:
            db.execute("CREATE TABLE transactions(bid_id,tx_type,txid,vout,spend_txid)")

            def save(bid_id, saved, cursor, evm_swap, **kwargs):
                tx = saved.xmr_b_lock_tx
                cursor.execute(
                    "INSERT INTO transactions VALUES (?,?,?,?,?)",
                    (bid_id, int(TxTypes.XMR_SWAP_B_LOCK), tx.txid, tx.vout, tx.spend_txid),
                )

            client.saveBidInSession.side_effect = save
            with patch.multiple(
                protocol,
                _evmLock=Mock(return_value=(None, "CLAIMED", None)),
                _xmrInterface=Mock(return_value=coin),
                _revealedKey=Mock(),
                evmAmountsForBid=Mock(return_value=(0, 1)),
                _xmrLockSpendable=Mock(return_value=True),
                _sweepJointAddress=Mock(return_value=spend),
            ):
                protocol.redeemXmrForEvm(client, bid.bid_id, db)
            for side in ("buy", "sell"):
                fill = SimpleNamespace(quote="USDC_ARC", maker_side=side)
                self.assertEqual(
                    market.xbt_reference(db, bid.bid_id, fill),
                    {"txid": lock.txid.hex(), "vout": lock.vout, "spend": spend.hex()},
                )

    def test_xbt_reference_uses_correct_chain_and_output(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.execute("CREATE TABLE transactions(bid_id,tx_type,txid,vout,spend_txid)")
        a, b = TxTypes.XMR_SWAP_A_LOCK, TxTypes.XMR_SWAP_B_LOCK
        for kind in (a, b):
            db.execute(
                "INSERT INTO transactions VALUES(?,?,?,?,?)",
                (b"bid", int(kind), bytes([kind]) * 32, 1, b"s" * 32),
            )
        for quote, side, kind in (
            ("BTC", "buy", b),
            ("BTC", "sell", a),
            ("LTC", "sell", a),
            ("LTC", "buy", b),
            ("ETH", "sell", b),
            ("XMR", "buy", a),
            ("USDC_ARC", "sell", b),
        ):
            fill = market.Fill(NOW, quote, 1, 1, side)
            ref = market.xbt_reference(db.cursor(), b"bid", fill)
            self.assertEqual(
                ref,
                {
                    "txid": (bytes([kind]) * 32).hex(),
                    "vout": 1,
                    "spend": (b"s" * 32).hex(),
                },
            )

    def event(self, quote, base, quoted, bid_id=b"bid-one", stamp=HOUR):
        fill = market.Fill(stamp, quote, base, quoted, "sell")
        key = self.client.privkey
        return signEvent(key, market.make_report(key, bid_id, fill))

    @patch("time.time", return_value=NOW)
    def test_relay_replay_and_chart(self, clock):
        event = self.event("BTC", 100000000, 200000)
        self.client.receiveEvent("relay", event)
        self.client.receiveEvent("second relay", event)
        self.client.receiveEvent(
            "relay", self.event("USDC_ARC", 100000000, 12000000000, b"bid-two")
        )
        self.assertEqual(len(self.client.market_reports.snapshot(NOW)), 2)
        self.assertIsNone(self.client.queue_get())
        stamp = (HOUR + 3600) * 1000
        ref = [[stamp - 60000, 100], [stamp + 1000, 100]]
        net = {"type": "nostr", "client": self.client}
        fx = {
            Coins.BTC: [[HOUR * 1000, 60000], [stamp, 90000]],
            Coins.ARC: [[HOUR * 1000, 1]],
        }
        swap = SimpleNamespace(
            chain="mainnet",
            active_networks=[net, net],
            lookupHistoricalData=lambda coins, days: fx,
            xbt_price_history=SimpleNamespace(nonkyc_hours=lambda: venue),
        )
        venue = {stamp: (100, 8)}
        points, count = market.chart_history(swap, 1, ref)
        self.assertEqual(count, 1)
        self.assertEqual(points[1], [stamp, 104, 120, 2, 8])
        venue[stamp] = (100, 2)
        self.assertEqual(market.chart_history(swap, 1, ref)[0][1][1], 110)
        venue[stamp] = (100, 0)
        self.assertEqual(market.chart_history(swap, 1, ref)[0][1][1], 120)
        venue.clear()
        self.assertEqual(market.chart_history(swap, 1, ref), (ref, 0))
        venue[stamp] = (100, 8)
        fx[Coins.BTC] = [[HOUR * 1000 + 1, 60000]]
        fx[Coins.ARC] = []
        self.assertEqual(market.chart_history(swap, 1, ref), (ref, 0))

    @patch("time.time", return_value=NOW)
    def test_bad_reports_ignored(self, clock):
        event = self.event("BTC", 1, 2)
        self.client.receiveEvent("relay", dict(event, sig="00" * 64))
        self.client.receiveEvent("relay", dict(event, pubkey="00" * 32))
        for bad in (
            self.event("BTC", True, 2),
            self.event("BTC", 0, 2),
            self.event("BTC", 1, 2, stamp=NOW + 1),
            self.event("BTC", 1, 2, stamp=NOW - market.HISTORY - 1),
            self.event("USDT", 1, 2),
            signEvent(
                self.client.privkey, dict(event, tags=[["t", "basicswap-market-v1"]])
            ),
        ):
            self.client.receiveEvent("relay", bad)
        self.assertFalse(self.client.market_reports.snapshot(NOW))
        self.assertEqual(
            self.client.getSubscriptionFilters()[1]["authors"], [self.client.pubkey]
        )

    def test_shared_fill_from_either_participant(self):
        taker = NostrClient([], bytes([2]) * 32, logging.getLogger())
        reports = market.MarketReports([self.client.pubkey, taker.pubkey])
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.executescript(
            """
            CREATE TABLE offers(offer_id,was_sent,coin_from,coin_to,bid_reversed,protocol_version);
            CREATE TABLE bids(offer_id,was_received,was_sent,state,state_time,amount,amount_to,bid_id);
        """
        )
        offer_id, bid_id = b"o" * 28, b"b" * 28
        db.execute(
            "INSERT INTO offers VALUES(?,1,?,2,0,?)",
            (offer_id, int(Coins.BTCB2), market.PARTICIPANT_OFFER_VERSION),
        )
        db.execute(
            "INSERT INTO bids VALUES(?,1,0,?,?,?,?,?)",
            (offer_id, int(BidStates.SWAP_COMPLETED), HOUR, 100000000, 250000, bid_id),
        )

        def events(client, since=None):
            return [
                signEvent(
                    client.privkey,
                    market.make_report(
                        client.privkey, bid, fill, role=role, offer_id=offer
                    ),
                )
                for bid, fill, role, offer in market.participant_fills(
                    db.cursor(), HOUR, NOW, (0, b""), since
                )
            ]

        (maker_event,) = events(self.client)
        db.execute("UPDATE offers SET was_sent=0")
        db.execute(
            "UPDATE bids SET was_received=0, was_sent=1, state_time=state_time+10"
        )
        self.assertEqual(events(taker), [])
        self.assertEqual(events(taker, HOUR + 11), [])
        (taker_event,) = events(taker, HOUR)
        self.assertNotEqual(taker_event["id"], maker_event["id"])
        self.assertEqual(taker_event["tags"][0], maker_event["tags"][0])
        for event in (taker_event, taker_event, maker_event, taker_event):
            reports.accept(event, verifyEvent, NOW)
            self.assertEqual(len(reports.snapshot(NOW)), 1)
        _, fill = next(iter(reports.snapshot(NOW).values()))
        self.assertEqual(fill, market.Fill(HOUR, "BTC", 100000000, 250000, "sell"))
        other = signEvent(
            taker.privkey,
            market.make_report(
                taker.privkey, b"2" * 28, fill, role="taker", offer_id=offer_id
            ),
        )
        reports.accept(other, verifyEvent, NOW)
        self.assertEqual(len(reports.snapshot(NOW)), 2)
        fake = signEvent(
            taker.privkey,
            dict(
                maker_event, content=maker_event["content"].replace("250000", "900000")
            ),
        )
        empty = market.MarketReports([taker.pubkey])
        empty.accept(fake, verifyEvent, NOW)
        self.assertFalse(empty.snapshot(NOW))
        db.execute("UPDATE offers SET protocol_version=8")
        self.assertFalse(events(taker, HOUR))

    def test_maker_to_subscriber_via_relay(self):
        relay = MiniNostrRelay()
        relay.start()
        self.addCleanup(relay.stop)

        def client(secret):
            c = NostrClient([relay.url()], bytes([secret]) * 32, logging.getLogger())
            self.addCleanup(c.stop)
            return c

        sender, reader = client(1), client(2)
        reader.market_reports = market.MarketReports([sender.pubkey])
        sender.start()
        sender.waitForConnected(sender.abort_event)
        hour = (int(time.time()) // 3600 - 1) * 3600
        event = signEvent(
            sender.privkey,
            market.make_report(
                sender.privkey, b"relay-test", market.Fill(hour, "BTC", 100, 5, "sell")
            ),
        )
        sender.publishEvent(event)
        reader.start()
        for _ in range(160):
            if reader.market_reports.snapshot(time.time()):
                break
            time.sleep(0.05)
        self.assertEqual(
            reader.market_reports.snapshot(time.time())[
                (sender.pubkey, json.loads(event["content"])["fill_id"])
            ][1],
            market.Fill(hour, "BTC", 100, 5, "sell"),
        )
        self.assertIsNone(reader.queue_get())

    def test_candle_units_and_closed_hours(self):
        from basicswap.util.xbt_history import closed_nonkyc_hours

        start = HOUR * 1000
        bar = {"time": start, "close": 140, "volume": 25.75}
        bars = [
            bar,
            dict(bar, time=start + 3600000),
            dict(bar, time=start - 1),
            dict(bar, time=start - 3600000, volume=None),
            dict(bar, time=start - 7200000, volume=-1),
        ]
        self.assertEqual(
            closed_nonkyc_hours({"bars": bars}, NOW), {start + 3600000: (140, 25.75)}
        )

    def test_maker_publication_and_replay(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.executescript(
            f"""
          CREATE TABLE offers(offer_id,was_sent,coin_from,coin_to,bid_reversed);
          CREATE TABLE bids(offer_id,was_received,was_sent,state,state_time,amount,amount_to,bid_id);
          INSERT INTO offers VALUES (1,1,{int(Coins.BTCB2)},2,0),(2,1,2,{int(Coins.BTCB2)},1),(3,0,{int(Coins.BTCB2)},2,0),
                                    (4,1,2,{int(Coins.BTCB2)},0),(5,1,{int(Coins.BTCB2)},2,1);
        """
        )
        db.execute("ALTER TABLE offers ADD COLUMN protocol_version INTEGER DEFAULT 8")
        done = int(BidStates.SWAP_COMPLETED)
        rows = [
            (1, 1, 0, done, HOUR, 10, 1),
            (2, 1, 0, done, HOUR, 10, 1),
            (4, 1, 0, done, HOUR, 1, 10),
            (5, 1, 0, done, HOUR, 1, 10),
            (1, 1, 1, done, HOUR, 90, 9),
            (3, 0, 1, done, HOUR, 90, 9),
            (1, 1, 0, done, HOUR - 1, 90, 9),
            (1, 1, 0, int(BidStates.XMR_SWAP_FAILED_REFUNDED), HOUR, 90, 9),
            (1, 1, 0, int(BidStates.BID_ABANDONED), HOUR, 90, 9),
        ]
        rows += [rows[0]] * 16
        db.executemany(
            "INSERT INTO bids VALUES(?,?,?,?,?,?,?,?)",
            [(*row, i.to_bytes(28, "big")) for i, row in enumerate(rows)],
        )
        swap = SimpleNamespace(
            chain="mainnet",
            settings={"market_publish_from": HOUR, "market_fill_publish_from": HOUR},
            active_networks=[{"type": "nostr", "client": self.client}],
            openDB=db.cursor,
            closeDB=lambda cursor, commit: cursor.close(),
        )
        with patch.object(self.client, "numConnected", return_value=1):
            market.publish_reports(swap, HOUR + 2)
            self.assertFalse(self.client._pending_publishes)  # v1 opt-in alone
            swap.settings["market_sided_fill_publish_from"] = HOUR

            def publish_all():
                ids = set()
                for _ in range(3):
                    market.publish_reports(swap, HOUR + 2)
                    market.publish_reports(swap, HOUR + 2)  # queue full or end
                    ids.update(self.client._pending_publishes)
                    self.client._pending_publishes.clear()  # simulate relay ACKs
                return ids

            ids = publish_all()
            self.assertEqual(len(ids), 20)
            fills = self.client.market_reports.snapshot(HOUR + 2)
            self.assertEqual(len(fills), 20)
            self.assertTrue(
                all(
                    fill[:4] == (HOUR, "BTC", 10, 1)
                    and fill.maker_side in ("buy", "sell")
                    for _, fill in fills.values()
                )
            )
            self.client.market_cursor = (0, b"")  # restart
            self.assertEqual(publish_all(), ids)
            db.execute("CREATE TABLE transactions(bid_id,tx_type,txid,vout,spend_txid)")
            bid = bytes(28)
            db.executemany(
                "INSERT INTO transactions VALUES(?,?,?,?,?)",
                [
                    (bid, int(TxTypes.XMR_SWAP_A_LOCK), b"l" * 32, 3, None),
                    (bid, int(TxTypes.XMR_SWAP_A_LOCK_SPEND), b"s" * 32, None, None),
                ],
            )
            for cutoff, expected in ((HOUR + 1, 0), (HOUR, 1)):
                self.client.market_cursor = (0, b"")
                self.client._pending_publishes.clear()
                swap.settings["market_xbt_reference_from"] = cutoff
                market.publish_reports(swap, HOUR + 2)
                events = [
                    json.loads(p.event_json)[1]
                    for p in self.client._pending_publishes.values()
                ]
                refs = []
                for event in events:
                    self.assertTrue(verifyEvent(event))
                    self.assertLessEqual(len(event["content"]), 512)
                    if ref := json.loads(event["content"]).get("xbt_reference"):
                        refs.append(ref)
                self.assertEqual(
                    refs,
                    [{"txid": (b"l" * 32).hex(), "vout": 3, "spend": (b"s" * 32).hex()}]
                    * expected,
                )

    def test_arc_amounts_in_both_offer_directions(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.executescript(
            """
          CREATE TABLE offers(offer_id,was_sent,coin_from,coin_to,bid_reversed);
          CREATE TABLE bids(offer_id,was_received,was_sent,state,state_time,amount,amount_to,bid_id);
        """
        )
        db.executemany(
            "INSERT INTO offers VALUES(?,1,?,?,0)",
            [(1, Coins.BTCB2, Coins.ARC), (2, Coins.ARC, Coins.BTCB2)],
        )
        done = int(BidStates.SWAP_COMPLETED)
        db.executemany(
            "INSERT INTO bids VALUES(?,1,0,?,?,?,?,?)",
            [
                (1, done, HOUR, 100000000, 12000000000, b"a"),
                (2, done, HOUR, 12000000000, 100000000, b"b"),
            ],
        )
        db.execute("ALTER TABLE offers ADD COLUMN protocol_version INTEGER DEFAULT 8")
        rows = [
            (bid, fill)
            for bid, fill, _, _ in market.participant_fills(
                db, HOUR, HOUR + 1, (0, b""), None
            )
        ]
        self.assertEqual(
            rows,
            [
                (b"a", market.Fill(HOUR, "USDC_ARC", 100000000, 12000000000, "sell")),
                (b"b", market.Fill(HOUR, "USDC_ARC", 100000000, 12000000000, "buy")),
            ],
        )

    def test_expanded_market_scope(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.executescript("""
            CREATE TABLE offers(offer_id,was_sent,coin_from,coin_to,bid_reversed,protocol_version);
            CREATE TABLE bids(offer_id,was_received,was_sent,state,state_time,amount,amount_to,bid_id);
        """)
        offer, bid = b"o" * 28, b"b" * 28
        for src, dst, rev in ((Coins.BTC, Coins.XMR, 0), (Coins.XMR, Coins.BTC, 1),
                              (Coins.ARC, Coins.BTC, 0), (Coins.BTCB2, Coins.LTC, 0),
                              (Coins.ETH, Coins.BTCB2, 1)):
            db.execute("DELETE FROM offers")
            db.execute("DELETE FROM bids")
            db.execute("INSERT INTO offers VALUES(?,1,?,?,?,8)", (offer, src, dst, rev))
            db.execute("INSERT INTO bids VALUES(?,1,0,?,?,123,456,?)",
                       (offer, BidStates.SWAP_COMPLETED, HOUR, bid))
            args = (db, HOUR, NOW, (0, b""), HOUR)
            for boundary in (None, 0, True, HOUR+1):
                self.assertEqual(list(market.participant_fills(*args, boundary)), [])
            reports = []
            for maker in (1, 0):
                db.execute("UPDATE offers SET was_sent=?", (maker,))
                db.execute("UPDATE bids SET was_received=?,was_sent=?", (maker, 1-maker))
                [(key, fill, role, oid)] = market.participant_fills(*args, HOUR)
                self.assertEqual(role, "maker" if maker else "taker")
                self.assertEqual(fill.base_units, 456 if src == Coins.ARC else 123)
                self.assertEqual(fill.maker_side, "sell" if src in (Coins.BTC, Coins.BTCB2) else "buy")
                event = market.make_report(self.client.privkey, key, fill, role=role, offer_id=oid)
                data = json.loads(event["content"])
                self.assertEqual("xbt_units" in data, fill.base == "XBT")
                self.assertEqual("base_units" in data, fill.base != "XBT")
                self.assertNotIn("xbt_reference", data)
                reports.append(data["fill_id"])
            self.assertEqual(reports[0], reports[1])
            self.assertEqual(list(market.participant_fills(db,HOUR,NOW,(0,b""),None,HOUR)), [])

    def test_xmr_amounts_and_maker_side(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.executescript(
            """
          CREATE TABLE offers(offer_id,was_sent,coin_from,coin_to,bid_reversed);
          CREATE TABLE bids(offer_id,was_received,was_sent,state,state_time,amount,amount_to,bid_id);
        """
        )
        for i, source, dest, reverse in (
            (1, Coins.BTCB2, Coins.XMR, 0),
            (2, Coins.XMR, Coins.BTCB2, 1),
        ):
            db.execute(
                "INSERT INTO offers VALUES(?,1,?,?,?)", (i, source, dest, reverse)
            )
            db.execute(
                "INSERT INTO bids VALUES(?,1,0,?,?,?,?,?)",
                (i, int(BidStates.SWAP_COMPLETED), HOUR, 10**8, 2 * 10**12, bytes([i])),
            )
        db.execute("ALTER TABLE offers ADD COLUMN protocol_version INTEGER DEFAULT 8")
        fills = [
            fill
            for _, fill, _, _ in market.participant_fills(
                db, HOUR, HOUR + 1, (0, b""), None
            )
        ]
        self.assertEqual(
            fills,
            [
                market.Fill(HOUR, "XMR", 10**8, 2 * 10**12, side)
                for side in ("sell", "buy")
            ],
        )
        event = self.event("XMR", 10**8, 2 * 10**12)
        store = self.client.market_reports
        store.accept(event, verifyEvent, NOW)
        stamp = (HOUR + 3600) * 1000
        swap = SimpleNamespace(
            chain="mainnet",
            active_networks=[{"type": "nostr", "client": self.client}],
            lookupHistoricalData=lambda coins, days: {Coins.XMR: [[HOUR * 1000, 100]]},
            xbt_price_history=SimpleNamespace(nonkyc_hours=lambda: {stamp: (100, 0)}),
        )
        with patch("time.time", return_value=NOW):
            self.assertEqual(
                market.chart_history(swap, 1, [[stamp, 100]])[0][0][1:4], [200, 200, 1]
            )
        old = self.event("BTC", 10**8, 123, bid_id=b"legacy")
        content = json.loads(old["content"])
        del content["maker_side"]
        store.accept(
            signEvent(self.client.privkey, dict(old, content=json.dumps(content))),
            verifyEvent,
            NOW,
        )
        self.assertEqual(
            {fill.maker_side for _, fill in store.snapshot(NOW).values()},
            {"sell", None},
        )
        content["maker_side"] = "up"
        self.assertIsNone(
            store.accept(
                signEvent(self.client.privkey, dict(old, content=json.dumps(content))),
                verifyEvent,
                NOW,
            )
        )
        self.assertEqual(len(store.snapshot(NOW)), 2)

    def test_disable_discards_queued_reports_only(self):
        fill = self.event("BTC", 100, 5)
        ordinary = self.client.buildEvent("swap protocol message")
        for event in (ordinary, fill):
            self.client.publishEvent(event)
        self.client.cancelMarketReports()
        self.assertEqual(set(self.client._pending_publishes), {ordinary["id"]})

    def test_open_hour_fill_and_conflicting_relay_copies(self):
        first = self.event("BTC", 100, 5, stamp=NOW - 2)
        updated = self.event("BTC", 110, 6, stamp=NOW - 1)
        tied = self.event("BTC", 120, 7, stamp=NOW - 1)
        winner = min(updated["id"], tied["id"])
        for events in ((first, updated, tied), (tied, updated, first)):
            reader = market.MarketReports([self.client.pubkey])
            for event in events:
                reader.accept(event, verifyEvent, NOW)
            self.assertEqual(
                [row[0] for row in reader.snapshot(NOW).values()], [winner]
            )
            self.assertFalse(reader.snapshot(NOW + market.HISTORY))
