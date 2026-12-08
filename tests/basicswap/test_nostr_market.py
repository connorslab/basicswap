import json
import logging
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from basicswap.basicswap_util import BidStates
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
            """
          CREATE TABLE offers(offer_id,was_sent,coin_from,coin_to,bid_reversed);
          CREATE TABLE bids(offer_id,was_received,was_sent,state,state_time,amount,amount_to,bid_id);
          INSERT INTO offers VALUES (1,1,23,2,0),(2,1,2,23,1),(3,0,23,2,0),
                                    (4,1,2,23,0),(5,1,23,2,1);
        """
        )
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
            [(1, Coins.XBT, Coins.ARC), (2, Coins.ARC, Coins.XBT)],
        )
        done = int(BidStates.SWAP_COMPLETED)
        db.executemany(
            "INSERT INTO bids VALUES(?,1,0,?,?,?,?,?)",
            [
                (1, done, HOUR, 100000000, 12000000000, b"a"),
                (2, done, HOUR, 12000000000, 100000000, b"b"),
            ],
        )
        rows = list(market.maker_fills(db, HOUR, HOUR + 1, (0, b"")))
        self.assertEqual(
            rows,
            [
                (b"a", market.Fill(HOUR, "USDC_ARC", 100000000, 12000000000, "sell")),
                (b"b", market.Fill(HOUR, "USDC_ARC", 100000000, 12000000000, "buy")),
            ],
        )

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
            (1, Coins.XBT, Coins.XMR, 0),
            (2, Coins.XMR, Coins.XBT, 1),
        ):
            db.execute(
                "INSERT INTO offers VALUES(?,1,?,?,?)", (i, source, dest, reverse)
            )
            db.execute(
                "INSERT INTO bids VALUES(?,1,0,?,?,?,?,?)",
                (i, int(BidStates.SWAP_COMPLETED), HOUR, 10**8, 2 * 10**12, bytes([i])),
            )
        fills = [fill for _, fill in market.maker_fills(db, HOUR, HOUR + 1, (0, b""))]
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
