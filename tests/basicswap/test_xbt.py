# -*- coding: utf-8 -*-

# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Bitcoin Blake2b signing and network identification regressions."""

import json
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from basicswap.basicswap import BasicSwap
from basicswap.chainparams import Coins, Fiat
from basicswap.wallet_backend import ElectrumBackend
from basicswap.oracles import fetchNonKYCRates, getExchangeName
from basicswap.interface.btc.btc import BTCInterface
from basicswap.interface.electrum_blockchain import (
    Blockchain,
    HeaderNet,
    RequestCorrupted,
    InvalidHeader,
    hash_header,
    serialize_header,
)
from basicswap.interface.electrumx import ElectrumConnection, ElectrumServer
from basicswap.interface.xbt.electrum import XBTElectrumConnection
from basicswap.interface.xbt.xbt import XBTInterface
from basicswap.interface.xbt.chainparams import FORK_HEIGHT, XBT_FORK_HASH
from tests.basicswap.util.common import REQUIRED_SETTINGS


class TestBitcoinBlake2b(unittest.TestCase):
    # Generated with Bitcoin Knots 29.5.1's independent UnifiedSignatureHash.
    raw = bytes.fromhex(
        "0200000001d204000000000000000000000000000000000000000000000000000000000000"
        "01000000000c00000001b88201000000000016001456565656565656565656565656565656565656562a000000"
    )

    def setUp(self):
        self.coin_settings = {"rpcport": 0, "rpcauth": "none", **REQUIRED_SETTINGS}
        self.client = Mock(settings={})
        self.client.getChainClientSettings.return_value = {}
        self.ci = XBTInterface(self.coin_settings, "mainnet", self.client)
        self.ci.rpc_wallet = Mock()

    def test_knots_sighash_vectors(self):
        tx = self.ci.loadTx(self.raw)
        for script, expected in (
            ("51", "13ebe941de101110328ca9ae9c5e17641dd21924eb718c2c8bf41155e2abceb1"),
            (
                "76a914" + "34" * 20 + "88ac",
                "a8f27cd7e11759afddace2c7f68162da7d0d572e29b10cd6234d600d6b1d27cf",
            ),
        ):
            with self.subTest(script=script):
                self.assertEqual(
                    self.ci.swapSignatureHash(
                        bytes.fromhex(script), tx, 0, 100000
                    ).hex(),
                    expected,
                )

    def test_sign_swap_input_locally(self):
        ci = self.ci
        ci.rpc = Mock(return_value={"value": 0.001})
        key = bytes(range(1, 33))
        signed = ci.signTxWithKey(self.raw, key, 100000)
        ci.rpc.assert_not_called()
        self.assertEqual(ci.signTxWithKey(self.raw, key), signed)
        prevout = ci.loadTx(self.raw).vin[0].prevout
        ci.rpc.assert_called_once_with("gettxout", [f"{prevout.hash:064x}", prevout.n])
        ci._connection_type = "electrum"
        self.assertEqual(ci.signTxWithKey(self.raw, key, 100000), signed)
        witness = ci.loadTx(signed).wit.vtxinwit[0].scriptWitness.stack
        self.assertEqual(witness[0][-1], 0x21)

    def test_reject_earlier_test_wallet_before_startup(self):
        for config in ({}, {"coin_id": 19}):
            with self.subTest(config=config), TemporaryDirectory() as datadir:
                with self.assertRaisesRegex(ValueError, "original BasicSwap version"):
                    BasicSwap(
                        datadir, {"chainclients": {"bitcoinblake2b": config}}, "regtest"
                    )
                self.assertFalse((Path(datadir) / "db_regtest.sqlite").exists())

    def test_seed_identity_after_switch_to_knots(self):
        settings = dict(self.coin_settings, use_descriptors=True)
        ci = XBTInterface(
            dict(settings, connection_type="electrum"), "mainnet", self.client
        )
        root = bytes(range(32))
        saved = {}
        client = Mock(spec=BasicSwap)
        client.log = Mock()
        client.ci.return_value = ci
        client.getStringKV.side_effect = saved.get
        client.setStringKV.side_effect = lambda key, value, cursor=None: saved.update(
            {key: value}
        )
        client.xmr_based_coins = ()
        client.getLockedState.return_value = (True, True)
        BasicSwap.storeSeedIDForCoin(client, root, Coins.XBT)

        ci = XBTInterface(settings, "mainnet", self.client)
        client.ci.return_value = ci
        ci.getWalletSeedID = Mock(return_value=ci.getSeedHash(root).hex())
        self.assertTrue(BasicSwap.checkWalletSeed(client, Coins.XBT))
        ci.getWalletSeedID.return_value = ci.getSeedHash(root[::-1]).hex()
        self.assertFalse(BasicSwap.checkWalletSeed(client, Coins.XBT))

    def test_prepare_electrum_wallet_and_core_binaries(self):
        from basicswap.bin import prepare

        with (
            TemporaryDirectory() as datadir,
            patch.object(prepare, "prepareRelease") as release,
        ):
            endpoint = "[::1]:50100:t"
            args = [
                "basicswap-prepare",
                "--datadir=" + datadir,
                "--withcoins=bitcoinblake2b",
                "--xbt-mode=electrum",
                "--xbt-electrum-server=" + endpoint,
                "--particl_mnemonic=none",
            ]
            with patch("sys.argv", args):
                self.assertEqual(prepare.main(), 0)
            self.assertNotIn(
                prepare.xbt_prepare, [c.args[0] for c in release.call_args_list]
            )
            settings = json.loads(
                (Path(datadir) / prepare.cfg.CONFIG_FILENAME).read_text()
            )
            xbt = settings["chainclients"]["bitcoinblake2b"]
            self.assertFalse(xbt["manage_daemon"])
            self.assertEqual(xbt["electrum_clearnet_servers"], [endpoint])

            release.reset_mock()
            with patch("sys.argv", args + ["--preparebinonly"]):
                self.assertEqual(prepare.main(), 0)
            self.assertIn(
                prepare.xbt_prepare, [c.args[0] for c in release.call_args_list]
            )

    def test_prepare_tor_without_saved_onion_port(self):
        from basicswap.bin.prepare import modify_tor_config
        from basicswap.interface.xbt.core import XBT_ONION_PORT

        with (
            TemporaryDirectory() as datadir,
            patch(
                "basicswap.bin.prepare.TOR_CONTROL_LISTEN_INTERFACE",
                "127.0.0.1",
                create=True,
            ),
        ):
            config = Path(datadir) / "bitcoin.conf"
            config.write_text("addresstype=bech32\n")
            settings = {
                "chainclients": {
                    "bitcoinblake2b": {
                        "datadir": datadir,
                        "config_filename": config.name,
                        "core_version_group": 28,
                    }
                }
            }
            modify_tor_config(settings, "bitcoinblake2b", "test", enable=True)
            self.assertEqual(
                settings["chainclients"]["bitcoinblake2b"]["onionport"], XBT_ONION_PORT
            )
            self.assertIn(f":{XBT_ONION_PORT}=onion", config.read_text())

    def test_public_server_priority(self):
        server = ElectrumBackend(Coins.XBT, Mock())._server
        server._try_connect_server = Mock(side_effect=[False, True])
        self.assertTrue(server.connect())
        attempted = [call.args[0] for call in server._try_connect_server.call_args_list]
        self.assertEqual(
            [(s["host"], s["port"], s["ssl"]) for s in attempted],
            [
                ("electrum.lazarus-xbt.xyz", 50002, True),
                ("pool.paperclip-xbt.xyz", 50002, True),
            ],
        )

    def test_discovery_from_rpc_wallet(self):
        from basicswap.js_server import js_electrum_discover

        handler = Mock()
        client = handler.server.swap_client
        client.ci.return_value = self.ci
        client.use_tor_proxy = True
        client.tor_proxy_host, client.tor_proxy_port = "127.0.0.1", 9050
        host = "localhost:50100:t"
        client.getChainClientSettings.return_value = {
            "electrum_clearnet_servers": [host]
        }
        request = b'{"coin":"bitcoinblake2b"}'
        with (
            patch.object(ElectrumServer, "connect", autospec=True) as connect,
            patch.object(ElectrumServer, "discover_peers", return_value=[]),
        ):
            client.chain = "testnet"
            response = json.loads(js_electrum_discover(handler, None, request, True))
            self.assertIn("explicit regtest server", response["error"])
            connect.assert_not_called()

            client.chain = "regtest"
            response = json.loads(js_electrum_discover(handler, None, request, True))
            self.assertEqual(response["total_discovered"], 0)
            server = connect.call_args.args[0]
            self.assertIs(server._connection_class, XBTElectrumConnection)
            self.assertEqual(
                server._servers, [{"host": "localhost", "port": 50100, "ssl": False}]
            )
            self.assertEqual(
                (server._proxy_host, server._proxy_port), ("127.0.0.1", 9050)
            )

    def test_wrong_electrum_chain_disconnects(self):
        server = ElectrumBackend(Coins.XBT, Mock())._server
        conn = server._connection_class("localhost", 50002, coin_name="bitcoinblake2b")
        self.assertIsInstance(conn, XBTElectrumConnection)
        with (
            patch.object(ElectrumConnection, "connect"),
            patch.object(conn, "disconnect") as disconnect,
            patch.object(conn, "call", side_effect=[["test", "1.8"], "00" * 80]),
        ):
            with self.assertRaisesRegex(ValueError, "Wrong XBT Electrum network"):
                conn.connect()
            disconnect.assert_called_once()
        for coin in (Coins.BTC, Coins.LTC):
            self.assertIs(
                ElectrumBackend(coin, Mock())._server._connection_class,
                ElectrumConnection,
            )

    def test_raw_only_electrum_transaction(self):
        ci = self.ci
        backend = ElectrumBackend(Coins.XBT, ci._log)
        ci.setBackend(backend)
        txid = ci.getTxid(self.raw).hex()
        backend._call = Mock(
            side_effect=[ValueError("verbose unavailable"), self.raw.hex()]
        )
        backend.getScriptHistory = Mock(return_value=[{"txid": txid, "height": 4}])
        ci._verifyTxMerkleElectrum = Mock(return_value=False)
        details = backend.getTransaction(txid)
        self.assertEqual(details["txid"], txid)
        self.assertEqual(details["confirmations"], 0)
        self.assertNotIn("blockhash", details)
        backend._call = Mock(
            side_effect=[ValueError("verbose unavailable"), self.raw.hex()]
        )
        self.assertIsNone(backend.getTransaction("ab" * 32))

    def test_electrum_fork_transition(self):
        # Mainnet headers immediately before and at the Blake2b activation.
        previous = bytes.fromhex(
            "10000a205fca17a6566978303e989d163e1aa9dc6715eef5542e000000000000"
            "0000000080fe52c98f1c1f8484213dff5a88315f7c334d0705f7d79579b28978"
            "1868c0dff5c1916a3d350217510c87ed"
        )
        first = bytes.fromhex(
            "000000a0657e02138733654183a2c7320d85ca9d743fe139c4bb010000000000"
            "00000000c137a8515a0f6b3aaf6049cc7611787c022ad523d51094be0a0363d0"
            "dc0bc7684dca936a4f8d001a5671798c84daeb494dca936a00000000b1ccf00d"
            "0300000000000000000000001e03000000000000000000000000000000000000"
            "68ac0e0000000000000000000000000000000000000000000000000000000000"
            "00000000"
        )
        net = self.ci._electrumHeaderNet()
        h = FORK_HEIGHT
        self.assertEqual(
            list(net.split_headers(previous + first, h - 1)), [previous, first]
        )
        batch = {"count": 2, "headers": [previous.hex(), first.hex()]}
        self.assertEqual(net.unpack_headers(batch, h - 1), [previous, first])
        self.assertEqual(
            net.unpack_headers({"count": 2, "hex": (previous + first).hex()}, h - 1),
            [previous, first],
        )
        with self.assertRaises(RequestCorrupted):
            HeaderNet.unpack_headers(net, batch, h - 1)
        with self.assertRaises(RequestCorrupted):
            net.unpack_headers(dict(batch, headers=batch["headers"][::-1]), h - 1)
        old = net.decode_header(previous, h - 1)
        new = net.decode_header(first, h)
        self.assertEqual(hash_header(new), XBT_FORK_HASH)
        self.assertEqual(hash_header(old), new["prev_block_hash"])
        self.assertEqual(serialize_header(new), first)
        self.assertEqual(net.height_at_offset(net.offset(h + 1)), h + 1)
        old_target = Blockchain.bits_to_target(old["bits"])
        self.assertEqual(
            Blockchain.target_to_bits(net.expected_target(h, old_target)), new["bits"]
        )
        self.assertEqual(net.work_boundaries(h - 1, h + 2), (h - 1, h, h + 2))
        for raw, height in (
            (previous, h),
            (first[:-1], h),
            (first, h + 1),
            (first[:-1] + bytes([1]), h),
        ):
            with self.assertRaises(InvalidHeader):
                net.decode_header(raw, height)

    def test_adaptor_settlement(self):
        btc = BTCInterface(self.coin_settings, "mainnet", self.client)
        signing = self.ci.getNewRandomKey()
        share = self.ci.getNewRandomKey()
        pk, enc = self.ci.getPubkey(signing), self.ci.getPubkey(share)
        script, amount = bytes.fromhex("51"), 100000
        args = self.raw, 0, script, amount
        esig = self.ci.signTxOtVES(signing, enc, *args)
        self.assertTrue(
            self.ci.verifyTxOtVES(self.raw, esig, pk, enc, 0, script, amount)
        )
        sig = self.ci.decryptOtVES(share, esig)
        self.assertEqual(sig[-1], 0x21)
        self.assertTrue(self.ci.verifyTxSig(self.raw, sig, pk, 0, script, amount))
        self.assertEqual(self.ci.recoverEncKey(esig, sig, enc), share)
        self.assertFalse(btc.verifyTxSig(self.raw, sig, pk, 0, script, amount))
        self.assertFalse(btc.verifyTxOtVES(self.raw, esig, pk, enc, 0, script, amount))
        self.assertFalse(
            self.ci.verifyTxSig(
                self.raw, btc.signTx(signing, *args), pk, 0, script, amount
            )
        )

    def test_xbt_market_price(self):
        client = Mock()
        now = int(time.time())
        quote = {
            "symbol": "BTCB2/USDT",
            "isActive": True,
            "isPaused": False,
            "lastTradeAt": now * 1000,
            "lastPrice": "200",
            "secondaryUsdValue": "0.99",
            "volumeSecondary": "10000",
            "changePercent": "-5",
        }

        def fetch(**changes):
            client.readURL.return_value = json.dumps({**quote, **changes})
            return fetchNonKYCRates(client, [Coins.BTC, Coins.XBT], Fiat.USD, now - 900)

        self.assertEqual(fetch(), {Coins.XBT: (198.0, 9900.0, -5.0)})
        self.assertIsNone(getExchangeName(Coins.XBT, "kraken.com"))
        client.readURL.assert_called_once_with(
            "https://api.nonkyc.io/api/v2/market/getbysymbol/BTCB2_USDT", timeout=5
        )
        for changes in (
            {"symbol": "BTC/USDT"},
            {"isPaused": True},
            {"isActive": False},
            {"lastTradeAt": (now - 901) * 1000},
            {"lastTradeAt": (now + 3600) * 1000},
            {"lastPrice": "NaN"},
            {"secondaryUsdValue": None},
        ):
            with self.subTest(changes=changes):
                self.assertEqual(fetch(**changes), {})

    def test_wrong_nodes(self):
        self.ci.rpc = Mock(return_value={})
        with self.assertRaisesRegex(
            ValueError, "Unexpected Bitcoin Blake2b deployment"
        ):
            self.ci.testDaemonRPC()
        self.ci.rpc.side_effect = [
            {"height": FORK_HEIGHT, "blake2b": {"active": True, "height": FORK_HEIGHT}},
            "00" * 32,
        ]
        with self.assertRaisesRegex(ValueError, "checkpoint"):
            self.ci.testDaemonRPC()
        self.ci.rpc.side_effect = [
            {"height": FORK_HEIGHT, "blake2b": {"active": True, "height": FORK_HEIGHT}},
            XBT_FORK_HASH,
        ]
        self.ci.testDaemonRPC()
        self.ci.rpc.assert_called_with("getblockhash", [FORK_HEIGHT])
        client = self.client
        btc = BTCInterface(self.coin_settings, "mainnet", client)
        btc.rpc_wallet = Mock()
        client.getChainClientSettings.return_value = {"connection_type": "none"}
        btc.rpc = Mock(
            return_value={
                "height": FORK_HEIGHT,
                "blake2b": {"active": True, "height": FORK_HEIGHT},
            }
        )
        btc.testDaemonRPC()
        btc.rpc.assert_not_called()
        client.getChainClientSettings.return_value = {"connection_type": "electrum"}
        with self.assertRaisesRegex(ValueError, "Bitcoin Blake2b"):
            btc.testDaemonRPC()


if __name__ == "__main__":
    unittest.main()
