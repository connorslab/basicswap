"""Exercise both branches of the swap against fresh, isolated regtest nodes."""

import os
import socket
import threading
import unittest
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

import basicswap.config as cfg
from basicswap.bin.run import startDaemon
from basicswap.interface.btc.btc import BTCInterface
from basicswap.interface.xbt.xbt import XBTInterface
from basicswap.rpc import make_rpc_func
from tests.basicswap.util.common import REQUIRED_SETTINGS, stopDaemons, waitForRPC

from .chain import ChainHTLC


class RegtestChainTests(unittest.TestCase):
    def start_node(self, coin, opts):
        bindir = Path(cfg.DEFAULT_TEST_BINDIR) / coin
        if not (bindir / cfg.BITCOIND).is_file():
            self.skipTest(
                f"Set DEFAULT_TEST_BINDIR to the test binaries ({coin} missing)"
            )
        datadir = self.enterContext(TemporaryDirectory())
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        daemon = startDaemon(
            datadir,
            str(bindir),
            cfg.BITCOIND,
            [
                "-regtest",
                "-listen=0",
                "-dnsseed=0",
                "-connect=0",
                f"-rpcport={port}",
                "-fallbackfee=0.0001",
                "-printtoconsole=0",
                *opts,
            ],
            {"stdout_to_file": True},
        )
        self.addCleanup(stopDaemons, [daemon])
        daemon.handle.stdin.close()
        cookie_file = Path(datadir) / "regtest/.cookie"

        def rpc(method, args=None, **kwargs):
            return make_rpc_func(port, cookie_file.read_text().strip())(
                method, args, **kwargs
            )

        waitForRPC(rpc, threading.Event(), "getblockchaininfo")
        self.assertEqual(rpc("getblockchaininfo")["chain"], "regtest")
        rpc("createwallet", ["lightning-swap-regtest"])
        return rpc

    def exercise(self, coin, interface, opts):
        rpc = self.start_node(coin, opts)
        ci = interface(dict(REQUIRED_SETTINGS, rpcport=0, rpcauth="none"), "regtest")
        destination = rpc("getnewaddress", ["", "bech32"])
        rpc("generatetoaddress", [101, destination], timeout=120)
        claim_key, refund_key = ci.getNewRandomKey(), ci.getNewRandomKey()
        preimage = os.urandom(32)
        height = rpc("getblockcount")
        contract = ChainHTLC(
            ci,
            sha256(preimage).digest(),
            ci.getPubkey(claim_key),
            ci.getPubkey(refund_key),
            height + 12,
            500_000,
        )
        fee = 500

        def fund():
            txid = rpc("sendtoaddress", [contract.address, 0.005])
            raw = rpc("gettransaction", [txid])["hex"]
            outs = rpc("decoderawtransaction", [raw])["vout"]
            (vout,) = [
                o["n"] for o in outs if o["scriptPubKey"]["address"] == contract.address
            ]
            with self.assertRaises(ValueError):
                contract.verify_funding(rpc, txid, vout)
            rpc("generatetoaddress", [1, destination])
            contract.verify_funding(rpc, txid, vout)
            with self.assertRaises(ValueError):
                replace(contract, amount_sat=contract.amount_sat + 1).verify_funding(
                    rpc, txid, vout
                )
            return txid, vout

        lock_txid, vout = fund()
        funding_block = rpc("getbestblockhash")
        rpc("invalidateblock", [funding_block])
        with self.assertRaises(ValueError):
            contract.verify_funding(rpc, lock_txid, vout)
        rpc("reconsiderblock", [funding_block])
        contract.verify_funding(rpc, lock_txid, vout)
        with self.assertRaises(ValueError):
            replace(contract, refund_height=contract.refund_height + 1).verify_funding(
                rpc, lock_txid, vout
            )
        with self.assertRaises(ValueError):
            contract.claim(lock_txid, vout, destination, fee, refund_key, preimage)
        with self.assertRaises(ValueError):
            contract.claim(lock_txid, vout, destination, fee, claim_key, os.urandom(32))
        claim = contract.claim(lock_txid, vout, destination, fee, claim_key, preimage)
        self.assertTrue(rpc("testmempoolaccept", [[claim]])[0]["allowed"])
        # Have the node validate the hashlock even when the local builder's sanity
        # checks are bypassed. The signature does not commit to witness elements.
        tx = ci.loadTx(bytes.fromhex(claim))
        witness = tx.wit.vtxinwit[0].scriptWitness.stack
        self.assertEqual(witness[0][-1], ci.swap_sighash_type)
        witness[2] = os.urandom(32)
        self.assertFalse(
            rpc("testmempoolaccept", [[tx.serialize().hex()]])[0]["allowed"]
        )
        claim_id = rpc("sendrawtransaction", [claim])
        (block,) = rpc("generatetoaddress", [1, destination])
        self.assertIn(claim_id, rpc("getblock", [block])["tx"])
        observed = rpc("getrawtransaction", [claim_id, False, block])
        self.assertEqual(contract.claim_preimage(observed, lock_txid, vout), preimage)
        with self.assertRaises(ValueError):
            contract.claim_preimage(observed, lock_txid, vout + 1)
        with self.assertRaises(ValueError):
            contract.verify_funding(rpc, lock_txid, vout)

        refund_txid, vout = fund()
        refund = contract.refund(refund_txid, vout, destination, fee, refund_key)
        limited = rpc("testmempoolaccept", [[refund]])[0]
        self.assertFalse(limited["allowed"])
        self.assertIn("non-final", limited["reject-reason"])
        rpc(
            "generatetoaddress",
            [contract.refund_height - rpc("getblockcount") - 1, destination],
        )
        self.assertFalse(rpc("testmempoolaccept", [[refund]])[0]["allowed"])
        rpc("generatetoaddress", [1, destination])
        self.assertTrue(rpc("testmempoolaccept", [[refund]])[0]["allowed"])
        refund_id = rpc("sendrawtransaction", [refund])
        (block,) = rpc("generatetoaddress", [1, destination])
        self.assertIn(refund_id, rpc("getblock", [block])["tx"])
        with self.assertRaises(ValueError):
            contract.claim_preimage(refund, refund_txid, vout)

    def test_bitcoin(self):
        self.exercise("bitcoin", BTCInterface, [])

    def test_bitcoin_blake2b(self):
        self.exercise(
            "bitcoinblake2b", XBTInterface, ["-testactivationheight=blake2b@2"]
        )
