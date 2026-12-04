from hashlib import sha256
from unittest import TestCase
from unittest.mock import patch

from .ln import LndRegtest


class TestHoldInvoice(TestCase):
    """Protocol checks at the lncli JSON boundary; no daemon is used here."""

    def setUp(self):
        self.secret = bytes(range(32))
        self.digest = sha256(self.secret).digest()
        self.info = {
            "chains": [{"chain": "bitcoin", "network": "regtest"}],
            "features": {"512": {"name": "blake2b", "is_required": True}},
            "synced_to_chain": True,
            "block_height": 100,
        }
        self.invoice = {
            "state": "OPEN",
            "r_hash": self.digest.hex(),
            "value_msat": "1000000",
            "payment_request": "regtest-invoice-fixture",
            "htlcs": [],
        }
        self.lnd = LndRegtest(["lncli"])
        self.rpc = self.enterContext(
            patch.object(self.lnd, "_rpc", side_effect=self.reply)
        )

    def reply(self, command, *args):
        match command:
            case "getinfo":
                return self.info
            case "lookupinvoice":
                self.assertEqual(args, (self.digest.hex(),))
                return self.invoice
            case "addholdinvoice":
                self.assertEqual(
                    args,
                    (
                        "--amt=1000",
                        "--cltv_expiry_delta=120",
                        "--expiry=3600",
                        self.digest.hex(),
                    ),
                )
                return {"payment_request": self.invoice["payment_request"]}
            case "settleinvoice":
                self.assertEqual(args, (self.secret.hex(),))
                self.invoice["state"] = "SETTLED"
                for part in self.invoice["htlcs"]:
                    if part["state"] == "ACCEPTED":
                        part["state"] = "SETTLED"
            case "cancelinvoice":
                self.assertEqual(args, (self.digest.hex(),))
                self.invoice["state"] = "CANCELED"
            case _:
                self.fail(f"Unexpected command {command}")
        return {}

    def test_guards(self):
        self.assertIn("--network=regtest", self.lnd.command)
        for network in ("mainnet", "testnet", "signet"):
            self.info["chains"][0]["network"] = network
            with self.subTest(network=network), self.assertRaises(ValueError):
                self.lnd.add_hold(self.digest, 1000)
        self.info["chains"][0]["network"] = "regtest"
        self.info["synced_to_chain"] = False
        with (
            patch("time.monotonic", side_effect=(0, 16)),
            self.assertRaises(ValueError),
        ):
            self.lnd.add_hold(self.digest, 1000)
        self.info["synced_to_chain"] = True
        self.info["features"].clear()
        with self.assertRaises(ValueError):
            self.lnd.add_hold(self.digest, 1000)
        self.assertTrue(
            all(call.args == ("getinfo",) for call in self.rpc.call_args_list)
        )

    def test_sync_catchup_only_retries_getinfo(self):
        self.info["synced_to_chain"] = False
        with patch(
            "time.sleep",
            side_effect=lambda delay: self.info.update(synced_to_chain=True),
        ):
            self.lnd.add_hold(self.digest, 1000)
        commands = [call.args[0] for call in self.rpc.call_args_list]
        self.assertEqual(commands[:3], ["getinfo", "getinfo", "addholdinvoice"])
        self.assertEqual(commands.count("addholdinvoice"), 1)

    def test_hold_and_settle_multipart(self):
        self.assertEqual(
            self.lnd.add_hold(self.digest, 1000), self.invoice["payment_request"]
        )
        self.invoice["state"] = "ACCEPTED"
        self.invoice["htlcs"] = [
            {"state": "CANCELED", "amt_msat": "900000", "expiry_height": 103},
            {"state": "ACCEPTED", "amt_msat": "100000", "expiry_height": 116},
            {"state": "ACCEPTED", "amt_msat": "900000", "expiry_height": 125},
        ]
        with self.assertRaises(ValueError):
            self.lnd.require_held(self.digest, 1000, 17)
        with self.assertRaises(ValueError):
            self.lnd.settle(self.digest, bytes(32), 1000, 16)
        self.assertEqual(
            self.lnd.require_held(self.digest, 1000, 16).expiry_height, 116
        )
        self.assertEqual(
            self.lnd.settle(self.digest, self.secret, 1000, 16).state, "SETTLED"
        )
        self.assertEqual(
            self.lnd.settle(self.digest, self.secret, 1000, 16).settled_msat, 1000000
        )
        with self.assertRaises(ValueError):
            self.lnd.settle(self.digest, self.secret, 999, 16)
        self.assertEqual(
            sum(call.args[0] == "settleinvoice" for call in self.rpc.call_args_list), 1
        )
        with self.assertRaises(ValueError):
            self.lnd.cancel(self.digest)

    def test_reject_underpaid_overpaid_and_empty_htlcs(self):
        self.invoice["state"] = "ACCEPTED"
        for actual in (0, 999999, 1000001):
            self.invoice["htlcs"] = (
                [{"state": "ACCEPTED", "amt_msat": str(actual), "expiry_height": 200}]
                if actual
                else []
            )
            with self.subTest(actual=actual), self.assertRaises(ValueError):
                self.lnd.settle(self.digest, self.secret, 1000, 10)
        self.assertFalse(
            any(call.args[0] == "settleinvoice" for call in self.rpc.call_args_list)
        )

    def test_cross_chain_deadlines(self):
        chain = {
            "chain": "regtest",
            "initialblockdownload": False,
            "blocks": 4000,
            "headers": 4000,
        }
        chain_state = {"getblockchaininfo": chain, "getdeploymentinfo": {}}

        def window(refund=4010, **kwargs):
            return self.lnd.require_swap_window(
                self.digest,
                1000,
                lambda method, args: chain_state[method],
                refund,
                **kwargs,
            )

        # An unrelated chain is at height 4000 and LND is at height 100.
        # (10 remaining + 1 refund block) * 2 + 18 auto-cancel + 12 recovery.
        self.invoice["state"] = "ACCEPTED"
        self.invoice["htlcs"] = [
            {"state": "ACCEPTED", "amt_msat": "1000000", "expiry_height": 152}
        ]
        self.assertEqual(window(expect_xbt=False).expiry_height, 152)
        # The on-chain tip stalls while Lightning advances one block.
        self.info["block_height"] += 1
        with self.assertRaisesRegex(ValueError, "deadline"):
            window(expect_xbt=False)
        self.info["block_height"] -= 1
        for refund in (3999, 4000, 4001):
            with (
                self.subTest(refund=refund),
                self.assertRaisesRegex(ValueError, "refund"),
            ):
                window(refund=refund, expect_xbt=False)
        with self.assertRaisesRegex(ValueError, "negotiated coin"):
            window(expect_xbt=True)
        chain_state["getdeploymentinfo"] = {
            "blake2b": {"active": False, "height": 5000}
        }
        for expected in (False, True):
            with (
                self.subTest(expect_xbt=expected),
                self.assertRaisesRegex(ValueError, "negotiated coin"),
            ):
                window(expect_xbt=expected)
        chain_state["getdeploymentinfo"] = {"blake2b": {"active": True, "height": 2}}
        with self.assertRaisesRegex(ValueError, "negotiated coin"):
            window(expect_xbt=False)
        self.assertEqual(window(expect_xbt=True).expiry_height, 152)
        chain["headers"] += 1
        with self.assertRaisesRegex(ValueError, "synchronized"):
            window(expect_xbt=True)

    def test_cancel_and_input_validation(self):
        for key in (b"", bytes(31), bytes(33), "x" * 32):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.lnd.add_hold(key, 1000)
        for amount in (0, -1, 1.1, True):
            with self.subTest(amount=amount), self.assertRaises(ValueError):
                self.lnd.add_hold(self.digest, amount)
        self.rpc.assert_not_called()
        self.assertEqual(self.lnd.cancel(self.digest).state, "CANCELED")
        self.assertEqual(self.lnd.cancel(self.digest).state, "CANCELED")
        self.assertEqual(
            sum(call.args[0] == "cancelinvoice" for call in self.rpc.call_args_list), 1
        )
