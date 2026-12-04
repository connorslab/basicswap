"""Opt-in two-peer Lightning swaps on independent, disposable regtest chains.

Set XBT_LND_BINDIR to the Blake2b lnd and lncli directory. DEFAULT_TEST_BINDIR
uses BasicSwap's ordinary bitcoin and bitcoinblake2b subdirectories.
"""

import json
import os
import secrets
import socket
import subprocess
import time
import unittest
from contextlib import ExitStack, contextmanager
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

import basicswap.config as cfg
from basicswap.chainparams import Coins
from basicswap.interface.btc.btc import BTCInterface
from basicswap.interface.xbt.xbt import XBTInterface
from basicswap.rpc import make_rpc_func
from tests.basicswap.util.common import REQUIRED_SETTINGS

from .chain import ChainHTLC
from .ln import LND_HOLD_EXPIRY_DELTA, LndRegtest


def _ports(count):
    with ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(count)]
        for s in sockets:
            s.bind(("127.0.0.1", 0))
        return [s.getsockname()[1] for s in sockets]


def _wait(description, probe, timeout=90):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            value = probe()
            if value:
                return value
        except (subprocess.CalledProcessError, ConnectionError, ValueError):
            pass
        time.sleep(0.5)
    raise AssertionError(f"Timed out waiting for {description}")


@contextmanager
def _process(command, log):
    with log.open("wb") as out:
        proc = subprocess.Popen(command, stdout=out, stderr=subprocess.STDOUT)
        try:
            yield proc
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(timeout=25)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


class RegtestChain:
    def __init__(self, stack, directory, coin):
        self.directory = Path(directory) / coin
        self.directory.mkdir()
        self.port = _ports(1)[0]
        self.user = "regtest"
        self.password = secrets.token_hex(24)
        bitcoind = Path(cfg.DEFAULT_TEST_BINDIR) / coin / cfg.BITCOIND
        args = [
            str(bitcoind),
            f"-datadir={self.directory}",
            "-regtest",
            "-server",
            "-listen=0",
            "-connect=0",
            "-dnsseed=0",
            "-txindex=1",
            "-fallbackfee=0.0001",
            f"-rpcport={self.port}",
            f"-rpcuser={self.user}",
            f"-rpcpassword={self.password}",
        ]
        if coin == "bitcoinblake2b":
            args.append("-testactivationheight=blake2b@2")
        stack.enter_context(_process(args, self.directory / "daemon.log"))
        auth = f"{self.user}:{self.password}"
        self.rpc = make_rpc_func(self.port, auth)
        self.wallet_rpc = make_rpc_func(self.port, auth, "regtest-miner")
        _wait("regtest RPC", self._ready)
        self.rpc("createwallet", ["regtest-miner"])
        self.address = self.wallet_rpc("getnewaddress")
        self.mine(110)

    def _ready(self):
        try:
            return self.rpc("getblockchaininfo")["chain"] == "regtest"
        except Exception:
            return False

    def mine(self, blocks):
        return self.rpc("generatetoaddress", [blocks, self.address], timeout=120)

    def funded_wallet(self, name):
        self.rpc("createwallet", [name])
        wallet = make_rpc_func(self.port, f"{self.user}:{self.password}", name)
        self.wallet_rpc("sendtoaddress", [wallet("getnewaddress"), 0.1])
        self.mine(1)
        return wallet


class LndPeer:
    def __init__(self, stack, directory, rpc_port, rpc_user, rpc_password, activation):
        binary = Path(os.environ["XBT_LND_BINDIR"])
        self.p2p, grpc, rest = _ports(3)
        self.directory = directory
        directory.mkdir()
        self.cli_prefix = [
            str(binary / "lncli"),
            f"--lnddir={directory}",
            f"--rpcserver=127.0.0.1:{grpc}",
        ]
        options = [
            str(binary / "lnd"),
            f"--lnddir={directory}",
            "--noseedbackup",
            "--nobootstrap",
            "--bitcoin.regtest",
            f"--invoices.holdexpirydelta={LND_HOLD_EXPIRY_DELTA}",
            "--bitcoin.node=bitcoind",
            f"--bitcoin.blake2b-activation-height={activation}",
            "--bitcoind.rpcpolling",
            "--bitcoind.blockpollinginterval=500ms",
            "--bitcoind.txpollinginterval=500ms",
            f"--bitcoind.rpchost=127.0.0.1:{rpc_port}",
            f"--bitcoind.rpcuser={rpc_user}",
            f"--bitcoind.rpcpass={rpc_password}",
            f"--listen=127.0.0.1:{self.p2p}",
            f"--rpclisten=127.0.0.1:{grpc}",
            f"--restlisten=127.0.0.1:{rest}",
        ]
        self.process = stack.enter_context(_process(options, directory / "test.log"))
        _wait("XBT LND ready", self._ready)
        self.adapter = LndRegtest(self.cli_prefix)

    def _ready(self):
        if self.process.poll() is not None:
            raise RuntimeError(
                f"LND exited during startup; see {self.directory}/test.log"
            )
        info = self.cli("getinfo")
        if info["synced_to_chain"]:
            self.pubkey = info["identity_pubkey"]
            return True
        return False

    def cli(self, *args):
        try:
            proc = subprocess.run(
                self.cli_prefix + ["--network=regtest", *args],
                capture_output=True,
                text=True,
                timeout=30,
                check=True,
            )
        except subprocess.CalledProcessError as error:
            error.add_note(error.stderr.strip())
            raise
        return json.loads(proc.stdout)

    def channel(self, remote):
        channels = self.cli("listchannels")["channels"]
        (channel,) = [
            c for c in channels if c["active"] and c["remote_pubkey"] == remote.pubkey
        ]
        return channel


class XbtLightningLab:
    """Run fresh LND peers against a caller-owned, explicitly local regtest."""

    def __init__(
        self,
        directory,
        rpc_port,
        rpc_user,
        rpc_password,
        mine,
        wallet_rpc,
        activation_height=2,
    ):
        self.directory = Path(directory)
        self.backend = (rpc_port, rpc_user, rpc_password, activation_height)
        self.mine = mine
        self.wallet_rpc = wallet_rpc

    def __enter__(self):
        if self.wallet_rpc("getblockchaininfo", [])["chain"] != "regtest":
            raise ValueError("Test requires a regtest backend")
        self.stack = ExitStack()
        try:
            self.alice = LndPeer(self.stack, self.directory / "alice", *self.backend)
            self.bob = LndPeer(self.stack, self.directory / "bob", *self.backend)
            return self
        except BaseException:
            self.stack.close()
            raise

    def __exit__(self, *args):
        self.stack.close()

    def prepare_channel(self):
        address = self.alice.cli("newaddress", "p2wkh")["address"]
        self.wallet_rpc("sendtoaddress", [address, 0.12])
        self.mine(3)
        _wait(
            "LND confirmed wallet",
            lambda: int(self.alice.cli("walletbalance")["confirmed_balance"])
            >= 12000000,
        )
        self.alice.cli("connect", f"{self.bob.pubkey}@127.0.0.1:{self.bob.p2p}")

        # connect can return before the remote peer has finished its handshake
        # or caught up with the blocks confirming Alice's wallet funds.
        def ready(peer, remote):
            return peer.cli("getinfo")["synced_to_chain"] and any(
                p["pub_key"] == remote.pubkey for p in peer.cli("listpeers")["peers"]
            )

        _wait(
            "both peers ready to open a channel",
            lambda: ready(self.alice, self.bob) and ready(self.bob, self.alice),
        )
        channel = self.alice.cli(
            "openchannel",
            "--sat_per_vbyte=2",
            "--local_amt=10000000",
            "--push_amt=4800000",
            self.bob.pubkey,
        )
        self.mine(6)
        assert self.alice.pubkey != self.bob.pubkey
        first = _wait("Alice channel", lambda: self.alice.channel(self.bob))
        second = _wait("Bob channel", lambda: self.bob.channel(self.alice))
        assert first["channel_point"] == second["channel_point"]
        assert first["channel_point"].split(":")[0] == channel["funding_txid"]
        return channel["funding_txid"]


def run_leg(
    chain,
    payer,
    payee,
    amount_sat,
    *,
    fund_contract=None,
    claim_destination=None,
    refund_destination=None,
    chain_amount_sat=None,
    refund=False,
):
    """Swap regtest sats. The chain recipient owns the preimage and claim key."""
    if chain.rpc("getblockchaininfo", [])["chain"] != "regtest":
        raise ValueError("Test requires a regtest backend")
    if refund and not refund_destination:
        raise ValueError(
            "Refund test requires an address controlled by the chain funder"
        )
    ci = chain.ci
    chain_amount_sat = amount_sat if chain_amount_sat is None else chain_amount_sat
    fee = 500
    preimage = secrets.token_bytes(32)
    digest = sha256(preimage).digest()
    claim_key, refund_key = ci.getNewRandomKey(), ci.getNewRandomKey()
    contract = ChainHTLC(
        ci,
        digest,
        ci.getPubkey(claim_key),
        ci.getPubkey(refund_key),
        chain.rpc("getblockcount", []) + 12,
        chain_amount_sat,
    )
    invoice = payee.adapter.add_hold(digest, amount_sat, cltv_delta=120)
    decoded = payer.cli("decodepayreq", invoice)
    assert decoded["payment_hash"] == digest.hex()
    assert int(decoded["num_msat"]) == amount_sat * 1000
    assert decoded["destination"] == payee.pubkey
    payer_start = payer.channel(payee)
    payee_start = payee.channel(payer)

    command = payer.cli_prefix + [
        "--network=regtest",
        "payinvoice",
        "--force",
        "--json",
        "--timeout=90s",
        "--fee_limit=2",
        invoice,
    ]
    payment = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        _wait(
            "accepted hold invoice",
            lambda: payee.adapter.require_held(digest, amount_sat, 60),
        )

        def require_window():
            payee.adapter.require_swap_window(
                digest,
                amount_sat,
                chain.rpc,
                contract.refund_height,
                expect_xbt=ci.coin_type() == Coins.XBT,
            )

        require_window()
        if fund_contract is None:
            txid = chain.wallet_rpc(
                "sendtoaddress", [contract.address, ci.format_amount(chain_amount_sat)]
            )
        else:
            txid = fund_contract(contract.address, chain_amount_sat)
        chain.mine(1)
        funded = chain.rpc("getrawtransaction", [txid, True])
        (vout,) = [
            out["n"]
            for out in funded["vout"]
            if out["scriptPubKey"]["hex"] == ci.getScriptDest(contract.script).hex()
        ]
        contract.verify_funding(chain.rpc, txid, vout)
        destination = (
            refund_destination
            if refund
            else claim_destination or chain.wallet_rpc("getnewaddress", [])
        )
        if refund:
            raw = contract.refund(txid, vout, destination, fee, refund_key)
            assert not chain.rpc("testmempoolaccept", [[raw]])[0]["allowed"]
            chain.mine(contract.refund_height - chain.rpc("getblockcount", []))
        else:
            require_window()
            raw = contract.claim(txid, vout, destination, fee, claim_key, preimage)
        spend_txid = chain.rpc("sendrawtransaction", [raw])
        chain.mine(1)
        spend = chain.rpc("getrawtransaction", [spend_txid, True])
        assert spend["confirmations"] >= 1
        assert spend["vout"][0]["scriptPubKey"]["address"] == destination
        assert ci.make_int(spend["vout"][0]["value"]) == chain_amount_sat - fee
        if refund:
            assert payee.adapter.cancel(digest).state == "CANCELED"
        else:
            observed = contract.claim_preimage(spend["hex"], txid, vout)
            settled = payee.adapter.settle(digest, observed, amount_sat, 15)
            assert settled.state == "SETTLED"
            assert payee.adapter.settle(digest, observed, amount_sat, 15) == settled
        stdout, _ = payment.communicate(timeout=30)
        terminal = json.loads(stdout)
        assert terminal["payment_hash"] == digest.hex()
        assert terminal["status"] == ("FAILED" if refund else "SUCCEEDED")
        assert (
            int(terminal["fee_sat"]) == 0
        )  # An isolated direct channel has no forwarder.
        moved = 0 if refund else amount_sat

        def transferred():
            sending, receiving = payer.channel(payee), payee.channel(payer)
            return (
                not sending["pending_htlcs"]
                and not receiving["pending_htlcs"]
                and int(payer_start["local_balance"]) - int(sending["local_balance"])
                == moved
                and int(receiving["local_balance"]) - int(payee_start["local_balance"])
                == moved
                and int(sending["total_satoshis_sent"])
                - int(payer_start["total_satoshis_sent"])
                == moved
                and int(receiving["total_satoshis_received"])
                - int(payee_start["total_satoshis_received"])
                == moved
            )

        _wait("settled channel accounting", transferred)
        return {
            "ln_transferred_sat": moved,
            "fund_txid": txid,
            "fund_vout": vout,
            "payment_hash": digest.hex(),
            "claim_txid" if not refund else "refund_txid": spend_txid,
            "claim_vout" if not refund else "refund_vout": 0,
            "claim_amount_sat" if not refund else "refund_amount_sat": chain_amount_sat
            - fee,
            "ln_fee_sat": int(terminal["fee_sat"]),
        }
    finally:
        if payment.poll() is None:
            payment.terminate()
        payment.communicate(timeout=10)


@unittest.skipUnless(
    os.environ.get("XBT_LND_BINDIR"), "Set XBT_LND_BINDIR to run real regtest channels"
)
class TestRegtestLightningSwaps(unittest.TestCase):
    def check_owned_leg(self, chain, payer, payee, wallets, amount, refund=False):
        funder, receiver = wallets[payee.directory.name], wallets[payer.directory.name]
        claim_address = receiver("getnewaddress")
        refund_address = funder("getnewaddress")
        self.assertFalse(funder("getaddressinfo", [claim_address])["ismine"])
        self.assertFalse(receiver("getaddressinfo", [refund_address])["ismine"])

        def fund(address, value):
            return funder("sendtoaddress", [address, chain.ci.format_amount(value)])

        result = run_leg(
            chain,
            payer,
            payee,
            100_000,
            chain_amount_sat=amount,
            fund_contract=fund,
            claim_destination=claim_address,
            refund=refund,
            refund_destination=refund_address,
        )
        self.assertEqual(
            chain.ci.make_int(
                -funder("gettransaction", [result["fund_txid"]])["amount"]
            ),
            amount,
        )
        owner, address, prefix = (
            (funder, refund_address, "refund")
            if refund
            else (receiver, claim_address, "claim")
        )
        expected = amount - 500
        self.assertEqual(result[prefix + "_amount_sat"], expected)
        (output,) = owner("listunspent", [1, 999999, [address]])
        self.assertEqual(
            (output["txid"], output["vout"]),
            (result[prefix + "_txid"], result[prefix + "_vout"]),
        )
        self.assertEqual(chain.ci.make_int(output["amount"]), expected)
        self.assertEqual(
            chain.ci.make_int(receiver("getreceivedbyaddress", [claim_address])),
            0 if refund else expected,
        )
        self.assertEqual(result["ln_transferred_sat"], 0 if refund else 100_000)
        return result

    def test_bidirectional_claims_and_refund(self):
        with TemporaryDirectory() as directory, ExitStack() as stack:
            xbt = RegtestChain(stack, directory, "bitcoinblake2b")
            btc = RegtestChain(stack, directory, "bitcoin")
            settings = dict(REQUIRED_SETTINGS, rpcport=0, rpcauth="none")
            xbt.ci = XBTInterface(settings, "regtest")
            btc.ci = BTCInterface(settings, "regtest")
            with XbtLightningLab(
                directory, xbt.port, xbt.user, xbt.password, xbt.mine, xbt.wallet_rpc
            ) as lab:
                print("XBT regtest channel", lab.prepare_channel(), flush=True)
                for chain, chain_amount in ((btc, 60_000), (xbt, 100_000)):
                    wallets = {
                        name: chain.funded_wallet(name) for name in ("alice", "bob")
                    }
                    for payer, payee in ((lab.alice, lab.bob), (lab.bob, lab.alice)):
                        result = self.check_owned_leg(
                            chain, payer, payee, wallets, chain_amount
                        )
                        print(
                            chain.ci.coin_name(),
                            payer.directory.name,
                            json.dumps(result),
                            flush=True,
                        )
                    result = self.check_owned_leg(
                        chain, lab.alice, lab.bob, wallets, chain_amount, refund=True
                    )
                    print(
                        chain.ci.coin_name(),
                        "CLTV refund",
                        json.dumps(result),
                        flush=True,
                    )
