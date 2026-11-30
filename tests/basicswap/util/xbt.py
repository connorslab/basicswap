# -*- coding: utf-8 -*-

# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

from contextlib import contextmanager
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock
from uuid import uuid4

from basicswap.bin.run import startDaemon
from basicswap.config import BITCOIND
from basicswap.interface.xbt.xbt import XBTInterface
from basicswap.rpc import make_rpc_func
from tests.basicswap.util.common import (
    PORT_OFS,
    REQUIRED_SETTINGS,
    stopDaemons,
    waitForRPC,
)
from tests.basicswap.util.harness import TEST_PATH

RPC_SETTINGS = {"rpcport": 0, "rpcauth": "none", **REQUIRED_SETTINGS}


@contextmanager
def isolated_node(coin, port, options, delay_event):
    # The shared pair fixture is already past the fork. These checks need genesis.
    with TemporaryDirectory() as tmp:
        password = uuid4().hex
        port += PORT_OFS
        daemon = startDaemon(
            tmp,
            str(Path(TEST_PATH) / "bin" / coin),
            BITCOIND,
            [
                "-listen=0",
                "-dnsseed=0",
                "-connect=0",
                f"-rpcport={port}",
                "-rpcuser=test",
                f"-rpcpassword={password}",
                *options,
            ],
        )
        try:
            rpc = make_rpc_func(port, f"test:{password}")
            waitForRPC(rpc, delay_event, "getblockchaininfo")
            yield rpc
        finally:
            stopDaemons([daemon])


def check_bootstrap(case, network, options):
    with isolated_node("bitcoinblake2b", 30332, options, case.delay_event) as rpc:
        client = Mock(settings={})
        client.getChainClientSettings.return_value = {}
        ci = XBTInterface(RPC_SETTINGS, network, client)
        ci.rpc = rpc
        ci.checkSwapChain(allow_sync=True)
        with case.assertRaisesRegex(ValueError, "fork is not active"):
            ci.checkSwapChain()


def check_common_output(delay_event):
    # Mine one identical UTXO on both chains, then activate BLAKE2b on only one.
    with (
        isolated_node("bitcoin", 30333, ["-regtest"], delay_event) as btc,
        isolated_node(
            "bitcoinblake2b",
            30332,
            ["-regtest", "-testactivationheight=blake2b@2"],
            delay_event,
        ) as xbt,
    ):
        ci = XBTInterface(RPC_SETTINGS, "regtest")
        key = ci.getNewRandomKey()
        pubkey = ci.getPubkey(key)
        script = bytes([33]) + pubkey + bytes([0xAC])
        descriptor = btc("getdescriptorinfo", [f"wsh(pk({pubkey.hex()}))"])[
            "descriptor"
        ]
        address = btc("deriveaddresses", [descriptor])[0]
        block = btc("generatetoaddress", [1, address])[0]
        assert xbt("submitblock", [btc("getblock", [block, 0])]) is None
        coinbase = btc("getblock", [block, 2])["tx"][0]
        for rpc in (btc, xbt):
            rpc("generatetoaddress", [101, address], timeout=120)
        assert btc("getblockhash", [2]) != xbt("getblockhash", [2])
        value = coinbase["vout"][0]["value"]
        raw = xbt(
            "createrawtransaction",
            [
                [{"txid": coinbase["txid"], "vout": 0}],
                {address: value - 0.001},
            ],
        )
        tx = bytes.fromhex(raw)
        sig = ci.signTx(key, tx, 0, script, ci.make_int(str(value)))
        spend = ci.setTxSignature(tx, [sig, script]).hex()
        assert xbt("testmempoolaccept", [[spend]])[0]["allowed"]
        assert not btc("testmempoolaccept", [[spend]])[0]["allowed"]


def check_wallet_signatures(callxbtrpc):
    # Exercise both signers against Knots using two known inputs per wallet.
    node = partial(callxbtrpc, 0)
    wallet_name = "signatures_" + uuid4().hex
    node("createwallet", [wallet_name], wallet="")
    wallet = partial(node, wallet=wallet_name)
    try:
        ci = XBTInterface(RPC_SETTINGS, "regtest")
        ci.rpc, ci.rpc_wallet = node, wallet
        keys = [ci.getNewRandomKey() for _ in range(2)]
        addresses = [ci.pubkey_to_segwit_address(ci.getPubkey(k)) for k in keys]
        destinations = addresses + [
            wallet("getnewaddress", ["", "bech32"]) for _ in range(2)
        ]
        txid = node("sendmany", ["", dict.fromkeys(destinations, 0.04)])
        node("generatetoaddress", [1, node("getnewaddress")])
        funding = node("decoderawtransaction", [node("gettransaction", [txid])["hex"]])
        destination = node("getnewaddress", ["", "bech32"])
        withdrawal = ci.withdrawCoin(0.06, destination, False)
        tx = node(
            "decoderawtransaction", [wallet("gettransaction", [withdrawal])["hex"]]
        )
        assert len(tx["vin"]) == 2
        assert all(vin["txinwitness"][0].endswith("21") for vin in tx["vin"])

        inputs = []
        for output in funding["vout"]:
            address = output["scriptPubKey"].get("address")
            if address in addresses:
                inputs.append({"txid": txid, "vout": output["n"]})
        assert len(inputs) == 2
        raw = node("createrawtransaction", [inputs, {destination: 0.07999}])
        client = Mock(settings={})
        client.getChainClientSettings.return_value = {}
        ci = XBTInterface(
            dict(RPC_SETTINGS, connection_type="electrum"), "regtest", client
        )
        backend = Mock()
        backend.getTransactionBatch.return_value = {txid: funding}
        ci.setBackend(backend)
        ci.checkSwapChain = Mock()
        manager = client.getWalletManager.return_value
        manager.getPrivateKey.side_effect = lambda _, addr: keys[addresses.index(addr)]
        signed = ci.signTxWithWallet(bytes.fromhex(raw))
        ci.checkSwapChain.assert_called_once()
        backend.getTransactionBatch.assert_called_once_with([txid, txid])
        for witness in ci.loadTx(signed).wit.vtxinwit:
            assert witness.scriptWitness.stack[0][-1] == 0x21
        result = node("testmempoolaccept", [[signed.hex()]])[0]
        assert result["allowed"], result
    finally:
        wallet("unloadwallet")
