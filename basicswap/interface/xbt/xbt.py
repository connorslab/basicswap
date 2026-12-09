# -*- coding: utf-8 -*-

# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Bitcoin Blake2b swap interface."""

from struct import pack

from basicswap.chainparams import Coins
from basicswap.contrib.test_framework.messages import ser_string, sha256
from basicswap.interface.btc.btc import BTCInterface
from basicswap.interface.electrum_blockchain import Blockchain, CHUNK_SIZE, hash_header
from basicswap.interface.xbt.headers import XBTHeaderNet
from basicswap.interface.xbt.chainparams import FORK_HEIGHT, XBT_FORK_HASH
from basicswap.util import ensure, i2h


class XBTInterface(BTCInterface):
    swap_sighash_type = 0x21  # ALL | UNIFIED

    @staticmethod
    def coin_type():
        return Coins.XBT

    def setBackend(self, backend) -> None:
        super().setBackend(backend)
        if hasattr(backend, "setRawTransactionDecoder"):
            backend.setRawTransactionDecoder(self._describeElectrumTransaction)

    def _describeElectrumTransaction(self, txid, raw):
        # Verbose transaction lookup is optional on Electrum servers.
        details = self._describeTxLocal(raw)
        details.update(hex=raw, confirmations=0)
        backend = self.getBackend()
        for output in details["vout"]:
            script = bytes.fromhex(output["scriptPubKey"]["hex"])
            if not script or script.startswith(b"\x6a"):
                continue
            try:
                history = backend.getScriptHistory(script)
            except Exception:
                continue
            entry = next((row for row in history if row["txid"] == txid), None)
            if entry is None:
                continue
            height = entry["height"]
            if (
                height > 0
                and self._verifyTxMerkleElectrum(backend, txid, height) is True
            ):
                sync = self._headerChainElectrum(backend)
                chain = sync.bc_mgr.get_best_chain()
                header = chain.read_header(height)
                block_hash = hash_header(header)
                if header and self._merkle_block_hashes.get(txid) == block_hash:
                    details.update(
                        blockhash=block_hash,
                        blocktime=header["timestamp"],
                        height=height,
                        confirmations=chain.height() - height + 1,
                    )
            break
        return details

    def testDaemonRPC(self, with_wallet=True):
        if self._connection_type != "electrum":
            self.checkSwapChain(allow_sync=True)
        return super().testDaemonRPC(with_wallet)

    def checkSwapChain(self, allow_sync=False):
        if self._connection_type == "electrum":
            sync = self._headerChainElectrum(self.getBackend())
            chain = sync.bc_mgr.get_best_chain()
            ensure(
                sync.blockchain is chain
                and sync.tip_header
                and chain.check_header(sync.tip_header)
                and sync.tip >= chain.net.activation
                and chain.height() - sync.tip <= 1
                and abs(sync.tip - self.getBackend().getBlockHeight()) <= 1,
                "XBT Electrum chain is not synchronized",
            )
            return
        info = self.rpc("getdeploymentinfo")
        deployment = info.get("blake2b", {})
        if self._network == "mainnet":
            ensure(
                deployment.get("height") == FORK_HEIGHT,
                "Unexpected Bitcoin Blake2b deployment",
            )
        else:
            ensure(
                self.rpc("getblockhash", [0])
                == self.chainparams_network()["genesis_hash"],
                "Unexpected Bitcoin Blake2b RPC network",
            )
            if self._network == "testnet":
                ensure(
                    deployment.get("height") == 150308,
                    "Expected Bitcoin Blake2b testnet4",
                )
        if allow_sync and deployment and info.get("height", 0) < deployment["height"]:
            return
        ensure(deployment.get("active") is True, "Bitcoin Blake2b fork is not active")
        if self._network == "mainnet":
            ensure(
                self.rpc("getblockhash", [FORK_HEIGHT]) == XBT_FORK_HASH,
                "Unexpected Bitcoin Blake2b fork checkpoint",
            )

    def _electrumHeaderNet(self):
        mainnet = self._network == "mainnet"
        limit = (1 << (224 if mainnet else 255)) - 1
        return XBTHeaderNet(
            self._network,
            genesis=self.chainparams_network()["genesis_hash"],
            checkpoints=(
                self._electrumCheckpoints()[: FORK_HEIGHT // CHUNK_SIZE]
                if mainnet
                else []
            ),
            testnet=False,
            max_target=limit,
            first_target=Blockchain.bits_to_target(
                0x1D00FFFF if mainnet else 0x207FFFFF
            ),
            target_timespan=14 * 86400,
        )

    def publishTx(self, tx: bytes):
        self.checkSwapChain()
        return super().publishTx(tx)

    def withdrawCoin(self, value: float, addr_to: str, subfee: bool):
        self.checkSwapChain()
        if self._connection_type == "electrum":
            return super().withdrawCoin(value, addr_to, subfee)
        raw = self.rpc("createrawtransaction", [[], {addr_to: value}])
        options = {"conf_target": self._conf_target, "replaceable": True}
        if subfee:
            options["subtractFeeFromOutputs"] = [0]
        funded = self.rpc_wallet("fundrawtransaction", [raw, options])
        return self.publishTx(self.signTxWithWallet(bytes.fromhex(funded["hex"])))

    def swapSignatureHash(self, script, tx, input_n, value):
        # Contract and mercy spends commit to a single prevout.
        ensure(input_n == 0 and len(tx.vin) == 1, "Expected a single swap input")
        script = bytes(script)
        # The ordinary swap scripts spend P2WSH. The mercy spend uses P2WPKH
        # with the corresponding P2PKH scriptCode.
        if (
            len(script) == 25
            and script[:3] == b"\x76\xa9\x14"
            and script[-2:] == b"\x88\xac"
        ):
            spent_script = b"\x00\x14" + script[3:23]
        else:
            spent_script = b"\x00\x20" + sha256(script)
        return self._unifiedHash(script, tx, input_n, [value], [spent_script])

    def value_from_electrum(self, value) -> int:
        return self.make_int(str(value))

    def follower_lock_floor(self, swap_client) -> int | None:
        return swap_client.getBLockMinMargin(self)

    def output_is_unspent(self, txid: str, vout: int) -> bool:
        if self._connection_type == "electrum":
            return self._electrum_output_unspent(txid, vout)
        return self.rpc("gettxout", [txid, vout]) is not None

    def _electrum_output_unspent(self, txid: str, vout: int) -> bool:
        backend = self.getBackend()
        raw = backend.getTransactionRaw(txid)
        if not raw:
            return False
        tx = self.loadTx(bytes.fromhex(raw))
        if vout < 0 or vout >= len(tx.vout):
            return False
        script = bytes(tx.vout[vout].scriptPubKey)
        seen = False
        for row in backend.getScriptHistory(script):
            other = row.get("txid")
            if other == txid:
                seen = True
                continue
            other_raw = backend.getTransactionRaw(other) if other else None
            if not other_raw:
                continue
            other_tx = self.loadTx(bytes.fromhex(other_raw))
            for vin in other_tx.vin:
                if i2h(vin.prevout.hash) == txid and vin.prevout.n == vout:
                    return False
        return seen

    def checkWalletInputs(self, tx, utxos):
        ensure(len(utxos) == len(tx.vin), "Missing wallet input")
        for vin, utxo in zip(tx.vin, utxos):
            ensure(
                (utxo["txid"], utxo["vout"]) == (i2h(vin.prevout.hash), vin.prevout.n),
                "Wallet input outpoint mismatch",
            )

    def walletSignatureHash(self, tx, index, script_code, utxos):
        scripts = [b"\x00\x14" + self.decodeAddress(u["address"]) for u in utxos]
        return self._unifiedHash(
            bytes(script_code), tx, index, [u["value"] for u in utxos], scripts
        )

    def _unifiedHash(self, script, tx, input_n, values, spent_scripts):
        tag = sha256(b"UnifiedSighash")
        return sha256(
            b"".join(
                (
                    tag,
                    tag,
                    bytes((0, self.swap_sighash_type)),
                    pack("<iIB", tx.nVersion, tx.nLockTime, 0),
                    sha256(b"".join(vin.prevout.serialize() for vin in tx.vin)),
                    sha256(b"".join(pack("<q", value) for value in values)),
                    sha256(b"".join(ser_string(s) for s in spent_scripts)),
                    sha256(b"".join(pack("<I", vin.nSequence) for vin in tx.vin)),
                    sha256(b"".join(out.serialize() for out in tx.vout)),
                    pack("<BI", 1, input_n),
                    ser_string(script),
                )
            )
        )

    def signTxWithWallet(self, tx: bytes) -> bytes:
        if self._connection_type == "electrum":
            self.checkSwapChain()
        return super().signTxWithWallet(tx)

    def signRawTransactionWithWallet(self, tx_hex: str) -> dict:
        self.checkSwapChain()
        return self.rpc_wallet(
            "signrawtransactionwithwallet", [tx_hex, [], "ALL|UNIFIED"]
        )

    def signTxWithKey(self, tx, key, prev_amount=None):
        if prev_amount is None and self._connection_type == "rpc":
            prevout = self.loadTx(tx).vin[0].prevout
            output = self.rpc("gettxout", [i2h(prevout.hash), prevout.n])
            ensure(output is not None, "XBT swap input is unavailable")
            prev_amount = self.make_int(str(output["value"]))
        return self._signTxWithKeyLocal(tx, key, prev_amount)
