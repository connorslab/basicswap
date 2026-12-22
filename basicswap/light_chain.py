# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying file LICENSE.
"""Public mainnet sources for transparent light wallets.

Endpoint attestations are suitable for discovery. Even a valid inclusion branch
against a server header is not an independent chain or settlement check.
"""

import hashlib
import http.client
import json
import re
import struct
import time
from dataclasses import dataclass

from basicswap.chainparams import Coins
from basicswap.interface.electrum_blockchain import hash_merkle_root, is_valid_tx
from basicswap.interface.electrumx import ElectrumConnection
from basicswap.util import TemporaryError

GENESIS = {
    "BCH": "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
    "DOGE": "1a91e3dace36e2be3bf030a65679fe821aa1d6ef92e7c9902eb318182c355691",
    "NMC": "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770",
    "FIRO": "4381deb85b1b2c9843c222944b616d997516dcbd6a964e1eaf0def0830695233",
    "DASH": "00000ffd590b1485b3caadc19b22e6379c733355108f107a430458cdf3407ab6",
    "PIVX": "0000041e482b9b9691d98eefb48473405c0b8ec31b76df3797c74a78680ef818",
    "DCR": "298e5cc3d985bfe7f81dc135f360abe089edd4396b86d2de66b0cef42b21d980",
}

ELECTRUM = {
    Coins.BCH: (("bch.imaginary.cash", 50002), ("bch.loping.net", 50002)),
    Coins.NMC: (("namecoin.stackwallet.com", 57002),),
    Coins.DOGE: (
        ("dogecoin.stackwallet.com", 50022),
        ("doge.electrum2.cipig.net", 20060),
    ),
    Coins.DASH: (("electrum1.cipig.net", 20061),),
    Coins.FIRO: (("electrumx.firo.org", 50002), ("firo.stackwallet.com", 50002)),
}
BCH_FORK = "000000000000000000651ef99cb9fcbe0dadde1d424bd9f15ff20136191a5eec"


def _integer(n, minimum=0):
    if type(n) is not int or not minimum <= n < 2**63:
        raise TemporaryError("Invalid light wallet response")
    return n


def _txid(text):
    if not isinstance(text, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", text):
        raise TemporaryError("Invalid transaction id")
    return bytes.fromhex(text)


@dataclass(frozen=True)
class Output:
    txid: bytes
    vout: int
    value: int
    height: int

    def __post_init__(self):
        if not isinstance(self.txid, bytes) or len(self.txid) != 32:
            raise TemporaryError("Invalid output reference")
        _integer(self.vout)
        _integer(self.value, 1)
        _integer(self.height)


class NetworkMismatch(TemporaryError):
    """A reachable source identified a different network."""


class _PublicTLS(ElectrumConnection):
    def connect(self):
        super().connect()
        try:
            self.get_server_version()
        except Exception:
            self.disconnect()
            raise

    def _wrap_pinned(self, sock):
        sock.close()
        raise TemporaryError("Public wallet endpoints require a trusted certificate")


class PublicElectrum:
    def __init__(self, coin, server=0):
        self.coin = coin
        host, port = ELECTRUM[coin][server]
        self.host = host
        self._peer = _PublicTLS(host, port, coin_name=coin.name, public_only=True)

    def close(self):
        self._peer.disconnect()

    def tip(self):
        call = self._peer.call
        if call("server.features", [])["genesis_hash"] != GENESIS[self.coin.name]:
            raise NetworkMismatch("Unexpected genesis")
        if self.coin == Coins.BCH:
            raw = bytes.fromhex(call("blockchain.block.header", [478559]))
            if (
                len(raw) != 80
                or hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1].hex()
                != BCH_FORK
            ):
                raise NetworkMismatch("Wrong BCH fork")
        tip = call("blockchain.headers.subscribe", [])
        if len(bytes.fromhex(tip["hex"])) < 80:
            raise TemporaryError("Incomplete tip")
        return _integer(tip["height"], 1)

    def header(self, height):
        raw = bytes.fromhex(
            self._peer.call("blockchain.block.header", [_integer(height, 1)])
        )
        if len(raw) < 80:
            raise TemporaryError("Incomplete block header")
        if self.coin in (Coins.NMC, Coins.DOGE):
            # AuxPoW proofs can have different encodings for the same header.
            raw = raw[:80]
        return raw

    def anchor(self, height):
        return hashlib.sha256(self.header(height)).digest()

    def block_info(self, height):
        header = self.header(height)
        block_id = None
        if self.coin != Coins.DASH:
            block_id = hashlib.sha256(hashlib.sha256(header).digest()).digest()[::-1]
        return block_id, int.from_bytes(header[68:72], "little")

    def activity(self, address, script):
        key = hashlib.sha256(script).digest()[::-1].hex()
        history = self._peer.call("blockchain.scripthash.get_history", [key])
        rows = self._peer.call("blockchain.scripthash.listunspent", [key])
        return self._outputs(history, rows)

    def activities(self, scripts):
        requests = []
        for script in scripts:
            key = hashlib.sha256(script).digest()[::-1].hex()
            requests.extend(
                [
                    ("blockchain.scripthash.get_history", [key]),
                    ("blockchain.scripthash.listunspent", [key]),
                ]
            )
        answers = self._peer.call_batch(requests)
        if len(answers) != len(requests):
            raise TemporaryError("Incomplete Electrum batch")
        return [
            self._outputs(answers[i], answers[i + 1]) for i in range(0, len(answers), 2)
        ]

    @staticmethod
    def _outputs(history, rows):
        if not isinstance(history, list) or not isinstance(rows, list):
            raise TemporaryError("Incomplete Electrum history")
        known = {
            _txid(tx["tx_hash"]): max(0, _integer(tx["height"], -1)) for tx in history
        }
        result = []
        for row in rows:
            output = Output(
                _txid(row["tx_hash"]), row["tx_pos"], row["value"], row["height"]
            )
            if known.get(output.txid) != output.height:
                raise TemporaryError("History changed during discovery")
            result.append(output)
        return bool(known), result

    def raw(self, txid):
        return bytes.fromhex(
            self._peer.call("blockchain.transaction.get", [txid.hex(), False])
        )

    def history(self, address, script):
        key = hashlib.sha256(script).digest()[::-1].hex()
        rows = self._peer.call("blockchain.scripthash.get_history", [key])
        if not isinstance(rows, list):
            raise TemporaryError("Incomplete transaction history")
        return {_txid(row["tx_hash"]): _integer(row["height"], -1) for row in rows}

    def inclusion(self, txid, script):
        return self.history(None, script).get(txid)

    def relay_fee(self):
        return self._peer.call("blockchain.relayfee", [])

    def estimate(self, target):
        return self._peer.call("blockchain.estimatefee", [target])

    def submit(self, signed):
        return _txid(
            self._peer.call("blockchain.transaction.broadcast", [signed.hex()])
        )

    def parent(self, output):
        h = output.height
        txid = output.txid.hex()
        call = self._peer.call
        raw = self.raw(output.txid)
        if h:
            proof = call("blockchain.transaction.get_merkle", [txid, h])
            header = bytes.fromhex(call("blockchain.block.header", [h]))
            if (
                len(header) < 80
                or proof.get("block_height") != h
                or len(proof["merkle"]) > 32
            ):
                raise TemporaryError("Invalid inclusion proof")
            root = hash_merkle_root(
                proof["merkle"], txid, _integer(proof["pos"]), is_valid_tx
            )
            if root != header[36:68][::-1].hex():
                raise TemporaryError("Invalid Merkle root")
        return raw


class Explorer:
    """Public Blockbook or Insight APIs. No wallet RPC or redirects."""

    def __init__(self, coin, server=0):
        self.coin = coin
        self.host, self._prefix = {
            Coins.PIVX: (
                ("explorer.pivxla.bz", ""),
                ("computingcache.com", "/pivx/explorer"),
            ),
            Coins.DCR: (("explorer.dcrdata.org", ""),),
            Coins.DASH: (("insight.dash.org", "/insight-api"),),
        }[coin][server]
        self._conn = http.client.HTTPSConnection(self.host, timeout=15)
        self._next_request = 0.0

    def close(self):
        self._conn.close()

    def _get(self, path, plain=False):
        # The public dcrdata API limits bursts, including ordinary wallet scans.
        if self.coin == Coins.DCR:
            delay = self._next_request - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            self._next_request = time.monotonic() + 1.2
        try:
            self._conn.request("GET", self._prefix + path)
            response = self._conn.getresponse()
            raw = response.read(4_000_001)
        except (OSError, http.client.HTTPException) as exc:
            self.close()
            raise TemporaryError("Public explorer unavailable") from exc
        if response.status == 429:
            self.close()
            raise TemporaryError("Public explorer rate limited")
        if response.status != 200 or len(raw) > 4_000_000:
            self.close()
            raise TemporaryError("Public explorer unavailable")
        return raw.decode().strip() if plain else json.loads(raw)

    def tip(self):
        if self.coin == Coins.PIVX:
            genesis = self._get("/api/v2/block-index/0")["blockHash"]
            info = self._get("/api/v2/api")["blockbook"]
            if info["coin"] != "PIVX" or info["inSync"] is not True:
                raise TemporaryError("PIVX index unavailable")
            height = info["bestHeight"]
        elif self.coin == Coins.DASH:
            genesis = self._get("/block-index/0")["blockHash"]
            height = self._get("/status?q=getInfo")["info"]["blocks"]
        else:
            genesis = self._get("/api/block/0/hash", plain=True)
            height = int(self._get("/api/block/best/height", plain=True))
        if genesis != GENESIS[self.coin.name]:
            raise NetworkMismatch("Unexpected genesis")
        return _integer(height, 1)

    def block_info(self, height):
        h = str(_integer(height, 1))
        if self.coin == Coins.DCR:
            data = self._get("/api/block/" + h + "/header")
        elif self.coin == Coins.PIVX:
            data = self._get("/api/v2/block/" + h + "?pageSize=1")
        else:
            block_id = _txid(self._get("/block-index/" + h)["blockHash"])
            data = self._get("/block/" + block_id.hex())
        if data["height"] != height:
            raise TemporaryError("Unexpected block height")
        return _txid(data["hash"]), _integer(data["time"], 1)

    def anchor(self, height):
        h = str(_integer(height, 1))
        if self.coin == Coins.PIVX:
            return _txid(self._get("/api/v2/block-index/" + h)["blockHash"])
        if self.coin == Coins.DASH:
            block_id = _txid(self._get("/block-index/" + h)["blockHash"])
            block = self._get("/block/" + block_id.hex())
            if block["height"] != height or _txid(block["hash"]) != block_id:
                raise TemporaryError("Unexpected Dash block")
            # Compare identical header bytes between Insight and Electrum.
            header = struct.pack(
                "<I32s32sIII",
                block["version"],
                _txid(block["previousblockhash"])[::-1],
                _txid(block["merkleroot"])[::-1],
                block["time"],
                int(block["bits"], 16),
                block["nonce"],
            )
            return hashlib.sha256(header).digest()
        return _txid(self._get("/api/block/" + h + "/hash", plain=True))

    def activity(self, address, script):
        if not re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{26,40}", address):
            raise ValueError("Invalid address")
        if self.coin == Coins.PIVX:
            info = self._get("/api/v2/address/" + address + "?details=basic")
            if info["address"] != address:
                raise TemporaryError("Wrong PIVX address")
            used = _integer(info["txs"]) + _integer(info["unconfirmedTxs"])
            rows = self._get("/api/v2/utxo/" + address) if used else []

            def amount(row):
                value = row["value"]
                if not isinstance(value, str) or not re.fullmatch("[0-9]{1,19}", value):
                    raise TemporaryError("Invalid PIVX amount")
                return int(value)

        else:
            path = (
                "/addr/" if self.coin == Coins.DASH else "/insight/api/addr/"
            ) + address
            info = self._get(path + ("?noTxList=1" if self.coin == Coins.DASH else ""))
            if info["addrStr"] != address:
                raise TemporaryError("Wrong Insight address")
            used = _integer(info["txApperances"]) + _integer(
                info["unconfirmedTxApperances"]
            )
            if self.coin == Coins.DCR and 0 < used <= 20 and script:
                return True, self._decred_outputs(info, used, script)
            rows = self._get(path + "/utxo") if used else []

            def amount(row):
                if row["address"] != address:
                    raise TemporaryError("Wrong Insight output")
                return row["atoms"] if "atoms" in row else row["satoshis"]

        if not isinstance(rows, list):
            raise TemporaryError("Missing output list")
        result = []
        for row in rows:
            height = _integer(row["height"], 1) if _integer(row["confirmations"]) else 0
            result.append(Output(_txid(row["txid"]), row["vout"], amount(row), height))
        return bool(used), result

    def _decred_outputs(self, info, count, script):
        # dcrdata's /utxo can time out even for a single deposit. For short
        # histories derive the unspent set from the complete transactions.
        from basicswap.interface.dcr.messages import CTransaction

        rows = info.get("transactions")
        if not isinstance(rows, list) or len(rows) != count:
            raise TemporaryError("Incomplete Decred address history")
        keys = {_txid(key) for key in rows}
        if len(keys) != count:
            raise TemporaryError("Duplicate Decred transaction")
        spent = set()
        received = {}
        for key in keys:
            raw = self.raw(key)
            tx = CTransaction()
            tx.deserialize(raw)
            if tx.serialize() != raw or tx.TxHash() != key:
                raise TemporaryError("Wrong Decred transaction")
            for vin in tx.vin:
                point = vin.prevout
                if point.tree == 0:
                    spent.add((point.hash.to_bytes(32, "big"), point.n))
            for n, output in enumerate(tx.vout):
                if (
                    output.version == 0
                    and output.script_pubkey == script
                    and output.value
                ):
                    received[key, n] = output.value
        result = []
        for (key, n), value in received.items():
            if (key, n) not in spent:
                height = self.inclusion(key, script)
                result.append(Output(key, n, value, max(0, height)))
        return result

    def history(self, address, script):
        if not re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{26,40}", address):
            raise ValueError("Invalid address")
        if self.coin == Coins.PIVX:
            data = self._get(
                "/api/v2/address/" + address + "?details=txids&pageSize=100"
            )
            if data.get("address") != address or data.get("totalPages", 1) > 1:
                raise TemporaryError("Incomplete address history")
            rows = data.get("txids", [])
        else:
            path = "/addr/" if self.coin == Coins.DASH else "/insight/api/addr/"
            data = self._get(path + address)
            if data.get("addrStr") != address:
                raise TemporaryError("Unexpected address history")
            rows = data["transactions"]
        if not isinstance(rows, list) or len(rows) > 100:
            raise TemporaryError("Unexpected swap history")
        return dict.fromkeys(_txid(row) for row in rows)

    def raw(self, txid):
        return self.parent(Output(txid, 0, 1, 0))

    def inclusion(self, txid, script):
        key = txid.hex()
        if self.coin == Coins.PIVX:
            data = self._get("/api/v2/tx/" + key)
            height = data.get("blockHeight", 0)
        elif self.coin == Coins.DASH:
            data = self._get("/tx/" + key)
            height = data.get("blockheight", 0)
        else:
            data = self._get("/api/tx/" + key)
            height = (data.get("block") or {}).get("blockheight", 0)
        if _txid(data["txid"]) != txid:
            raise TemporaryError("Wrong transaction")
        return _integer(height, -1)

    def relay_fee(self):
        # Blockbook and Insight do not expose the node's relay policy.
        raise TemporaryError("Configure a minimum relay fee for this explorer")

    def estimate(self, target):
        if self.coin == Coins.PIVX:
            return self._get(f"/api/v2/estimatefee/{target}")["result"]
        path = "/insight/api" if self.coin == Coins.DCR else ""
        return self._get(f"{path}/utils/estimatefee?nbBlocks={target}")[str(target)]

    def submit(self, signed):
        if self.coin == Coins.PIVX:
            path = "/api/v2/sendtx/"
            body = signed.hex()
            mime = "text/plain"
            field = "result"
        else:
            path = "/insight/api/tx/send" if self.coin == Coins.DCR else "/tx/send"
            body = json.dumps({"rawtx": signed.hex()})
            mime = "application/json"
            field = "txid"
        try:
            self._conn.request(
                "POST", self._prefix + path, body, {"Content-Type": mime}
            )
            reply = self._conn.getresponse()
            data = reply.read(4097)
            if reply.status != 200 or len(data) > 4096:
                raise TemporaryError("Unexpected submission response")
            return _txid(json.loads(data)[field])
        except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError):
            self.close()
            raise TemporaryError("Transaction submission not confirmed") from None

    def parent(self, output):
        txid = output.txid.hex()
        if self.coin == Coins.PIVX:
            return bytes.fromhex(self._get("/api/v2/tx/" + txid)["hex"])
        if self.coin == Coins.DASH:
            return bytes.fromhex(self._get("/rawtx/" + txid)["rawtx"])
        return bytes.fromhex(self._get("/api/tx/hex/" + txid, plain=True))


def public_source(coin, server=0):
    if coin == Coins.DASH and server == 1:
        return Explorer(coin)
    return PublicElectrum(coin, server) if coin in ELECTRUM else Explorer(coin, server)
