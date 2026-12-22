# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying file LICENSE.
"""Optional chain-only verifier. Never used as a BasicSwap wallet RPC."""

import base64
import hashlib
import http.client
import ipaddress
import json
import os
import stat
from contextlib import contextmanager
from pathlib import Path
import tempfile
from decimal import Decimal
from urllib.parse import urlsplit

from basicswap.chainparams import Coins
from basicswap.light_chain import (
    BCH_FORK,
    GENESIS,
    NetworkMismatch,
    Output,
    _integer,
    _txid,
    public_source,
)
from basicswap.util import TemporaryError


class ChainRPC:
    """Verify known outpoints without requiring txindex or an imported wallet."""

    def __init__(self, coin, endpoint, user="", password=""):
        if coin.name not in GENESIS:
            raise ValueError("Unsupported chain")
        if not isinstance(endpoint, str) or any(ord(c) <= 32 for c in endpoint):
            raise ValueError("Invalid RPC endpoint")
        url = urlsplit(endpoint)
        if (
            url.scheme not in ("http", "https")
            or not url.hostname
            or url.username is not None
            or url.path not in ("", "/")
            or url.query
            or url.fragment
            or not url.port
            or "\\" in endpoint
        ):
            raise ValueError("Specify a node URL with port and no credentials or path")
        if url.scheme == "http":
            ip = ipaddress.ip_address(url.hostname)
            if not (
                ip.is_loopback
                or any(
                    ip in ipaddress.ip_network(net)
                    for net in (
                        "10.0.0.0/8",
                        "172.16.0.0/12",
                        "192.168.0.0/16",
                        "fc00::/7",
                    )
                )
            ):
                raise ValueError("Use HTTPS outside a private network")
        if (
            not isinstance(user, str)
            or not isinstance(password, str)
            or bool(user) != bool(password)
            or ":" in user
            or any(ord(c) < 32 for c in user + password)
        ):
            raise ValueError("Invalid RPC login")
        self.coin = coin
        self.host = url.hostname.rstrip(".").lower()
        self._port = url.port
        self._transport = (
            http.client.HTTPSConnection
            if url.scheme == "https"
            else http.client.HTTPConnection
        )
        self._auth = (
            base64.b64encode(f"{user}:{password}".encode()).decode() if user else None
        )

    def _read(self, method, params):
        if method not in (
            "getblockhash",
            "getblockcount",
            "getblock",
            "getblockheader",
            "gettxout",
        ):
            raise ValueError("Expected a chain lookup")
        conn = self._transport(self.host, self._port, timeout=8)
        headers = {"Content-Type": "application/json"}
        if self._auth:
            headers["Authorization"] = "Basic " + self._auth
        try:
            body = json.dumps(dict(jsonrpc="1.0", id=1, method=method, params=params))
            conn.request("POST", "/", body, headers)
            response = conn.getresponse()
            limit = 4_000_000 if method == "getblock" else 262144
            raw = response.read(limit + 1)
            if response.status != 200 or len(raw) > limit:
                raise TemporaryError("Node RPC request failed")
            reply = json.loads(raw, parse_float=Decimal)
            if (
                not isinstance(reply, dict)
                or reply.get("id") != 1
                or reply.get("error")
                or "result" not in reply
            ):
                raise TemporaryError("Invalid node RPC response")
            return reply["result"]
        except TemporaryError:
            raise
        except (ValueError, OSError, http.client.HTTPException):
            raise TemporaryError("Node RPC unavailable") from None
        finally:
            conn.close()

    def tip(self):
        if self._read("getblockhash", [0]) != GENESIS[self.coin.name]:
            raise ValueError("Wrong node network")
        if self.coin == Coins.BCH and self._read("getblockhash", [478559]) != BCH_FORK:
            raise ValueError("Wrong BCH fork")
        return _integer(self._read("getblockcount", []), 1)

    def anchor(self, height):
        block = _txid(self._read("getblockhash", [_integer(height, 1)]))
        if self.coin in (Coins.DCR, Coins.PIVX):
            return block
        header = bytes.fromhex(self._read("getblockheader", [block.hex(), False]))
        if len(header) < 80:
            raise TemporaryError("Incomplete RPC header")
        if self.coin in (Coins.NMC, Coins.DOGE):
            header = header[:80]
        return hashlib.sha256(header).digest()

    def block_info(self, height):
        block = _txid(self._read("getblockhash", [_integer(height, 1)]))
        data = self._read("getblockheader", [block.hex(), True])
        if data["height"] != height or _txid(data["hash"]) != block:
            raise TemporaryError("Unexpected block header")
        return block, _integer(data["time"], 1)

    def confirms_transaction(self, txid, height):
        # A refund or claim may already have been spent at restart. Check its
        # block's transaction IDs without a wallet or a full transaction index.
        height = _integer(height, 1)
        block_id = _txid(self._read("getblockhash", [height]))
        block = self._read("getblock", [block_id.hex()])
        if _integer(block["height"], 1) != height or _txid(block["hash"]) != block_id:
            raise TemporaryError("Unexpected RPC block")
        if not isinstance(block["tx"], list) or txid.hex() not in block["tx"]:
            return False
        if self.coin == Coins.DCR:
            # The following block votes on the regular transaction tree.
            child = _txid(self._read("getblockhash", [height + 1]))
            data = self._read("getblockheader", [child.hex(), True])
            if (
                _txid(data["hash"]) != child
                or _txid(data["previousblockhash"]) != block_id
                or not (_integer(data["votebits"]) & 1)
            ):
                return False
        return _txid(self._read("getblockhash", [height])) == block_id

    def lookup(self, txid, vout, script):
        if (
            not isinstance(txid, bytes)
            or len(txid) != 32
            or type(vout) is not int
            or not 0 <= vout < 2**32
        ):
            raise ValueError("Invalid output reference")
        height = _integer(self._read("getblockcount", []), 1)
        block = _txid(self._read("getblockhash", [height]))
        params = [txid.hex(), vout]
        if self.coin == Coins.DCR:
            params.append(0)  # regular tree
        info = self._read("gettxout", params + [True])
        if not info or not isinstance(info, dict):
            raise TemporaryError("Missing or spent output")
        if (
            block != _txid(info["bestblock"])
            or _integer(self._read("getblockcount", []), 1) != height
            or _txid(self._read("getblockhash", [height])) != block
        ):
            raise TemporaryError("Chain changed during RPC lookup")
        if info.get("coinbase") or info.get("coinstake"):
            raise ValueError("Unsupported reward output")
        if info["scriptPubKey"]["hex"].lower() != script.hex():
            raise ValueError("Unexpected output script")
        value = info["value"]
        if type(value) not in (int, Decimal) or not 0 < value < 2**63:
            raise ValueError("Invalid RPC amount")
        if Decimal(value).as_tuple().exponent < -8:
            raise ValueError("Invalid RPC precision")
        units = Decimal(value) * 100000000
        if units != int(units):
            raise ValueError("Invalid RPC precision")
        confirmations = _integer(info["confirmations"], 1)
        if confirmations > height:
            raise TemporaryError("Invalid RPC confirmations")
        return Output(txid, vout, int(units), height - confirmations + 1)


def rpc_file(coin, root):
    if coin.name not in GENESIS:
        raise ValueError("Unknown wallet")
    return Path(root) / f"light-{coin.name.lower()}-rpc.json"


def load_rpc(coin, root):
    filename = rpc_file(coin, root)
    if filename.parent.is_symlink():
        raise ValueError("Invalid RPC directory")
    try:
        fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_mode & 0o077
            or st.st_uid != os.geteuid()
            or st.st_size > 8192
        ):
            raise ValueError("Invalid node settings permissions")
        settings = json.load(stream)
    return ChainRPC(coin, **settings)


@contextmanager
def verification_sources(coin, root=None):
    """Choose two independent sources before looking up payment details.

    Use RPC for a missing or unavailable second index. Never retry a negative
    observation, conflicting chain or invalid proof on a different source.
    """
    if root is None:
        root = os.getenv("BSX_LIGHT_RPC_DIR")
    opened = []
    indexes = []
    try:
        for n in (0, 1):
            try:
                peer = public_source(coin, n)
            except IndexError:
                break
            opened.append(peer)
            try:
                peer.tip()
            except NetworkMismatch:
                raise
            except (OSError, TemporaryError):
                if not root:
                    raise
                continue
            indexes.append(peer)
        if not indexes:
            raise TemporaryError("No address index available")
        if len(indexes) == 1:
            node = load_rpc(coin, root) if root else None
            if node is None:
                raise TemporaryError(
                    "Set up an independent node RPC to verify this coin"
                )
            indexes.append(node)
        yield tuple(indexes)
    finally:
        for peer in opened:
            peer.close()


def save_rpc(coin, root, endpoint, user="", password=""):
    """Only replace a working setting after validating the new node."""
    settings = dict(endpoint=endpoint, user=user, password=password)
    encoded = json.dumps(settings).encode()
    if len(encoded) > 8192:
        raise ValueError("Node settings too long")
    node = ChainRPC(coin, **settings)
    height = node.tip()
    node.anchor(height)
    filename = rpc_file(coin, root)
    filename.parent.mkdir(mode=0o700, exist_ok=True)
    if filename.parent.is_symlink():
        raise ValueError("Invalid RPC directory")
    fd, temporary = tempfile.mkstemp(dir=filename.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, filename)
    finally:
        Path(temporary).unlink(missing_ok=True)
