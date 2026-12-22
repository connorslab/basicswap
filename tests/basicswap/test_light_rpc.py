# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying file LICENSE.
import json
from decimal import Decimal
from unittest.mock import Mock, patch

import pytest

from basicswap.chainparams import Coins
from basicswap.light_chain import GENESIS, NetworkMismatch, Output
from basicswap.light_rpc import (
    ChainRPC,
    save_rpc,
    load_rpc,
    rpc_file,
    verification_sources,
)
from basicswap.util import TemporaryError


@pytest.mark.parametrize("coin", [Coins[t] for t in GENESIS])
def test_query(coin):
    node = ChainRPC(coin, "https://node.example.org:1234")
    txid = b"a" * 32
    block = "01" * 32
    info = dict(
        value=Decimal("1.00000001"),
        scriptPubKey={"hex": "ac"},
        confirmations=6,
        bestblock=block,
    )
    node._read = Mock(side_effect=[105, block, info, 105, block])
    assert node.lookup(txid, 1, b"\xac") == Output(txid, 1, 100000001, 100)
    params = [txid.hex(), 1]
    if coin == Coins.DCR:
        params.append(0)
    assert node._read.call_args_list[2].args == ("gettxout", params + [True])
    assert type(node._read.call_args_list[2].args[1][-1]) is bool
    for bad in (
        None,
        dict(info, confirmations=0),
        dict(info, coinbase=True),
        dict(info, scriptPubKey={"hex": "bb"}),
        dict(info, bestblock="02" * 32),
        dict(info, value=Decimal("0.000000009")),
    ):
        node._read = Mock(side_effect=[105, block, bad, 105, block])
        with pytest.raises((TemporaryError, ValueError)):
            node.lookup(txid, 1, b"\xac")
    node._read = Mock(side_effect=[105, block, info, 105, "02" * 32])
    with pytest.raises(TemporaryError):
        node.lookup(txid, 1, b"\xac")


@pytest.mark.parametrize(
    "address",
    [
        "https://user:pwd@node.example.org:443",
        "http://public.example.org:5000",
        "http://1.2.3.4:123",
        "https://node:99999",
        "http://127.0.0.1:8080/wallet/mine",
        "https://node:234?pass",
        "ftp://node:23",
        "https://node",
        "http://192.168.1.1:555\n",
    ],
)
def test_invalid_urls(address):
    with pytest.raises(ValueError):
        ChainRPC(Coins.NMC, address)


def test_no_wallet_calls_or_redirects():
    node = ChainRPC(Coins.NMC, "https://node.example.org:443", "rpc", "private")
    node._transport = Mock()
    conn = node._transport.return_value
    for method in (
        "signrawtransaction",
        "walletpassphrase",
        "importprivkey",
        "sendrawtransaction",
        "dumpprivkey",
    ):
        with pytest.raises(ValueError):
            node._read(method, [])
    node._transport.assert_not_called()
    response = conn.getresponse.return_value
    response.status = 302
    response.read.return_value = b"private"
    with pytest.raises(TemporaryError, match="Node RPC request failed") as exc:
        node.tip()
    assert "private" not in str(exc.value)
    conn.request.assert_called_once()
    conn.close.assert_called_once()


def test_settings_preserved(tmp_path):
    coin = Coins.DCR
    with patch.object(ChainRPC, "_read", side_effect=[GENESIS["DCR"], 123, "01" * 32]):
        save_rpc(coin, tmp_path, "http://192.168.1.10:9109", "alice", "private")
    path = rpc_file(coin, tmp_path)
    assert path.stat().st_mode & 0o777 == 0o600
    with patch.object(ChainRPC, "_read", return_value=GENESIS["BCH"]):
        with pytest.raises(ValueError, match="network"):
            save_rpc(coin, tmp_path, "https://other.example.org:443")
    assert load_rpc(coin, tmp_path).host == "192.168.1.10"
    assert load_rpc(Coins.DASH, tmp_path) is None
    path.chmod(0o644)
    with pytest.raises(ValueError, match="permissions"):
        load_rpc(coin, tmp_path)


def test_bch_requires_bch_fork():
    node = ChainRPC(Coins.BCH, "https://node.example.org:1234")
    node._read = Mock(side_effect=[GENESIS["BCH"], "01" * 32])
    with pytest.raises(ValueError, match="fork"):
        node.tip()


@pytest.mark.parametrize("failure", [OSError, IndexError])
def test_backup_used_for_absent_or_unavailable_index(tmp_path, failure):
    coin = Coins.NMC
    rpc_file(coin, tmp_path).write_text(
        json.dumps({"endpoint": "https://node.example.org:443"})
    )
    rpc_file(coin, tmp_path).chmod(0o600)
    first = Mock()
    second = Mock()
    second.tip.side_effect = failure
    with patch(
        "basicswap.light_rpc.public_source",
        side_effect=[first, IndexError if failure == IndexError else second],
    ):
        with verification_sources(coin, tmp_path) as peers:
            assert peers[0] is first
            assert peers[1].host == "node.example.org"
    first.close.assert_called_once()
    with patch("basicswap.light_rpc.public_source", side_effect=[first, second]):
        second.tip.side_effect = NetworkMismatch("Wrong network")
        with pytest.raises(NetworkMismatch):
            with verification_sources(coin, tmp_path):
                pytest.fail("Do not ignore network mismatch")
    with patch("basicswap.light_rpc.public_source", side_effect=[first, second]):
        second.tip.side_effect = None
        with verification_sources(coin, tmp_path) as peers:
            assert peers == (first, second)


def test_backup_is_optional_and_cannot_replace_all_indexes(tmp_path):
    coin = Coins.DASH
    rpc_file(coin, tmp_path).write_text("invalid")
    a, b = Mock(), Mock()
    with patch("basicswap.light_rpc.public_source", side_effect=[a, b]):
        with verification_sources(coin, tmp_path) as peers:
            assert peers == (a, b)
    a.tip.side_effect = b.tip.side_effect = OSError
    with patch("basicswap.light_rpc.public_source", side_effect=[a, b]):
        with pytest.raises(TemporaryError, match="No address index"):
            with verification_sources(coin, tmp_path):
                pytest.fail("No address index")


def test_no_symlinked_settings_dir(tmp_path):
    root = tmp_path / "link"
    root.symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(ValueError, match="Invalid RPC directory"):
        load_rpc(Coins.DOGE, root)


@pytest.mark.parametrize("coin", [Coins[t] for t in GENESIS])
def test_spent_claim_inclusion(coin):
    node = ChainRPC(coin, "https://node.example.org:443")
    txid = b"x" * 32
    block_id = "42" * 32
    child = "43" * 32
    data = dict(height=25, hash=block_id, tx=[txid.hex()])
    vote = dict(hash=child, previousblockhash=block_id, votebits=1)
    check = [child, vote] if coin == Coins.DCR else []
    node._read = Mock(side_effect=[block_id, data, *check, block_id])
    assert node.confirms_transaction(txid, 25)
    assert node._read.call_args_list[1].args == ("getblock", [block_id])
    node._read = Mock(side_effect=[block_id, data, *check, child])
    assert not node.confirms_transaction(txid, 25)
    node._read = Mock(side_effect=[block_id, dict(data, tx=[], stx=[txid.hex()])])
    assert not node.confirms_transaction(txid, 25)
    if coin == Coins.DCR:
        node._read = Mock(side_effect=[block_id, data, child, dict(vote, votebits=0)])
        assert not node.confirms_transaction(txid, 25)
