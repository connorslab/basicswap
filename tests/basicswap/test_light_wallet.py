# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying file LICENSE.

import sqlite3
from dataclasses import replace
from importlib import import_module
from unittest.mock import Mock

import pytest

from basicswap.chainparams import Coins
from basicswap.light_chain import Output, PublicElectrum, Explorer, GENESIS
from basicswap.light_wallet import (
    COIN_TYPES,
    check_lock,
    Discovery,
    Input,
    LocalWallet,
    Outpoint,
    Path,
    Payment,
    _unsigned,
    read_output,
    sign_lock_spend,
)
from basicswap.util import TemporaryError


@pytest.fixture(params=COIN_TYPES)
def wallet(request):
    coin = request.param
    name = coin.name.lower()
    cls = getattr(
        import_module(f"basicswap.interface.{name}.{name}"), coin.name + "Interface"
    )
    ci = cls.__new__(cls)
    ci._network = "mainnet"
    ci.rpc = ci.rpc_wallet = Mock(side_effect=AssertionError("Unexpected RPC"))
    yield LocalWallet(ci, bytes(range(32)))
    ci.rpc.assert_not_called()


def payment(wallet, path, value=1000000):
    ci = wallet.ci
    raw = _unsigned(
        ci.coin_type(),
        [Outpoint(bytes([1]) * 32, 0, value + 1000)],
        [Payment(wallet.script(path), value)],
    ).serialize()
    return Input(ci.getTxid(raw), 0, value, path), raw


def test_restore_and_lock(wallet):
    path = Path(0, 1)
    addr = wallet.address(path)
    assert addr != wallet.address(Path(1, 1))
    wallet.lock()
    with pytest.raises(ValueError, match="locked"):
        wallet.address(path)
    assert LocalWallet(wallet.ci, bytes(range(32))).address(path) == addr


def test_two_input_lock_claim_and_recovery(wallet):
    ci = wallet.ci
    a, pa = payment(wallet, Path(0, 4))
    b, pb = payment(wallet, Path(1, 5))
    parents = {a.txid: pa, b.txid: pb}
    k = bytes(range(1, 33))
    pk = ci.getPubkey(k)
    tx, n = wallet.fund_lock(pk, 1500000, [a, b], parents, fee=2000, change=Path(1, 6))
    txid = ci.getTxid(tx)
    assert n == 0
    assert read_output(ci, tx, txid, 1) == Payment(wallet.script(Path(1, 6)), 498000)
    destination = Payment(wallet.script(Path(0, 9)), 1498000)
    raw = sign_lock_spend(ci, tx, txid, n, k, 1500000, [destination], fee=2000)
    assert read_output(ci, raw, ci.getTxid(raw), 0) == destination
    with pytest.raises(ValueError, match="Wrong lock"):
        sign_lock_spend(
            ci, tx, txid, n, bytes([11]) * 32, 1500000, [destination], fee=2000
        )
    with pytest.raises(ValueError, match="Wrong lock"):
        sign_lock_spend(ci, tx, txid, 1, k, 1500000, [destination], fee=2000)
    with pytest.raises(ValueError, match="Fee changed"):
        wallet.spend([a, b], [destination], parents, fee=1000)


def test_funding_rejections(wallet):
    a, raw = payment(wallet, Path(0, 4))
    b, other = payment(wallet, Path(1, 5))
    dest = Payment(wallet.script(Path(0, 2)), 998000)
    for invalid in (
        replace(a, vout=-1),
        replace(a, value=1200000),
        replace(a, path=b.path),
    ):
        with pytest.raises(ValueError):
            wallet.spend([invalid], [dest], {a.txid: raw}, fee=2000)
    with pytest.raises(ValueError, match="Duplicate"):
        wallet.spend([a, a], [dest], {a.txid: raw}, fee=1002000)
    with pytest.raises(ValueError, match="mismatch"):
        wallet.spend([a], [dest], {a.txid: other}, fee=2000)


def test_discovery_gaps_and_reorg(wallet):
    ci = wallet.ci
    a, raw = payment(wallet, Path(0, 5))
    server = Mock(coin=ci.coin_type())
    server.tip.return_value = 500
    row = Output(a.txid, a.vout, a.value, 490)

    def activity(addr, script):
        if addr == wallet.address(Path(0, 5)):
            return True, [row]
        return addr == wallet.address(Path(1, 1)), []

    server.activity.side_effect = activity
    server.parent.return_value = raw
    snapshot = wallet.discover(server, gap=2, last_issued=(4, -1))
    assert snapshot.used == (a.path, Path(1, 1))
    assert snapshot.outputs == ((a, 490),)
    assert server.activity.call_count == 12
    server.anchor.side_effect = [bytes(32), bytes([1]) * 32]
    with pytest.raises(ValueError, match="Reorg"):
        wallet.discover(server, gap=2, last_issued=(4, -1))
    server.anchor.side_effect = None
    server.activity.side_effect = None
    server.activity.return_value = True, [row]
    with pytest.raises(ValueError, match="output mismatch"):
        wallet.discover(server, gap=1)


def test_wrong_chain():
    source = PublicElectrum(Coins.BCH)
    source._peer = Mock()
    source._peer.call.side_effect = [
        ["server", "1.4"],
        {"genesis_hash": GENESIS["BCH"]},
        "00" * 80,
    ]
    with pytest.raises(TemporaryError, match="Wrong BCH fork"):
        source.tip()
    source._peer.call.side_effect = [
        ["server", "1.4"],
        {"genesis_hash": GENESIS["NMC"]},
    ]
    with pytest.raises(TemporaryError, match="genesis"):
        source.tip()


@pytest.mark.parametrize("coin", [Coins.PIVX, Coins.DCR])
def test_incomplete_api(coin):
    src = Explorer(coin)
    addr = "D" * 34
    src._get = Mock(
        side_effect=[
            {
                "address": addr,
                "addrStr": addr,
                "txs": 1,
                "unconfirmedTxs": 0,
                "txApperances": 1,
                "unconfirmedTxApperances": 0,
            },
            None,
        ]
    )
    with pytest.raises(TemporaryError, match="Missing output"):
        src.activity(addr, b"")


def test_contract_template_and_client_lock(wallet):
    ci = wallet.ci
    client = Mock(_is_locked=False)
    client.ci.return_value = ci
    client.getWalletKey.return_value = bytes(range(32))
    active = LocalWallet.from_client(client, ci.coin_type())
    a, raw = payment(wallet, Path(0, 1))
    terms = [Payment(wallet.script(Path(1, 0)), 999000)]
    parents = {a.txid: raw}
    tx = active.prepare_contract([a], terms, parents, fee=1000)
    signed = active.spend([a], terms, parents, fee=1000, expected=tx)
    assert read_output(ci, signed, ci.getTxid(signed), 0) == terms[0]
    with pytest.raises(ValueError, match="Funding transaction changed"):
        active.spend(
            [a],
            [Payment(wallet.script(Path(1, 2)), 999000)],
            parents,
            fee=1000,
            expected=tx,
        )
    client._is_locked = True
    with pytest.raises(ValueError, match="locked"):
        active.spend([a], terms, parents, fee=1000, expected=tx)
    client._is_locked = False
    with pytest.raises(ValueError, match="locked"):
        active.address(a.path)


def test_incomplete_and_mining_parent(wallet):
    a, raw = payment(wallet, Path(0, 3))
    with pytest.raises(ValueError, match="mismatch"):
        read_output(wallet.ci, raw + b"trailing", a.txid, 0)
    mining = _unsigned(
        wallet.ci.coin_type(),
        [Outpoint(bytes(32), 0xFFFFFFFF, 1000)],
        [Payment(wallet.script(a.path), 1000)],
    ).serialize()
    with pytest.raises(ValueError, match="maturity"):
        read_output(wallet.ci, mining, wallet.ci.getTxid(mining), 0)


def test_rewards_do_not_hide_other_deposits(wallet):
    item, raw = payment(wallet, Path(0, 0))
    reward = _unsigned(
        wallet.ci.coin_type(),
        [Outpoint(bytes(32), 0xFFFFFFFF, 1000)],
        [Payment(wallet.script(item.path), 1000)],
    ).serialize()
    index = Mock(coin=wallet.ci.coin_type())
    index.tip.return_value = 700
    index.anchor.return_value = bytes(32)
    rows = [
        Output(wallet.ci.getTxid(reward), 0, 1000, 690),
        Output(item.txid, 0, item.value, 695),
    ]
    index.activity.side_effect = [(True, rows), (False, []), (False, [])]
    index.parent.side_effect = [reward, raw]
    report = wallet.discover(index, gap=1)
    assert report.used == (item.path,)
    assert report.outputs == ((item, 695),)


def test_tip_advancing(wallet):
    a, raw = payment(wallet, Path(0, 0))
    server = Mock(coin=wallet.ci.coin_type())
    server.tip.return_value = 500
    server.anchor.return_value = bytes(32)
    server.activity.side_effect = [
        (True, [Output(a.txid, 0, a.value, 501)]),
        (False, []),
        (False, []),
    ]
    report = wallet.discover(server, gap=1)
    assert report.outputs == ()
    assert report.used == (a.path,)
    server.parent.assert_not_called()
    assert server.anchor.call_count == 2


def test_reopen_wallet_and_funding_reservations(wallet, tmp_path):
    db = tmp_path / "wallet.sqlite"
    conn = sqlite3.connect(db)
    conn.executescript("""
        CREATE TABLE kv_int(key TEXT PRIMARY KEY,value INTEGER);
        CREATE TABLE wallet_locked_utxos(coin_type INTEGER,txid TEXT,vout INTEGER,value INTEGER,address TEXT,bid_id BLOB,locked_at INTEGER,expires_at INTEGER,UNIQUE(coin_type,txid,vout));
    """)
    c = conn.cursor()
    a, _ = payment(wallet, Path(0, 0))
    b, _ = payment(wallet, Path(0, 1))
    bid = bytes([2]) * 28
    assert wallet.last_issued(c) == (-1, -1)
    assert wallet.reserve_path(c, 0) == (a.path, wallet.address(a.path))
    wallet.reserve_inputs(c, [a], bid)
    conn.commit()
    conn.close()
    wallet.lock()
    restored = LocalWallet(wallet.ci, bytes(range(32)))
    conn = sqlite3.connect(db)
    c = conn.cursor()
    assert restored.last_issued(c) == (0, -1)
    assert restored.reserve_path(c, 0)[0] == b.path
    restored.reserve_inputs(c, [a], bid)
    with pytest.raises(ValueError, match="already reserved"):
        restored.reserve_inputs(c, [b, a], bytes([3]) * 28)
    assert c.execute("SELECT count(*) FROM wallet_locked_utxos").fetchone() == (1,)
    restored.record_discovery(
        c, Discovery(wallet.ci.coin_type(), 100, (a.path, Path(1, 7)), ())
    )
    assert restored.last_issued(c) == (1, 7)
    assert restored.reserve_path(c, 1)[0] == Path(1, 8)
    conn.rollback()
    assert restored.last_issued(c) == (0, -1)
    conn.close()


def test_shared_address_matches_actual_output(wallet):
    ci = wallet.ci
    path = Path(0, 2)
    pub = ci.getPubkey(wallet._key(path))
    assert ci.encodeSharedAddress(None, pub) == wallet.address(path)


def test_lock_observation(wallet):
    ci = wallet.ci
    path = Path(0, 7)
    a, raw = payment(wallet, path)
    pk = ci.getPubkey(wallet._key(path))
    sources = [Mock(coin=ci.coin_type(), host=name) for name in ("first", "second")]
    row = Output(a.txid, 0, a.value, 495)

    def check(peers=sources):
        return check_lock(ci, peers, pk, a.value, a.txid, 0)

    for n, s in enumerate(sources):
        s.tip.return_value = 500 + n
        s.anchor.return_value = bytes(32)
        s.parent.return_value = raw
        s.activity.return_value = True, [row]
    assert check().confirmations == 6
    assert wallet.verify_funding(sources, [a], confirmations=6) == {a.txid: raw}
    with pytest.raises(TemporaryError, match="Waiting for funding"):
        wallet.verify_funding(sources, [a], confirmations=7)
    with pytest.raises(ValueError, match="Wrong lock"):
        wallet.verify_funding(sources, [replace(a, path=Path(1, 2))], confirmations=6)
    with pytest.raises(ValueError, match="Distinct"):
        check(sources[:1] * 2)
    second = sources[1]
    for rows in ([], [row, row], [replace(row, height=0)], [replace(row, height=496)]):
        second.activity.return_value = True, rows
        with pytest.raises(TemporaryError):
            check()
    second.activity.return_value = True, [replace(row, value=100)]
    with pytest.raises(ValueError, match="Wrong lock"):
        check()
    second.activity.return_value = True, [row]
    second.anchor.side_effect = [bytes(32), bytes([2]) * 32]
    with pytest.raises(TemporaryError, match="Chain changed"):
        check()


def test_decred_regular_payment_with_stake_input():
    from basicswap.interface.dcr.dcr import DCRInterface

    ci = DCRInterface.__new__(DCRInterface)
    ci._network = "mainnet"
    wallet = LocalWallet(ci, bytes(range(32)))
    a, raw = payment(wallet, Path(0, 1))
    tx = ci.loadTx(raw)
    tx.vin[0].prevout.tree = 1
    assert read_output(ci, tx.serialize(), ci.getTxid(tx), 0) == Payment(
        wallet.script(a.path), a.value
    )
    tx.vout[0].script_pubkey = bytes([0xBA]) + tx.vout[0].script_pubkey
    with pytest.raises(ValueError, match="plain Decred"):
        read_output(ci, tx.serialize(), ci.getTxid(tx), 0)


def test_electrum_proof_mismatch():
    peer = PublicElectrum(Coins.BCH)
    peer._peer = Mock()
    peer._peer.call.side_effect = [
        "0100",
        {"block_height": 9, "merkle": [], "pos": 0},
        "00" * 80,
    ]
    with pytest.raises(TemporaryError, match="Merkle root"):
        peer.parent(Output(bytes([7]) * 32, 0, 1, 9))


def test_unavailable_explorer_is_not_an_empty_wallet():
    src = Explorer(Coins.DCR)
    src._conn = Mock()
    response = src._conn.getresponse.return_value
    response.status = 429
    response.read.return_value = b"[]"
    with pytest.raises(TemporaryError, match="rate limited"):
        src.activity("D" * 34, b"")
    src._conn.close.assert_called_once()


@pytest.mark.parametrize(
    "coin", [Coins.DOGE, Coins.DASH, Coins.PIVX, Coins.FIRO, Coins.BCH]
)
def test_second_source(coin):
    from basicswap.light_chain import public_source

    assert public_source(coin).host != public_source(coin, 1).host


def test_insight_header_and_integer_amount():
    import hashlib

    src = Explorer(Coins.DASH)
    address = "P" * 34
    src._get = Mock(
        side_effect=[
            {"blockHash": "01" * 32},
            {
                "height": 20,
                "hash": "01" * 32,
                "version": 1,
                "previousblockhash": "02" * 32,
                "merkleroot": "03" * 32,
                "time": 5,
                "bits": "19274b90",
                "nonce": 9,
            },
            {"addrStr": address, "txApperances": 1, "unconfirmedTxApperances": 0},
            [
                {
                    "address": address,
                    "txid": "04" * 32,
                    "vout": 1,
                    "satoshis": 12345,
                    "height": 18,
                    "confirmations": 3,
                }
            ],
        ]
    )
    raw = bytes.fromhex("01000000" + "02" * 32 + "03" * 32 + "05000000904b271909000000")
    assert src.anchor(20) == hashlib.sha256(raw).digest()
    assert src.activity(address, b"") == (True, [Output(bytes([4]) * 32, 1, 12345, 18)])


def test_verified_rpc_fallback(wallet, tmp_path, monkeypatch):
    from decimal import Decimal
    from basicswap.light_rpc import ChainRPC, rpc_file

    coin = wallet.ci.coin_type()
    monkeypatch.setenv("BSX_LIGHT_RPC_DIR", str(tmp_path))
    config = rpc_file(coin, tmp_path)
    config.write_text('{"endpoint":"https://node.example.org:1234"}')
    config.chmod(0o600)
    funding, raw = payment(wallet, Path(0, 1))
    index = Mock(host="index.example.org", coin=coin)
    index.tip.return_value = 500
    index.anchor.return_value = bytes(32)
    index.parent.return_value = raw
    index.activity.return_value = True, [Output(funding.txid, 0, funding.value, 495)]
    monkeypatch.setattr("basicswap.light_rpc.public_source", lambda coin, n: [index][n])
    monkeypatch.setattr(ChainRPC, "tip", lambda self: 500)
    monkeypatch.setattr(ChainRPC, "anchor", lambda self, h: bytes(32))
    response = dict(
        confirmations=6,
        value=Decimal("0.01"),
        scriptPubKey={"hex": wallet.script(funding.path).hex()},
        bestblock="01" * 32,
    )

    def lookup(self, method, params):
        return dict(getblockcount=500, getblockhash="01" * 32, gettxout=response)[
            method
        ]

    monkeypatch.setattr(ChainRPC, "_read", lookup)
    assert wallet.verify_funding(None, [funding], confirmations=6) == {
        funding.txid: raw
    }
    for key, value in (("confirmations", 5), ("value", Decimal("0.02"))):
        old = response[key]
        response[key] = value
        with pytest.raises(TemporaryError, match="Conflicting node"):
            wallet.verify_funding(None, [funding], confirmations=6)
        response[key] = old
    response.clear()
    with pytest.raises(TemporaryError, match="spent"):
        wallet.verify_funding(None, [funding], confirmations=6)


def test_recover_pending_contract(wallet, tmp_path):
    db = tmp_path / "recovery.sqlite"
    conn = sqlite3.connect(db)
    conn.executescript("""
        CREATE TABLE kv_string(key TEXT PRIMARY KEY,value TEXT);
        CREATE TABLE wallet_locked_utxos(coin_type INTEGER,txid TEXT,vout INTEGER,value INTEGER,address TEXT,bid_id BLOB,locked_at INTEGER,expires_at INTEGER,UNIQUE(coin_type,txid,vout));
    """)
    c = conn.cursor()
    a, raw = payment(wallet, Path(0, 0))
    other, raw_other = payment(wallet, Path(1, 2))
    parents = {a.txid: raw, other.txid: raw_other}
    outputs = [Payment(wallet.script(Path(0, 4)), a.value + other.value - 2500)]
    bid = bytes([1]) * 28
    c.execute("BEGIN")

    def stage(items, outputs):
        return wallet.stage_contract(c, bid, items, outputs, parents, fee=2500)

    unsigned = stage([a, other], outputs)
    assert stage([a, other], outputs) == unsigned
    with pytest.raises(ValueError, match="already staged"):
        stage([other, a], outputs)
    conn.commit()
    conn.close()
    wallet.lock()
    restored = LocalWallet(wallet.ci, bytes(range(32)))
    conn = sqlite3.connect(db)
    c = conn.cursor()
    with pytest.raises(ValueError, match="template"):
        restored.restore_contract(c, bid, unsigned + b"x")
    with pytest.raises(ValueError, match="No saved contract"):
        restored.restore_contract(c, bytes(28), unsigned)
    inputs, payments, fee = restored.restore_contract(c, bid, unsigned)
    assert inputs == (a, other)
    assert payments == tuple(outputs)
    assert fee == 2500
    assert (
        restored.spend(inputs, payments, parents, fee=fee, expected=unsigned)
        != unsigned
    )
    sources = [
        Mock(host=name, coin=wallet.ci.coin_type()) for name in ("first", "second")
    ]

    def history(address, script):
        funding = next(i for i in inputs if restored.script(i.path) == script)
        return True, [Output(funding.txid, funding.vout, funding.value, 495)]

    for src in sources:
        src.tip.return_value = 500
        src.anchor.return_value = bytes(32)
        src.activity.side_effect = history
        src.parent.side_effect = lambda out: parents[out.txid]
    signed = restored.sign_staged_contract(
        c, bid, unsigned, confirmations=6, sources=sources
    )
    assert signed == restored.spend(
        inputs, payments, parents, fee=fee, expected=unsigned
    )
    sources[1].activity.side_effect = None
    sources[1].activity.return_value = True, []
    with pytest.raises(TemporaryError, match="missing lock"):
        restored.sign_staged_contract(
            c, bid, unsigned, confirmations=6, sources=sources
        )
    c.execute("DELETE FROM wallet_locked_utxos WHERE txid=?", (other.txid.hex(),))
    with pytest.raises(ValueError, match="reservation"):
        restored.restore_contract(c, bid, unsigned)
    conn.close()


def test_pace_decred_lookups(monkeypatch):
    src = Explorer(Coins.DCR)
    src._conn = Mock()
    reply = src._conn.getresponse.return_value
    reply.status = 200
    reply.read.return_value = b"1234"
    now = Mock(return_value=50.0)
    sleep = Mock()
    monkeypatch.setattr("basicswap.light_chain.time.monotonic", now)
    monkeypatch.setattr("basicswap.light_chain.time.sleep", sleep)
    assert src._get("/api/block/best/height") == 1234
    sleep.assert_not_called()
    assert src._get("/api/block/best/height") == 1234
    sleep.assert_called_once_with(pytest.approx(1.2))


def test_proof_of_funds(wallet):
    ci = wallet.ci
    item, raw = payment(wallet, Path(0, 1))
    sources = [Mock(host=name, coin=ci.coin_type()) for name in ("first", "second")]
    for src in sources:
        src.tip.return_value = 500
        src.anchor.return_value = bytes(32)
        src.activity.return_value = True, [Output(item.txid, 0, item.value, 495)]
        src.parent.return_value = raw
    commitment = bytes(range(32))

    def prove(amount=item.value, inputs=(item,)):
        return wallet.proof_of_funds(
            inputs, amount, commitment, confirmations=6, sources=sources
        )

    with pytest.raises(ValueError, match="Insufficient"):
        prove(item.value + 1)
    with pytest.raises(ValueError, match="signing address"):
        prove(inputs=[item, replace(item, path=Path(1, 2))])
    address, signature, points = prove()
    assert bool(points) == (ci.coin_type() in (Coins.DCR, Coins.FIRO))
    assert ci.decodeProofUtxos(ci.encodeProofUtxos(points)) == points
    from copy import copy

    peer = copy(ci)
    peer.using_segwit = Mock(return_value=ci.coin_type() == Coins.NMC)
    if ci.coin_type() == Coins.DCR:
        peer.rpc = Mock(
            return_value={
                "scriptPubKey": {"hex": wallet.script(item.path).hex()},
                "value": "0.01",
            }
        )
    elif ci.coin_type() == Coins.FIRO:
        peer.getTxOut = Mock(return_value=ci.loadTx(raw).vout[0])
    else:
        peer.useBackend = Mock(return_value=False)
        peer.getUTXOBalance = Mock(return_value=item.value)
    assert peer.verifyProofOfFunds(address, signature, points, commitment) == item.value
    if ci.coin_type() == Coins.DCR:
        peer.rpc.assert_called_once_with("gettxout", [item.txid.hex(), item.vout, 0])
    elif ci.coin_type() == Coins.FIRO:
        peer.getTxOut.assert_called_once_with(item.txid, item.vout)
    else:
        peer.getUTXOBalance.assert_called_once_with(wallet.address(item.path))
    with pytest.raises(ValueError, match="signature invalid"):
        ci.verifyProofOfFunds(address, signature, points, bytes(32))
