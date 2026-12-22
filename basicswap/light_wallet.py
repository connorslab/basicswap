# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying file LICENSE.
"""Local transparent spends. No RPC or endpoint-supplied signing requests."""

import base64
import hashlib
import json
import time
from dataclasses import dataclass

from coincurve import PrivateKey

from basicswap.chainparams import Coins
from basicswap.contrib.test_framework import messages as btc
from basicswap.contrib.test_framework.script import (
    CScript,
    LegacySignatureHash,
    SegwitV0SignatureHash,
    SIGHASH_ALL,
    OP_DUP,
    OP_HASH160,
    OP_EQUALVERIFY,
    OP_CHECKSIG,
)
from basicswap.interface.dcr import messages as dcr
from basicswap.light_rpc import ChainRPC, verification_sources
from basicswap.util import TemporaryError
from basicswap.util.extkey import ExtKeyPair

# Separate from Core wallets. The parent is the coin's BasicSwap wallet key 1.
# Do not use BCH's legacy Bitcoin-compatible coin type here.
COIN_TYPES = {
    Coins.BCH: 145,
    Coins.DOGE: 3,
    Coins.DASH: 5,
    Coins.DCR: 42,
    Coins.FIRO: 136,
    Coins.NMC: 7,
    Coins.PIVX: 119,
}


@dataclass(frozen=True)
class Path:
    branch: int
    index: int

    def __post_init__(self):
        if type(self.branch) is not int or self.branch not in (0, 1):
            raise ValueError("Invalid wallet branch")
        if type(self.index) is not int or not 0 <= self.index < 2**31:
            raise ValueError("Invalid wallet index")


@dataclass(frozen=True)
class Outpoint:
    txid: bytes
    vout: int
    value: int


@dataclass(frozen=True)
class Input(Outpoint):
    path: Path


@dataclass(frozen=True)
class Payment:
    script: bytes
    value: int


def _amount(n):
    if type(n) is not int or not 0 < n < 2**63:
        raise ValueError("Invalid output amount")
    return n


def _p2pkh(pkh):
    return CScript([OP_DUP, OP_HASH160, pkh, OP_EQUALVERIFY, OP_CHECKSIG])


class RewardOutput(ValueError):
    """Recognized mining or staking output excluded from transparent funding."""


def read_output(ci, parent, txid, vout, *, contract=False):
    """Obtain the script and amount from the referenced raw transaction."""
    if type(txid) is not bytes or len(txid) != 32 or not parent:
        raise ValueError("Missing parent transaction")
    tx = ci.loadTx(parent)
    if tx.serialize() != parent or ci.getTxid(tx) != txid:
        raise ValueError("Parent transaction mismatch")
    if not tx.vin:
        raise ValueError("Missing parent inputs")
    if type(vout) is not int or not 0 <= vout < len(tx.vout):
        raise ValueError("Invalid output index")
    if tx.vin[0].prevout.hash == 0:
        raise RewardOutput("Mining rewards need a maturity check")
    out = tx.vout[vout]
    if ci.coin_type() == Coins.DCR:
        # An ordinary payment can spend an input from the stake tree. Check
        # this output, not the tree of the previous transaction's input.
        if out.version != 0:
            raise ValueError("Unknown Decred script version")
        script = bytes(out.script_pubkey)
        if (
            contract
            and len(script) == 23
            and script.startswith(b"\xa9\x14")
            and script.endswith(b"\x87")
        ):
            return Payment(script, _amount(out.value))
        if len(script) != 25 or script != _p2pkh(script[3:23]):
            raise ValueError("Expected plain Decred P2PKH")
        return Payment(script, _amount(out.value))
    if (
        ci.coin_type() == Coins.PIVX
        and len(tx.vout) > 1
        and tx.vout[0].nValue == 0
        and not tx.vout[0].scriptPubKey
    ):
        raise RewardOutput("Coinstake outputs need a maturity check")
    return Payment(bytes(out.scriptPubKey), _amount(out.nValue))


def _unsigned(coin, inputs, payments):
    if coin == Coins.DCR:
        tx = dcr.CTransaction()
        tx.version = 2
        for item in inputs:
            point = dcr.COutPoint(int.from_bytes(item.txid, "big"), item.vout, 0)
            txin = dcr.CTxIn(point, sequence=0xFFFFFFFF)
            txin.value_in = item.value
            tx.vin.append(txin)
        tx.vout = [dcr.CTxOut(p.value, p.script) for p in payments]
        return tx
    tx = btc.CTransaction()
    tx.nVersion = 1 if coin == Coins.PIVX else 2
    for item in inputs:
        point = btc.COutPoint(int.from_bytes(item.txid, "big"), item.vout)
        tx.vin.append(btc.CTxIn(point, nSequence=0xFFFFFFFF))
    tx.vout = [btc.CTxOut(p.value, p.script) for p in payments]
    return tx


def _sign_input(ci, tx, index, key, value):
    coin = ci.coin_type()
    public = ci.getPubkey(key)
    script = _p2pkh(ci.pkh(public))
    if coin == Coins.DCR:
        sig = ci.signTx(key, tx.serialize(), index, script, value)
        tx.vin[index].signature_script = CScript([sig, public])
        return
    flag = SIGHASH_ALL
    if coin == Coins.BCH:
        flag |= 0x40  # BCH SIGHASH_FORKID
        digest = SegwitV0SignatureHash(script, tx, index, flag, value)
    elif coin == Coins.NMC:
        digest = SegwitV0SignatureHash(script, tx, index, flag, value)
    else:
        digest, error = LegacySignatureHash(script, tx, index, flag)
        if error:
            raise ValueError(error)
    sig = PrivateKey(key).sign(digest, hasher=None) + bytes([flag])
    if coin == Coins.NMC:
        witness = btc.CTxInWitness()
        witness.scriptWitness.stack = [sig, public]
        tx.wit.vtxinwit.append(witness)
    else:
        tx.vin[index].scriptSig = CScript([sig, public])


class LocalWallet:
    """Short-lived, reconstructed on unlock. Only public paths belong in storage."""

    def __init__(self, ci, seed):
        self.ci = ci
        self._client = None
        coin = ci.coin_type()
        if coin not in COIN_TYPES or type(seed) is not bytes or len(seed) != 32:
            raise ValueError("Invalid light wallet root")
        root = ExtKeyPair()
        root.set_seed(seed)
        purpose = 84 if coin == Coins.NMC else 44
        self._account = root.derive_path(f"{purpose}h/{COIN_TYPES[coin]}h/0h")

    @classmethod
    def from_client(cls, client, coin):
        if coin not in COIN_TYPES or client._is_locked:
            raise ValueError("Light wallet unavailable")
        wallet = cls(client.ci(coin), client.getWalletKey(coin, 1))
        wallet._client = client
        return wallet

    def lock(self):
        self._account = None

    def _key(self, path):
        if self._client is not None and self._client._is_locked:
            self.lock()
        if self._account is None:
            raise ValueError("Wallet locked")
        if not isinstance(path, Path):
            raise ValueError("Invalid derivation path")
        return self._account.derive(path.branch).derive(path.index)._key

    def address(self, path):
        pub = self.ci.getPubkey(self._key(path))
        if self.ci.coin_type() == Coins.NMC:
            return self.ci.pubkey_to_segwit_address(pub)
        return self.ci.pkh_to_address(self.ci.pkh(pub))

    def script(self, path):
        return bytes(self.ci.getPkDest(self.ci.getPubkey(self._key(path))))

    def _prepare(self, inputs, payments, parents, fee):
        """Build only locally selected outputs with an exact previously agreed fee."""
        inputs, payments = tuple(inputs), tuple(payments)
        if not inputs or not payments or type(fee) is not int or fee < 0:
            raise ValueError("Invalid spend")
        seen = set()
        for item in inputs:
            point = item.txid, item.vout
            if point in seen:
                raise ValueError("Duplicate input")
            seen.add(point)
            prev = read_output(self.ci, parents.get(item.txid), *point)
            if prev != Payment(self.script(item.path), _amount(item.value)):
                raise ValueError("Wrong funding script or amount")
        if any(not isinstance(p.script, bytes) or not p.script for p in payments):
            raise ValueError("Invalid payment script")
        if (
            sum(i.value for i in inputs) - sum(_amount(p.value) for p in payments)
            != fee
        ):
            raise ValueError("Fee changed")
        return _unsigned(self.ci.coin_type(), inputs, payments)

    def prepare_contract(self, inputs, payments, parents, *, fee):
        """Build unsigned funding while exchanging chain-A refund transactions."""
        return self._prepare(inputs, payments, parents, fee).serialize()

    def spend(self, inputs, payments, parents, *, fee, expected=None):
        """Rebuild from local terms and bind the signature to the approved template."""
        inputs = tuple(inputs)
        tx = self._prepare(inputs, payments, parents, fee)
        if expected is not None and tx.serialize() != expected:
            raise ValueError("Funding transaction changed")
        for index, item in enumerate(inputs):
            _sign_input(self.ci, tx, index, self._key(item.path), item.value)
        return tx.serialize()

    def fund_lock(self, public_key, amount, inputs, parents, *, fee, change):
        """Sign a single chain-B lock. The swap engine journals it before sending."""
        inputs = tuple(inputs)
        if type(fee) is not int or fee < 0 or change.branch != 1:
            raise ValueError("Invalid lock terms")
        if len(public_key) != 33 or not self.ci.verifyPubkey(public_key):
            raise ValueError("Invalid lock public key")
        outputs = [Payment(bytes(self.ci.getPkDest(public_key)), _amount(amount))]
        remainder = sum(_amount(item.value) for item in inputs) - amount - fee
        if remainder:
            outputs.append(Payment(self.script(change), _amount(remainder)))
        return self.spend(inputs, outputs, parents, fee=fee), 0

    def verify_funding(self, sources, inputs, *, confirmations):
        """Re-read selected outpoints from each index before reserving them."""
        if type(confirmations) is not int or confirmations < 1:
            raise ValueError("Invalid confirmation requirement")
        if sources is None:
            with verification_sources(self.ci.coin_type()) as peers:
                return self.verify_funding(peers, inputs, confirmations=confirmations)
        sources = tuple(sources)
        parents = {}
        seen = set()
        for item in inputs:
            point = (item.txid, item.vout)
            if point in seen:
                raise ValueError("Duplicate input")
            seen.add(point)
            public = self.ci.getPubkey(self._key(item.path))
            obs = check_lock(self.ci, sources, public, item.value, *point)
            if obs.confirmations < confirmations:
                raise TemporaryError("Waiting for funding confirmations")
            if parents.setdefault(item.txid, obs.parent) != obs.parent:
                raise TemporaryError("Funding parent changed")
        if not seen:
            raise ValueError("Missing funding inputs")
        return parents

    def proof_of_funds(
        self, inputs, amount, commitment, *, confirmations, sources=None
    ):
        """Prove confirmed funds at a single address using the peer's wire format."""
        from basicswap.interface.btc.btc import MAX_PROOF_UTXOS

        inputs = tuple(inputs)
        coin = self.ci.coin_type()
        if not isinstance(commitment, bytes) or not commitment:
            raise ValueError("Missing proof commitment")
        if len({i.path for i in inputs}) != 1:
            raise ValueError("Proof inputs must share a signing address")
        if sum(_amount(i.value) for i in inputs) < _amount(amount):
            raise ValueError("Insufficient proof amount")
        points = []
        if coin in (Coins.DCR, Coins.FIRO):
            if len(inputs) > MAX_PROOF_UTXOS:
                raise ValueError("Too many proof inputs")
            for i in inputs:
                if type(i.vout) is not int or not 0 <= i.vout <= 65535:
                    raise ValueError("Invalid proof input index")
                points.append(
                    (i.txid, i.vout, 0) if coin == Coins.DCR else (i.txid, i.vout)
                )
        self.verify_funding(sources, inputs, confirmations=confirmations)
        key = self._key(inputs[0].path)
        address = self.ci.pkh_to_address(self.ci.pkh(self.ci.getPubkey(key)))
        message = address + "_swap_proof_"
        if points:
            message += hashlib.sha256(self.ci.encodeProofUtxos(points)).hexdigest()
        message += commitment.hex()
        if coin == Coins.DCR:
            from basicswap.util.crypto import blake256
            from basicswap.util.script import SerialiseNumCompact

            magic = self.ci.chainparams()["message_magic"].encode()
            data = SerialiseNumCompact(len(magic)) + magic
            data += SerialiseNumCompact(len(message)) + message.encode()
            sig = PrivateKey(key).sign_recoverable(blake256(data), hasher=None)
            signature = base64.b64encode(bytes([31 + sig[64]]) + sig[:64]).decode()
        else:
            signature = self.ci._signMessageWithKeyLocal(
                self.ci.encodeKey(key), message
            )
        if not self.ci.verifyMessage(address, message, signature):
            raise ValueError("Local proof signature mismatch")
        return address, signature, points

    def _counter(self, branch):
        Path(branch, 0)
        return f"light_v1_{self.ci.coin_type().name}_{branch}"

    def last_issued(self, cursor):
        indexes = []
        for branch in (0, 1):
            row = cursor.execute(
                "SELECT value FROM kv_int WHERE key = ?", (self._counter(branch),)
            ).fetchone()
            indexes.append(-1 if row is None else Path(branch, row[0]).index)
        return tuple(indexes)

    def reserve_path(self, cursor, branch):
        """Caller commits before showing a deposit address or publishing a change output."""
        counter = self._counter(branch)
        row = cursor.execute(
            "INSERT INTO kv_int (key,value) VALUES (?,0) "
            "ON CONFLICT(key) DO UPDATE SET value=value+1 WHERE value < 9999 "
            "RETURNING value",
            (counter,),
        ).fetchone()
        if row is None:
            raise ValueError("Address limit reached")
        path = Path(branch, row[0])
        return path, self.address(path)

    def record_discovery(self, cursor, snapshot):
        """Advance both address counters, even if the used outputs were spent."""
        if snapshot.coin != self.ci.coin_type():
            raise ValueError("Wrong discovery coin")
        for branch in (0, 1):
            last = max(
                (path.index for path in snapshot.used if path.branch == branch),
                default=-1,
            )
            if last >= 0:
                cursor.execute(
                    "INSERT INTO kv_int (key,value) VALUES (?,?) "
                    "ON CONFLICT(key) DO UPDATE SET value=max(value,excluded.value)",
                    (self._counter(branch), last),
                )

    def _plan_key(self, bid_id):
        if not isinstance(bid_id, bytes) or len(bid_id) != 28:
            raise ValueError("Missing funding bid")
        return f"light_contract_v1:{self.ci.coin_type().name}:{bid_id.hex()}"

    def stage_contract(self, cursor, bid_id, inputs, payments, parents, *, fee):
        """Save only public signing metadata alongside the unsigned chain-A lock."""
        inputs, payments = tuple(inputs), tuple(payments)
        template = self.prepare_contract(inputs, payments, parents, fee=fee)
        key = self._plan_key(bid_id)
        plan = json.dumps(
            {
                "hash": hashlib.sha256(template).hexdigest(),
                "inputs": [
                    [i.txid.hex(), i.vout, i.path.branch, i.path.index] for i in inputs
                ],
                "payments": [[p.script.hex(), p.value] for p in payments],
                "fee": fee,
            },
            separators=(",", ":"),
        )
        if not cursor.connection.in_transaction:
            raise ValueError("Missing swap journal transaction")
        cursor.execute("SAVEPOINT light_contract")
        try:
            self.reserve_inputs(cursor, inputs, bid_id)
            cursor.execute(
                "INSERT INTO kv_string (key,value) VALUES (?,?) "
                "ON CONFLICT(key) DO NOTHING",
                (key, plan),
            )
            saved = cursor.execute(
                "SELECT value FROM kv_string WHERE key=?", (key,)
            ).fetchone()
            if not saved or saved[0] != plan:
                raise ValueError("Contract already staged for this bid")
        except BaseException:
            cursor.execute("ROLLBACK TO light_contract")
            raise
        finally:
            cursor.execute("RELEASE light_contract")
        return template

    def restore_contract(self, cursor, bid_id, template):
        """Reload after a restart. The caller must recheck funding before signing."""
        row = cursor.execute(
            "SELECT value FROM kv_string WHERE key=?", (self._plan_key(bid_id),)
        ).fetchone()
        if not row:
            raise ValueError("No saved contract for this bid")
        plan = json.loads(row[0])
        if plan["hash"] != hashlib.sha256(template).hexdigest():
            raise ValueError("Contract template changed")
        inputs = []
        for txid, vout, branch, index in plan["inputs"]:
            path = Path(branch, index)
            row = cursor.execute(
                "SELECT value,address FROM wallet_locked_utxos WHERE coin_type=? "
                "AND txid=? AND vout=? AND bid_id=? AND expires_at=0",
                (int(self.ci.coin_type()), txid, vout, bid_id),
            ).fetchone()
            if not row or row[1] != self.address(path):
                raise ValueError("Funding reservation missing or changed")
            inputs.append(Input(bytes.fromhex(txid), vout, _amount(row[0]), path))
        payments = tuple(
            Payment(bytes.fromhex(s), _amount(n)) for s, n in plan["payments"]
        )
        return tuple(inputs), payments, plan["fee"]

    def sign_staged_contract(
        self, cursor, bid_id, template, *, confirmations, sources=None
    ):
        """Sign only the reserved template, with a fresh check after any restart."""
        inputs, payments, fee = self.restore_contract(cursor, bid_id, template)
        parents = self.verify_funding(sources, inputs, confirmations=confirmations)
        return self.spend(inputs, payments, parents, fee=fee, expected=template)

    def reserve_inputs(self, cursor, inputs, bid_id):
        """Reserve all inputs in the swap journal's transaction, without timed expiry."""
        if (
            not isinstance(bid_id, bytes)
            or len(bid_id) != 28
            or not cursor.connection.in_transaction
        ):
            raise ValueError("Missing bid or journal transaction")
        inputs = tuple(inputs)
        if not inputs or len({(i.txid, i.vout) for i in inputs}) != len(inputs):
            raise ValueError("Missing or duplicate funding input")
        cursor.execute("SAVEPOINT light_funding")
        try:
            for item in inputs:
                coin = int(self.ci.coin_type())
                point = (coin, item.txid.hex(), item.vout)
                address = self.address(item.path)
                cursor.execute(
                    "INSERT INTO wallet_locked_utxos (coin_type,txid,vout,value,address,bid_id,locked_at,expires_at) "
                    "VALUES (?,?,?,?,?,?,?,0) ON CONFLICT(coin_type,txid,vout) DO NOTHING",
                    (*point, _amount(item.value), address, bid_id, int(time.time())),
                )
                row = cursor.execute(
                    "SELECT value,address,bid_id,expires_at FROM wallet_locked_utxos "
                    "WHERE coin_type=? AND txid=? AND vout=?",
                    point,
                ).fetchone()
                if not row or tuple(row) != (item.value, address, bid_id, 0):
                    raise ValueError("Input already reserved")
        except BaseException:
            cursor.execute("ROLLBACK TO light_funding")
            raise
        finally:
            cursor.execute("RELEASE light_funding")

    def discover(self, source, *, gap=20, last_issued=(-1, -1), max_index=9999):
        """Scan both branches, including issued-but-unused addresses, after restore."""
        if self.ci._network != "mainnet" or source.coin != self.ci.coin_type():
            raise ValueError("Wrong light wallet network")
        if type(gap) is not int or gap < 1 or len(last_issued) != 2:
            raise ValueError("Invalid discovery window")
        height = source.tip()
        anchor = source.anchor(height)
        heights = {}
        parents = {}
        found = []
        used_paths = []
        seen = set()
        for branch, last in enumerate(last_issued):
            if type(last) is not int or last < -1:
                raise ValueError("Invalid last address index")
            end = last + gap
            i = 0
            batch = []
            while i <= end:
                if i > max_index:
                    raise ValueError("Wallet discovery limit reached")
                path = Path(branch, i)
                script = self.script(path)
                if hasattr(type(source), "activities"):
                    if not batch:
                        stop = min(end + 1, max_index + 1, i + 10)
                        scripts = [self.script(Path(branch, j)) for j in range(i, stop)]
                        batch = source.activities(scripts)
                        if len(batch) != len(scripts):
                            raise TemporaryError("Incomplete address scan")
                    used, rows = batch.pop(0)
                else:
                    used, rows = source.activity(self.address(path), script)
                if rows and not used:
                    raise ValueError("Incomplete wallet history")
                if used:
                    used_paths.append(path)
                    end = max(end, i + gap)
                for row in rows:
                    outpoint = row.txid, row.vout
                    if (
                        outpoint in seen
                        or heights.setdefault(row.txid, row.height) != row.height
                    ):
                        raise ValueError("Inconsistent chain snapshot")
                    seen.add(outpoint)
                    if row.height > height:
                        # A new block arrived during the scan. Pick it up on refresh.
                        continue
                    # Obtain an inclusion check at the reported height per parent.
                    key = (row.txid, row.height)
                    if key not in parents:
                        parents[key] = source.parent(row)
                    try:
                        prev = read_output(self.ci, parents[key], *outpoint)
                    except RewardOutput:
                        # Preserve the used path and keep scanning ordinary deposits.
                        continue
                    if prev != Payment(script, row.value):
                        raise ValueError("Wallet output mismatch")
                    found.append((Input(*outpoint, row.value, path), row.height))
                i += 1
        if source.anchor(height) != anchor:
            raise ValueError("Reorg during scan")
        return Discovery(source.coin, height, tuple(used_paths), tuple(found))


@dataclass(frozen=True)
class Discovery:
    """Observed outputs, not an authorization to spend or release a lock."""

    coin: Coins
    height: int
    used: tuple
    outputs: tuple


def sign_lock_spend(ci, parent, txid, vout, key, amount, payments, *, fee):
    """Spend the verified shared-key output locally for a claim or recovery."""
    if ci.coin_type() not in COIN_TYPES:
        raise ValueError("Unsupported swap coin")
    prev = read_output(ci, parent, txid, vout)
    if prev != Payment(bytes(ci.getPkDest(ci.getPubkey(key))), _amount(amount)):
        raise ValueError("Wrong lock output")
    payments = tuple(payments)
    if not payments or any(
        not isinstance(p.script, bytes) or not p.script for p in payments
    ):
        raise ValueError("Missing lock destination")
    if (
        type(fee) is not int
        or fee < 0
        or sum(_amount(p.value) for p in payments) + fee != amount
    ):
        raise ValueError("Lock fee changed")
    tx = _unsigned(ci.coin_type(), [Outpoint(txid, vout, amount)], payments)
    _sign_input(ci, tx, 0, key, amount)
    return tx.serialize()


@dataclass(frozen=True)
class LockObservation:
    txid: bytes
    vout: int
    height: int
    confirmations: int
    parent: bytes


def check_lock(ci, sources, public_key, amount, txid, vout):
    """Cross-check a specific unspent chain-B lock without exposing either key share.

    A positive observation is not permission to claim. Apply the swap's own
    confirmation and deadline rules, and recheck before acting.
    """
    if ci._network != "mainnet" or ci.coin_type() not in COIN_TYPES:
        raise ValueError("Wrong lock network")
    if type(txid) is not bytes or len(txid) != 32 or type(vout) is not int or vout < 0:
        raise ValueError("Invalid lock reference")
    if (
        not isinstance(public_key, bytes)
        or len(public_key) != 33
        or not ci.verifyPubkey(public_key)
    ):
        raise ValueError("Invalid lock public key")
    if sources is None:
        with verification_sources(ci.coin_type()) as peers:
            return check_lock(ci, peers, public_key, amount, txid, vout)
    expected = Payment(bytes(ci.getPkDest(public_key)), _amount(amount))
    address = ci.encodeSharedAddress(None, public_key)
    return check_output(ci, sources, address, expected, txid, vout)


def check_output(ci, sources, address, expected, txid, vout):
    if ci._network != "mainnet" or ci.coin_type() not in COIN_TYPES:
        raise ValueError("Wrong output network")
    amount = _amount(expected.value)
    sources = tuple(sources)
    if (
        len(sources) < 2
        or len({s.host for s in sources}) != len(sources)
        or any(s.coin != ci.coin_type() for s in sources)
    ):
        raise ValueError("Distinct matching chain sources required")
    height = min(s.tip() for s in sources)
    anchors = [s.anchor(height) for s in sources]
    if len(set(anchors)) != 1:
        raise TemporaryError("Conflicting chain tips")
    observed = None
    for source in sorted(sources, key=lambda s: isinstance(s, ChainRPC)):
        if isinstance(source, ChainRPC):
            if observed is None:
                raise ValueError("A transaction index is required")
            row = source.lookup(txid, vout, expected.script)
            if row.value != amount or row.height != observed.height:
                raise TemporaryError("Conflicting node observation")
            continue
        used, outputs = source.activity(address, expected.script)
        matches = [out for out in outputs if (out.txid, out.vout) == (txid, vout)]
        if not used or len(matches) != 1 or not 0 < matches[0].height <= height:
            raise TemporaryError("Unconfirmed or missing lock")
        row = matches[0]
        parent = source.parent(row)
        if (
            row.value != amount
            or read_output(ci, parent, txid, vout, contract=True) != expected
        ):
            raise ValueError("Wrong lock output")
        current = LockObservation(
            txid, vout, row.height, height - row.height + 1, parent
        )
        if observed is not None and current != observed:
            raise TemporaryError("Conflicting lock observations")
        observed = current
    if any(s.anchor(height) != anchors[0] for s in sources):
        raise TemporaryError("Chain changed during lock check")
    return observed
