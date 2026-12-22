# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying file LICENSE.
"""Wallet operations for transparent, single-leg adaptor swaps."""

import time
from contextlib import contextmanager
from decimal import Decimal, InvalidOperation

from basicswap.chainparams import Coins
from basicswap.light_wallet import (
    COIN_TYPES,
    LocalWallet,
    Payment,
    check_output,
    check_lock,
    sign_lock_spend,
    Path,
)
from basicswap.light_rpc import verification_sources, ChainRPC
from basicswap.light_chain import Output
from basicswap.util import TemporaryError


def light_interface(parent, settings, network, client):
    if settings["coin"] not in COIN_TYPES:
        raise ValueError("Unsupported public wallet coin")
    interface = type("Light" + parent.__name__, (LightSwap, parent), {})
    ci = interface(settings, network, client)
    if ci.coin_type() != settings["coin"]:
        raise ValueError("Unexpected wallet network")
    ci.rpc = ci.rpc_wallet = ci.rpc_wallet_watch = ci._no_daemon
    return ci


class LightSwap:
    """The coin interface supplies serialization, not remote signing."""

    def _no_daemon(self, method, *args, **kwargs):
        raise ValueError(f"Node operation unavailable for public wallet: {method}")

    def getDaemonVersion(self):
        return "light"

    @contextmanager
    def _local(self):
        wallet = LocalWallet.from_client(self._sc, self.coin_type())
        try:
            yield wallet
        finally:
            wallet.lock()

    @contextmanager
    def _journal(self):
        client = self._sc
        nested = client._db_lock_held()
        cursor = client.openDB()
        ok = False
        try:
            yield cursor
            ok = True
        finally:
            client.closeDB(cursor, commit=ok and not nested)

    def checkLightSeed(self):
        with self._local() as wallet, self._journal() as cursor:
            key = "light_wallet_v1:" + self.coin_type().name
            address = wallet.address(Path(0, 0))
            cursor.execute(
                "INSERT INTO kv_string (key,value) VALUES (?,?) ON CONFLICT(key) DO NOTHING",
                (key, address),
            )
            saved = cursor.execute(
                "SELECT value FROM kv_string WHERE key=?", (key,)
            ).fetchone()
            self.setWalletSeedWarning(saved[0] != address)
            return saved[0] == address

    def ensureFunds(self, amount):
        if not self.checkLightSeed():
            raise ValueError("Unexpected wallet")
        with self._local() as wallet, self._sources() as peers:
            selected = []
            total = 0
            items, _ = self._scan(wallet, peers[0])
            for item in items:
                total += item.value
                selected.append(item)
                if total >= amount:
                    wallet.verify_funding(
                        peers, selected, confirmations=max(1, self.blocks_confirmed)
                    )
                    return
        raise ValueError("Insufficient confirmed funds")

    def _sources(self):
        if self._sc.use_tor_proxy or self._sc.settings.get("use_tor"):
            raise TemporaryError("Public light wallets require a direct connection")
        return verification_sources(self.coin_type())

    def getdustlimit(self):
        if self.coin_type() == Coins.DCR:
            from basicswap.interface.dcr.dcr import DUST_THRESHOLD

            return DUST_THRESHOLD
        return super().getdustlimit()

    def getRelayFee(self):
        if self.coin_type() in (Coins.DCR, Coins.PIVX):
            return self.getHardMinFee()[0]
        with self._sources() as peers:
            rate = peers[0].relay_fee()
        if type(rate) not in (int, float, Decimal) or not 0 < rate < 2**31:
            raise TemporaryError("Invalid relay fee")
        return float(rate)

    def getHardMinFee(self):
        settings = self._sc.getChainClientSettings(self.coin_type())
        if "min_relay_fee" in settings:
            return settings["min_relay_fee"], "min_relay_fee_setting"
        if self.coin_type() in (Coins.DCR, Coins.PIVX):
            # dcrd DefaultMinRelayTxFee and PIVX minRelayTxFee, in units/kB.
            return 0.0001, "default_relay_fee"
        return self.getRelayFee(), "light_relay_fee"

    def get_fee_rate(self, conf_target=2):
        if type(conf_target) is not int or not 1 <= conf_target <= 1008:
            raise ValueError("Invalid confirmation target")
        settings = self._sc.getChainClientSettings(self.coin_type())
        rate = settings.get("override_feerate")
        source = "override_feerate"
        if not rate:
            with self._sources() as peers:
                rate = peers[0].estimate(conf_target)
            source = "light"
        try:
            value = Decimal(str(rate))
        except InvalidOperation:
            raise TemporaryError("Invalid public fee quote") from None
        if not value.is_finite():
            raise TemporaryError("Invalid public fee quote")
        if source == "light":
            floor = Decimal(str(self.getHardMinFee()[0]))
            if value <= 0 and value != -1:
                raise TemporaryError("Invalid public fee quote")
            if value < floor:
                value, source = floor, "min_relay_fee"
        if (
            value <= 0
            or value >= 2**31
            or not 0 < self.make_int(format(value, "f"), r=1)
        ):
            raise TemporaryError("No usable fee quote")
        if (
            source != "override_feerate"
            and self._high_feerate > 0
            and self.make_int(format(value, "f"), r=1) > self._high_feerate
        ):
            raise TemporaryError("Public fee quote exceeds configured limit")
        return float(value), source

    def getChainHeight(self):
        with self._sources() as peers:
            height = min(s.tip() for s in peers)
            if len({s.anchor(height) for s in peers}) != 1:
                raise TemporaryError("Chain tips disagree")
            return height

    def _header(self, peers, height):
        info = [p.block_info(height) for p in peers]
        blocks = {block for block, _ in info if block is not None}
        times = {timestamp for _, timestamp in info}
        if (
            len(blocks) != 1
            or len(times) != 1
            or len({p.anchor(height) for p in peers}) != 1
        ):
            raise TemporaryError("Chain headers disagree")
        return dict(height=height, hash=blocks.pop().hex(), time=times.pop())

    def getBlockHeaderFromHeight(self, height):
        with self._sources() as peers:
            return self._header(peers, height)

    def getChainMedianTime(self):
        return self._getMedianTimePastAtHeight(self.getChainHeight())

    def _getMedianTimePastAtHeight(self, height):
        if height < 11:
            return None
        with self._sources() as peers:
            anchor = peers[0].anchor(height)
            times = [
                self._header(peers, h)["time"] for h in range(height - 10, height + 1)
            ]
            if any(p.anchor(height) != anchor for p in peers):
                raise TemporaryError("Chain changed during median time check")
            return sorted(times)[5]

    def getBlockchainInfo(self):
        with self._sources() as peers:
            tips = [p.tip() for p in peers]
            height = min(tips)
            header = self._header(peers, height)
            if (
                max(tips) - height > 2
                or not -7200 <= time.time() - header["time"] < 86400
            ):
                raise TemporaryError("Chain indexes are out of sync")
            return dict(
                blocks=height,
                headers=max(tips),
                bestblockhash=header["hash"],
                time=header["time"],
                verificationprogress=height / max(tips),
            )

    def getWalletRestoreHeight(self):
        # Like Electrum, the index searches the address's entire history.
        return self.getChainHeight()

    def getNewAddress(self, use_segwit=None, label="swap_receive"):
        with self._local() as wallet, self._journal() as cursor:
            return wallet.reserve_path(cursor, 0)[1]

    def isWalletLocked(self):
        return bool(self._sc._is_locked)

    def isWalletEncryptedLocked(self):
        return bool(self._sc._is_encrypted), self.isWalletLocked()

    def isAddressMine(self, address, or_watch_only=False):
        with self._local() as wallet, self._journal() as cursor:
            return any(
                wallet.address(Path(branch, n)) == address
                for branch, last in enumerate(wallet.last_issued(cursor))
                for n in range(last + 1)
            )

    def _scan(self, wallet, index):
        with self._journal() as cursor:
            last = wallet.last_issued(cursor)
        snapshot = wallet.discover(index, last_issued=last)
        with self._journal() as cursor:
            wallet.record_discovery(cursor, snapshot)
            reserved = set(
                cursor.execute(
                    "SELECT txid,vout FROM wallet_locked_utxos WHERE coin_type=?",
                    (int(self.coin_type()),),
                )
            )
        available = []
        pending = 0
        for item, height in snapshot.outputs:
            if (item.txid.hex(), item.vout) in reserved:
                continue
            if not height or snapshot.height - height + 1 < max(
                1, self.blocks_confirmed
            ):
                pending += item.value
            else:
                available.append(item)
        return sorted(available, key=lambda item: -item.value), pending

    def getBalances(self):
        with self._local() as wallet, self._sources() as peers:
            items, pending = self._scan(wallet, peers[0])
            confirmed = sum(item.value for item in items)
            return confirmed, confirmed + pending

    def getSpendableBalance(self):
        return self.getBalances()[0]

    def getWalletInfo(self):
        confirmed, total = self.getBalances()
        pending = total - confirmed
        return dict(
            balance=self.format_amount(confirmed),
            unconfirmed_balance=self.format_amount(pending),
            encrypted=bool(self._sc._is_encrypted),
            locked=bool(self._sc._is_locked),
        )

    def getWalletTransactionsPage(self, limit=30, offset=0, only_txids=None):
        # Display only. No settlement decision uses this single-index history.
        with self._local() as wallet, self._journal() as cursor:
            scripts = {}
            for branch, last in enumerate(wallet.last_issued(cursor)):
                for index in range(last + 1):
                    path = Path(branch, index)
                    scripts[bytes(wallet.script(path))] = wallet.address(path)
        if not scripts:
            return [], 0
        with self._sources() as peers:
            source = peers[0]
            tip = source.tip()
            anchor = source.anchor(tip)
            heights = {}
            for script, address in scripts.items():
                for key, height in source.history(address, script).items():
                    if height is None:
                        height = source.inclusion(key, script)
                    if heights.setdefault(key, height) != height or height > tip:
                        raise TemporaryError("Inconsistent address history")
            owned = {}
            txs = {}
            dcr = self.coin_type() == Coins.DCR
            for key in heights:
                tx = self.loadTx(self._raw(source, key))
                txs[key] = tx
                for n, out in enumerate(tx.vout):
                    script = bytes(out.script_pubkey if dcr else out.scriptPubKey)
                    if script in scripts:
                        owned[key, n] = out.value if dcr else out.nValue
            order = sorted(
                (
                    key
                    for key in heights
                    if only_txids is None or key.hex() in only_txids
                ),
                key=lambda key: (heights[key] if heights[key] > 0 else tip + 1, key),
                reverse=True,
            )
            result = []
            for key in order[offset : offset + limit]:
                tx = txs[key]
                credit = sum(owned.get((key, i), 0) for i in range(len(tx.vout)))
                debit = sum(
                    owned.get((p.hash.to_bytes(32, "big"), p.n), 0)
                    for p in (inp.prevout for inp in tx.vin)
                    if getattr(p, "tree", 0) == 0
                )
                if not (credit or debit):
                    raise TemporaryError("Unrelated wallet transaction")
                height = max(0, heights[key])
                result.append(
                    dict(
                        txid=key.hex(),
                        category="receive" if credit >= debit else "send",
                        amount=float(self.format_amount(abs(credit - debit))),
                        confirmations=tip - height + 1 if height else 0,
                        height=height,
                        time=source.block_info(height)[1] if height else 0,
                    )
                )
            if source.anchor(tip) != anchor:
                raise TemporaryError("Chain changed during history lookup")
            return result, len(order)

    def getProofOfFunds(self, amount_for, extra_commit_bytes):
        from basicswap.interface.btc.btc import MAX_PROOF_UTXOS

        with self._local() as wallet, self._sources() as peers:
            items, _ = self._scan(wallet, peers[0])
            groups = {}
            for item in items:
                group = groups.setdefault(item.path, [])
                group.append(item)
                if len(group) > MAX_PROOF_UTXOS and self.coin_type() in (
                    Coins.DCR,
                    Coins.FIRO,
                ):
                    continue
                if sum(i.value for i in group) >= amount_for:
                    return wallet.proof_of_funds(
                        group,
                        amount_for,
                        extra_commit_bytes,
                        confirmations=max(self.blocks_confirmed, 1),
                        sources=peers,
                    )
        raise ValueError("Need sufficient confirmed funds on one address for proof")

    def _select(self, wallet, peers, amount, rate, output_size, *, subtract=False):
        if type(rate) is not int or rate <= 0 or type(amount) is not int or amount <= 0:
            raise ValueError("Invalid funding terms")
        items, _ = self._scan(wallet, peers[0])
        selected = []
        total = 0
        # Conservative maximum serialized sizes for transparent inputs.
        size = (
            174
            if self.coin_type() == Coins.DCR
            else (69 if self.using_segwit() else 149)
        )
        for item in items:
            selected.append(item)
            total += item.value
            vsize = 24 + size * len(selected) + output_size + 36
            if vsize > 90000:
                raise ValueError("Too many inputs for one funding transaction")
            fee = self.feeForVSize(rate, vsize)
            change = total - amount - (0 if subtract else fee)
            if change == 0 or change >= self.getdustlimit():
                parents = wallet.verify_funding(
                    peers, selected, confirmations=max(1, self.blocks_confirmed)
                )
                return selected, parents, fee, change
        raise TemporaryError("Insufficient confirmed funds including fees and change")

    def isValidAddress(self, address):
        try:
            return self._script_address(self._destination(address)) == address
        except Exception:
            return False

    def walletCanFundLock(self, value, feerate, lock_script=None, fee_outputs=()):
        if fee_outputs:
            return False
        size = 36 if lock_script is None else 12 + len(self.getScriptDest(lock_script))
        with self._local() as wallet, self._sources() as peers:
            self._select(wallet, peers, value, feerate, size)
        return True

    def withdrawCoin(self, value, addr_to, subfee=False):
        if type(subfee) is not bool or not self.isValidAddress(addr_to):
            raise ValueError("Check the withdrawal network and address")
        if not self.checkLightSeed():
            raise ValueError("Unexpected wallet")
        if self._sc._db_lock_held():
            raise ValueError("Withdrawal needs its own wallet transaction")
        amount = self.make_int(value)
        script = self._destination(addr_to)
        rate = self.make_int(self.get_fee_rate()[0], r=1)
        with self._local() as wallet, self._sources() as peers:
            inputs, parents, fee, change = self._select(
                wallet, peers, amount, rate, len(script) + 12, subtract=subfee
            )
            payout = amount - fee if subfee else amount
            if payout < self.getdustlimit():
                raise ValueError("Withdrawal below dust limit after fees")
            with self._journal() as cursor:
                payments = [Payment(script, payout)]
                if change:
                    path, _ = wallet.reserve_path(cursor, 1)
                    payments.append(Payment(wallet.script(path), change))
                tx = wallet.spend(inputs, payments, parents, fee=fee)
                txid = self.getTxid(tx)
                wallet.reserve_inputs(cursor, inputs, txid[:28])
                cursor.execute(
                    "INSERT INTO kv_string (key,value) VALUES (?,?)",
                    (f"light_send_v1:{self.coin_type().name}:{txid.hex()}", tx.hex()),
                )
        # A timeout is ambiguous. Never recreate a payment with different inputs.
        return self.publishTx(tx)

    def fundBLockTx(
        self, Kbs, output_amount, feerate, bid_id=None, cursor=None, fee_outputs=()
    ):
        if fee_outputs or not bid_id or cursor is None:
            raise ValueError("Expected a single journaled lock")
        with self._local() as wallet, self._sources() as peers:
            inputs, parents, fee, _ = self._select(
                wallet, peers, output_amount, feerate, 36
            )
            with self._sc.dbSavepoint(cursor, "light_b"):
                wallet.reserve_inputs(cursor, inputs, bid_id)
                change, _ = wallet.reserve_path(cursor, 1)
                return wallet.fund_lock(
                    Kbs, output_amount, inputs, parents, fee=fee, change=change
                )

    def fundSCLockTx(
        self, tx_bytes, feerate, vkbv=None, bid_id=None, cursor=None, prevouts=None
    ):
        if not bid_id or prevouts or cursor is None:
            raise ValueError("Expected a single journaled contract")
        tx = self.loadTx(tx_bytes, allow_witness=False)
        if tx.vin:
            raise ValueError("Unexpected contract inputs")
        (output,) = tx.vout
        if self.coin_type() == Coins.DCR:
            payment = Payment(bytes(output.script_pubkey), output.value)
        else:
            payment = Payment(bytes(output.scriptPubKey), output.nValue)
        with self._local() as wallet, self._sources() as peers:
            inputs, parents, fee, remainder = self._select(
                wallet, peers, payment.value, feerate, len(payment.script) + 12
            )
            with self._sc.dbSavepoint(cursor, "light_a"):
                outputs = [payment]
                if remainder:
                    path, _ = wallet.reserve_path(cursor, 1)
                    outputs.append(Payment(wallet.script(path), remainder))
                return wallet.stage_contract(
                    cursor, bid_id, inputs, outputs, parents, fee=fee
                )

    def releaseFunding(self, bid_id, cursor):
        cursor.execute(
            "DELETE FROM wallet_locked_utxos WHERE coin_type=? AND bid_id=? AND expires_at=0",
            (int(self.coin_type()), bid_id),
        )
        cursor.execute(
            "DELETE FROM kv_string WHERE key=?",
            (f"light_contract_v1:{self.coin_type().name}:{bid_id.hex()}",),
        )

    def lockPrefundedTxInputs(self, tx_data, bid_id=None, cursor=None):
        # Persistent reservations must survive a restart without expiring.
        if not bid_id or cursor is None:
            raise ValueError("Missing funding bid")
        expected = {
            (f"{i.prevout.hash:064x}", i.prevout.n) for i in self.loadTx(tx_data).vin
        }
        reserved = set(
            cursor.execute(
                "SELECT txid,vout FROM wallet_locked_utxos WHERE coin_type=? AND bid_id=? AND expires_at=0",
                (int(self.coin_type()), bid_id),
            )
        )
        if not expected or expected != reserved:
            raise ValueError("Funding reservation mismatch")

    def signTxWithWallet(self, tx, prevtxs=None):
        if prevtxs:
            raise ValueError("External prevouts not supported")
        with (
            self._local() as wallet,
            self._journal() as cursor,
            self._sources() as peers,
        ):
            rows = cursor.execute(
                "SELECT bid_id FROM xmr_swaps WHERE a_lock_tx=?", (tx,)
            ).fetchmany(2)
            if len(rows) != 1:
                raise ValueError("Expected one saved swap for this transaction")
            return wallet.sign_staged_contract(
                cursor,
                rows[0][0],
                tx,
                confirmations=max(1, self.blocks_confirmed),
                sources=peers,
            )

    def _script_address(self, script):
        if (
            len(script) == 25
            and script[:3] == bytes.fromhex("76a914")
            and script[-2:] == bytes.fromhex("88ac")
        ):
            address = self.pkh_to_address(script[3:-2])
        elif len(script) == 22 and script[:2] == bytes.fromhex("0014"):
            address = self.encodeSegwitAddress(script[2:])
        elif (
            len(script) == 23
            and script[:2] == bytes.fromhex("a914")
            and script[-1] == 135
        ):
            address = self.sh_to_address(script[2:-1])
        else:
            address = self.encodeScriptDest(script)
        if self._destination(address) != script:
            raise ValueError("Cannot index this swap script")
        return address

    def _indexed(self, peers, script):
        # Only the swap script is queried. A history entry is a hint, not proof.
        address = self._script_address(script)
        entries = peers[0].history(address, script)
        if len(entries) > 100:
            raise TemporaryError("Unexpected swap history")
        for txid in entries:
            raw = self._raw(peers[0], txid)
            yield txid, raw, self.loadTx(raw)

    def checkWatchedOutput(self, txid_hex, vout):
        from basicswap.light_wallet import read_output

        txid = bytes.fromhex(txid_hex)
        with self._sources() as peers:
            payment = read_output(
                self, self._raw(peers[0], txid), txid, vout, contract=True
            )
            for key, raw, tx in self._indexed(peers, payment.script):
                if key == txid:
                    continue
                for n, inp in enumerate(tx.vin):
                    point = inp.prevout
                    if (
                        point.hash != int.from_bytes(txid, "big")
                        or point.n != vout
                        or getattr(point, "tree", 0) != 0
                    ):
                        continue
                    height = self._confirmed_height(peers, key, raw, 1)
                    if height:
                        return dict(txid=key.hex(), vin=n, height=height, hex=raw.hex())

    def checkWatchedScript(self, script):
        result = []
        with self._sources() as peers:
            for txid, raw, tx in self._indexed(peers, bytes(script)):
                for n, out in enumerate(tx.vout):
                    dcr = self.coin_type() == Coins.DCR
                    if bytes(out.script_pubkey if dcr else out.scriptPubKey) != script:
                        continue
                    height = self._confirmed_height(peers, txid, raw, 1)
                    if height:
                        result.append(
                            dict(
                                txid=txid.hex(),
                                vout=n,
                                height=height,
                                value=out.value if dcr else out.nValue,
                            )
                        )
        return result

    def _first_script(self, raw):
        out = self.loadTx(raw).vout[0]
        return bytes(
            out.script_pubkey if self.coin_type() == Coins.DCR else out.scriptPubKey
        )

    def _raw(self, peer, txid):
        raw = peer.raw(txid)
        if self.getTxid(raw) != txid:
            raise TemporaryError("Transaction ID mismatch")
        return raw

    def getMempoolTx(self, txid):
        return self.getWalletTransaction(txid).hex()

    def getWalletTransaction(self, txid):
        with self._sources() as peers:
            return self._raw(peers[0], txid)

    def _confirmed_height(self, peers, txid, raw, required):
        if len({peer.host for peer in peers}) < 2 or any(
            p.coin != self.coin_type() for p in peers
        ):
            raise TemporaryError("Independent chain checks required")
        script = self._first_script(raw)
        tip = min(peer.tip() for peer in peers)
        anchor = peers[0].anchor(tip)
        height = None
        for peer in peers:
            if isinstance(peer, ChainRPC):
                if height is None or not peer.confirms_transaction(txid, height):
                    return None
                continue
            else:
                h = peer.inclusion(txid, script)
                if not h or h < 1 or tip - h + 1 < required:
                    return None
                if peer.parent(Output(txid, 0, 1, h)) != raw:
                    return None
            if height is not None and height != h:
                return None
            height = h
        if any(peer.anchor(tip) != anchor for peer in peers):
            return None
        return height

    def findConfirmedTxnByHash(self, txid_hex):
        txid = bytes.fromhex(txid_hex)
        try:
            with self._sources() as peers:
                raw = self._raw(peers[0], txid)
                height = self._confirmed_height(
                    peers, txid, raw, max(1, self.blocks_confirmed)
                )
                if height:
                    return {"txid": txid_hex, "amount": 0, "height": height}
        except (ValueError, TemporaryError, OSError, KeyError):
            return None

    def isWalletTransaction(self, tx):
        txid = self.getTxid(tx)
        script = self._first_script(tx)
        with self._sources() as peers:
            negatives = 0
            for peer in peers:
                if isinstance(peer, ChainRPC):
                    continue
                if peer.inclusion(txid, script) is not None:
                    self._raw(peer, txid)
                    return True
                negatives += 1
            if negatives < 2:
                raise TemporaryError("Cannot verify absence of saved transaction")
            return False

    def publishTx(self, tx, *, electrum_broadcast=None):
        # Never relay through the operator's read-only verification RPC.
        expected = self.getTxid(tx)
        with self._sources() as peers:
            if peers[0].coin != self.coin_type():
                raise ValueError("Wrong broadcast network")
            if peers[0].submit(tx) != expected:
                raise TemporaryError(
                    "Submission did not confirm the signed transaction ID"
                )
        return expected.hex()

    def _destination(self, address):
        if self.coin_type() != Coins.DCR:
            return bytes(self.getDestForAddress(address))
        decoded = self.decode_address(address)
        if len(decoded) != 22:
            raise ValueError("Unsupported address")
        if self.sh_to_address(decoded[2:]) == address:
            return b"\xa9\x14" + decoded[2:] + b"\x87"
        if self.pkh_to_address(decoded[2:]) == address:
            return self.getPubkeyHashDest(decoded[2:])
        raise ValueError("Unexpected network")

    def getTxOutInfo(self, txid, n, include_mempool=False):
        from basicswap.light_wallet import read_output

        with self._sources() as peers:
            payment = read_output(
                self, self._raw(peers[0], txid), txid, n, contract=True
            )
            address = self._script_address(payment.script)
            _, rows = peers[0].activity(address, payment.script)
            if not any(
                row.txid == txid and row.vout == n and row.height > 0 for row in rows
            ):
                return None
            obs = check_output(self, peers, address, payment, txid, n)
            header = self._header(peers, obs.height)
            return dict(
                block_hash=bytes.fromhex(header["hash"]),
                block_height=obs.height,
                block_time=header["time"],
            )

    def getSCLockScriptAddress(self, lock_script):
        # No import is needed. The script index covers every address.
        return self.encodeScriptDest(self.getScriptDest(lock_script))

    def getLockTxHeight(
        self,
        txid,
        dest_address,
        bid_amount,
        rescan_from,
        find_index=False,
        vout=-1,
        return_invalid_txids=False,
    ):
        script = self._destination(dest_address)
        with self._sources() as peers:
            _, rows = peers[0].activity(dest_address, script)
            candidates = [
                row
                for row in rows
                if row.height > 0
                and (txid is None or row.txid == txid)
                and (vout is None or vout == -1 or row.vout == vout)
                and (not bid_amount or row.value == bid_amount)
            ]
            if not candidates:
                return None
            if len(candidates) != 1:
                raise TemporaryError("Ambiguous contract outputs")
            item = candidates[0]
            obs = check_output(
                self,
                peers,
                dest_address,
                Payment(script, item.value),
                item.txid,
                item.vout,
            )
            return dict(
                height=obs.height,
                depth=obs.confirmations,
                index=obs.vout,
                value=item.value,
                txid=item.txid.hex(),
            )

    def _observe(self, peers, public, value, txid=None, vout=None):
        address = self.encodeSharedAddress(None, public)
        _, rows = peers[0].activity(address, bytes(self.getPkDest(public)))
        matching = [
            o
            for o in rows
            if o.value == value
            and o.height > 0
            and (txid is None or o.txid == txid)
            and (vout is None or o.vout == vout)
        ]
        if not matching:
            return None
        if len(matching) != 1:
            raise TemporaryError("Ambiguous lock outputs")
        point = matching[0]
        return check_lock(self, peers, public, value, point.txid, point.vout)

    def findTxB(
        self,
        kbv,
        Kbs,
        cb_swap_value,
        cb_block_confirmed,
        restore_height,
        bid_sender,
        check_amount=True,
    ):
        with self._sources() as peers:
            obs = self._observe(peers, Kbs, cb_swap_value)
            if obs is not None:
                return dict(
                    txid=obs.txid.hex(),
                    index=obs.vout,
                    height=obs.height,
                    depth=obs.confirmations,
                    value=cb_swap_value,
                )

    def spendBLockTx(
        self,
        chain_b_lock_txid,
        address_to,
        kbv,
        kbs,
        cb_swap_value,
        b_fee,
        restore_height,
        spend_actual_balance=False,
        lock_tx_vout=None,
        fee_outputs=(),
    ):
        if fee_outputs or spend_actual_balance:
            raise ValueError("Expected the exact approved lock amount")
        with self._sources() as peers:
            obs = self._observe(
                peers,
                self.getPubkey(kbs),
                cb_swap_value,
                chain_b_lock_txid,
                lock_tx_vout,
            )
            if obs is None or obs.confirmations < max(1, self.blocks_confirmed):
                raise TemporaryError("Waiting for confirmed lock")
            dest = (
                self.getPubkeyHashDest(self.decodeAddress(address_to))
                if self.coin_type() == Coins.DCR
                else self.getDestForAddress(address_to)
            )
            fee = self.feeForVSize(b_fee, 250)
            signed = sign_lock_spend(
                self,
                obs.parent,
                obs.txid,
                obs.vout,
                kbs,
                cb_swap_value,
                [Payment(bytes(dest), cb_swap_value - fee)],
                fee=fee,
            )
        return bytes.fromhex(self.publishTx(signed))
