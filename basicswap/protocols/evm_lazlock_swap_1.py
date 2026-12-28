# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""
Protocol interface and bid-state driver for EVM<->CLTV swaps (`SwapTypes.EVM_CLTV_SWAP`)
pairing `LazLock.sol` ERC-20 token locks (`ARC`, `ETH`, `STABLE`) with SegWit v0
P2WSH `OP_CHECKLOCKTIMEVERIFY` script-coin locks (`BTCB2` / XBT, `BTC`, `LTC`, `NMC`).

Both swap directions use non-expiring refunds on BOTH chains and 162-byte DLC
ECDSA adaptor signatures (`basicswap/util/ecdsa_adaptor.py`):

- The maker always generates the adaptor secret `(y, Y = y*G)` and locks first
  with refund timeout `2 * L`; the bidder locks second with refund timeout `L`.
- Case A (maker offers EVM -> script coin):
  1. Maker locks tokens in `LazLock.lock(Terms)` (`time_evm = now + 2*L`,
     `secret = address(Y)`, `owner = maker_evm`, `to = decliner = bidder_evm`).
  2. Bidder verifies the confirmed `LazLock` escrow, locks the script coin to
     `OP_IF 2 <pk_script> <pk_evm> 2 OP_CHECKMULTISIG OP_ELSE <time_script>
     OP_CHECKLOCKTIMEVERIFY OP_DROP <pk_script> OP_CHECKSIG OP_ENDIF`
     (`time_script = now + L`), and sends the 162-byte adaptor signature on the
     script-coin claim transaction encrypted to `Y`.
  3. Once the script-coin lock confirms, maker decrypts the adaptor signature
     with `y`, co-signs with `k_evm`, and broadcasts the script-coin claim tx.
  4. Bidder extracts `y` from the script-coin claim witness (mempool or block)
     and calls `LazLock.claim(Terms, y)` before `time_evm`.
- Case B (maker offers script coin -> EVM):
  1. Maker locks the script coin to the P2WSH CLTV script (`time_script = now + 2*L`)
     and sends the 162-byte adaptor signature on the claim tx encrypted to `Y`.
  2. Bidder verifies the confirmed script-coin lock and the adaptor signature
     against `Y`, then locks tokens in `LazLock.lock(Terms)` (`time_evm = now + L`).
  3. Maker verifies the confirmed `LazLock` escrow and calls `LazLock.claim(Terms, y)`,
     receiving the tokens and recording `shown[lock_id] = y` on-chain.
  4. Bidder reads `y` from `LazLock.shown(lock_id)`, decrypts the verified
     adaptor signature, co-signs, and broadcasts the script-coin claim tx before
     `time_script`.
- Refunds:
  - `LazLock.refund(Terms)` opens at `block.timestamp > time_evm`, never expires,
    requires zero secrets, can be called by any account (node or keyless
    watchtower), and always sends 100% of `Terms.amount` to `Terms.owner`.
  - `LazLock.decline(Terms, sig)` allows instant early refund before `time_evm`
    on `Terms.decliner`'s EIP-712 signature.
  - The script-coin `OP_ELSE` CLTV refund opens once `chain_mtp > time_script`
    (BIP-113) and never expires.
"""

import hashlib

from basicswap.basicswap_util import (
    ActionTypes,
    AddressTypes,
    BidStates,
    DebugTypes,
    EventLogTypes,
    KeyTypes,
    MessageTypes,
    NotificationTypes as NT,
    SwapTypes,
    TxStates,
    TxTypes,
    canAcceptBidState,
    getLastBidState,
)
from basicswap.chainparams import Coins
from basicswap.contrib.test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    MAX_BIP125_RBF_SEQUENCE,
)
from basicswap.contrib.test_framework.script import (
    CScript,
    CScriptOp,
    OP_2,
    OP_CHECKLOCKTIMEVERIFY,
    OP_CHECKMULTISIG,
    OP_CHECKSIG,
    OP_DROP,
    OP_ELSE,
    OP_ENDIF,
    OP_IF,
)
from basicswap.db import (
    Bid,
    Concepts,
    EvmLazLockSwap,
    Offer,
    SwapTx,
)
from basicswap.interface.btc.btc import findOutput
from basicswap.interface.evm.lazlock import (
    ADDRESS_ZERO,
    DONE,
    HELD,
    point_address,
    recover_eip712_signer,
    secret_address,
    sign_eip712,
)
from basicswap.interface.evm.rpc import EthRpcError, ReceiptTimeout
from basicswap.messages_npb import (
    EvmLazLockBidAcceptMessage,
    EvmLazLockBidMessage,
    EvmLazLockDeclineMessage,
    EvmLazLockEvmMessage,
    EvmLazLockScriptMessage,
)
from basicswap.network.util import getMsgPubkey
from basicswap.util import TemporaryError, b2i, ensure
from basicswap.util import ecdsa_adaptor
from basicswap.util.script import decodeScriptNum
from . import ProtocolInterface

PROTOCOL_VERSION_EVM_LAZLOCK = 2
PROTOCOL_VERSION_EVM_LAZLOCK_HEADER_SIGNED = 2
MINPROTO_VERSION_EVM_LAZLOCK = 1
MIN_LOCK_SECONDS = 4 * 60 * 60

# BIP-65 unix timestamp locktime bounds (>= 500_000_000 is timestamp, <= uint32 max)
CLTV_TIMESTAMP_MIN = 500_000_000
CLTV_TIMESTAMP_MAX = 0xFFFFFFFF

# Conservative vsize estimates for 1-in 1-out P2WSH CLTV claim and refund transactions
CLTV_CLAIM_VSIZE = 152
CLTV_REFUND_VSIZE = 136

_TERMINAL_STATES = (
    BidStates.SWAP_COMPLETED,
    BidStates.XMR_SWAP_FAILED_REFUNDED,
    BidStates.XMR_SWAP_FAILED_NOTHING_TO_RECOVER,
    BidStates.BID_ERROR,
    BidStates.BID_ABANDONED,
    BidStates.BID_REJECTED,
    BidStates.BID_EXPIRED,
    BidStates.SWAP_TIMEDOUT,
)


class EvmLazLockSwapInterface(ProtocolInterface):
    swap_type = SwapTypes.EVM_CLTV_SWAP


# --- role & coin helpers -----------------------------------------------------


def evmIsOfferFrom(self, offer) -> bool:
    """True in Case A (maker offers EVM -> script), False in Case B (script -> EVM)."""
    return Coins(offer.coin_from) in self.evm_contract_coins


def weAreMaker(bid) -> bool:
    return bool(bid.was_received)


def weAreEvmSide(self, offer, bid) -> bool:
    """True when this node is the EVM token payer (maker in Case A, bidder in Case B)."""
    evm_from: bool = evmIsOfferFrom(self, offer)
    return evm_from if bid.was_received else (not evm_from)


def evmCoin(self, coin_from, coin_to) -> Coins:
    c_from = Coins(coin_from)
    return c_from if c_from in self.evm_contract_coins else Coins(coin_to)


def scriptCoin(self, coin_from, coin_to) -> Coins:
    c_from = Coins(coin_from)
    return Coins(coin_to) if c_from in self.evm_contract_coins else c_from


def swapAmounts(self, offer, bid) -> tuple[int, int]:
    """Return `(evm_amount_bsx, script_amount_sats)` in each coin's 8-decimal units."""
    if evmIsOfferFrom(self, offer):
        return int(bid.amount), int(bid.amount_to)
    return int(bid.amount_to), int(bid.amount)


def _scriptInterface(self, offer):
    return self.ci(scriptCoin(self, offer.coin_from, offer.coin_to))


def _contract(self, laz_swap):
    return self.ci(laz_swap.evm_coin).getLazLockContract(
        address=laz_swap.contract_address
    )


def _evmChainTime(self, laz_swap) -> int:
    return int(self.ci(laz_swap.evm_coin).rpc.get_block_time())


def _evmConfirmedHeight(self, laz_swap) -> int:
    return int(self.ci(laz_swap.evm_coin).confirmedHeight())


def _evmConfirmedTime(self, laz_swap) -> int:
    rpc = self.ci(laz_swap.evm_coin).rpc
    return int(rpc.get_block(_evmConfirmedHeight(self, laz_swap))["timestamp"])


def _scriptChainTime(self, ci_script) -> int:
    mtp = ci_script.getChainMedianTime()
    return int(mtp) if mtp is not None else int(self.getTime())


def _jointNow(self, laz_swap, ci_script) -> int:
    return max(_evmChainTime(self, laz_swap), _scriptChainTime(self, ci_script))


def _scriptFeeRate(ci_script) -> int:
    fee_rate = ci_script.getRedeemFeeRate()
    if fee_rate is None:
        raw_rate, _ = ci_script.get_fee_rate(ci_script._conf_target)
        fee_rate = ci_script.make_int(raw_rate)
    return max(int(fee_rate), 1000)


def scriptLockFee(ci_script) -> int:
    raw_rate, _ = ci_script.get_fee_rate(ci_script._conf_target)
    return ci_script.feeForVSize(
        max(ci_script.make_int(raw_rate), 1000), ci_script.est_lock_tx_vsize()
    )


def scriptClaimFee(ci_script) -> int:
    return ci_script.feeForVSize(_scriptFeeRate(ci_script), CLTV_CLAIM_VSIZE)


def scriptRefundFee(ci_script) -> int:
    return ci_script.feeForVSize(_scriptFeeRate(ci_script), CLTV_REFUND_VSIZE)


def minOfferLockSeconds(self, ci_script) -> int:
    margin: int = int(self._sc_lock_release_min_margin)
    if getattr(self, "debug", False):
        return max(int(getattr(self, "min_sequence_lock_seconds", 60)), 4 * margin)
    return max(
        MIN_LOCK_SECONDS,
        int(self.getBLockMinMargin(ci_script)) + 2 * margin,
    )


def _keyProofMsg(evm_side: bool) -> str:
    return (
        "proof kal owned for lazlock swap"
        if evm_side
        else "proof kaf owned for lazlock swap"
    )


def _deterministicSalt(bid_id: bytes, contract_count: int) -> bytes:
    return hashlib.sha256(
        b"BasicSwap/LazLock/salt/v1"
        + bytes(bid_id)
        + int(contract_count).to_bytes(8, "big")
    ).digest()


def _debugTweak(self, bid, cursor) -> None:
    if self.countBidEvents(bid, EventLogTypes.DEBUG_TWEAK_APPLIED, cursor) < 1:
        self.logBidEvent(
            bid.bid_id,
            EventLogTypes.DEBUG_TWEAK_APPLIED,
            f"ind {bid.debug_ind}",
            cursor,
        )


def _queueAction(self, bid_id: bytes, action_type, what: str, cursor) -> None:
    if self.countQueuedActions(cursor, bid_id, action_type) < 1:
        delay = self.get_delay_event_seconds()
        self.log.info(f"{what} for bid {self.log.id(bid_id)} in {delay} seconds.")
        self.createActionInSession(delay, action_type, bid_id, cursor)
        self.commitDB()


# --- P2WSH OP_CHECKLOCKTIMEVERIFY script & transaction builders --------------


def buildCltvLockScript(pk_script: bytes, pk_evm: bytes, time_script: int) -> CScript:
    """Witness script: 2-of-2 `(pk_script, pk_evm)` claim OR `time_script` CLTV refund to `pk_script`."""
    pk_script = bytes(pk_script)
    pk_evm = bytes(pk_evm)
    time_script = int(time_script)
    ensure(len(pk_script) == 33 and pk_script[0] in (2, 3), "Invalid script pubkey")
    ensure(len(pk_evm) == 33 and pk_evm[0] in (2, 3), "Invalid EVM-side script pubkey")
    ensure(
        CLTV_TIMESTAMP_MIN <= time_script <= CLTV_TIMESTAMP_MAX,
        f"Invalid CLTV unix timestamp: {time_script}",
    )
    # fmt: off
    return CScript([
        CScriptOp(OP_IF),
        2, pk_script, pk_evm, 2, CScriptOp(OP_CHECKMULTISIG),
        CScriptOp(OP_ELSE),
        time_script, CScriptOp(OP_CHECKLOCKTIMEVERIFY), CScriptOp(OP_DROP),
        pk_script, CScriptOp(OP_CHECKSIG),
        CScriptOp(OP_ENDIF),
    ])
    # fmt: on


def parseCltvLockScript(script_bytes: bytes) -> tuple[bytes, bytes, int]:
    """Extract `(pk_script, pk_evm, time_script)` from a canonical CLTV lock script."""
    script_bytes = bytes(script_bytes)
    ensure(len(script_bytes) >= 79, "CLTV script too short")
    ensure(script_bytes[0] == OP_IF, "Expected OP_IF")
    ensure(script_bytes[1] == OP_2, "Expected OP_2")
    ensure(script_bytes[2] == 33, "Expected 33-byte pk_script push")
    pk_script = script_bytes[3:36]
    ensure(script_bytes[36] == 33, "Expected 33-byte pk_evm push")
    pk_evm = script_bytes[37:70]
    ensure(
        script_bytes[70] == OP_2 and script_bytes[71] == OP_CHECKMULTISIG,
        "Expected 2-of-2 OP_CHECKMULTISIG",
    )
    ensure(script_bytes[72] == OP_ELSE, "Expected OP_ELSE")
    time_script, nbytes = decodeScriptNum(script_bytes, 73)
    o = 73 + nbytes
    ensure(
        len(script_bytes) == o + 5 + 33,
        "Unexpected trailing bytes in CLTV script",
    )
    ensure(
        script_bytes[o] == OP_CHECKLOCKTIMEVERIFY and script_bytes[o + 1] == OP_DROP,
        "Expected OP_CHECKLOCKTIMEVERIFY OP_DROP",
    )
    ensure(
        script_bytes[o + 2] == 33 and script_bytes[o + 3 : o + 36] == pk_script,
        "CLTV refund pubkey mismatch",
    )
    ensure(
        script_bytes[o + 36] == OP_CHECKSIG and script_bytes[o + 37] == OP_ENDIF,
        "Expected OP_CHECKSIG OP_ENDIF",
    )
    ensure(
        bytes(buildCltvLockScript(pk_script, pk_evm, time_script)) == script_bytes,
        "Non-canonical CLTV lock script",
    )
    return pk_script, pk_evm, int(time_script)


def buildUnsignedCltvClaimTx(
    ci_script,
    lock_txid: bytes,
    lock_vout: int,
    locked_amount: int,
    claim_fee: int,
    dest_script: bytes,
) -> CTransaction:
    """Unsigned 2-of-2 P2WSH claim transaction paying `dest_script`."""
    locked_amount = int(locked_amount)
    claim_fee = int(claim_fee)
    dest_script = bytes(dest_script)
    ensure(ci_script.isValidTxoDest(dest_script), "Invalid script claim destination")
    ensure(claim_fee > 0, "Zero or negative script claim fee")
    payout: int = locked_amount - claim_fee
    ensure(
        payout > ci_script.outputDustThreshold(dest_script),
        "Script claim output below dust threshold",
    )
    tx = CTransaction()
    tx.nVersion = ci_script.txVersion()
    tx.nLockTime = 0
    tx.vin.append(CTxIn(COutPoint(b2i(bytes(lock_txid)), int(lock_vout)), nSequence=0))
    tx.vout.append(ci_script.txoType()(payout, dest_script))
    tx.rehash()
    return tx


def completeCltvClaimTx(
    ci_script,
    unsigned_tx: CTransaction,
    lock_script: bytes,
    locked_amount: int,
    adaptor_sig: bytes,
    secret_y: bytes,
    evm_key: bytes,
    pk_script: bytes,
    pk_evm: bytes,
) -> bytes:
    """Adapt `adaptor_sig` with `secret_y`, co-sign with `evm_key`, and return witness tx bytes."""
    sig_script_der: bytes = ecdsa_adaptor.decrypt_der(secret_y, adaptor_sig)
    sig_script: bytes = sig_script_der + bytes((ci_script.sighash_type,))
    tx_bytes: bytes = unsigned_tx.serialize_without_witness()
    ensure(
        ci_script.verifyTxSig(
            tx_bytes, sig_script, pk_script, 0, lock_script, locked_amount
        ),
        "Adapted script-coin signature failed verification",
    )
    sig_evm: bytes = ci_script.signTx(evm_key, tx_bytes, 0, lock_script, locked_amount)
    ensure(
        ci_script.verifyTxSig(tx_bytes, sig_evm, pk_evm, 0, lock_script, locked_amount),
        "Co-signed EVM-side script signature failed verification",
    )
    signed = ci_script.loadTx(tx_bytes)
    signed.wit.vtxinwit.clear()
    signed.wit.vtxinwit.append(CTxInWitness())
    signed.wit.vtxinwit[0].scriptWitness.stack = [
        b"",
        sig_script,
        sig_evm,
        b"\x01",
        bytes(lock_script),
    ]
    return signed.serialize_with_witness()


def buildSignedCltvRefundTx(
    ci_script,
    lock_txid: bytes,
    lock_vout: int,
    lock_script: bytes,
    locked_amount: int,
    time_script: int,
    refund_fee: int,
    dest_script: bytes,
    script_key: bytes,
    pk_script: bytes,
) -> bytes:
    """Signed `OP_ELSE` CLTV refund transaction spending `(lock_txid, lock_vout)` after `time_script`."""
    locked_amount = int(locked_amount)
    refund_fee = int(refund_fee)
    dest_script = bytes(dest_script)
    ensure(ci_script.isValidTxoDest(dest_script), "Invalid script refund destination")
    ensure(refund_fee > 0, "Zero or negative script refund fee")
    payout: int = locked_amount - refund_fee
    ensure(
        payout > ci_script.outputDustThreshold(dest_script),
        "Script refund output below dust threshold",
    )
    tx = CTransaction()
    tx.nVersion = ci_script.txVersion()
    tx.nLockTime = int(time_script)
    # Bit 31 (SEQUENCE_LOCKTIME_DISABLE_FLAG) is set so BIP-68 CSV is inactive,
    # while nSequence < 0xFFFFFFFF enables BIP-65 OP_CHECKLOCKTIMEVERIFY and RBF.
    tx.vin.append(
        CTxIn(
            COutPoint(b2i(bytes(lock_txid)), int(lock_vout)),
            nSequence=MAX_BIP125_RBF_SEQUENCE,
        )
    )
    tx.vout.append(ci_script.txoType()(payout, dest_script))
    tx_bytes: bytes = tx.serialize_without_witness()
    sig_refund: bytes = ci_script.signTx(
        script_key, tx_bytes, 0, lock_script, locked_amount
    )
    ensure(
        ci_script.verifyTxSig(
            tx_bytes, sig_refund, pk_script, 0, lock_script, locked_amount
        ),
        "CLTV refund signature failed verification",
    )
    signed = ci_script.loadTx(tx_bytes)
    signed.wit.vtxinwit.clear()
    signed.wit.vtxinwit.append(CTxInWitness())
    signed.wit.vtxinwit[0].scriptWitness.stack = [
        sig_refund,
        b"",
        bytes(lock_script),
    ]
    return signed.serialize_with_witness()


def isCltvRefundMature(ci_script, time_script: int) -> bool:
    """BIP-113 consensus finality for timestamp nLockTime: strictly `chain_mtp > time_script`."""
    mtp = ci_script.getChainMedianTime()
    if mtp is None:
        return False
    return int(mtp) > int(time_script)


# --- open-swap balance & address reservations --------------------------------


def evmAddressInOpenLazLockSwaps(self, evm_coin, address: str, cursor) -> bool:
    terminal: str = ", ".join(str(int(s)) for s in _TERMINAL_STATES)
    return (
        cursor.execute(
            "SELECT 1 FROM evm_lazlock_swaps s JOIN bids b ON b.bid_id = s.bid_id "
            "WHERE s.evm_coin = :evm_coin "
            "AND (LOWER(s.evm_owner_addr) = :addr OR LOWER(s.evm_to_addr) = :addr) "
            f"AND b.state NOT IN ({terminal}) LIMIT 1",
            {"evm_coin": int(evm_coin), "addr": address.lower()},
        ).fetchone()
        is not None
    )


def _lazLockSwapsInProgress(self, evm_coin, evm_side: bool):
    for bid_id, (bid, offer) in self.swaps_in_progress.items():
        if (
            offer.swap_type == SwapTypes.EVM_CLTV_SWAP
            and evmCoin(self, offer.coin_from, offer.coin_to) == Coins(evm_coin)
            and weAreEvmSide(self, offer, bid) == evm_side
        ):
            yield bid_id, bid, offer


def _dripDue(laz_swap) -> bool:
    return bool(laz_swap.gas_request) and laz_swap.gas_drip_txid is None


def openLazLockNativeCommitted(
    self, evm_coin, exclude_bid: bytes = None, gas_price: int = None
) -> int:
    """Native 8-decimal coin units reserved by open `EVM_CLTV_SWAP` EVM-payer legs."""
    ci_evm = self.ci(evm_coin)
    reserved: int = 0
    cursor = None
    try:
        for bid_id, bid, offer in _lazLockSwapsInProgress(self, evm_coin, True):
            if bid_id == exclude_bid:
                continue
            if gas_price is None:
                gas_price = ci_evm.rpc.gas_price()
            reserved += ci_evm.lazLockRefundReserve(gas_price)
            if cursor is None:
                cursor = self.openDB()
            laz_swap = self.queryOne(EvmLazLockSwap, cursor, {"bid_id": bid_id})
            locked: bool = laz_swap is not None and laz_swap.evm_lock_tx_id is not None
            approved: bool = locked or (
                laz_swap is not None and laz_swap.evm_approve_tx_id is not None
            )
            drip: bool = laz_swap is None or _dripDue(laz_swap)
            reserved += ci_evm.estLazLockSwapFee(
                approve=not approved,
                lock=not locked,
                drip=drip,
                gas_price=gas_price,
            )
            if not locked and ci_evm.lazLockTokenIsNative():
                reserved += swapAmounts(self, offer, bid)[0]
    finally:
        if cursor is not None:
            self.closeDB(cursor, commit=False)
    return reserved


def openLazLockTokenCommitted(self, evm_coin, exclude_bid: bytes = None) -> int:
    """ERC-20 token units (in 8-decimal BasicSwap units) promised by unlocked EVM-payer legs."""
    reserved: int = 0
    cursor = None
    try:
        for bid_id, bid, offer in _lazLockSwapsInProgress(self, evm_coin, True):
            if bid_id == exclude_bid:
                continue
            if cursor is None:
                cursor = self.openDB()
            laz_swap = self.queryOne(EvmLazLockSwap, cursor, {"bid_id": bid_id})
            if laz_swap is None or laz_swap.evm_lock_tx_id is None:
                reserved += swapAmounts(self, offer, bid)[0]
    finally:
        if cursor is not None:
            self.closeDB(cursor, commit=False)
    return reserved


def lazLockGasNeeds(ci_evm, gas_price: int = None) -> int:
    if gas_price is None:
        gas_price = ci_evm.rpc.gas_price()
    return ci_evm.estLazLockSwapFee(gas_price=gas_price) + ci_evm.lazLockRefundReserve(
        gas_price
    )


def lazLockSpendable(self, evm_coin, exclude_bid: bytes = None) -> int:
    """Maximum 8-decimal LazLock token amount a new EVM-payer swap can escrow."""
    from . import evm_xmr_swap_1

    ci_evm = self.ci(evm_coin)
    gas_price: int = ci_evm.rpc.gas_price()
    native_free: int = evm_xmr_swap_1.evmFree(
        self, evm_coin, exclude_bid
    ) - lazLockGasNeeds(ci_evm, gas_price)
    if native_free < 0:
        return 0
    token_free: int = max(
        0,
        ci_evm.getLazLockTokenBalance()
        - openLazLockTokenCommitted(self, evm_coin, exclude_bid),
    )
    if ci_evm.lazLockTokenIsNative():
        decimals: int = ci_evm.lazLockTokenDecimals()
        avail: int = min(token_free, native_free)
        if decimals < ci_evm.exp():
            scale: int = 10 ** (ci_evm.exp() - decimals)
            avail -= avail % scale
        return max(0, avail)
    return token_free


def ensureLazLockFunds(self, evm_coin, amount: int, exclude_bid: bytes = None) -> None:
    from . import evm_xmr_swap_1

    ci_evm = self.ci(evm_coin)
    ci_evm.toLazLockUnits(amount)
    gas_price: int = ci_evm.rpc.gas_price()
    gas_needed: int = lazLockGasNeeds(ci_evm, gas_price)
    native_free: int = evm_xmr_swap_1.evmFree(self, evm_coin, exclude_bid)
    ensure(
        native_free >= gas_needed,
        f"{ci_evm.coin_name()} gas balance too low: "
        f"{ci_evm.format_amount(gas_needed)} needed for LazLock gas and refund reserve, "
        f"{ci_evm.format_amount(max(0, native_free))} free",
    )
    spendable: int = lazLockSpendable(self, evm_coin, exclude_bid)
    ensure(
        amount <= spendable,
        f"{ci_evm.coin_name()} token balance too low: "
        f"{ci_evm.format_amount(amount)} needed, "
        f"{ci_evm.format_amount(max(0, spendable))} free after open swaps",
    )


def _gasRequest(self, evm_coin) -> int:
    """Script side: wei needed so this LazLock claim and those in progress are covered."""
    ci_evm = self.ci(evm_coin)
    in_progress: int = sum(1 for _ in _lazLockSwapsInProgress(self, evm_coin, False))
    needed: int = ci_evm.lazLockDripGasCost() * (in_progress + 1)
    return max(0, needed - ci_evm.rpc.get_balance(ci_evm.account.address))


def ensureLazLockUnblocked(ci_evm, contract_address: str, token_address: str) -> None:
    ensure(
        not ci_evm.isBlocked(contract_address),
        f"{ci_evm.coin_name()} LazLock contract {contract_address} is blocklisted",
    )
    ensure(
        contract_address.lower() != token_address.lower(),
        "LazLock contract and token address must be distinct",
    )


def _anyBlocked(self, ci_evm, addresses) -> bool:
    for address in addresses:
        if address and ci_evm.isBlocked(address):
            self.log.warning(f"{address} is on the {ci_evm.coin_name()} blocklist.")
            return True
    return False


# --- key derivation & LazLock Terms construction -----------------------------


def _allocScriptDest(
    self, ci_script, bid_id: bytes | None, tx_type, cursor
) -> tuple[str, bytes]:
    coin = Coins(ci_script.interface_type())
    if hasattr(self, "getReceiveAddressFromPool"):
        addr: str = self.getReceiveAddressFromPool(
            coin, bid_id or b"\x00" * 28, tx_type, cursor
        )
    else:
        addr = ci_script.getNewAddress(ci_script.using_segwit(), "swap_receive")
    dest: bytes = bytes(ci_script.getDestForAddress(addr))
    ensure(ci_script.isValidTxoDest(dest), "Invalid local script destination")
    return addr, dest


def _bindPooledAddrBidId(self, addr: str | None, bid_id: bytes, cursor) -> None:
    if addr and hasattr(self, "getReceiveAddressFromPool") and cursor is not None:
        cursor.execute(
            "UPDATE addresspool SET bid_id = :bid_id WHERE addr = :addr",
            {"bid_id": bid_id, "addr": addr},
        )


def _deriveOwnKeys(
    self,
    ci_script,
    laz_swap: EvmLazLockSwap,
    created_at: int,
    we_are_evm: bool,
    we_are_maker: bool,
    offer_id: bytes,
    cursor,
) -> bytes:
    """Derive deterministic script key (and maker adaptor secret y); returns key proof."""
    laz_swap.contract_count = self.getNewContractId(cursor)

    def pathKey(key_type) -> bytes:
        return self.getPathKey(
            laz_swap.evm_coin,
            ci_script.interface_type(),
            created_at,
            laz_swap.contract_count,
            key_type,
            for_ed25519=False,
        )

    own_k: bytes = pathKey(KeyTypes.KAL if we_are_evm else KeyTypes.KAF)
    own_pk: bytes = ci_script.getPubkey(own_k)
    if we_are_evm:
        laz_swap.evm_k = own_k
        laz_swap.evm_pk = own_pk
    else:
        laz_swap.script_k = own_k
        laz_swap.script_pk = own_pk

    if we_are_maker:
        y: bytes = pathKey(KeyTypes.KBSL)
        laz_swap.secret_key = y
        laz_swap.secret_pubkey = ci_script.getPubkey(y)

    return ci_script.signKeyProof(own_k, _keyProofMsg(we_are_evm), offer_id)


def _verifyPeerKey(
    ci_script, pk: bytes, proof: bytes, peer_is_evm: bool, offer_id: bytes
) -> bytes:
    pk = bytes(pk)
    proof = bytes(proof)
    ensure(len(pk) == 33 and ci_script.verifyPubkey(pk), "Invalid peer script pubkey")
    verified_pk = ci_script.verifyKeyProof(proof, _keyProofMsg(peer_is_evm), offer_id)
    ensure(verified_pk == pk, "Peer script key proof mismatch")
    return pk


def _termsForSwap(self, offer, bid, laz_swap: EvmLazLockSwap) -> tuple:
    ci_evm = self.ci(laz_swap.evm_coin)
    contract = _contract(self, laz_swap)
    evm_amount_bsx, _ = swapAmounts(self, offer, bid)
    token_amount: int = ci_evm.toLazLockUnits(evm_amount_bsx)
    return contract.make_terms(
        token=laz_swap.token_address,
        amount=token_amount,
        owner=laz_swap.evm_owner_addr,
        to=laz_swap.evm_to_addr,
        fee=0,
        fee_to=ADDRESS_ZERO,
        secret=point_address(laz_swap.secret_pubkey),
        decliner=laz_swap.evm_to_addr,
        time=int(laz_swap.time_evm),
        salt=bytes(laz_swap.salt),
    )


def _recordScriptLockSwapTx(
    self,
    bid: Bid,
    laz_swap: EvmLazLockSwap,
    txid: bytes,
    vout: int,
    tx_bytes: bytes | None,
    chain_height: int,
    cursor,
) -> SwapTx:
    stx = bid.xmr_b_lock_tx
    if stx is None:
        stx = SwapTx(
            bid_id=bid.bid_id,
            tx_type=TxTypes.XMR_SWAP_B_LOCK,
            txid=bytes(txid),
            vout=int(vout),
            tx_data=tx_bytes,
            chain_height=chain_height or 0,
        )
        stx.setState(TxStates.TX_CONFIRMED if chain_height else TxStates.TX_SENT)
        bid.xmr_b_lock_tx = stx
    else:
        stx.txid = bytes(txid)
        stx.vout = int(vout)
        if tx_bytes is not None:
            stx.tx_data = tx_bytes
        if chain_height:
            stx.chain_height = chain_height
            stx.setState(TxStates.TX_CONFIRMED)
    laz_swap.b_lock_tx_id = bytes(txid)
    laz_swap.script_lock_vout = int(vout)
    if tx_bytes is not None:
        laz_swap.script_lock_tx = tx_bytes
    self.add(stx, cursor, upsert=True)
    return stx


# --- bid handshake -----------------------------------------------------------


def postEvmLazLockBid(
    self, offer_id: bytes, amount: int, addr_send_from: str = None, extra_options={}
) -> bytes:
    """Bidder: send an EvmLazLockBidMessage for an EVM_CLTV_SWAP offer."""
    self.log.debug(f"postEvmLazLockBid {self.log.id(offer_id)}")
    cursor = self.openDB()
    try:
        offer = self.getOffer(offer_id, cursor=cursor)
        ensure(offer, f"Offer not found: {self.log.id(offer_id)}.")
        ensure(offer.swap_type == SwapTypes.EVM_CLTV_SWAP, "Not an EVM<->CLTV offer")
        ensure(
            offer.protocol_version >= MINPROTO_VERSION_EVM_LAZLOCK,
            "Incompatible offer protocol version",
        )
        ensure(offer.expire_at > self.getTime(), "Offer has expired")
        ensure(offer.active_ind == 1, "Offer not active")
        ensure(not offer.was_sent, "Can't bid on your own EVM<->CLTV offer")

        coin_from = Coins(offer.coin_from)
        coin_to = Coins(offer.coin_to)
        ci_from = self.ci(coin_from)
        self.checkCoinsReady(coin_from, coin_to)

        bid_created_at: int = self.getTime()
        valid_for_seconds: int = extra_options.get("valid_for_seconds", 60 * 10)
        self.validateBidValidTime(
            offer.swap_type, offer.coin_from, offer.coin_to, valid_for_seconds
        )

        amount, amount_to, bid_rate = self.setBidAmounts(
            amount, offer, extra_options, ci_from
        )
        self.validateBidAmount(offer, amount, bid_rate)

        bid_addr: str = self.prepareSMSGAddress(
            addr_send_from, AddressTypes.BID, cursor
        )
        bid_message_nets = self.selectMessageNetStringForConcept(
            Concepts.OFFER, offer.offer_id, offer.message_nets, cursor
        )

        bid = Bid(
            protocol_version=self.bidProtocolVersion(PROTOCOL_VERSION_EVM_LAZLOCK),
            active_ind=1,
            offer_id=offer_id,
            amount=amount,
            amount_to=amount_to,
            rate=bid_rate,
            created_at=bid_created_at,
            expire_at=bid_created_at + valid_for_seconds,
            bid_addr=bid_addr,
            was_sent=True,
            was_received=False,
            message_nets=bid_message_nets,
        )

        evm_coin = evmCoin(self, coin_from, coin_to)
        we_are_evm: bool = weAreEvmSide(self, offer, bid)
        ci_evm = self.ci(evm_coin)
        ci_script = _scriptInterface(self, offer)
        ci_script.checkSwapChain()
        ci_evm.rpc.base_and_tip()

        evm_amount_bsx, script_amount_sats = swapAmounts(self, offer, bid)
        ci_evm.toLazLockUnits(evm_amount_bsx)

        if we_are_evm:
            ensureLazLockFunds(self, evm_coin, evm_amount_bsx)
        else:
            self.ensureWalletCanSend(
                ci_script,
                offer.swap_type,
                script_amount_sats,
                scriptLockFee(ci_script),
                for_offer=False,
            )

        contract_address: str = ci_evm.getLazLockAddress()
        token_address: str = ci_evm.getLazLockToken()
        ensureLazLockUnblocked(ci_evm, contract_address, token_address)
        ci_evm.getLazLockContract(address=contract_address)

        laz_swap = EvmLazLockSwap(
            evm_coin=int(evm_coin),
            contract_address=contract_address,
            token_address=token_address,
        )
        bid.chain_a_height_start = ci_script.getChainHeight()
        bid.chain_b_height_start = bid.chain_a_height_start

        pk_proof: bytes = _deriveOwnKeys(
            self,
            ci_script,
            laz_swap,
            bid_created_at,
            we_are_evm,
            False,
            offer.offer_id,
            cursor,
        )
        my_evm_addr: str = ci_evm.getNewAddress()
        ensure(
            not _anyBlocked(self, ci_evm, (my_evm_addr,)),
            "Local EVM address is blocklisted",
        )

        pooled_addr = None
        msg_buf = EvmLazLockBidMessage()
        msg_buf.protocol_version = bid.protocol_version
        msg_buf.offer_msg_id = offer_id
        msg_buf.time_valid = valid_for_seconds
        msg_buf.amount = amount
        msg_buf.amount_to = amount_to
        msg_buf.pk_bidder = laz_swap.evm_pk if we_are_evm else laz_swap.script_pk
        msg_buf.pk_proof = pk_proof
        msg_buf.evm_addr = my_evm_addr
        msg_buf.message_nets = self.getMessageNetsString()

        if we_are_evm:
            laz_swap.evm_owner_addr = my_evm_addr
            pooled_addr, script_dest = _allocScriptDest(
                self, ci_script, None, TxTypes.XMR_SWAP_B_LOCK_SPEND, cursor
            )
            laz_swap.evm_script_dest = script_dest
            msg_buf.script_dest = script_dest
            msg_buf.gas_request = 0
        else:
            laz_swap.evm_to_addr = my_evm_addr
            laz_swap.gas_request = _gasRequest(self, evm_coin)
            msg_buf.gas_request = laz_swap.gas_request

        payload_hex = (
            f"{MessageTypes.EVM_LAZLOCK_BID_FL:02x}" + msg_buf.to_bytes().hex()
        )
        msg_valid: int = max(self.SMSG_SECONDS_IN_HOUR, valid_for_seconds)
        bid_id = self.sendMessage(
            bid_addr,
            offer.addr_from,
            payload_hex,
            msg_valid,
            cursor,
            linked_type=Concepts.BID,
            timestamp=bid_created_at,
            message_nets=bid.message_nets,
            header_signed=self.headerSignedForPeers(offer, bid),
        )
        bid.bid_id = bid_id
        laz_swap.bid_id = bid_id
        _bindPooledAddrBidId(self, pooled_addr, bid_id, cursor)
        bid.setState(BidStates.BID_SENT)
        self.saveBidInSession(bid.bid_id, bid, cursor, laz_swap)
        self.commitDB()
        self.log.info(f"Sent EVM_LAZLOCK_BID_FL {self.log.id(bid_id)}")
        return bid_id
    finally:
        self.closeDB(cursor)


def processEvmLazLockBid(self, msg) -> None:
    """Maker: validate an incoming EvmLazLockBidMessage and queue auto-accept if enabled."""
    self.log.debug(f"Processing EVM<->CLTV bid msg {self.log.id(msg['msgid'])}")
    now: int = self.getTime()
    bid_bytes = self.getSmsgMsgBytes(msg)
    bid_data = EvmLazLockBidMessage(init_all=False)
    bid_data.from_bytes(bid_bytes)

    ensure(len(bid_data.offer_msg_id) == 28, "Bad offer_id length")
    offer_id = bid_data.offer_msg_id
    offer = self.getOffer(offer_id)
    ensure(offer and offer.was_sent, f"Offer not found: {self.log.id(offer_id)}")
    ensure(offer.swap_type == SwapTypes.EVM_CLTV_SWAP, "Bid/offer swap type mismatch")
    self.ensureHeaderSigned(msg, offer, bid_data.protocol_version)
    bid_rate: int = self.validateIncomingBid(msg, offer, bid_data, now)
    ensure(
        bid_data.protocol_version >= MINPROTO_VERSION_EVM_LAZLOCK,
        "Unsupported protocol version",
    )
    self.validateMessageNets(bid_data.message_nets)

    bid_id = bytes.fromhex(msg["msgid"])
    ensure(
        self.getBid(bid_id, with_txns=False) is None,
        f"Duplicate bid: {self.log.id(bid_id)}",
    )

    evm_coin = evmCoin(self, offer.coin_from, offer.coin_to)
    ci_evm = self.ci(evm_coin)
    ci_script = _scriptInterface(self, offer)
    ensure(ci_evm.isValidAddress(bid_data.evm_addr), "Invalid bidder EVM address")
    ensure(
        not _anyBlocked(self, ci_evm, (bid_data.evm_addr,)),
        "Bidder EVM address is blocklisted",
    )

    bid = Bid(
        active_ind=1,
        bid_id=bid_id,
        offer_id=offer_id,
        protocol_version=bid_data.protocol_version,
        amount=bid_data.amount,
        amount_to=bid_data.amount_to,
        rate=bid_rate,
        created_at=msg["sent"],
        expire_at=msg["sent"] + bid_data.time_valid,
        bid_addr=msg["from"],
        pk_bid_addr=getMsgPubkey(self, msg),
        was_received=True,
        message_nets=self.replyMessageNets(msg, bid_data.message_nets),
    )

    evm_amount_bsx, _ = swapAmounts(self, offer, bid)
    ci_evm.toLazLockUnits(evm_amount_bsx)

    we_are_evm: bool = weAreEvmSide(self, offer, bid)
    peer_is_evm: bool = not we_are_evm
    peer_pk: bytes = _verifyPeerKey(
        ci_script, bid_data.pk_bidder, bid_data.pk_proof, peer_is_evm, offer_id
    )

    laz_swap = EvmLazLockSwap(
        bid_id=bid_id,
        evm_coin=int(evm_coin),
        contract_address=ci_evm.getLazLockAddress(),
        token_address=ci_evm.getLazLockToken(),
    )
    bid.chain_a_height_start = ci_script.getChainHeight()
    bid.chain_b_height_start = bid.chain_a_height_start

    if peer_is_evm:
        ensure(
            ci_script.isValidTxoDest(bytes(bid_data.script_dest)),
            "Invalid bidder script payout destination",
        )
        laz_swap.evm_pk = peer_pk
        laz_swap.evm_owner_addr = bid_data.evm_addr
        laz_swap.evm_script_dest = bytes(bid_data.script_dest)
    else:
        laz_swap.script_pk = peer_pk
        laz_swap.evm_to_addr = bid_data.evm_addr
        laz_swap.gas_request = int(bid_data.gas_request or 0)

    cursor = self.openDB()
    try:
        self.addRecvBidNetworkLink(msg, bid_id, cursor)
        self.addReceivedOnLink(Concepts.BID, bid_id, msg, cursor)
        bid.setState(BidStates.BID_RECEIVED)
        self.notify(
            NT.BID_RECEIVED,
            {
                "type": "evm_cltv",
                "bid_id": bid.bid_id.hex(),
                "offer_id": bid.offer_id.hex(),
            },
            cursor,
        )
        if self.shouldAutoAcceptBid(offer, bid, cursor):
            delay = self.get_delay_event_seconds()
            self.log.info(
                f"Auto accepting EVM<->CLTV bid {self.log.id(bid.bid_id)} in {delay} seconds."
            )
            self.createActionInSession(
                delay, ActionTypes.ACCEPT_EVM_LAZLOCK_BID, bid.bid_id, cursor
            )
            bid.setState(BidStates.SWAP_DELAYING)
        self.saveBidInSession(bid.bid_id, bid, cursor, laz_swap)
    finally:
        self.closeDB(cursor)


def acceptEvmLazLockBid(self, bid_id: bytes, cursor=None) -> None:
    """Maker: derive keys + adaptor secret `Y`, send EvmLazLockBidAcceptMessage."""
    self.log.info(f"Accepting EVM<->CLTV bid {self.log.id(bid_id)}")
    now: int = self.getTime()
    use_cursor = self.openDB(cursor)
    try:
        bid, laz_swap = self.getXmrBidFromSession(use_cursor, bid_id, EvmLazLockSwap)
        ensure(bid, f"Bid not found: {self.log.id(bid_id)}.")
        ensure(laz_swap, f"EVM<->CLTV swap not found: {self.log.id(bid_id)}.")
        ensure(bid.expire_at > now + self._bid_accept_leeway, "Bid expired")
        last_bid_state = bid.state
        if last_bid_state == BidStates.SWAP_DELAYING:
            last_bid_state = getLastBidState(bid.states)
        ensure(
            canAcceptBidState(last_bid_state),
            f"Wrong bid state: {BidStates(last_bid_state).name}",
        )

        offer = self.queryOne(Offer, use_cursor, {"offer_id": bid.offer_id})
        ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")
        ensure(offer.expire_at > now, "Offer has expired")
        ensure(offer.active_ind == 1, "Offer not active")
        self.checkCoinsReady(offer.coin_from, offer.coin_to)

        ci_evm = self.ci(laz_swap.evm_coin)
        ci_script = _scriptInterface(self, offer)
        ci_script.checkSwapChain()
        ci_evm.rpc.base_and_tip()
        ensureLazLockUnblocked(
            ci_evm, laz_swap.contract_address, laz_swap.token_address
        )
        ci_evm.getLazLockContract(address=laz_swap.contract_address)

        we_are_evm: bool = weAreEvmSide(self, offer, bid)
        evm_amount_bsx, script_amount_sats = swapAmounts(self, offer, bid)
        if we_are_evm:
            ensureLazLockFunds(self, laz_swap.evm_coin, evm_amount_bsx, bid_id)
        else:
            self.ensureWalletCanSend(
                ci_script,
                offer.swap_type,
                script_amount_sats,
                scriptLockFee(ci_script),
                for_offer=False,
            )

        pk_proof: bytes = _deriveOwnKeys(
            self,
            ci_script,
            laz_swap,
            bid.created_at,
            we_are_evm,
            True,
            offer.offer_id,
            use_cursor,
        )
        ensure(laz_swap.evm_pk != laz_swap.script_pk, "Duplicate script pubkey")

        my_evm_addr: str = ci_evm.getNewAddress()
        ensure(
            not _anyBlocked(self, ci_evm, (my_evm_addr,)),
            "Local EVM address is blocklisted",
        )
        if we_are_evm:
            laz_swap.evm_owner_addr = my_evm_addr
            _, script_dest = _allocScriptDest(
                self, ci_script, bid_id, TxTypes.XMR_SWAP_B_LOCK_SPEND, use_cursor
            )
            laz_swap.evm_script_dest = script_dest
        else:
            laz_swap.evm_to_addr = my_evm_addr
            laz_swap.gas_request = _gasRequest(self, laz_swap.evm_coin)
        ensure(
            laz_swap.evm_owner_addr.lower() != laz_swap.evm_to_addr.lower(),
            "LazLock owner and recipient addresses must be distinct",
        )

        msg_buf = EvmLazLockBidAcceptMessage()
        msg_buf.bid_msg_id = bid_id
        msg_buf.pk_maker = laz_swap.evm_pk if we_are_evm else laz_swap.script_pk
        msg_buf.pk_proof = pk_proof
        msg_buf.secret_pubkey = laz_swap.secret_pubkey
        msg_buf.evm_addr = my_evm_addr
        msg_buf.contract_address = laz_swap.contract_address
        msg_buf.token_address = laz_swap.token_address
        if we_are_evm:
            msg_buf.script_dest = laz_swap.evm_script_dest
            msg_buf.gas_request = 0
        else:
            msg_buf.gas_request = laz_swap.gas_request

        payload_hex = (
            f"{MessageTypes.EVM_LAZLOCK_BID_ACCEPT_LF:02x}" + msg_buf.to_bytes().hex()
        )
        msg_valid: int = self.getAcceptBidMsgValidTime(bid)
        accept_msg_id = self.sendMessage(
            offer.addr_from,
            bid.bid_addr,
            payload_hex,
            msg_valid,
            use_cursor,
            linked_type=Concepts.BID,
            linked_id=bid_id,
            message_nets=bid.message_nets,
            header_signed=self.headerSignedForPeers(offer, bid),
        )
        self.addMessageLink(
            Concepts.BID,
            bid_id,
            MessageTypes.BID_ACCEPT,
            accept_msg_id,
            cursor=use_cursor,
        )
        bid.setState(BidStates.BID_ACCEPTED)
        bid.in_progress = 1
        self.saveBidInSession(bid_id, bid, use_cursor, laz_swap, save_in_progress=offer)
        self.log.info(f"Sent EVM_LAZLOCK_BID_ACCEPT_LF {self.log.id(bid_id)}")
    finally:
        if cursor is None:
            self.closeDB(use_cursor)


def processEvmLazLockBidAccept(self, msg) -> None:
    """Bidder: validate EvmLazLockBidAcceptMessage and activate swap."""
    self.log.debug(f"Processing EVM<->CLTV bid accept {self.log.id(msg['msgid'])}")
    msg_bytes = self.getSmsgMsgBytes(msg)
    msg_data = EvmLazLockBidAcceptMessage(init_all=False)
    msg_data.from_bytes(msg_bytes)

    ensure(len(msg_data.bid_msg_id) == 28, "Bad bid_msg_id length")
    bid_id = msg_data.bid_msg_id
    cursor = self.openDB()
    try:
        bid, laz_swap = self.getXmrBidFromSession(cursor, bid_id, EvmLazLockSwap)
        ensure(bid and laz_swap, f"Bid not found: {self.log.id(bid_id)}.")
        ensure(bid.state == BidStates.BID_SENT, f"Unexpected bid state {bid.state}")
        offer = self.queryOne(Offer, cursor, {"offer_id": bid.offer_id})
        ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")
        self.ensureHeaderSigned(msg, offer, bid.protocol_version)
        ensure(msg["to"] == bid.bid_addr, "Received on incorrect address")
        ensure(msg["from"] == offer.addr_from, "Sent from incorrect address")

        ci_evm = self.ci(laz_swap.evm_coin)
        ci_script = _scriptInterface(self, offer)
        ensure(
            ci_evm.usesLazLock(msg_data.contract_address, msg_data.token_address),
            "Accept names another LazLock contract or token",
        )
        ensure(ci_evm.isValidAddress(msg_data.evm_addr), "Invalid maker EVM address")
        ensure(
            not _anyBlocked(self, ci_evm, (msg_data.evm_addr,)),
            "Maker EVM address is blocklisted",
        )
        secret_pk = bytes(msg_data.secret_pubkey)
        ensure(
            len(secret_pk) == 33 and ci_script.verifyPubkey(secret_pk),
            "Invalid maker adaptor public key Y",
        )

        we_are_evm: bool = weAreEvmSide(self, offer, bid)
        peer_is_evm: bool = not we_are_evm
        peer_pk: bytes = _verifyPeerKey(
            ci_script, msg_data.pk_maker, msg_data.pk_proof, peer_is_evm, offer.offer_id
        )

        laz_swap.secret_pubkey = secret_pk
        if peer_is_evm:
            ensure(
                ci_script.isValidTxoDest(bytes(msg_data.script_dest)),
                "Invalid maker script payout destination",
            )
            laz_swap.evm_pk = peer_pk
            laz_swap.evm_owner_addr = msg_data.evm_addr
            laz_swap.evm_script_dest = bytes(msg_data.script_dest)
        else:
            laz_swap.script_pk = peer_pk
            laz_swap.evm_to_addr = msg_data.evm_addr
            laz_swap.gas_request = int(msg_data.gas_request or 0)

        ensure(laz_swap.evm_pk != laz_swap.script_pk, "Duplicate script pubkey")
        ensure(
            laz_swap.evm_owner_addr.lower() != laz_swap.evm_to_addr.lower(),
            "LazLock owner and recipient addresses must be distinct",
        )

        # In case the maker's lock message arrived just ahead of or alongside the accept
        if laz_swap.evm_lock_tx_id is not None or laz_swap.b_lock_tx_id is not None:
            if laz_swap.b_lock_tx_id is not None:
                _validateIncomingScriptLock(self, offer, bid, laz_swap, cursor)
            bid.setState(BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED)
        else:
            bid.setState(BidStates.BID_ACCEPTED)
        bid.in_progress = 1
        self.saveBidInSession(bid.bid_id, bid, cursor, laz_swap, save_in_progress=offer)
        self.log.info(f"Received EVM_LAZLOCK_BID_ACCEPT_LF {self.log.id(bid_id)}")
    finally:
        self.closeDB(cursor)


def _checkPeerMsgAddrs(msg, offer, bid) -> None:
    addr_from: str = offer.addr_from if bid.was_sent else bid.bid_addr
    addr_to: str = bid.bid_addr if bid.was_sent else offer.addr_from
    ensure(msg["to"] == addr_to, "Received on incorrect address")
    ensure(msg["from"] == addr_from, "Sent from incorrect address")


def processEvmLazLockEvm(self, msg) -> None:
    """Script payer: receive `(lock_tx_id, time_evm, salt)` from the EVM payer."""
    self.log.debug(f"Processing EVM<->CLTV EVM lock msg {self.log.id(msg['msgid'])}")
    msg_data = EvmLazLockEvmMessage(init_all=False)
    msg_data.from_bytes(self.getSmsgMsgBytes(msg))
    ensure(len(msg_data.bid_msg_id) == 28, "Bad bid_msg_id length")
    bid_id = msg_data.bid_msg_id
    ensure(len(msg_data.lock_tx_id) == 32, "Bad EVM lock_tx_id length")
    ensure(len(msg_data.salt) == 32, "Bad LazLock salt length")
    ensure(0 < int(msg_data.time_evm) < (1 << 64), "Invalid time_evm")

    cursor = self.openDB()
    try:
        bid, laz_swap = self.getXmrBidFromSession(cursor, bid_id, EvmLazLockSwap)
        ensure(bid and laz_swap, f"Bid not found: {self.log.id(bid_id)}.")
        offer = self.queryOne(Offer, cursor, {"offer_id": bid.offer_id})
        ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")
        self.ensureHeaderSigned(msg, offer, bid.protocol_version)
        ensure(not weAreEvmSide(self, offer, bid), "EVM lock msg sent to EVM payer")
        _checkPeerMsgAddrs(msg, offer, bid)
        ensure(laz_swap.evm_lock_tx_id is None, "EVM lock already recorded")

        case_a: bool = evmIsOfferFrom(self, offer)
        if case_a:
            ensure(
                bid.state in (BidStates.BID_SENT, BidStates.BID_ACCEPTED),
                f"Unexpected bid state for Case A EVM lock: {bid.state}",
            )
        else:
            ensure(
                bid.state == BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED,
                f"Unexpected bid state for Case B EVM lock: {bid.state}",
            )

        laz_swap.evm_lock_tx_id = bytes(msg_data.lock_tx_id)
        laz_swap.time_evm = int(msg_data.time_evm)
        laz_swap.salt = bytes(msg_data.salt)
        self.logBidEvent(bid_id, EventLogTypes.EVM_LOCK_TX_SEEN, "", cursor)

        if case_a and bid.state == BidStates.BID_ACCEPTED:
            bid.setState(BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED)
            self.swaps_in_progress[bid_id] = (bid, offer)
        elif not case_a:
            bid.setState(BidStates.XMR_SWAP_NOSCRIPT_COIN_LOCKED)
            self.swaps_in_progress[bid_id] = (bid, offer)
        self.saveBidInSession(bid_id, bid, cursor, laz_swap)
        self.log.info(f"Received EVM_LAZLOCK_EVM_LOCK {self.log.id(bid_id)}")
    finally:
        self.closeDB(cursor)


def _validateIncomingScriptLock(
    self, offer, bid, laz_swap: EvmLazLockSwap, cursor
) -> None:
    """EVM payer: verify the script-coin lock tx, CLTV script, fee bounds, and adaptor sig."""
    ci_script = _scriptInterface(self, offer)
    _, script_amount = swapAmounts(self, offer, bid)
    time_script: int = int(laz_swap.time_script)
    claim_fee: int = int(laz_swap.claim_fee)
    adaptor_sig: bytes = bytes(laz_swap.adaptor_sig)
    tx_bytes: bytes = bytes(laz_swap.script_lock_tx)

    lock_script = buildCltvLockScript(laz_swap.script_pk, laz_swap.evm_pk, time_script)
    tx = ci_script.loadTx(tx_bytes)
    lock_txid: bytes = ci_script.getTxid(tx)
    p2wsh_dest = ci_script.getScriptDest(lock_script)
    vout = findOutput(tx, p2wsh_dest)
    ensure(vout is not None, "CLTV P2WSH output not found in script lock tx")
    ensure(
        int(tx.vout[vout].nValue) == script_amount,
        f"Script lock output amount mismatch: {tx.vout[vout].nValue} != {script_amount}",
    )

    # Reject abusive claim fees (cap at 20% of locked amount and 20x local estimate)
    max_reasonable_fee: int = max(
        scriptClaimFee(ci_script) * 20,
        min(script_amount // 5, 100_000),
    )
    ensure(
        0 < claim_fee <= max_reasonable_fee and claim_fee < script_amount,
        f"Unacceptable script claim fee: {claim_fee}",
    )

    unsigned_claim = buildUnsignedCltvClaimTx(
        ci_script,
        lock_txid,
        vout,
        script_amount,
        claim_fee,
        laz_swap.evm_script_dest,
    )
    sighash: bytes = ci_script.swapSignatureHash(
        lock_script, unsigned_claim, 0, script_amount
    )
    ensure(
        ecdsa_adaptor.verify(
            adaptor_sig, laz_swap.script_pk, sighash, laz_swap.secret_pubkey
        ),
        "Script claim ECDSA adaptor signature failed verification",
    )

    # Watch P2WSH address so RPC / Electrum can track confirmations
    p2wsh_addr: str = ci_script.encodeScriptDest(p2wsh_dest)
    try:
        ci_script.importWatchOnlyAddress(p2wsh_addr, "bid")
    except Exception as e:
        self.log.debug(f"Watch-only import for {p2wsh_addr}: {e}")

    _recordScriptLockSwapTx(self, bid, laz_swap, lock_txid, vout, tx_bytes, 0, cursor)


def processEvmLazLockScript(self, msg) -> None:
    """EVM payer: receive `(script_lock_tx, time_script, claim_fee, adaptor_sig)`."""
    self.log.debug(f"Processing EVM<->CLTV script lock msg {self.log.id(msg['msgid'])}")
    msg_data = EvmLazLockScriptMessage(init_all=False)
    msg_data.from_bytes(self.getSmsgMsgBytes(msg))
    ensure(len(msg_data.bid_msg_id) == 28, "Bad bid_msg_id length")
    bid_id = msg_data.bid_msg_id
    ensure(
        len(msg_data.adaptor_sig) == ecdsa_adaptor.ADAPTOR_SIG_LEN,
        "Invalid adaptor signature length",
    )
    ensure(len(msg_data.script_lock_tx) > 0, "Missing script_lock_tx")

    cursor = self.openDB()
    try:
        bid, laz_swap = self.getXmrBidFromSession(cursor, bid_id, EvmLazLockSwap)
        ensure(bid and laz_swap, f"Bid not found: {self.log.id(bid_id)}.")
        offer = self.queryOne(Offer, cursor, {"offer_id": bid.offer_id})
        ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")
        self.ensureHeaderSigned(msg, offer, bid.protocol_version)
        ensure(weAreEvmSide(self, offer, bid), "Script lock msg sent to script payer")
        _checkPeerMsgAddrs(msg, offer, bid)
        ensure(laz_swap.b_lock_tx_id is None, "Script lock already recorded")

        case_a: bool = evmIsOfferFrom(self, offer)
        if case_a:
            ensure(
                bid.state == BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED,
                f"Unexpected bid state for Case A script lock: {bid.state}",
            )
            margin: int = int(self._sc_lock_release_min_margin)
            ensure(
                int(laz_swap.time_evm) - int(msg_data.time_script) >= 2 * margin,
                "Script CLTV timeout too close to EVM refund timeout",
            )
        else:
            ensure(
                bid.state in (BidStates.BID_SENT, BidStates.BID_ACCEPTED),
                f"Unexpected bid state for Case B script lock: {bid.state}",
            )

        laz_swap.script_lock_tx = bytes(msg_data.script_lock_tx)
        laz_swap.time_script = int(msg_data.time_script)
        laz_swap.claim_fee = int(msg_data.claim_fee)
        laz_swap.adaptor_sig = bytes(msg_data.adaptor_sig)

        if bid.state != BidStates.BID_SENT:
            _validateIncomingScriptLock(self, offer, bid, laz_swap, cursor)
            self.logBidEvent(bid_id, EventLogTypes.LOCK_TX_B_SEEN, "", cursor)
            if case_a:
                bid.setState(BidStates.XMR_SWAP_NOSCRIPT_COIN_LOCKED)
            else:
                bid.setState(BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED)
            self.swaps_in_progress[bid_id] = (bid, offer)
        self.saveBidInSession(bid_id, bid, cursor, laz_swap)
        self.log.info(f"Received EVM_LAZLOCK_SCRIPT_LOCK {self.log.id(bid_id)}")
    finally:
        self.closeDB(cursor)


def processEvmLazLockDecline(self, msg) -> None:
    """EVM payer: receive an EIP-712 `Decline(lock_id)` signature for immediate early refund."""
    self.log.debug(f"Processing EVM<->CLTV decline msg {self.log.id(msg['msgid'])}")
    msg_data = EvmLazLockDeclineMessage(init_all=False)
    msg_data.from_bytes(self.getSmsgMsgBytes(msg))
    ensure(len(msg_data.bid_msg_id) == 28, "Bad bid_msg_id length")
    ensure(len(msg_data.decline_sig) == 65, "Invalid 65-byte decline signature")
    bid_id = msg_data.bid_msg_id

    cursor = self.openDB()
    try:
        bid, laz_swap = self.getXmrBidFromSession(cursor, bid_id, EvmLazLockSwap)
        ensure(bid and laz_swap, f"Bid not found: {self.log.id(bid_id)}.")
        offer = self.queryOne(Offer, cursor, {"offer_id": bid.offer_id})
        ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")
        self.ensureHeaderSigned(msg, offer, bid.protocol_version)
        ensure(weAreEvmSide(self, offer, bid), "Decline msg sent to script payer")
        _checkPeerMsgAddrs(msg, offer, bid)
        ensure(laz_swap.evm_lock_tx_id is not None, "No EVM lock to decline")
        ensure(
            laz_swap.b_spend_tx_id is None,
            "Script lock already claimed; ignoring decline",
        )

        contract = _contract(self, laz_swap)
        terms = _termsForSwap(self, offer, bid, laz_swap)
        digest = contract.decline_digest(contract.lock_id(terms))
        signer = recover_eip712_signer(digest, bytes(msg_data.decline_sig))
        ensure(
            signer.lower() == laz_swap.evm_to_addr.lower(),
            "Decline signature is not from Terms.decliner",
        )
        laz_swap.decline_sig = bytes(msg_data.decline_sig)
        self.saveBidInSession(bid_id, bid, cursor, laz_swap)
        _queueAction(
            self,
            bid_id,
            ActionTypes.DECLINE_EVM_LAZLOCK,
            "Refunding declined LazLock escrow",
            cursor,
        )
    finally:
        self.closeDB(cursor)


# --- on-chain verification & witness lookup ----------------------------------


def _verifyConfirmedEvmLock(
    self, offer, bid, laz_swap: EvmLazLockSwap
) -> tuple[bool, tuple, bytes]:
    """Script payer: verify `LazLock` receipt, `Locked` event, depth, and `HELD` state.

    Returns `(confirmed, terms, lock_id)`. Raises `ValueError` on forged terms or
    reverted lock tx, `TemporaryError` while unmined.
    """
    ci_evm = self.ci(laz_swap.evm_coin)
    receipt = ci_evm.rpc.get_receipt(laz_swap.evm_lock_tx_id)
    if receipt is None:
        raise TemporaryError("LazLock receipt not available yet")
    ensure(receipt["status"] == 1, "LazLock tx reverted")
    contract = _contract(self, laz_swap)
    terms = _termsForSwap(self, offer, bid, laz_swap)
    lock_id: bytes = contract.lock_id(terms)
    ev_id, _ = contract.locked_event(receipt)
    ensure(ev_id == lock_id, "LazLock receipt locked different Terms")

    depth: int = ci_evm.rpc.get_block_number() - receipt["blockNumber"] + 1
    if depth < ci_evm.blocks_confirmed:
        return False, terms, lock_id
    state: int = contract.state(lock_id, _evmConfirmedHeight(self, laz_swap))
    if state != HELD:
        return False, terms, lock_id
    ensure(
        not _anyBlocked(
            self,
            ci_evm,
            (contract.address, laz_swap.evm_owner_addr, laz_swap.evm_to_addr),
        ),
        "Address on EVM blocklist",
    )
    return True, terms, lock_id


def _scriptLockDepth(self, offer, bid: Bid, laz_swap: EvmLazLockSwap, cursor) -> int:
    """Return current confirmation depth of `laz_swap.b_lock_tx_id` (`0` if unconfirmed)."""
    ci_script = _scriptInterface(self, offer)
    _, script_amount = swapAmounts(self, offer, bid)
    lock_script = buildCltvLockScript(
        laz_swap.script_pk, laz_swap.evm_pk, laz_swap.time_script
    )
    p2wsh_addr: str = ci_script.encodeScriptDest(ci_script.getScriptDest(lock_script))
    info = ci_script.getLockTxHeight(
        laz_swap.b_lock_tx_id,
        p2wsh_addr,
        script_amount,
        bid.chain_b_height_start or 0,
        find_index=True,
        vout=int(laz_swap.script_lock_vout),
    )
    if info is None:
        return 0
    depth: int = int(info.get("depth", 0) or 0)
    height: int = int(info.get("height", 0) or 0)
    if height > 0 and (bid.xmr_b_lock_tx is None or not bid.xmr_b_lock_tx.chain_height):
        _recordScriptLockSwapTx(
            self,
            bid,
            laz_swap,
            laz_swap.b_lock_tx_id,
            laz_swap.script_lock_vout,
            laz_swap.script_lock_tx,
            height,
            cursor,
        )
        self.saveBidInSession(bid.bid_id, bid, cursor, laz_swap)
        self.commitDB()
    return depth


def _findRawScriptTx(self, ci_script, txid: bytes, start_height: int) -> bytes | None:
    """Locate raw transaction `txid` (including witness) in mempool or confirmed blocks."""
    txid_hex: str = txid.hex()
    # 1. Mempool (or Electrum / txindex RPC)
    try:
        raw_hex = ci_script.getMempoolTx(txid)
        if raw_hex:
            return bytes.fromhex(raw_hex)
    except Exception:
        pass
    # 2. Watch-only / local RPC wallet (populated via importWatchOnlyAddress)
    if not ci_script.useBackend() and hasattr(ci_script, "rpc_wallet_watch"):
        for w_rpc in (ci_script.rpc_wallet_watch, ci_script.rpc_wallet):
            try:
                wtx = w_rpc("gettransaction", [txid_hex, True])
                if wtx and wtx.get("hex"):
                    return bytes.fromhex(wtx["hex"])
            except Exception:
                pass
    # 3. Non-txindex RPC block scan from lock height when gettxout reports output spent
    if not ci_script.useBackend() and hasattr(ci_script, "rpc"):
        try:
            tip: int = ci_script.getChainHeight()
            lo: int = max(1, int(start_height or 1))
            for h in range(tip, lo - 1, -1):
                bhash: str = ci_script.rpc("getblockhash", [h])
                blk = ci_script.rpc("getblock", [bhash, 1])
                if txid_hex in blk.get("tx", ()):
                    raw_hex = ci_script.rpc(
                        "getrawtransaction", [txid_hex, False, bhash]
                    )
                    if raw_hex:
                        return bytes.fromhex(raw_hex)
        except Exception:
            pass
    return None


def _tryExtractSecretFromScriptClaim(
    self, offer, bid: Bid, laz_swap: EvmLazLockSwap, cursor
) -> bytes | None:
    """Case A script payer: inspect mempool/chain for the EVM payer's claim tx and recover `y`."""
    ci_script = _scriptInterface(self, offer)
    _, script_amount = swapAmounts(self, offer, bid)
    unsigned_claim = buildUnsignedCltvClaimTx(
        ci_script,
        laz_swap.b_lock_tx_id,
        laz_swap.script_lock_vout,
        script_amount,
        laz_swap.claim_fee,
        laz_swap.evm_script_dest,
    )
    claim_txid: bytes = ci_script.getTxid(unsigned_claim)
    start_h: int = (
        bid.xmr_b_lock_tx.chain_height
        if bid.xmr_b_lock_tx and bid.xmr_b_lock_tx.chain_height
        else (bid.chain_b_height_start or 1)
    )
    raw_tx: bytes | None = _findRawScriptTx(self, ci_script, claim_txid, start_h)
    if raw_tx is None:
        return None
    tx = ci_script.loadTx(raw_tx)
    if not tx.wit.vtxinwit or len(tx.wit.vtxinwit[0].scriptWitness.stack) < 5:
        return None
    stack = tx.wit.vtxinwit[0].scriptWitness.stack
    sig_script = bytes(stack[1])
    if len(sig_script) < 9:
        return None
    y: bytes = ecdsa_adaptor.recover_der(
        sig_script[:-1], laz_swap.adaptor_sig, laz_swap.secret_pubkey
    )
    ensure(
        secret_address(y).lower() == point_address(laz_swap.secret_pubkey).lower(),
        "Recovered scalar does not match LazLock secret address",
    )
    laz_swap.secret_key = y
    laz_swap.b_spend_tx_id = claim_txid
    if bid.xmr_b_lock_tx is not None:
        bid.xmr_b_lock_tx.spend_txid = claim_txid
        bid.xmr_b_lock_tx.setState(TxStates.TX_REDEEMED)
        self.add(bid.xmr_b_lock_tx, cursor, upsert=True)
    self.logBidEvent(bid.bid_id, EventLogTypes.LOCK_TX_B_SPEND_TX_SEEN, "", cursor)
    return y


# --- queued actions ----------------------------------------------------------


def sendLazLockEvm(self, bid_id: bytes, cursor) -> None:
    """EVM payer (maker in Case A, bidder in Case B): approve ERC-20 if needed + `LazLock.lock(Terms)`."""
    bid, laz_swap = self.getXmrBidFromSession(cursor, bid_id, EvmLazLockSwap)
    ensure(bid and laz_swap, f"Bid not found: {self.log.id(bid_id)}.")
    if laz_swap.evm_lock_tx_id is not None:
        return
    offer = self.queryOne(Offer, cursor, {"offer_id": bid.offer_id})
    ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")

    ci_evm = self.ci(laz_swap.evm_coin)
    ci_script = _scriptInterface(self, offer)
    contract = _contract(self, laz_swap)
    evm_amount_bsx, _ = swapAmounts(self, offer, bid)
    token_amount: int = ci_evm.toLazLockUnits(evm_amount_bsx)
    duration: int = int(offer.lock_value)
    margin: int = int(self._sc_lock_release_min_margin)
    case_a: bool = evmIsOfferFrom(self, offer)

    if laz_swap.salt is None:
        laz_swap.salt = _deterministicSalt(bid_id, laz_swap.contract_count)
    if laz_swap.time_evm is None:
        now_evm: int = _evmChainTime(self, laz_swap)
        now_joint: int = _jointNow(self, laz_swap, ci_script)
        if case_a:
            laz_swap.time_evm = now_joint + 2 * duration
        else:
            ensure(
                int(laz_swap.time_script) - now_joint >= duration + 2 * margin,
                "Too little time remaining on script CLTV lock to lock EVM",
            )
            laz_swap.time_evm = now_evm + duration
            ensure(
                int(laz_swap.time_script) - int(laz_swap.time_evm) >= 2 * margin,
                "EVM lock timeout too close to script CLTV timeout",
            )
        self.saveBidInSession(bid_id, bid, cursor, laz_swap)
        self.commitDB()

    sent_before: bool = (
        self.countBidEvents(bid, EventLogTypes.EVM_LOCK_TX_SENT, cursor) > 0
    )
    if not sent_before and ci_evm.signedHandle(bid_id, "lock") is None:
        ci_script.checkSwapChain()
        if _anyBlocked(
            self,
            ci_evm,
            (contract.address, laz_swap.evm_owner_addr, laz_swap.evm_to_addr),
        ):
            raise TemporaryError("LazLock not sent: an address is blocklisted")
        ensureLazLockFunds(self, laz_swap.evm_coin, evm_amount_bsx, bid_id)

    # 1. Ensure ERC-20 allowance covers `token_amount` (reset partial non-zero allowance first for USDT compatibility)
    if ci_evm.signedHandle(bid_id, "lock") is None:
        allowance: int = contract.token_allowance(
            laz_swap.token_address, ci_evm.account.address
        )
        try:
            if 0 < allowance < token_amount:
                ci_evm.sendTx(
                    lambda tx_nonce: contract.sign_approve(
                        ci_evm.account, laz_swap.token_address, 0, tx_nonce
                    ),
                    "approve_zero",
                    bid_id,
                )
                allowance = 0
            if allowance < token_amount:
                approve_receipt = ci_evm.sendTx(
                    lambda tx_nonce: contract.sign_approve(
                        ci_evm.account,
                        laz_swap.token_address,
                        token_amount,
                        tx_nonce,
                    ),
                    "approve",
                    bid_id,
                )
                laz_swap.evm_approve_tx_id = bytes(approve_receipt["transactionHash"])
                ci_evm.recordTx(
                    laz_swap.evm_approve_tx_id,
                    "approve",
                    0,
                    approve_receipt,
                    to_addr=laz_swap.token_address,
                    bid_id=bid_id,
                    cursor=cursor,
                )
                self.saveBidInSession(bid_id, bid, cursor, laz_swap)
                self.commitDB()
        except ReceiptTimeout:
            raise TemporaryError("ERC-20 approve tx not mined yet")
        except EthRpcError as e:
            raise TemporaryError(f"ERC-20 approve tx failed: {e}")

    # 2. Call `LazLock.lock(Terms)`
    terms = _termsForSwap(self, offer, bid, laz_swap)
    lock_id: bytes = contract.lock_id(terms)
    try:
        ci_evm.sendTx(
            lambda tx_nonce: contract.sign_lock(ci_evm.account, terms, tx_nonce),
            "lock",
            bid_id,
            wait=False,
            error_decoder=contract.decode_error,
        )
        if not sent_before:
            self.logBidEvent(bid_id, EventLogTypes.EVM_LOCK_TX_SENT, "", cursor)
            self.commitDB()
        receipt = ci_evm.sendTx(
            lambda tx_nonce: contract.sign_lock(ci_evm.account, terms, tx_nonce),
            "lock",
            bid_id,
            error_decoder=contract.decode_error,
        )
    except ReceiptTimeout:
        raise TemporaryError("LazLock lock tx not mined yet")
    except EthRpcError as e:
        raise TemporaryError(f"LazLock lock tx failed: {e}")

    if (
        ci_evm.rpc.get_block_number() - receipt["blockNumber"] + 1
        < ci_evm.blocks_confirmed
    ):
        raise TemporaryError("LazLock lock tx not confirmed yet")

    ev_id, _ = contract.locked_event(receipt)
    ensure(ev_id == lock_id, "LazLock Locked event id mismatch")
    laz_swap.evm_lock_tx_id = bytes(receipt["transactionHash"])
    ci_evm.recordTx(
        laz_swap.evm_lock_tx_id,
        "lock",
        -evm_amount_bsx,
        receipt,
        to_addr=contract.address,
        bid_id=bid_id,
        cursor=cursor,
    )
    self.logBidEvent(bid_id, EventLogTypes.EVM_LOCK_TX_PUBLISHED, "", cursor)

    msg_buf = EvmLazLockEvmMessage()
    msg_buf.bid_msg_id = bid_id
    msg_buf.lock_tx_id = laz_swap.evm_lock_tx_id
    msg_buf.time_evm = int(laz_swap.time_evm)
    msg_buf.salt = bytes(laz_swap.salt)
    payload_hex = f"{MessageTypes.EVM_LAZLOCK_EVM_LOCK:02x}" + msg_buf.to_bytes().hex()
    addr_from = offer.addr_from if bid.was_received else bid.bid_addr
    addr_to = bid.bid_addr if bid.was_received else offer.addr_from
    self.sendMessage(
        addr_from,
        addr_to,
        payload_hex,
        self.getAcceptBidMsgValidTime(bid),
        cursor,
        linked_type=Concepts.BID,
        linked_id=bid_id,
        message_nets=bid.message_nets,
        header_signed=self.headerSignedForPeers(offer, bid),
    )

    if case_a:
        bid.setState(BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED)
    else:
        bid.setState(BidStates.XMR_SWAP_NOSCRIPT_COIN_LOCKED)
        if _dripDue(laz_swap):
            _queueAction(
                self,
                bid_id,
                ActionTypes.SEND_EVM_LAZLOCK_DRIP,
                "Sending LazLock claim gas",
                cursor,
            )
    self.saveBidInSession(bid_id, bid, cursor, laz_swap, save_in_progress=offer)
    self.log.info(
        f"Sent LazLock escrow for bid {self.log.id(bid_id)} tx {laz_swap.evm_lock_tx_id.hex()}"
    )


def sendScriptCltvLock(self, bid_id: bytes, cursor) -> None:
    """Script payer (bidder in Case A, maker in Case B): publish P2WSH CLTV lock + adaptor sig."""
    bid, laz_swap = self.getXmrBidFromSession(cursor, bid_id, EvmLazLockSwap)
    ensure(bid and laz_swap, f"Bid not found: {self.log.id(bid_id)}.")
    if laz_swap.b_lock_tx_id is not None:
        return
    offer = self.queryOne(Offer, cursor, {"offer_id": bid.offer_id})
    ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")

    ci_script = _scriptInterface(self, offer)
    ci_script.checkSwapChain()
    _, script_amount = swapAmounts(self, offer, bid)
    duration: int = int(offer.lock_value)
    margin: int = int(self._sc_lock_release_min_margin)
    case_a: bool = evmIsOfferFrom(self, offer)
    now_joint: int = _jointNow(self, laz_swap, ci_script)

    if case_a:
        confirmed, terms, lock_id = _verifyConfirmedEvmLock(self, offer, bid, laz_swap)
        if not confirmed:
            self.log.debug(
                f"LazLock escrow for bid {self.log.id(bid_id)} not yet confirmed."
            )
            return
        if int(laz_swap.time_evm) - now_joint < duration + 2 * margin:
            self.log.warning(
                f"LazLock timeout too close for bid {self.log.id(bid_id)}; declining."
            )
            _sendDeclineAndFail(self, offer, bid, laz_swap, terms, lock_id, cursor)
            return

    if laz_swap.time_script is None:
        laz_swap.time_script = now_joint + (duration if case_a else 2 * duration)
        if case_a and int(laz_swap.time_script) > int(laz_swap.time_evm) - 2 * margin:
            laz_swap.time_script = int(laz_swap.time_evm) - 2 * margin
        laz_swap.claim_fee = scriptClaimFee(ci_script)
        self.saveBidInSession(bid_id, bid, cursor, laz_swap)
        self.commitDB()

    lock_script = buildCltvLockScript(
        laz_swap.script_pk, laz_swap.evm_pk, laz_swap.time_script
    )
    p2wsh_dest = ci_script.getScriptDest(lock_script)
    p2wsh_addr: str = ci_script.encodeScriptDest(p2wsh_dest)
    try:
        ci_script.importWatchOnlyAddress(p2wsh_addr, "bid")
    except Exception as e:
        self.log.debug(f"Watch-only import for {p2wsh_addr}: {e}")

    kv_key: str = f"lazlock_script_tx:{bid_id.hex()}"
    recorded_hex = self.getStringKV(kv_key, cursor)
    if recorded_hex is not None:
        signed_lock_tx = bytes.fromhex(recorded_hex)
    else:
        raw_rate, _ = ci_script.get_fee_rate(ci_script._conf_target)
        feerate: int = max(ci_script.make_int(raw_rate), 1000)
        tmpl: bytes = ci_script.createSCLockTx(script_amount, lock_script)
        funded: bytes = ci_script.fundSCLockTx(
            tmpl, feerate, bid_id=bid_id, cursor=cursor
        )
        signed_lock_tx = ci_script.signTxWithWallet(funded)
        if hasattr(self, "setStringKV"):
            self.setStringKV(kv_key, signed_lock_tx.hex(), cursor)
            self.commitDB()

    parsed_lock = ci_script.loadTx(signed_lock_tx)
    lock_vout = findOutput(parsed_lock, p2wsh_dest)
    ensure(lock_vout is not None, "Funded script lock tx missing CLTV P2WSH output")
    lock_txid: bytes = ci_script.getTxid(parsed_lock)

    unsigned_claim = buildUnsignedCltvClaimTx(
        ci_script,
        lock_txid,
        lock_vout,
        script_amount,
        laz_swap.claim_fee,
        laz_swap.evm_script_dest,
    )
    sighash: bytes = ci_script.swapSignatureHash(
        lock_script, unsigned_claim, 0, script_amount
    )
    adaptor_sig: bytes = ecdsa_adaptor.encrypt(
        laz_swap.script_k, laz_swap.secret_pubkey, sighash
    )
    ensure(
        ecdsa_adaptor.verify(
            adaptor_sig, laz_swap.script_pk, sighash, laz_swap.secret_pubkey
        ),
        "Local adaptor signature self-check failed",
    )

    try:
        published_hex = ci_script.publishTx(signed_lock_tx)
    except Exception as e:
        if not ci_script.isTxExistsError(str(e)):
            raise
        published_hex = lock_txid.hex()
    ensure(
        bytes.fromhex(published_hex) == lock_txid,
        "Published script lock txid mismatch",
    )
    if recorded_hex is not None:
        self.clearStringKV(kv_key, cursor)

    laz_swap.adaptor_sig = adaptor_sig
    _recordScriptLockSwapTx(
        self, bid, laz_swap, lock_txid, lock_vout, signed_lock_tx, 0, cursor
    )
    self.logBidEvent(bid_id, EventLogTypes.LOCK_TX_B_PUBLISHED, "", cursor)

    msg_buf = EvmLazLockScriptMessage()
    msg_buf.bid_msg_id = bid_id
    msg_buf.script_lock_tx = signed_lock_tx
    msg_buf.time_script = int(laz_swap.time_script)
    msg_buf.claim_fee = int(laz_swap.claim_fee)
    msg_buf.adaptor_sig = adaptor_sig
    payload_hex = (
        f"{MessageTypes.EVM_LAZLOCK_SCRIPT_LOCK:02x}" + msg_buf.to_bytes().hex()
    )
    addr_from = offer.addr_from if bid.was_received else bid.bid_addr
    addr_to = bid.bid_addr if bid.was_received else offer.addr_from
    self.sendMessage(
        addr_from,
        addr_to,
        payload_hex,
        self.getAcceptBidMsgValidTime(bid),
        cursor,
        linked_type=Concepts.BID,
        linked_id=bid_id,
        message_nets=bid.message_nets,
        header_signed=self.headerSignedForPeers(offer, bid),
    )

    bid.setState(
        BidStates.XMR_SWAP_NOSCRIPT_COIN_LOCKED
        if case_a
        else BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED
    )
    self.saveBidInSession(bid_id, bid, cursor, laz_swap, save_in_progress=offer)
    self.log.info(
        f"Published {ci_script.ticker_mainnet()} CLTV lock for bid {self.log.id(bid_id)} tx {lock_txid.hex()}"
    )


def sendLazLockGasDrip(self, bid_id: bytes, cursor) -> None:
    """EVM payer: send native claim gas to `evm_to_addr` once the peer's lock is confirmed."""
    bid, laz_swap = self.getXmrBidFromSession(cursor, bid_id, EvmLazLockSwap)
    ensure(bid and laz_swap, f"Bid not found: {self.log.id(bid_id)}.")
    if not _dripDue(laz_swap):
        return
    ci_evm = self.ci(laz_swap.evm_coin)
    rpc = ci_evm.rpc
    shortfall: int = ci_evm.lazLockDripGasCost() - rpc.get_balance(laz_swap.evm_to_addr)
    if shortfall <= 0 and ci_evm.signedHandle(bid_id, "gas_drip") is None:
        laz_swap.gas_request = 0
        self.saveBidInSession(bid_id, bid, cursor, laz_swap)
        return
    try:
        receipt = ci_evm.sendTx(
            lambda tx_nonce: rpc.sign_transfer(
                ci_evm.account.address,
                ci_evm.account.key,
                laz_swap.evm_to_addr,
                max(0, shortfall),
                tx_nonce,
            ),
            "gas_drip",
            bid_id,
        )
    except ReceiptTimeout:
        raise TemporaryError("LazLock gas drip not mined yet")
    except EthRpcError as e:
        raise TemporaryError(f"LazLock gas drip failed: {e}")
    laz_swap.gas_drip_txid = bytes(receipt["transactionHash"])
    ci_evm.recordTx(
        laz_swap.gas_drip_txid,
        "gas_drip",
        -ci_evm.fromWei(rpc.get_transaction(laz_swap.gas_drip_txid)["value"]),
        receipt,
        to_addr=laz_swap.evm_to_addr,
        bid_id=bid_id,
        cursor=cursor,
    )
    self.logBidEvent(bid_id, EventLogTypes.EVM_GAS_DRIP_TX_PUBLISHED, "", cursor)
    self.saveBidInSession(bid_id, bid, cursor, laz_swap)
    self.log.info(f"Sent LazLock claim gas for bid {self.log.id(bid_id)}")


def claimScriptCltvLock(self, bid_id: bytes, cursor) -> None:
    """EVM payer: adapt `adaptor_sig` with `y`, co-sign, and broadcast the script-coin claim tx."""
    bid, laz_swap = self.getXmrBidFromSession(cursor, bid_id, EvmLazLockSwap)
    ensure(bid and laz_swap, f"Bid not found: {self.log.id(bid_id)}.")
    if laz_swap.b_spend_tx_id is not None:
        return
    offer = self.queryOne(Offer, cursor, {"offer_id": bid.offer_id})
    ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")

    ci_script = _scriptInterface(self, offer)
    case_a: bool = evmIsOfferFrom(self, offer)
    margin: int = int(self._sc_lock_release_min_margin)
    if case_a:
        # Must not reveal y if the script payer's CLTV refund is about to open
        if _jointNow(self, laz_swap, ci_script) >= int(laz_swap.time_script) - margin:
            self.log.warning(
                f"Not claiming {ci_script.ticker_mainnet()} lock for bid {self.log.id(bid_id)}: "
                "CLTV refund window too close; waiting to refund LazLock."
            )
            return
    elif laz_swap.secret_key is None:
        contract = _contract(self, laz_swap)
        lock_id = contract.lock_id(_termsForSwap(self, offer, bid, laz_swap))
        y = contract.shown_key(lock_id, _evmConfirmedHeight(self, laz_swap))
        if y is None:
            raise TemporaryError("LazLock claim secret not confirmed yet")
        laz_swap.secret_key = y

    ensure(laz_swap.secret_key is not None, "Missing adaptor secret scalar y")
    _, script_amount = swapAmounts(self, offer, bid)
    lock_script = buildCltvLockScript(
        laz_swap.script_pk, laz_swap.evm_pk, laz_swap.time_script
    )
    unsigned_claim = buildUnsignedCltvClaimTx(
        ci_script,
        laz_swap.b_lock_tx_id,
        laz_swap.script_lock_vout,
        script_amount,
        laz_swap.claim_fee,
        laz_swap.evm_script_dest,
    )
    signed_claim = completeCltvClaimTx(
        ci_script,
        unsigned_claim,
        lock_script,
        script_amount,
        laz_swap.adaptor_sig,
        laz_swap.secret_key,
        laz_swap.evm_k,
        laz_swap.script_pk,
        laz_swap.evm_pk,
    )
    claim_txid: bytes = ci_script.getTxid(signed_claim)
    try:
        published = ci_script.publishTx(signed_claim)
    except Exception as e:
        if not ci_script.isTxExistsError(str(e)):
            raise
        published = claim_txid.hex()
    ensure(bytes.fromhex(published) == claim_txid, "Script claim txid mismatch")

    laz_swap.b_spend_tx_id = claim_txid
    if bid.xmr_b_lock_tx is not None:
        bid.xmr_b_lock_tx.spend_txid = claim_txid
        bid.xmr_b_lock_tx.setState(TxStates.TX_REDEEMED)
        self.add(bid.xmr_b_lock_tx, cursor, upsert=True)
    self.logBidEvent(bid_id, EventLogTypes.LOCK_TX_B_SPEND_TX_PUBLISHED, "", cursor)
    bid.setState(BidStates.SWAP_COMPLETED)
    self.saveBidInSession(bid_id, bid, cursor, laz_swap)
    self.commitDB()
    self.notify(NT.SWAP_COMPLETED, {"bid_id": bid_id.hex()})
    self.log.info(
        f"Claimed {ci_script.ticker_mainnet()} CLTV lock for bid {self.log.id(bid_id)} tx {claim_txid.hex()}"
    )


def claimLazLockEvm(self, bid_id: bytes, cursor) -> None:
    """Script payer: call `LazLock.claim(Terms, y)` to collect tokens (and reveal `y` in Case B)."""
    bid, laz_swap = self.getXmrBidFromSession(cursor, bid_id, EvmLazLockSwap)
    ensure(bid and laz_swap, f"Bid not found: {self.log.id(bid_id)}.")
    if laz_swap.evm_spend_tx_id is not None:
        return
    offer = self.queryOne(Offer, cursor, {"offer_id": bid.offer_id})
    ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")

    ensure(laz_swap.secret_key is not None, "Missing secret scalar y for LazLock claim")
    ci_evm = self.ci(laz_swap.evm_coin)
    contract = _contract(self, laz_swap)
    terms = _termsForSwap(self, offer, bid, laz_swap)
    lock_id: bytes = contract.lock_id(terms)

    state: int = contract.state(lock_id)
    if state == DONE:
        if contract.shown_key(lock_id) == laz_swap.secret_key:
            bid.setState(BidStates.SWAP_COMPLETED)
            self.saveBidInSession(bid_id, bid, cursor, laz_swap)
            self.commitDB()
            self.notify(NT.SWAP_COMPLETED, {"bid_id": bid_id.hex()})
        return
    if state != HELD:
        raise TemporaryError(f"LazLock state is {state}, expected HELD")

    case_a: bool = evmIsOfferFrom(self, offer)
    now_evm: int = _evmChainTime(self, laz_swap)
    margin: int = int(self._sc_lock_release_min_margin)
    if not case_a and now_evm >= int(laz_swap.time_evm) - margin:
        # Case B maker has not revealed y yet; decline/wait for CLTV refund instead of risking a race
        self.log.warning(
            f"Not claiming LazLock for bid {self.log.id(bid_id)}: timeout too close."
        )
        return
    if _dripDue(laz_swap) and ci_evm.rpc.get_balance(ci_evm.account.address) == 0:
        raise TemporaryError("Waiting for LazLock claim gas drip")

    uncapped_from: int = int(laz_swap.time_evm) - 2 * margin
    capped: bool = now_evm < uncapped_from
    try:
        receipt = ci_evm.sendTx(
            lambda tx_nonce: contract.sign_claim(
                ci_evm.account,
                terms,
                laz_swap.secret_key,
                tx_nonce,
                capped=capped,
            ),
            "claim",
            bid_id,
            bump_at=uncapped_from,
            error_decoder=contract.decode_error,
        )
    except ReceiptTimeout:
        self.log.info(f"LazLock claim for bid {self.log.id(bid_id)} not mined yet.")
        return
    except EthRpcError as e:
        raise TemporaryError(f"LazLock claim failed: {e}")

    laz_swap.evm_spend_tx_id = bytes(receipt["transactionHash"])
    ci_evm.recordTx(
        laz_swap.evm_spend_tx_id,
        "claim",
        swapAmounts(self, offer, bid)[0],
        receipt,
        to_addr=laz_swap.evm_to_addr,
        bid_id=bid_id,
        cursor=cursor,
    )
    self.logBidEvent(bid_id, EventLogTypes.EVM_LOCK_SPEND_TX_PUBLISHED, "", cursor)
    bid.setState(BidStates.SWAP_COMPLETED)
    self.saveBidInSession(bid_id, bid, cursor, laz_swap)
    self.commitDB()
    self.notify(NT.SWAP_COMPLETED, {"bid_id": bid_id.hex()})
    self.log.info(
        f"Claimed LazLock escrow for bid {self.log.id(bid_id)} tx {laz_swap.evm_spend_tx_id.hex()}"
    )


def refundLazLockEvm(self, bid_id: bytes, cursor) -> None:
    """EVM payer: call non-expiring `LazLock.refund(Terms)` once `confirmed_time > time_evm`."""
    bid, laz_swap = self.getXmrBidFromSession(cursor, bid_id, EvmLazLockSwap)
    ensure(bid and laz_swap, f"Bid not found: {self.log.id(bid_id)}.")
    offer = self.queryOne(Offer, cursor, {"offer_id": bid.offer_id})
    ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")

    ci_evm = self.ci(laz_swap.evm_coin)
    contract = _contract(self, laz_swap)
    terms = _termsForSwap(self, offer, bid, laz_swap)
    lock_id: bytes = contract.lock_id(terms)
    conf_height: int = _evmConfirmedHeight(self, laz_swap)
    state: int = contract.state(lock_id, conf_height)
    if state == DONE:
        # Either an external keyless watchtower refunded it, or peer claimed it (Case B)
        y = contract.shown_key(lock_id, conf_height)
        if y is not None and not evmIsOfferFrom(self, offer):
            laz_swap.secret_key = y
            bid.setState(BidStates.XMR_SWAP_SCRIPT_TX_REDEEMED)
            self.saveBidInSession(bid_id, bid, cursor, laz_swap, save_in_progress=offer)
            return
        bid.setState(BidStates.XMR_SWAP_FAILED_REFUNDED)
        self.saveBidInSession(bid_id, bid, cursor, laz_swap)
        return
    if _evmConfirmedTime(self, laz_swap) <= int(laz_swap.time_evm):
        return

    try:
        receipt = ci_evm.sendTx(
            lambda tx_nonce: contract.sign_refund(ci_evm.account, terms, tx_nonce),
            "refund",
            bid_id,
            error_decoder=contract.decode_error,
        )
    except ReceiptTimeout:
        self.log.info(f"LazLock refund for bid {self.log.id(bid_id)} not mined yet.")
        return
    except EthRpcError as e:
        raise TemporaryError(f"LazLock refund failed: {e}")

    laz_swap.evm_refund_tx_id = bytes(receipt["transactionHash"])
    ci_evm.recordTx(
        laz_swap.evm_refund_tx_id,
        "refund",
        swapAmounts(self, offer, bid)[0],
        receipt,
        to_addr=laz_swap.evm_owner_addr,
        bid_id=bid_id,
        cursor=cursor,
    )
    self.logBidEvent(bid_id, EventLogTypes.EVM_LOCK_REFUND_TX_PUBLISHED, "", cursor)
    bid.setState(BidStates.XMR_SWAP_FAILED_REFUNDED)
    self.saveBidInSession(bid_id, bid, cursor, laz_swap)
    self.log.info(
        f"Refunded LazLock escrow for bid {self.log.id(bid_id)} tx {laz_swap.evm_refund_tx_id.hex()}"
    )


def declineLazLockEvm(self, bid_id: bytes, cursor) -> None:
    """EVM payer: execute `LazLock.decline(Terms, decline_sig)` for instant early refund."""
    bid, laz_swap = self.getXmrBidFromSession(cursor, bid_id, EvmLazLockSwap)
    ensure(bid and laz_swap, f"Bid not found: {self.log.id(bid_id)}.")
    ensure(laz_swap.decline_sig is not None, "Missing decline signature")
    if laz_swap.b_spend_tx_id is not None:
        return
    offer = self.queryOne(Offer, cursor, {"offer_id": bid.offer_id})
    ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")

    ci_evm = self.ci(laz_swap.evm_coin)
    contract = _contract(self, laz_swap)
    terms = _termsForSwap(self, offer, bid, laz_swap)
    lock_id: bytes = contract.lock_id(terms)
    if contract.state(lock_id, _evmConfirmedHeight(self, laz_swap)) == DONE:
        if contract.shown_key(lock_id, _evmConfirmedHeight(self, laz_swap)) is None:
            bid.setState(BidStates.XMR_SWAP_FAILED_REFUNDED)
            self.saveBidInSession(bid_id, bid, cursor, laz_swap)
        return

    try:
        receipt = ci_evm.sendTx(
            lambda tx_nonce: contract.sign_decline(
                ci_evm.account, terms, laz_swap.decline_sig, tx_nonce
            ),
            "decline",
            bid_id,
            error_decoder=contract.decode_error,
        )
    except ReceiptTimeout:
        self.log.info(f"LazLock decline for bid {self.log.id(bid_id)} not mined yet.")
        return
    except EthRpcError as e:
        raise TemporaryError(f"LazLock decline failed: {e}")

    laz_swap.evm_refund_tx_id = bytes(receipt["transactionHash"])
    ci_evm.recordTx(
        laz_swap.evm_refund_tx_id,
        "decline",
        swapAmounts(self, offer, bid)[0],
        receipt,
        to_addr=laz_swap.evm_owner_addr,
        bid_id=bid_id,
        cursor=cursor,
    )
    self.logBidEvent(bid_id, EventLogTypes.EVM_LOCK_REFUND_TX_PUBLISHED, "", cursor)
    bid.setState(BidStates.XMR_SWAP_FAILED_REFUNDED)
    self.saveBidInSession(bid_id, bid, cursor, laz_swap)
    self.log.info(
        f"Declined and refunded LazLock escrow for bid {self.log.id(bid_id)} tx {laz_swap.evm_refund_tx_id.hex()}"
    )


def _sendDeclineAndFail(
    self, offer, bid, laz_swap: EvmLazLockSwap, terms, lock_id: bytes, cursor
) -> None:
    """Script payer (`decliner`): sign EIP-712 `Decline(lock_id)` and notify the EVM payer."""
    ci_evm = self.ci(laz_swap.evm_coin)
    contract = _contract(self, laz_swap)
    sig: bytes = sign_eip712(ci_evm.account.key, contract.decline_digest(lock_id))
    laz_swap.decline_sig = sig

    msg_buf = EvmLazLockDeclineMessage()
    msg_buf.bid_msg_id = bid.bid_id
    msg_buf.decline_sig = sig
    payload_hex = f"{MessageTypes.EVM_LAZLOCK_DECLINE:02x}" + msg_buf.to_bytes().hex()
    addr_from = offer.addr_from if bid.was_received else bid.bid_addr
    addr_to = bid.bid_addr if bid.was_received else offer.addr_from
    self.sendMessage(
        addr_from,
        addr_to,
        payload_hex,
        self.getAcceptBidMsgValidTime(bid),
        cursor,
        linked_type=Concepts.BID,
        linked_id=bid.bid_id,
        message_nets=bid.message_nets,
        header_signed=self.headerSignedForPeers(offer, bid),
    )
    if laz_swap.b_lock_tx_id is None:
        bid.setState(BidStates.XMR_SWAP_FAILED_NOTHING_TO_RECOVER)
    self.saveBidInSession(bid.bid_id, bid, cursor, laz_swap)


def refundScriptCltvLock(self, bid_id: bytes, cursor) -> None:
    """Script payer: broadcast non-expiring `OP_CHECKLOCKTIMEVERIFY` refund once `chain_mtp > time_script`."""
    bid, laz_swap = self.getXmrBidFromSession(cursor, bid_id, EvmLazLockSwap)
    ensure(bid and laz_swap, f"Bid not found: {self.log.id(bid_id)}.")
    if laz_swap.b_refund_tx_id is not None:
        return
    offer = self.queryOne(Offer, cursor, {"offer_id": bid.offer_id})
    ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")

    case_a: bool = evmIsOfferFrom(self, offer)
    if (
        case_a
        and _tryExtractSecretFromScriptClaim(self, offer, bid, laz_swap, cursor)
        is not None
    ):
        bid.setState(BidStates.XMR_SWAP_SCRIPT_TX_REDEEMED)
        self.saveBidInSession(bid_id, bid, cursor, laz_swap, save_in_progress=offer)
        _queueAction(
            self,
            bid_id,
            ActionTypes.CLAIM_EVM_LAZLOCK,
            "Claiming LazLock escrow",
            cursor,
        )
        return

    ci_script = _scriptInterface(self, offer)
    if not isCltvRefundMature(ci_script, laz_swap.time_script):
        return

    _, script_amount = swapAmounts(self, offer, bid)
    lock_script = buildCltvLockScript(
        laz_swap.script_pk, laz_swap.evm_pk, laz_swap.time_script
    )
    kv_key: str = f"lazlock_script_refund:{bid_id.hex()}"
    recorded_hex = self.getStringKV(kv_key, cursor)
    if recorded_hex is not None:
        signed_refund = bytes.fromhex(recorded_hex)
    else:
        _, refund_dest = _allocScriptDest(
            self, ci_script, bid_id, TxTypes.XMR_SWAP_B_LOCK_REFUND, cursor
        )
        signed_refund = buildSignedCltvRefundTx(
            ci_script,
            laz_swap.b_lock_tx_id,
            laz_swap.script_lock_vout,
            lock_script,
            script_amount,
            laz_swap.time_script,
            scriptRefundFee(ci_script),
            refund_dest,
            laz_swap.script_k,
            laz_swap.script_pk,
        )
        if hasattr(self, "setStringKV"):
            self.setStringKV(kv_key, signed_refund.hex(), cursor)
            self.commitDB()

    refund_txid: bytes = ci_script.getTxid(signed_refund)
    try:
        published = (
            ci_script.publishRefundTx(signed_refund)
            if hasattr(ci_script, "publishRefundTx")
            else ci_script.publishTx(signed_refund)
        )
    except Exception as e:
        if not ci_script.isTxExistsError(str(e)):
            # Check if the EVM payer's claim beat the refund in Case A
            if (
                case_a
                and _tryExtractSecretFromScriptClaim(self, offer, bid, laz_swap, cursor)
                is not None
            ):
                bid.setState(BidStates.XMR_SWAP_SCRIPT_TX_REDEEMED)
                self.saveBidInSession(
                    bid_id, bid, cursor, laz_swap, save_in_progress=offer
                )
                return
            raise TemporaryError(f"CLTV refund broadcast deferred: {e}")
        published = refund_txid.hex()

    ensure(bytes.fromhex(published) == refund_txid, "CLTV refund txid mismatch")
    if recorded_hex is not None:
        self.clearStringKV(kv_key, cursor)
    laz_swap.b_refund_tx_id = refund_txid
    if bid.xmr_b_lock_tx is not None:
        bid.xmr_b_lock_tx.spend_txid = refund_txid
        bid.xmr_b_lock_tx.setState(TxStates.TX_REFUNDED)
        self.add(bid.xmr_b_lock_tx, cursor, upsert=True)
    self.logBidEvent(bid_id, EventLogTypes.LOCK_TX_B_REFUND_TX_PUBLISHED, "", cursor)
    bid.setState(BidStates.XMR_SWAP_FAILED_REFUNDED)
    self.saveBidInSession(bid_id, bid, cursor, laz_swap)
    self.log.info(
        f"Refunded {ci_script.ticker_mainnet()} CLTV lock for bid {self.log.id(bid_id)} tx {refund_txid.hex()}"
    )


# --- bid-state driver --------------------------------------------------------


def _checkEvmSideEnded(self, offer, bid, laz_swap: EvmLazLockSwap, cursor) -> bool:
    """EVM payer: inspect `LazLock` state for external refund, decline, or Case B claim."""
    if laz_swap.evm_lock_tx_id is None:
        return False
    contract = _contract(self, laz_swap)
    terms = _termsForSwap(self, offer, bid, laz_swap)
    lock_id: bytes = contract.lock_id(terms)
    conf_height: int = _evmConfirmedHeight(self, laz_swap)
    state: int = contract.state(lock_id, conf_height)
    if state == DONE:
        y = contract.shown_key(lock_id, conf_height)
        if y is not None and not evmIsOfferFrom(self, offer):
            laz_swap.secret_key = y
            bid.setState(BidStates.XMR_SWAP_SCRIPT_TX_REDEEMED)
            self.saveBidInSession(
                bid.bid_id, bid, cursor, laz_swap, save_in_progress=offer
            )
            self.commitDB()
            return True
        if y is None:
            bid.setState(BidStates.XMR_SWAP_FAILED_REFUNDED)
            self.saveBidInSession(bid.bid_id, bid, cursor, laz_swap)
            self.commitDB()
            return True
    if laz_swap.decline_sig is not None and laz_swap.b_spend_tx_id is None:
        _queueAction(
            self,
            bid.bid_id,
            ActionTypes.DECLINE_EVM_LAZLOCK,
            "Refunding declined LazLock escrow",
            cursor,
        )
        return True
    if state == HELD and _evmConfirmedTime(self, laz_swap) > int(laz_swap.time_evm):
        _queueAction(
            self,
            bid.bid_id,
            ActionTypes.REFUND_EVM_LAZLOCK,
            "Refunding expired LazLock escrow",
            cursor,
        )
        return True
    return False


def checkEvmLazLockBidState(self, bid_id: bytes, bid, offer) -> bool:
    """Poll and advance an in-progress `EVM_CLTV_SWAP` bid; True removes it from `swaps_in_progress`."""
    cursor = self.openDB()
    try:
        laz_swap = self.queryOne(EvmLazLockSwap, cursor, {"bid_id": bid.bid_id})
        ensure(laz_swap, f"EVM<->CLTV swap not found: {self.log.id(bid.bid_id)}.")

        state = BidStates(bid.state)
        if state in _TERMINAL_STATES:
            return True

        case_a: bool = evmIsOfferFrom(self, offer)
        we_are_evm: bool = weAreEvmSide(self, offer, bid)
        ci_script = _scriptInterface(self, offer)

        # 1. BID_ACCEPTED: maker locks first (EVM in Case A, script in Case B)
        if state == BidStates.BID_ACCEPTED:
            if weAreMaker(bid):
                if case_a:
                    _queueAction(
                        self,
                        bid_id,
                        ActionTypes.SEND_EVM_LAZLOCK,
                        "Sending LazLock escrow",
                        cursor,
                    )
                else:
                    _queueAction(
                        self,
                        bid_id,
                        ActionTypes.SEND_SCRIPT_CLTV_LOCK,
                        f"Sending {ci_script.ticker_mainnet()} CLTV lock",
                        cursor,
                    )
            return False

        # 2. First lock sent (Case A: EVM locked; Case B: script locked)
        if state == BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED:
            if case_a:
                if we_are_evm:
                    _checkEvmSideEnded(self, offer, bid, laz_swap, cursor)
                else:
                    if bid.debug_ind == DebugTypes.BID_STOP_AFTER_COIN_A_LOCK:
                        bid.setState(BidStates.BID_STALLED_FOR_TEST)
                        _debugTweak(self, bid, cursor)
                        self.saveBidInSession(bid_id, bid, cursor, laz_swap)
                        return False
                    contract = _contract(self, laz_swap)
                    terms = _termsForSwap(self, offer, bid, laz_swap)
                    lock_id = contract.lock_id(terms)
                    if (
                        contract.state(lock_id, _evmConfirmedHeight(self, laz_swap))
                        == DONE
                    ):
                        bid.setState(BidStates.XMR_SWAP_FAILED_REFUNDED)
                        self.saveBidInSession(bid_id, bid, cursor, laz_swap)
                        self.commitDB()
                        return True
                    _queueAction(
                        self,
                        bid_id,
                        ActionTypes.SEND_SCRIPT_CLTV_LOCK,
                        f"Sending {ci_script.ticker_mainnet()} CLTV lock",
                        cursor,
                    )
            else:
                # Case B: maker locked script coin; bidder waits for confirmations then locks EVM
                if we_are_evm:
                    if bid.debug_ind == DebugTypes.BID_STOP_AFTER_COIN_A_LOCK:
                        bid.setState(BidStates.BID_STALLED_FOR_TEST)
                        _debugTweak(self, bid, cursor)
                        self.saveBidInSession(bid_id, bid, cursor, laz_swap)
                        return False
                    depth = _scriptLockDepth(self, offer, bid, laz_swap, cursor)
                    if depth >= ci_script.blocks_confirmed:
                        self.logBidEvent(
                            bid_id, EventLogTypes.LOCK_TX_B_CONFIRMED, "", cursor
                        )
                        _queueAction(
                            self,
                            bid_id,
                            ActionTypes.SEND_EVM_LAZLOCK,
                            "Sending LazLock escrow",
                            cursor,
                        )
                    elif isCltvRefundMature(ci_script, laz_swap.time_script):
                        bid.setState(BidStates.XMR_SWAP_FAILED_NOTHING_TO_RECOVER)
                        self.saveBidInSession(bid_id, bid, cursor, laz_swap)
                        self.commitDB()
                        return True
                else:
                    # Maker waiting for bidder's EVM lock; refund script coin once CLTV opens
                    if isCltvRefundMature(ci_script, laz_swap.time_script):
                        _queueAction(
                            self,
                            bid_id,
                            ActionTypes.REFUND_SCRIPT_CLTV_LOCK,
                            f"Refunding {ci_script.ticker_mainnet()} CLTV lock",
                            cursor,
                        )
            return False

        # 3. Both locks published (`XMR_SWAP_NOSCRIPT_COIN_LOCKED` / `XMR_SWAP_LOCK_RELEASED`)
        if state in (
            BidStates.XMR_SWAP_NOSCRIPT_COIN_LOCKED,
            BidStates.XMR_SWAP_LOCK_RELEASED,
        ):
            if case_a:
                if we_are_evm:
                    if _checkEvmSideEnded(self, offer, bid, laz_swap, cursor):
                        return BidStates(bid.state) in _TERMINAL_STATES
                    if state == BidStates.XMR_SWAP_NOSCRIPT_COIN_LOCKED:
                        depth = _scriptLockDepth(self, offer, bid, laz_swap, cursor)
                        if depth < ci_script.blocks_confirmed:
                            return False
                        self.logBidEvent(
                            bid_id, EventLogTypes.LOCK_TX_B_CONFIRMED, "", cursor
                        )
                        bid.setState(BidStates.XMR_SWAP_LOCK_RELEASED)
                        self.saveBidInSession(
                            bid_id, bid, cursor, laz_swap, save_in_progress=offer
                        )
                        self.commitDB()
                    if _dripDue(laz_swap):
                        _queueAction(
                            self,
                            bid_id,
                            ActionTypes.SEND_EVM_LAZLOCK_DRIP,
                            "Sending LazLock claim gas",
                            cursor,
                        )
                    if bid.debug_ind == DebugTypes.DONT_RELEASE_COIN_A_LOCK:
                        _debugTweak(self, bid, cursor)
                        return False
                    margin = int(self._sc_lock_release_min_margin)
                    if (
                        _jointNow(self, laz_swap, ci_script)
                        < int(laz_swap.time_script) - margin
                    ):
                        _queueAction(
                            self,
                            bid_id,
                            ActionTypes.CLAIM_SCRIPT_CLTV_LOCK,
                            f"Claiming {ci_script.ticker_mainnet()} CLTV lock",
                            cursor,
                        )
                else:
                    # Case A script payer: watch for maker's script claim witness (mempool or block)
                    if (
                        _tryExtractSecretFromScriptClaim(
                            self, offer, bid, laz_swap, cursor
                        )
                        is not None
                    ):
                        bid.setState(BidStates.XMR_SWAP_SCRIPT_TX_REDEEMED)
                        self.saveBidInSession(
                            bid_id, bid, cursor, laz_swap, save_in_progress=offer
                        )
                        self.commitDB()
                        _queueAction(
                            self,
                            bid_id,
                            ActionTypes.CLAIM_EVM_LAZLOCK,
                            "Claiming LazLock escrow",
                            cursor,
                        )
                    elif isCltvRefundMature(ci_script, laz_swap.time_script):
                        _queueAction(
                            self,
                            bid_id,
                            ActionTypes.REFUND_SCRIPT_CLTV_LOCK,
                            f"Refunding {ci_script.ticker_mainnet()} CLTV lock",
                            cursor,
                        )
            else:
                # Case B: maker is script payer (claims EVM first), bidder is EVM payer (reads y from LazLock)
                if we_are_evm:
                    if _dripDue(laz_swap):
                        _queueAction(
                            self,
                            bid_id,
                            ActionTypes.SEND_EVM_LAZLOCK_DRIP,
                            "Sending LazLock claim gas",
                            cursor,
                        )
                    _checkEvmSideEnded(self, offer, bid, laz_swap, cursor)
                    if BidStates(bid.state) == BidStates.XMR_SWAP_SCRIPT_TX_REDEEMED:
                        _queueAction(
                            self,
                            bid_id,
                            ActionTypes.CLAIM_SCRIPT_CLTV_LOCK,
                            f"Claiming {ci_script.ticker_mainnet()} CLTV lock",
                            cursor,
                        )
                else:
                    confirmed, terms, lock_id = _verifyConfirmedEvmLock(
                        self, offer, bid, laz_swap
                    )
                    if confirmed:
                        margin = int(self._sc_lock_release_min_margin)
                        now_evm = _evmChainTime(self, laz_swap)
                        if (
                            int(laz_swap.time_evm) - now_evm >= margin
                            and int(laz_swap.time_script) - int(laz_swap.time_evm)
                            >= margin
                        ):
                            if state != BidStates.XMR_SWAP_LOCK_RELEASED:
                                bid.setState(BidStates.XMR_SWAP_LOCK_RELEASED)
                                self.saveBidInSession(
                                    bid_id,
                                    bid,
                                    cursor,
                                    laz_swap,
                                    save_in_progress=offer,
                                )
                                self.commitDB()
                            if bid.debug_ind == DebugTypes.BID_DONT_SPEND_COIN_A_LOCK:
                                _debugTweak(self, bid, cursor)
                            else:
                                _queueAction(
                                    self,
                                    bid_id,
                                    ActionTypes.CLAIM_EVM_LAZLOCK,
                                    "Claiming LazLock escrow",
                                    cursor,
                                )
                        elif laz_swap.decline_sig is None:
                            _sendDeclineAndFail(
                                self, offer, bid, laz_swap, terms, lock_id, cursor
                            )
                    if isCltvRefundMature(ci_script, laz_swap.time_script):
                        _queueAction(
                            self,
                            bid_id,
                            ActionTypes.REFUND_SCRIPT_CLTV_LOCK,
                            f"Refunding {ci_script.ticker_mainnet()} CLTV lock",
                            cursor,
                        )
            return BidStates(bid.state) in _TERMINAL_STATES

        # 4. First claim seen (`XMR_SWAP_SCRIPT_TX_REDEEMED`): complete the second claim
        if state == BidStates.XMR_SWAP_SCRIPT_TX_REDEEMED:
            if we_are_evm:
                _queueAction(
                    self,
                    bid_id,
                    ActionTypes.CLAIM_SCRIPT_CLTV_LOCK,
                    f"Claiming {ci_script.ticker_mainnet()} CLTV lock",
                    cursor,
                )
            else:
                _queueAction(
                    self,
                    bid_id,
                    ActionTypes.CLAIM_EVM_LAZLOCK,
                    "Claiming LazLock escrow",
                    cursor,
                )
            return False

        return False
    finally:
        self.closeDB(cursor)
