# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""
Wrapper around LazLock.sol for ERC-20 token adaptor-signature locks with
non-expiring keyless refunds.

A lock holds `t.amount` of `t.token` until either:
- `claim(t, y)` reveals the secp256k1 scalar `y` whose public point `Y = y*G`
  hashes to `t.secret`, recording `shown[id] = y`, emitting `Claimed(id, y)`,
  and paying `t.to` (recording `owed[token][to]` if the token refuses delivery
  so a frozen recipient cannot block the secret reveal),
- `refund(t)` is called by any account at `block.timestamp > t.time` (no expiry,
  no secret required), returning `t.amount` to `t.owner`, or
- `decline(t, sig)` is called with `t.decliner`'s EIP-712 signature for an
  early refund before `t.time`.
"""

from coincurve import PrivateKey, PublicKey

from basicswap.interface.evm.codec import (
    AbiDataTooShort,
    abi_decode,
    abi_encode,
    collapse_if_tuple,
    event_abi_to_log_topic,
    filter_abi_by_type,
    function_abi_to_4byte_selector,
    function_signature_to_4byte_selector,
    get_abi_input_types,
    get_abi_output_types,
    keccak,
    to_checksum_address,
)
from basicswap.interface.evm.swapcreator import ADDRESS_ZERO, load_abi
from basicswap.util import TemporaryError

NONE = 0
HELD = 1
DONE = 2
STATE_NAMES = {NONE: "NONE", HELD: "HELD", DONE: "DONE"}

SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

DOMAIN_TYPEHASH = keccak(
    b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
)
DEPOSIT_TYPEHASH = keccak(
    b"Deposit(address token,uint256 amount,address owner,address key,bytes32 salt)"
)
TERMS_TYPEHASH = keccak(
    b"Terms(address token,uint256 amount,address owner,address to,uint256 fee,"
    b"address feeTo,address secret,address decliner,uint64 time,bytes32 salt)"
)
OPEN_TYPEHASH = keccak(b"Open(bytes32 deposit,bytes32 lock)")
CANCEL_TYPEHASH = keccak(b"Cancel(bytes32 deposit)")
DECLINE_TYPEHASH = keccak(b"Decline(bytes32 lock)")

_NAME_HASH = keccak(b"LazLock")
_VERSION_HASH = keccak(b"1")

_SEL_BALANCE_OF = function_signature_to_4byte_selector("balanceOf(address)")
_SEL_ALLOWANCE = function_signature_to_4byte_selector("allowance(address,address)")
_SEL_APPROVE = function_signature_to_4byte_selector("approve(address,uint256)")
_SEL_DECIMALS = function_signature_to_4byte_selector("decimals()")


def point_address(pk_secp256k1: bytes) -> str:
    """EIP-55 Ethereum address of a compressed or uncompressed secp256k1 point Y."""
    xy: bytes = PublicKey(bytes(pk_secp256k1)).format(compressed=False)[1:]
    return to_checksum_address(keccak(xy)[12:])


def secret_address(secret_scalar: bytes | int) -> str:
    """EIP-55 Ethereum address of y*G, matching LazLock._pointAddress(y)."""
    if isinstance(secret_scalar, int):
        if secret_scalar <= 0 or secret_scalar >= SECP256K1_N:
            raise ValueError("Secret scalar out of secp256k1 range")
        key_bytes = secret_scalar.to_bytes(32, "big")
    else:
        key_bytes = bytes(secret_scalar)
        if len(key_bytes) != 32:
            raise ValueError("Secret scalar must be 32 bytes")
        y = int.from_bytes(key_bytes, "big")
        if y <= 0 or y >= SECP256K1_N:
            raise ValueError("Secret scalar out of secp256k1 range")
    return point_address(PublicKey.from_secret(key_bytes).format())


def sign_eip712(key_bytes: bytes, digest: bytes) -> bytes:
    """65-byte (r || s || v) signature with v in {27, 28} as LazLock._signer expects."""
    raw: bytes = PrivateKey(bytes(key_bytes)).sign_recoverable(
        bytes(digest), hasher=None
    )
    return raw[:64] + bytes((27 + raw[64],))


def recover_eip712_signer(digest: bytes, sig: bytes) -> str:
    """Recover the EIP-55 signer address of a 65-byte LazLock signature."""
    sig = bytes(sig)
    if len(sig) != 65 or sig[64] not in (27, 28):
        raise ValueError("Invalid 65-byte signature")
    rec = sig[:64] + bytes((sig[64] - 27,))
    pk = PublicKey.from_signature_and_message(rec, bytes(digest), hasher=None)
    return point_address(pk.format())


class LazLockContract:
    """Client wrapper for LazLock.sol and its ERC-20 token calls."""

    ABI = "lazlock"
    DEPOSIT_TYPE = "(address,uint256,address,address,bytes32)"
    TERMS_TYPE = "(address,uint256,address,address,uint256,address,address,address,uint64,bytes32)"

    # Measured on Arc mainnet (approve ~56k, lock ~102k, claim ~105k, refund ~78k)
    # with headroom for cold storage slots across ERC-20 implementations.
    APPROVE_GAS = 75000
    LOCK_GAS = 130000
    CLAIM_GAS = 130000
    REFUND_GAS = 100000
    DECLINE_GAS = 110000
    COLLECT_GAS = 90000

    def __init__(self, rpc_client, address: str, chain_id: int = None):
        self.rpc = rpc_client
        self.abi = load_abi(self.ABI)
        self.address = to_checksum_address(address)
        self.chain_id = (
            int(chain_id)
            if chain_id is not None
            else int(getattr(rpc_client, "_chain_id", 0) or 0)
        )
        self._functions = {
            e["name"]: e for e in filter_abi_by_type("function", self.abi)
        }
        self._events = {e["name"]: e for e in filter_abi_by_type("event", self.abi)}
        self._error_selectors = {
            function_abi_to_4byte_selector(e): e["name"]
            for e in filter_abi_by_type("error", self.abi)
        }

    def make_deposit(
        self,
        *,
        token: str,
        amount: int,
        owner: str,
        key: str,
        salt: bytes,
    ) -> tuple:
        salt = bytes(salt)
        if len(salt) != 32:
            raise ValueError("Deposit salt must be 32 bytes")
        if int(amount) <= 0:
            raise ValueError("Deposit amount must be positive")
        return (
            to_checksum_address(token),
            int(amount),
            to_checksum_address(owner),
            to_checksum_address(key),
            salt,
        )

    def make_terms(
        self,
        *,
        token: str,
        amount: int,
        owner: str,
        to: str,
        secret: str,
        time: int,
        salt: bytes,
        decliner: str = ADDRESS_ZERO,
        fee: int = 0,
        fee_to: str = ADDRESS_ZERO,
    ) -> tuple:
        salt = bytes(salt)
        if len(salt) != 32:
            raise ValueError("Terms salt must be 32 bytes")
        amount = int(amount)
        fee = int(fee)
        time = int(time)
        if amount <= 0 or fee < 0 or fee > amount:
            raise ValueError("Invalid LazLock Terms amount or fee")
        if time < 0 or time >= (1 << 64):
            raise ValueError("LazLock Terms time out of uint64 range")
        return (
            to_checksum_address(token),
            amount,
            to_checksum_address(owner),
            to_checksum_address(to),
            fee,
            to_checksum_address(fee_to),
            to_checksum_address(secret),
            to_checksum_address(decliner),
            time,
            salt,
        )

    def deposit_id(self, deposit: tuple) -> bytes:
        return keccak(
            abi_encode(
                ["bytes32", "address", "uint256", "address", "address", "bytes32"],
                [DEPOSIT_TYPEHASH, *deposit],
            )
        )

    def lock_id(self, terms: tuple) -> bytes:
        return keccak(
            abi_encode(
                [
                    "bytes32",
                    "address",
                    "uint256",
                    "address",
                    "address",
                    "uint256",
                    "address",
                    "address",
                    "address",
                    "uint64",
                    "bytes32",
                ],
                [TERMS_TYPEHASH, *terms],
            )
        )

    def domain_separator(self, chain_id: int = None) -> bytes:
        cid = self.chain_id if chain_id is None else int(chain_id)
        if cid <= 0:
            cid = int(self.rpc.chain_id())
            self.chain_id = cid
        return keccak(
            abi_encode(
                ["bytes32", "bytes32", "bytes32", "uint256", "address"],
                [DOMAIN_TYPEHASH, _NAME_HASH, _VERSION_HASH, cid, self.address],
            )
        )

    def digest(self, struct_hash: bytes, chain_id: int = None) -> bytes:
        return keccak(
            b"\x19\x01" + self.domain_separator(chain_id) + bytes(struct_hash)
        )

    def open_digest(
        self, deposit_id: bytes, lock_id: bytes, chain_id: int = None
    ) -> bytes:
        return self.digest(
            keccak(
                abi_encode(
                    ["bytes32", "bytes32", "bytes32"],
                    [OPEN_TYPEHASH, bytes(deposit_id), bytes(lock_id)],
                )
            ),
            chain_id,
        )

    def cancel_digest(self, deposit_id: bytes, chain_id: int = None) -> bytes:
        return self.digest(
            keccak(
                abi_encode(
                    ["bytes32", "bytes32"],
                    [CANCEL_TYPEHASH, bytes(deposit_id)],
                )
            ),
            chain_id,
        )

    def decline_digest(self, lock_id: bytes, chain_id: int = None) -> bytes:
        return self.digest(
            keccak(
                abi_encode(
                    ["bytes32", "bytes32"],
                    [DECLINE_TYPEHASH, bytes(lock_id)],
                )
            ),
            chain_id,
        )

    def encode_call(self, name: str, *args) -> bytes:
        fn = self._functions[name]
        return function_abi_to_4byte_selector(fn) + abi_encode(
            get_abi_input_types(fn), args
        )

    def call(self, name: str, *args, block="latest"):
        data: bytes = self.rpc.eth_call(
            self.address, self.encode_call(name, *args), block
        )
        try:
            result = abi_decode(get_abi_output_types(self._functions[name]), data)
        except AbiDataTooShort as e:
            raise TemporaryError(f"{name}: {e}")
        return result[0] if len(result) == 1 else result

    def events(self, receipt, name: str) -> list:
        event = self._events[name]
        topic: bytes = event_abi_to_log_topic(event)
        indexed = [i for i in event["inputs"] if i["indexed"]]
        plain = [i for i in event["inputs"] if not i["indexed"]]
        found = []
        for log in receipt["logs"]:
            if log["address"].lower() != self.address.lower() or log["topics"][:1] != [
                topic
            ]:
                continue
            try:
                values = [
                    abi_decode([collapse_if_tuple(i)], t)[0]
                    for i, t in zip(indexed, log["topics"][1:], strict=True)
                ]
                values += abi_decode([collapse_if_tuple(i) for i in plain], log["data"])
            except Exception:
                continue
            args = {}
            for i, value in zip(indexed + plain, values):
                if "components" in i:
                    value = dict(zip((c["name"] for c in i["components"]), value))
                args[i["name"]] = value
            found.append(args)
        return found

    def decode_error(self, data) -> str:
        try:
            raw = bytes.fromhex(data[2:]) if isinstance(data, str) else bytes(data)
            return self._error_selectors.get(raw[:4])
        except Exception:
            return None

    def verifies_contract(self) -> bool:
        """On-chain known-answer check of lockId and EIP-712 declineDigest."""
        sample = self.make_terms(
            token="0x0000000000000000000000000000000000000001",
            amount=1,
            owner="0x0000000000000000000000000000000000000002",
            to="0x0000000000000000000000000000000000000003",
            secret=secret_address(2),
            time=1,
            salt=b"\x11" * 32,
        )
        lid = self.lock_id(sample)
        return (
            self.call("NONE") == NONE
            and self.call("HELD") == HELD
            and self.call("DONE") == DONE
            and self.call("lockId", sample) == lid
            and self.call("declineDigest", lid) == self.decline_digest(lid)
        )

    # --- ERC-20 token calls ---

    def token_balance(self, token: str, who: str, block="latest") -> int:
        data = _SEL_BALANCE_OF + abi_encode(["address"], [who])
        raw = self.rpc.eth_call(to_checksum_address(token), data, block)
        try:
            return abi_decode(["uint256"], raw)[0]
        except AbiDataTooShort as e:
            raise TemporaryError(f"balanceOf: {e}")

    def token_allowance(
        self, token: str, owner: str, spender: str = None, block="latest"
    ) -> int:
        spender_addr = self.address if spender is None else to_checksum_address(spender)
        data = _SEL_ALLOWANCE + abi_encode(
            ["address", "address"], [owner, spender_addr]
        )
        raw = self.rpc.eth_call(to_checksum_address(token), data, block)
        try:
            return abi_decode(["uint256"], raw)[0]
        except AbiDataTooShort as e:
            raise TemporaryError(f"allowance: {e}")

    def token_decimals(self, token: str, block="latest") -> int:
        raw = self.rpc.eth_call(to_checksum_address(token), _SEL_DECIMALS, block)
        try:
            return abi_decode(["uint8"], raw)[0]
        except AbiDataTooShort as e:
            raise TemporaryError(f"decimals: {e}")

    def encode_approve(self, amount: int, spender: str = None) -> bytes:
        spender_addr = self.address if spender is None else to_checksum_address(spender)
        return _SEL_APPROVE + abi_encode(
            ["address", "uint256"], [spender_addr, int(amount)]
        )

    def sign_approve(
        self,
        account,
        token: str,
        amount: int,
        tx_nonce: int,
        spender: str = None,
        capped: bool = True,
    ):
        return self.rpc.sign_call(
            to_checksum_address(token),
            self.encode_approve(amount, spender),
            account.address,
            account.key,
            value=0,
            nonce=tx_nonce,
            capped=capped,
        )

    # --- LazLock transaction signers ---

    def _sign(self, data: bytes, account, tx_nonce: int, capped: bool = True) -> tuple:
        return self.rpc.sign_call(
            self.address,
            data,
            account.address,
            account.key,
            value=0,
            error_decoder=self.decode_error,
            nonce=tx_nonce,
            capped=capped,
        )

    def sign_deposit(self, account, deposit: tuple, tx_nonce: int):
        return self._sign(self.encode_call("deposit", deposit), account, tx_nonce)

    def sign_cancel(
        self, account, deposit: tuple, sig: bytes, tx_nonce: int, capped: bool = True
    ):
        return self._sign(
            self.encode_call("cancel", deposit, bytes(sig)),
            account,
            tx_nonce,
            capped=capped,
        )

    def sign_open(
        self, account, deposit: tuple, terms: tuple, sig: bytes, tx_nonce: int
    ):
        return self._sign(
            self.encode_call("open", deposit, terms, bytes(sig)), account, tx_nonce
        )

    def sign_lock(self, account, terms: tuple, tx_nonce: int):
        return self._sign(self.encode_call("lock", terms), account, tx_nonce)

    def sign_claim(
        self,
        account,
        terms: tuple,
        secret_scalar: bytes | int,
        tx_nonce: int,
        capped: bool = True,
    ):
        y = (
            secret_scalar
            if isinstance(secret_scalar, int)
            else int.from_bytes(bytes(secret_scalar), "big")
        )
        if y <= 0 or y >= SECP256K1_N:
            raise ValueError("Secret scalar out of secp256k1 range")
        return self._sign(
            self.encode_call("claim", terms, y), account, tx_nonce, capped=capped
        )

    def sign_refund(self, account, terms: tuple, tx_nonce: int, capped: bool = True):
        return self._sign(
            self.encode_call("refund", terms), account, tx_nonce, capped=capped
        )

    def sign_decline(
        self, account, terms: tuple, sig: bytes, tx_nonce: int, capped: bool = True
    ):
        return self._sign(
            self.encode_call("decline", terms, bytes(sig)),
            account,
            tx_nonce,
            capped=capped,
        )

    def sign_collect(self, account, token: str, to: str, tx_nonce: int):
        return self._sign(
            self.encode_call(
                "collect", to_checksum_address(token), to_checksum_address(to)
            ),
            account,
            tx_nonce,
        )

    # --- LazLock view & receipt readers ---

    def state(self, lock_or_deposit_id: bytes, block="latest") -> int:
        return int(self.call("state", bytes(lock_or_deposit_id), block=block))

    def state_name(self, lock_or_deposit_id: bytes, block="latest") -> str:
        return STATE_NAMES[self.state(lock_or_deposit_id, block=block)]

    def shown(self, lock_id: bytes, block="latest") -> int:
        return int(self.call("shown", bytes(lock_id), block=block))

    def shown_key(self, lock_id: bytes, block="latest") -> bytes | None:
        y: int = self.shown(lock_id, block=block)
        if y == 0:
            return None
        if y < 0 or y >= SECP256K1_N:
            raise TemporaryError("Invalid revealed LazLock scalar")
        return y.to_bytes(32, "big")

    def owed(self, token: str, to: str, block="latest") -> int:
        return int(
            self.call(
                "owed",
                to_checksum_address(token),
                to_checksum_address(to),
                block=block,
            )
        )

    def locked_event(self, receipt) -> tuple[bytes, dict]:
        ours = self.events(receipt, "Locked")
        if len(ours) != 1:
            raise ValueError(f"Expected one Locked event, found {len(ours)}")
        return ours[0]["id"], ours[0]["terms"]

    def claimed_event(self, receipt) -> tuple[bytes, int]:
        ours = self.events(receipt, "Claimed")
        if len(ours) != 1:
            raise ValueError(f"Expected one Claimed event, found {len(ours)}")
        return ours[0]["id"], int(ours[0]["y"])
