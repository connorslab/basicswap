# -*- coding: utf-8 -*-

# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Wire format and proof of work from Bitcoin Knots primitives/block.cpp (MIT)."""

from binascii import unhexlify
from hashlib import blake2b, sha256

from basicswap.interface.electrum_blockchain import (
    Blockchain,
    CHUNK_SIZE,
    HeaderNet,
    InvalidHeader,
    RequestCorrupted,
    deserialize_header,
)
from basicswap.interface.xbt.chainparams import FORK_HEIGHT, XBT_FORK_HASH


def tagged_hash(tag: str, data: bytes) -> bytes:
    prefix = sha256(tag.encode("ascii")).digest()
    return sha256(prefix + prefix + data).digest()


def extended_hash(raw: bytes) -> str:
    prev = raw[4:36][::-1]
    flags = raw[110]
    xor_key = raw[112:128]
    h1 = tagged_hash(
        "Bitcoin block header 1",
        raw[:4]
        + prev
        + raw[128:132]
        + raw[36:72]
        + bytes(1)
        + raw[72:76]
        + raw[108:110]
        + bytes(2)
        + raw[110:112]
        + tagged_hash("Bitcoin block hash PoW XOR key", xor_key),
    )
    hook = tagged_hash("Merge-mining hook", h1 + bytes(32) + raw[132:])
    inner = blake2b(bytes(4) + hook + raw[88:104], digest_size=32).digest()
    nonce = raw[76:84]
    time_offset = raw[104:108]
    nonce3 = raw[84:88]
    tail = nonce + time_offset + nonce3 + inner
    profile = flags & 3
    if profile == 0:
        hidden = tagged_hash("Bitcoin prevblock header, hashed", prev)
        payload = bytes(6) + hidden[6:] + tail
    elif profile == 1:
        payload = nonce + nonce3 + time_offset + inner + hook
    else:
        payload = bytes(48 if profile == 2 else 80) + hook + tail
    digest = blake2b(payload, digest_size=32).digest()
    if any(xor_key):
        mask = int.from_bytes(
            tagged_hash("Bitcoin block hash PoW XOR mask", xor_key), "big"
        )
        mask &= (1 << (256 - raw[111])) - 1
        digest = (int.from_bytes(digest, "big") ^ mask).to_bytes(32, "big")
    return digest.hex()


class XBTHeaderNet(HeaderNet):
    request_batch_size = 256

    def __init__(self, network, **kwargs):
        super().__init__(**kwargs)
        self.activation = {"mainnet": FORK_HEIGHT, "regtest": 1}[network]
        self.mainnet = network == "mainnet"
        self.no_retargeting = network == "regtest"

    @staticmethod
    def check_fork_header(raw: bytes) -> None:
        if len(raw) != 164 or extended_hash(raw) != XBT_FORK_HASH:
            raise InvalidHeader("Unexpected Bitcoin Blake2b fork checkpoint")

    def offset(self, height: int) -> int:
        return 80 * min(height, self.activation) + 164 * max(
            0, height - self.activation
        )

    def height_at_offset(self, offset: int) -> int:
        boundary = 80 * self.activation
        return min(offset, boundary) // 80 + max(0, offset - boundary) // 164

    def unpack_headers(self, response: dict, start: int) -> list[bytes]:
        if "headers" not in response:
            return super().unpack_headers(response, start)
        items = response["headers"]
        if not isinstance(items, list) or len(items) != response["count"]:
            raise RequestCorrupted("Invalid block.headers array")
        headers = []
        for height, item in enumerate(items, start):
            size = self.header_size(height)
            if not isinstance(item, str) or len(item) != 2 * size:
                raise RequestCorrupted("Invalid XBT header length")
            headers.append(unhexlify(item))
        return headers

    def decode_header(self, raw: bytes, height: int) -> dict:
        if len(raw) != self.header_size(height):
            raise InvalidHeader(f"Unexpected XBT header size at {height}")
        header = deserialize_header(raw[:80], height)
        if height < self.activation:
            return header
        if (
            not header["version"] & (1 << 31)
            or int.from_bytes(raw[128:132], "little", signed=True) != height
        ):
            raise InvalidHeader(f"Invalid XBT header version or height at {height}")
        digest = extended_hash(raw)
        if self.mainnet and height == self.activation and digest != XBT_FORK_HASH:
            raise InvalidHeader("Unexpected Bitcoin Blake2b fork checkpoint")
        if raw[110] & 4:
            header["timestamp"] = (
                header["timestamp"] + int.from_bytes(raw[104:108], "little")
            ) & 0xFFFFFFFF
        header.update(wire_header=raw, blake2b_hash=digest)
        return header

    def expected_target(self, height: int, epoch_target: int) -> int:
        if (
            self.mainnet
            and height >= self.activation
            and height // CHUNK_SIZE == self.activation // CHUNK_SIZE
        ):
            shifted = min(self.MAX_TARGET, epoch_target << 22)
            return Blockchain.bits_to_target(Blockchain.target_to_bits(shifted))
        return epoch_target

    def work_boundaries(self, start: int, end: int) -> tuple[int, ...]:
        if start < self.activation < end:
            return (start, self.activation, end)
        return (start, end)
