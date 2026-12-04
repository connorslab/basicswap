# -*- coding: utf-8 -*-
"""Hold invoices on a Bitcoin Blake2b LND regtest node."""

import hashlib
import json
import subprocess
import time
from collections.abc import Sequence
from dataclasses import dataclass

# Pin the disposable peers to this auto-cancel threshold. LND's expiry watcher
# cancels at current_height + hold_expiry_delta >= earliest_accepted_expiry.
LND_HOLD_EXPIRY_DELTA = 18


def _bytes32(value: bytes) -> bytes:
    if not isinstance(value, bytes) or len(value) != 32:
        raise ValueError("Expected exactly 32 bytes")
    return value


def _positive(value: int) -> int:
    if type(value) is not int or value <= 0:
        raise ValueError("Expected a positive integer")
    return value


@dataclass(frozen=True)
class HoldInvoice:
    state: str
    amount_msat: int
    accepted_msat: int
    settled_msat: int
    expiry_height: int | None  # Earliest expiry across accepted HTLCs.
    payment_request: str


class LndRegtest:
    def __init__(self, lncli_prefix: Sequence[str]):
        if not lncli_prefix or isinstance(lncli_prefix, (str, bytes)):
            raise ValueError("Supply an lncli argument list")
        self.command = [*lncli_prefix, "--network=regtest"]

    def _rpc(self, command: str, *args: str) -> dict:
        # Avoid echoing settlement preimages or connection arguments on failure.
        try:
            result = subprocess.run(
                [*self.command, command, *args],
                capture_output=True,
                timeout=30,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            raise RuntimeError(f"lncli {command} unavailable") from None
        if result.returncode:
            raise RuntimeError(f"lncli {command} failed (exit {result.returncode})")
        return json.loads(result.stdout)

    def _height(self) -> int:
        deadline = time.monotonic() + 15
        while True:
            info = self._rpc("getinfo")
            # The two forks use the same regtest genesis and BOLT11 prefix.
            feature = info.get("features", {}).get("512", {})
            if (
                info["chains"] != [{"chain": "bitcoin", "network": "regtest"}]
                or feature.get("name") != "blake2b"
                or feature.get("is_required") is not True
            ):
                raise ValueError("Expected a Bitcoin Blake2b regtest LND node")
            if info.get("synced_to_chain") is True:
                return _positive(info["block_height"])
            # A regtest miner can advance faster than LND's notification poll.
            # Wait for fresh observations without retrying any invoice mutation.
            if time.monotonic() >= deadline:
                raise ValueError("Regtest LND is behind its chain backend")
            time.sleep(0.25)

    def add_hold(
        self,
        payment_hash: bytes,
        amount_sat: int,
        cltv_delta: int = 120,
        expiry_seconds: int = 3600,
    ) -> str:
        encoded_hash = _bytes32(payment_hash).hex()
        _positive(amount_sat)
        _positive(cltv_delta)
        _positive(expiry_seconds)
        self._height()
        result = self._rpc(
            "addholdinvoice",
            f"--amt={amount_sat}",
            f"--cltv_expiry_delta={cltv_delta}",
            f"--expiry={expiry_seconds}",
            encoded_hash,
        )
        invoice = self.lookup(payment_hash)
        if (
            invoice.state != "OPEN"
            or invoice.amount_msat != amount_sat * 1000
            or not invoice.payment_request
            or invoice.payment_request != result["payment_request"]
        ):
            raise ValueError("Created invoice does not match the swap")
        return invoice.payment_request

    def lookup(self, payment_hash: bytes) -> HoldInvoice:
        encoded_hash = _bytes32(payment_hash).hex()
        self._height()
        data = self._rpc("lookupinvoice", encoded_hash)
        if data["r_hash"].lower() != encoded_hash or data.get("is_amp"):
            raise ValueError("LND returned an unexpected invoice")
        accepted = [part for part in data["htlcs"] if part["state"] == "ACCEPTED"]
        return HoldInvoice(
            data["state"],
            int(data["value_msat"]),
            sum(int(part["amt_msat"]) for part in accepted),
            sum(
                int(part["amt_msat"])
                for part in data["htlcs"]
                if part["state"] == "SETTLED"
            ),
            min((int(part["expiry_height"]) for part in accepted), default=None),
            data["payment_request"],
        )

    def require_held(
        self, payment_hash: bytes, amount_sat: int, min_blocks: int
    ) -> HoldInvoice:
        invoice = self.lookup(payment_hash)
        self._check_held(invoice, amount_sat, min_blocks)
        return invoice

    def require_swap_window(
        self,
        payment_hash: bytes,
        amount_sat: int,
        chain_rpc,
        refund_height: int,
        *,
        expect_xbt: bool,
        min_chain_blocks: int = 2,
        settlement_blocks: int = 12,
        max_ln_blocks_per_chain_block: int = 2,
    ) -> HoldInvoice:
        """Recheck before funding and again immediately before revealing a claim.

        The experiment controls mining on both regtest chains. Its budget assumes
        at most two XBT blocks per on-chain block by default; neither chain
        enforces that relative speed. A stalled chain invalidates this assumption.
        """
        chain = chain_rpc("getblockchaininfo", [])
        if (
            chain["chain"] != "regtest"
            or chain["initialblockdownload"]
            or chain["blocks"] != chain["headers"]
        ):
            raise ValueError("Expected a synchronized regtest chain")
        info = chain_rpc("getdeploymentinfo", [])
        # A pre-activation Blake2b daemon still identifies its deployment.
        if not isinstance(info, dict) or ("blake2b" in info) is not expect_xbt:
            raise ValueError("On-chain node does not match the negotiated coin")
        if expect_xbt:
            deployment = info["blake2b"]
            if (
                not isinstance(deployment, dict)
                or deployment.get("active") is not True
                or type(deployment.get("height")) is not int
                or not 0 <= deployment["height"] <= chain["blocks"]
            ):
                raise ValueError("On-chain node does not match the negotiated coin")
        remaining = _positive(refund_height) - _positive(chain["blocks"])
        if remaining < _positive(min_chain_blocks):
            raise ValueError("Too few on-chain blocks remain before refund")
        # At tip == refund_height a CLTV refund can enter the *next* block.
        # The earliest held HTLC must survive that block and the recovery margin.
        ln_blocks = (
            (remaining + 1) * _positive(max_ln_blocks_per_chain_block)
            + LND_HOLD_EXPIRY_DELTA
            + _positive(settlement_blocks)
        )
        return self.require_held(payment_hash, amount_sat, ln_blocks)

    def _check_held(self, invoice: HoldInvoice, amount_sat: int, min_blocks: int):
        expected = _positive(amount_sat) * 1000
        _positive(min_blocks)
        if (
            invoice.state != "ACCEPTED"
            or invoice.amount_msat != expected
            or invoice.accepted_msat != expected
            or invoice.expiry_height is None
            or invoice.expiry_height - self._height() < min_blocks
        ):
            raise ValueError("Invoice is not held for the exact amount and deadline")

    def settle(
        self, payment_hash: bytes, preimage: bytes, amount_sat: int, min_blocks: int
    ) -> HoldInvoice:
        if hashlib.sha256(_bytes32(preimage)).digest() != _bytes32(payment_hash):
            raise ValueError("Preimage does not match payment hash")
        expected = _positive(amount_sat) * 1000
        _positive(min_blocks)
        invoice = self.lookup(payment_hash)
        if invoice.state != "SETTLED":
            self._check_held(invoice, amount_sat, min_blocks)
            self._rpc("settleinvoice", preimage.hex())
            invoice = self.lookup(payment_hash)
        if (
            invoice.state != "SETTLED"
            or invoice.settled_msat != expected
            or invoice.amount_msat != expected
        ):
            raise ValueError("Hold invoice did not settle for the exact amount")
        return invoice

    def cancel(self, payment_hash: bytes) -> HoldInvoice:
        invoice = self.lookup(payment_hash)
        if invoice.state == "CANCELED":
            return invoice
        if invoice.state not in ("OPEN", "ACCEPTED"):
            raise ValueError("Cannot cancel a terminal invoice")
        self._rpc("cancelinvoice", payment_hash.hex())
        invoice = self.lookup(payment_hash)
        if invoice.state != "CANCELED":
            raise ValueError("Hold invoice did not cancel")
        return invoice
