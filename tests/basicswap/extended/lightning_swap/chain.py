"""Regtest-only Bitcoin/Bitcoin Blake2b leg of the Lightning swap experiment."""

from dataclasses import dataclass
from decimal import Decimal
from hashlib import sha256

from basicswap.chainparams import Coins
from basicswap.interface.btc.btc import BTCInterface
from basicswap.protocols.atomic_swap_1 import buildContractScript
from basicswap.script import OpCodes


@dataclass(frozen=True)
class ChainHTLC:
    ci: BTCInterface
    payment_hash: bytes
    claim_pubkey: bytes
    refund_pubkey: bytes
    refund_height: int
    amount_sat: int

    def __post_init__(self):
        if self.ci._network != "regtest" or self.ci.coin_type() not in (
            Coins.BTC,
            Coins.XBT,
        ):
            raise ValueError("Only BTC and XBT regtest are supported")
        if len(self.payment_hash) != 32 or self.amount_sat <= 0:
            raise ValueError("Invalid payment hash or contract amount")
        if not 0 < self.refund_height < 500_000_000:
            raise ValueError("Expected an absolute block height for the refund")
        if self.claim_pubkey == self.refund_pubkey or not all(
            len(key) == 33 and self.ci.verifyPubkey(key)
            for key in (self.claim_pubkey, self.refund_pubkey)
        ):
            raise ValueError("Expected distinct compressed public keys")

    @property
    def script(self) -> bytes:
        return bytes(
            buildContractScript(
                self.refund_height,
                self.payment_hash,
                self.ci.getPubkeyHash(self.claim_pubkey),
                self.ci.getPubkeyHash(self.refund_pubkey),
                op_lock=OpCodes.OP_CHECKLOCKTIMEVERIFY,
            )
        )

    @property
    def address(self) -> str:
        return self.ci.encodeScriptDest(self.ci.getScriptDest(self.script))

    def verify_funding(self, rpc, txid: str, vout: int, min_conf: int = 1):
        """Check a named outpoint against negotiated terms using the local regtest node."""
        if min_conf < 1 or rpc("getblockchaininfo", [])["chain"] != "regtest":
            raise ValueError("Expected a regtest node and confirmed funding")
        output = rpc("gettxout", [txid, vout, True])
        if (
            output is None
            # This prototype accepts standard wallet-funded outputs. A freshly
            # mined coinbase could satisfy min_conf but remain unspendable.
            or output["coinbase"]
            or output["confirmations"] < min_conf
            or output["scriptPubKey"]["hex"] != self.ci.getScriptDest(self.script).hex()
            or self.ci.make_int(format(Decimal(str(output["value"])), "f"))
            != self.amount_sat
        ):
            raise ValueError(
                "Contract funding missing, spent, underconfirmed or mismatched"
            )

    def _spend(self, unsigned_hex, key, selector):
        tx = bytes.fromhex(unsigned_hex)
        signature = self.ci.signTx(key, tx, 0, self.script, self.amount_sat)
        return self.ci.setTxSignature(
            tx, [signature, self.ci.getPubkey(key), *selector, self.script]
        ).hex()

    def _output_amount(self, fee_sat):
        if not 0 < fee_sat < self.amount_sat:
            raise ValueError("Fee must leave a positive output")
        return self.amount_sat - fee_sat

    def claim(self, txid, vout, destination, fee_sat, claim_key, preimage) -> str:
        if (
            len(preimage) != 32
            or sha256(preimage).digest() != self.payment_hash
            or self.ci.getPubkey(claim_key) != self.claim_pubkey
        ):
            raise ValueError("Claim does not match the contract")
        unsigned = self.ci.createRedeemTxn(
            {"txid": txid, "vout": vout}, destination, self._output_amount(fee_sat)
        )
        return self._spend(unsigned, claim_key, [preimage, b"\x01"])

    def refund(self, txid, vout, destination, fee_sat, refund_key) -> str:
        if self.ci.getPubkey(refund_key) != self.refund_pubkey:
            raise ValueError("Refund key does not match the contract")
        unsigned = self.ci.createRefundTxn(
            {"txid": txid, "vout": vout},
            destination,
            self._output_amount(fee_sat),
            self.refund_height,
            0xFFFFFFFE,
        )
        return self._spend(unsigned, refund_key, [b""])

    def claim_preimage(self, raw_hex, txid, vout) -> bytes:
        """Read the matching preimage. The caller verifies the transaction is mined."""
        tx = self.ci.loadTx(bytes.fromhex(raw_hex))
        for vin, witness in zip(tx.vin, tx.wit.vtxinwit):
            if vin.prevout.hash != int(txid, 16) or vin.prevout.n != vout:
                continue
            stack = witness.scriptWitness.stack
            if len(stack) != 5:
                break
            _, pubkey, preimage, branch, script = stack
            if (
                branch == b"\x01"
                and script == self.script
                and pubkey == self.claim_pubkey
                and len(preimage) == 32
                and sha256(preimage).digest() == self.payment_hash
            ):
                return preimage
            break
        raise ValueError("No matching claim for the contract outpoint")
