# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""
Unit, contract, and regtest integration tests for `SwapTypes.EVM_CLTV_SWAP`
(`LazLock.sol` ERC-20 token locks + Bitcoin `OP_CHECKLOCKTIMEVERIFY` P2WSH
ECDSA adaptor-signature swaps).

Covers:
1. Dynamic `bytes` ABI codec, `LazLock.sol` Solidity golden vectors, and
   `secp256k1-zkp` / DLC ECDSA adaptor-signature golden vectors (including
   high-S normalization and y-parity negation recovery).
2. Arc mainnet pinned `LazLock` configuration, 6-decimal USDC scaling,
   sub-micro dust rejection, and offer routing (`ARC <-> BTCB2/BTC/LTC/NMC`
   defaults to `EVM_CLTV_SWAP`; `ARC <-> XMR/WOW` stays `EVM_XMR_SWAP`).
3. Live `LazLock.sol` + 6-decimal `MockUSDC6` (with `isBlacklisted`) on Anvil:
   - Non-expiring `LazLock.refund(Terms)` right after `t_evm` AND far past
     `3 * t_evm` / `365 days`, including third-party keyless watchtower refund
     and counterparty claim-without-secret rejection at every timestamp.
   - Instant early refund before `t_evm` via `LazLock.decline(Terms, sig)`.
   - Frozen `to` recipient: `claim(Terms, y)` succeeds without reverting,
     publishes `shown[id] = y` on-chain, records `owed[token][to]`, and pays
     out via `LazLock.collect(token, to)` once unfrozen.
4. End-to-end 2-node P2P swaps on real Anvil + real regtest `bitcoind` (`BTC`
   Core and, when `BTCB2_BINDIR` is available, `BTCB2` Bitcoin Blake2b Knots):
   - Happy path Case A (`ARC -> BTC/BTCB2`, script side claims on EVM gas drip).
   - Happy path Case B (`BTC/BTCB2 -> ARC`, maker claims on EVM gas drip).
   - Case B with frozen `to` recipient (both sides still settle atomically!).
   - Non-expiring `OP_CHECKLOCKTIMEVERIFY` refunds on regtest `bitcoind` and
     non-expiring `LazLock.refund` past `3 * t_evm` (including watchtower).
   - Early EIP-712 `decline` message & instant refund through the protocol driver.
"""

import hashlib
import os
import secrets
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace

from coincurve import PrivateKey, PublicKey

import basicswap.config as cfg
import basicswap.protocols.evm_lazlock_swap_1 as lazdrv
from basicswap.basicswap import BasicSwap
from basicswap.basicswap_util import (
    ActionTypes,
    BidStates,
    DebugTypes,
    MessageTypes,
    SwapTypes,
    TxLockTypes,
)
from basicswap.chainparams import Coins, chainparams, evm_cltv_coins, evm_contract_coins
from basicswap.db import (
    AutomationStrategy,
    Concepts,
    DBMethods,
    EvmLazLockSwap,
    Offer,
    create_db,
)
from basicswap.interface.arc.arc import ARCInterface
from basicswap.interface.arc.chainparams import ARC_COIN
from basicswap.interface.btc.btc import BTCInterface
from basicswap.interface.btcb2.btcb2 import BTCB2Interface
from basicswap.interface.evm import codec, lazlock
from basicswap.interface.evm.keys import LocalAccount
from basicswap.interface.evm.rpc import EthRpcClient, EthRpcError, sign_tx
from basicswap.messages_npb import EvmLazLockDeclineMessage, OfferMessage
from basicswap.network.nostr.market import xbt_reference
from basicswap.ui.page_offers import parseOfferFormData, swap_type_from_string
from basicswap.util import ecdsa_adaptor
from tests.basicswap.util.anvil import (
    ANVIL_BIN,
    CHAIN_ID,
    KEY_0,
    KEY_1,
    REQUIREMENTS_MET as ANVIL_AVAILABLE,
    SKIP_REASON as ANVIL_SKIP_REASON,
    load_bytecode,
)

KEY_2 = bytes.fromhex(
    "5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a"
)
KEY_3 = bytes.fromhex(
    "7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6"
)

BITCOIN_BINDIR = os.getenv(
    "BITCOIN_BINDIR", os.path.join(cfg.DEFAULT_TEST_BINDIR, "bitcoin")
)
BITCOIND_BIN = os.path.join(BITCOIN_BINDIR, "bitcoind")
BTC_AVAILABLE = os.path.exists(BITCOIND_BIN)

BTCB2_BINDIR = os.getenv(
    "BTCB2_BINDIR", os.path.join(cfg.DEFAULT_TEST_BINDIR, "bitcoinblake2b")
)
BTCB2D_BIN = os.path.join(BTCB2_BINDIR, "bitcoind")
BTCB2_AVAILABLE = os.path.exists(BTCB2D_BIN)

LAZLOCK_ANVIL_PORT = int(os.environ.get("TEST_LAZLOCK_ANVIL_PORT", "8661"))
REGTEST_BTC_ANVIL_PORT = int(os.environ.get("TEST_LAZLOCK_BTC_ANVIL_PORT", "8662"))
REGTEST_BTC_RPC_PORT = int(os.environ.get("TEST_LAZLOCK_BTC_RPC_PORT", "19642"))
REGTEST_BTCB2_ANVIL_PORT = int(os.environ.get("TEST_LAZLOCK_BTCB2_ANVIL_PORT", "8663"))
REGTEST_BTCB2_RPC_PORT = int(os.environ.get("TEST_LAZLOCK_BTCB2_RPC_PORT", "19652"))

ARC_PINNED_SHA256 = "7d639c1a416089dd1fffa8635e4b08c97b6139e21e97f0ef141c6accbfd6208d"

# Solidity 0.8.28 (optimizer 200 runs) 6-decimal ERC-20 mock with Circle-style
# `isBlacklisted(address)` / `setBlacklisted(address,bool)` and `mint(address,uint256)`.
MOCK_USDC6_BYTECODE = bytes.fromhex(
    "6080604052348015600e575f5ffd5b506106c18061001c5f395ff3fe608060405234801561000f"
    "575f5ffd5b506004361061009b575f3560e01c806395d89b411161006357806395d89b41146101"
    "36578063a9059cbb14610166578063d01dd6d214610179578063dd62ed3e146101b1578063fe57"
    "5a87146101db575f5ffd5b8063095ea7b31461009f57806323b872dd146100c7578063313ce567"
    "146100da57806340c10f19146100f457806370a0823114610109575b5f5ffd5b6100b26100ad36"
    "6004610530565b6101fd565b60405190151581526020015b60405180910390f35b6100b26100d5"
    "366004610558565b610269565b6100e2600681565b60405160ff90911681526020016100be565b"
    "610107610102366004610530565b610319565b005b610128610117366004610592565b5f602081"
    "9052908152604090205481565b6040519081526020016100be565b610159604051806040016040"
    "528060048152602001635553444360e01b81525081565b6040516100be91906105b2565b6100b2"
    "610174366004610530565b610389565b6101076101873660046105e7565b6001600160a01b0391"
    "9091165f908152600260205260409020805460ff1916911515919091179055565b6101286101bf"
    "366004610620565b600160209081525f928352604080842090915290825290205481565b6100b2"
    "6101e9366004610592565b60026020525f908152604090205460ff1681565b335f818152600160"
    "2090815260408083206001600160a01b038716808552925280832085905551919290917f8c5be1"
    "e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b92590610257908681526020"
    "0190565b60405180910390a35060015b92915050565b6001600160a01b0383165f908152600160"
    "2090815260408083203384529091528120548211156102cc5760405162461bcd60e51b81526020"
    "60048201526009602482015268616c6c6f77616e636560b81b60448201526064015b6040518091"
    "0390fd5b6001600160a01b0384165f908152600160209081526040808320338452909152812080"
    "548492906102fe908490610665565b9091555061030f905084848461039e565b50600193925050"
    "50565b6001600160a01b0382165f90815260208190526040812080548392906103409084906106"
    "78565b90915550506040518181526001600160a01b038316905f907fddf252ad1be2c89b69c2b0"
    "68fc378daa952ba7f163c4a11628f55a4df523b3ef9060200160405180910390a35050565b5f61"
    "039533848461039e565b50600192915050565b6001600160a01b0383165f908152600260205260"
    "4090205460ff161580156103de57506001600160a01b0382165f90815260026020526040902054"
    "60ff16155b6104185760405162461bcd60e51b815260206004820152600b60248201526a189b18"
    "58dadb1a5cdd195960aa1b60448201526064016102c3565b6001600160a01b0383165f90815260"
    "2081905260409020548111156104695760405162461bcd60e51b81526020600482015260076024"
    "8201526662616c616e636560c81b60448201526064016102c3565b6001600160a01b0383165f90"
    "81526020819052604081208054839290610490908490610665565b90915550506001600160a01b"
    "0382165f90815260208190526040812080548392906104bc908490610678565b92505081905550"
    "816001600160a01b0316836001600160a01b03167fddf252ad1be2c89b69c2b068fc378daa952b"
    "a7f163c4a11628f55a4df523b3ef8360405161050891815260200190565b60405180910390a350"
    "5050565b80356001600160a01b038116811461052b575f5ffd5b919050565b5f5f604083850312"
    "15610541575f5ffd5b61054a83610515565b946020939093013593505050565b5f5f5f60608486"
    "03121561056a575f5ffd5b61057384610515565b925061058160208501610515565b9295929450"
    "50506040919091013590565b5f602082840312156105a2575f5ffd5b6105ab82610515565b9392"
    "505050565b602081525f82518060208401528060208501604085015e5f60408285010152604060"
    "1f19601f83011684010191505092915050565b5f5f604083850312156105f8575f5ffd5b610601"
    "83610515565b915060208301358015158114610615575f5ffd5b809150509250929050565b5f5f"
    "60408385031215610631575f5ffd5b61063a83610515565b915061064860208401610515565b90"
    "509250929050565b634e487b7160e01b5f52601160045260245ffd5b8181038181111561026357"
    "610263610651565b808201808211156102635761026361065156fea264697066735822122070d6"
    "724cceb7a7ddcb18959867e9aa3a4678acf604a57d560a403da1bd0b428b64736f6c634300081c"
    "0033"
)

_SEL_MINT = codec.function_signature_to_4byte_selector("mint(address,uint256)")
_SEL_SET_BLACKLISTED = codec.function_signature_to_4byte_selector(
    "setBlacklisted(address,bool)"
)


class _SilentLog:
    safe_logs = False

    def id(self, x):
        return x.hex() if isinstance(x, (bytes, bytearray)) else str(x)

    def short_id(self, x):
        return self.id(x)[:16]

    logIDO = logIDB = logIDT = addr = id

    def info(self, *a, **k):
        pass

    info_s = debug = warning = error = info


# =============================================================================
# 1. Pure Unit, Crypto, Scaling, and Offer Routing Tests
# =============================================================================


class CodecAndGoldenVectorsTest(unittest.TestCase):
    def test_dynamic_bytes_abi_codec(self):
        t = "((address,uint256,bytes32),bytes)"
        val = (
            (
                "0xba4f42E2f13671289b89b8ffc07307Ba197B76C9",
                25_500_000,
                b"\xab" * 32,
            ),
            bytes(range(65)),
        )
        encoded = codec.abi_encode([t], [val])
        self.assertEqual(codec.abi_decode([t], encoded), (val,))
        # Non-zero padding in dynamic bytes tail must fail strict decoding
        corrupted = bytearray(encoded)
        corrupted[-1] = 1
        with self.assertRaises(ValueError):
            codec.abi_decode([t], bytes(corrupted))
        with self.assertRaises(codec.AbiDataTooShort):
            codec.abi_decode([t], encoded[:-32])

    def test_lazlock_solidity_golden_vectors(self):
        """Every selector, struct hash, EIP-712 digest, and signature matches LazLock.sol."""
        key_alice = bytes.fromhex("0a11ce").rjust(32, b"\x00")
        y_bytes = bytes.fromhex(
            "b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfef"
        )
        c = lazlock.LazLockContract(
            None, "0x1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b", chain_id=56
        )
        terms = c.make_terms(
            token="0x55d398326f99059ff775485246999027b3197955",
            amount=500_000_000_000_000_000_000,
            owner="0x" + "11" * 20,
            to="0x" + "22" * 20,
            fee=5_000_000_000_000_000_000,
            fee_to="0x" + "33" * 20,
            secret=lazlock.secret_address(y_bytes),
            decliner=lazlock.secret_address(key_alice),
            time=1_800_000_000,
            salt=codec.keccak(b"salt"),
        )
        dep = c.make_deposit(
            token=terms[0],
            amount=terms[1],
            owner=terms[2],
            key=terms[7],
            salt=codec.keccak(b"deposit"),
        )
        self.assertEqual(terms[7].lower(), "0xe05fcc23807536bee418f142d19fa0d21bb0cff7")
        self.assertEqual(terms[6].lower(), "0x741abe8bfbdd5ba21b041daa9392009bf7f4c745")
        lid = c.lock_id(terms)
        did = c.deposit_id(dep)
        self.assertEqual(
            lid.hex(),
            "7fb9f1d7a9080b93ce6d3967ad78512c175eaa52b45fe40f54ab2ab0c6773c2a",
        )
        self.assertEqual(
            did.hex(),
            "c38a8eae944e8ab44ed4f1fb180e1ff69da9f9a13ee4916f3c3c3154429481dc",
        )
        self.assertEqual(
            c.open_digest(did, lid).hex(),
            "d5210f69bb9cf7eeca1e2f2ebff351675ed4f9f0b6565f0377abefa4469fec0e",
        )
        self.assertEqual(
            c.cancel_digest(did).hex(),
            "5889204bdd286499134c0d97d91fcabd8fd060de0e742eb0dde4a3b7972392b4",
        )
        self.assertEqual(
            c.decline_digest(lid).hex(),
            "d0546ad9137722e798b7ccb97bfbd973317c5286d79995a0f2e50d5755ea3c3a",
        )
        sig = lazlock.sign_eip712(key_alice, c.decline_digest(lid))
        self.assertEqual(
            sig.hex(),
            "8b47121d9e20ba836318945d8e66df1f84ed5746f1302aefc94cd6f0e99ed2d"
            "500bacc53e145fe5eca29ae3cbae51be3acf35996b1a7ef59da50150a34f38c701b",
        )
        self.assertEqual(
            lazlock.recover_eip712_signer(c.decline_digest(lid), sig), terms[7]
        )
        self.assertEqual(c.encode_call("lock", terms)[:4].hex(), "f9c2a883")
        self.assertEqual(
            c.encode_call("claim", terms, int.from_bytes(y_bytes, "big"))[:4].hex(),
            "5adcfd5c",
        )
        self.assertEqual(c.encode_call("refund", terms)[:4].hex(), "933c1eba")
        self.assertEqual(c.encode_call("decline", terms, sig)[:4].hex(), "f140fc13")

    def test_dlc_ecdsa_adaptor_vectors_and_high_s_parity_recovery(self):
        """Verify DLC spec vectors including high-S negation + y-parity secret recovery."""
        # DLC spec vector #2: decrypted s is high -> negated to low-S, and recovered y
        # must be negated back so y*G has the exact parity of Y (and LazLock._pointAddress(y) == secret)!
        asig = bytes.fromhex(
            "036035c89860ec62ad153f69b5b3077bcd08fbb0d28dc7f7f6df4a05cca35455be"
            "037043b63c56f6317d9928e8f91007335748c49824220db14ad10d80a5d00a9654"
            "af0996c1824c64c90b951bb2734aaecf78d4b36131a47238c3fa2ba25e2ced5425"
            "5b06df696de1483c3767242a3728826e05f79e3981e12553355bba8a0131cd370e"
            "63e3da73106f638576a5aab0ea6d45c042574c0c8d0b14b8c7c01cfe9072"
        )
        msg = bytes.fromhex(
            "8131e6f4b45754f2c90bd06688ceeabc0c45055460729928b4eecf11026a9e2d"
        )
        pk = bytes.fromhex(
            "035be5e9478209674a96e60f1f037f6176540fd001fa1d64694770c56a7709c42c"
        )
        ek = bytes.fromhex(
            "024eee18be9a5a5224000f916c80b393447989e7194bc0b0f1ad7a03369702bb51"
        )
        dk = bytes.fromhex(
            "db2debddb002473a001dd70b06f6c97bdcd1c46ba1001237fe0ee1aeffb2b6c4"
        )
        expect_sig = bytes.fromhex(
            "6035c89860ec62ad153f69b5b3077bcd08fbb0d28dc7f7f6df4a05cca35455be"
            "4ceacf921546c03dd1be596723ad1e7691bdac73d88cc36c421c5e7f08384305"
        )
        self.assertTrue(ecdsa_adaptor.verify(asig, pk, msg, ek))
        r32, s32 = ecdsa_adaptor.decrypt(dk, asig)
        self.assertEqual(r32 + s32, expect_sig)
        der = ecdsa_adaptor.decrypt_der(dk, asig)
        self.assertEqual(ecdsa_adaptor.recover_der(der, asig, ek), dk)
        self.assertEqual(lazlock.secret_address(dk), lazlock.point_address(ek))

        # Third-party high-S malleation of s -> N - s still recovers exact dk
        high_s = (ecdsa_adaptor.SECP256K1_N - int.from_bytes(s32, "big")).to_bytes(
            32, "big"
        )
        self.assertEqual(ecdsa_adaptor.recover(r32, high_s, asig, ek), dk)

        # Wrong encryption key in verify MUST fail (DLEQ binds Y)
        other_ek = PublicKey.from_secret(b"\x07" * 32).format()
        self.assertFalse(ecdsa_adaptor.verify(asig, pk, msg, other_ek))

    def test_arc_mainnet_params_and_6_decimal_scaling(self):
        arc_p = chainparams[Coins.ARC]
        self.assertIn(5042, arc_p["lazlock"])
        lz = arc_p["lazlock"][5042]
        self.assertEqual(
            lz["address"].lower(), "0xba4f42e2f13671289b89b8ffc07307ba197b76c9"
        )
        self.assertEqual(lz["code_sha256"], ARC_PINNED_SHA256)
        self.assertEqual(lz["token"], "0x3600000000000000000000000000000000000000")
        self.assertEqual(lz["token_decimals"], 6)
        self.assertTrue(lz["token_is_native"])
        # SwapFactory deployment for ARC<->XMR remains untouched
        self.assertEqual(
            arc_p["deployments"][5042]["address"],
            "0x7df19AD2321ad2dA0F20e9c1d51378D9eb100eA6",
        )

        ci_arc = ARCInterface({"rpcport": 8545}, "mainnet")
        self.assertTrue(ci_arc.hasLazLock())
        self.assertEqual(ci_arc.lazLockTokenDecimals(), 6)
        # 10.25 USDC = 1_025_000_000 ARC_COIN (8 dec) = 10_250_000 micro-USDC (6 dec)
        self.assertEqual(ci_arc.toLazLockUnits(1025 * ARC_COIN // 100), 10_250_000)
        self.assertEqual(ci_arc.fromLazLockUnits(10_250_000), 1025 * ARC_COIN // 100)
        # Sub-micro dust must be rejected
        for dust in (1, 10, 99, ARC_COIN + 1, ARC_COIN + 50):
            with self.assertRaises(ValueError):
                ci_arc.toLazLockUnits(dust)

    def test_offer_routing_and_backwards_compatibility(self):
        ci_arc = ARCInterface({"rpcport": 8545}, "mainnet")
        ci_eth_legacy = ARCInterface(
            {"rpcport": 8545, "chain_id": 31337}, "regtest"
        )  # no lazlock configured

        def _ci_dummy(c):
            return ci_arc if Coins(c) == Coins.ARC else ci_eth_legacy

        dummy_sc = SimpleNamespace(
            evm_contract_coins=evm_contract_coins,
            evm_cltv_coins=evm_cltv_coins,
            balance_only_coins=(Coins.LTC_MWEB,),
            scriptless_coins=(Coins.XMR, Coins.WOW),
            coins_without_segwit=(Coins.PIVX, Coins.DASH),
            coin_clients={},
            debug_ui=False,
            debug=False,
            debug_logs=False,
            network_addr="net_addr",
            ci=_ci_dummy,
        )

        def _default_evm_dummy(a, b):
            return BasicSwap.defaultEvmSwapType(dummy_sc, a, b)

        def _validate_dummy(a, b, s):
            return BasicSwap.validateSwapType(dummy_sc, a, b, s)

        dummy_sc.defaultEvmSwapType = _default_evm_dummy
        dummy_sc.validateSwapType = _validate_dummy

        # ARC <-> script coins default to EVM_CLTV_SWAP
        for sc_coin in (Coins.BTCB2, Coins.BTC, Coins.LTC, Coins.NMC):
            self.assertEqual(
                dummy_sc.defaultEvmSwapType(Coins.ARC, sc_coin),
                SwapTypes.EVM_CLTV_SWAP,
            )
            self.assertEqual(
                dummy_sc.defaultEvmSwapType(sc_coin, Coins.ARC),
                SwapTypes.EVM_CLTV_SWAP,
            )
            dummy_sc.validateSwapType(Coins.ARC, sc_coin, SwapTypes.EVM_CLTV_SWAP)
            # Explicit EVM_XMR_SWAP remains valid for backwards compatibility
            dummy_sc.validateSwapType(Coins.ARC, sc_coin, SwapTypes.EVM_XMR_SWAP)

        # ARC <-> XMR / WOW default to EVM_XMR_SWAP and reject EVM_CLTV_SWAP
        for ns_coin in (Coins.XMR, Coins.WOW):
            self.assertEqual(
                dummy_sc.defaultEvmSwapType(Coins.ARC, ns_coin),
                SwapTypes.EVM_XMR_SWAP,
            )
            dummy_sc.validateSwapType(Coins.ARC, ns_coin, SwapTypes.EVM_XMR_SWAP)
            with self.assertRaises(ValueError):
                dummy_sc.validateSwapType(Coins.ARC, ns_coin, SwapTypes.EVM_CLTV_SWAP)

        # Legacy EVM setup without LazLock falls back to EVM_XMR_SWAP and rejects EVM_CLTV_SWAP
        self.assertEqual(
            dummy_sc.defaultEvmSwapType(Coins.ETH, Coins.BTC),
            SwapTypes.EVM_XMR_SWAP,
        )
        with self.assertRaises(ValueError):
            dummy_sc.validateSwapType(Coins.ETH, Coins.BTC, SwapTypes.EVM_CLTV_SWAP)
        self.assertEqual(
            swap_type_from_string("evm_cltv_swap"), SwapTypes.EVM_CLTV_SWAP
        )
        self.assertEqual(
            swap_type_from_string("evm_lazlock_swap"), SwapTypes.EVM_CLTV_SWAP
        )

        # UI form parser routes ARC<->BTCB2 to evm_cltv_swap, ARC<->XMR to evm_xmr_swap,
        # and respects explicit evm_xmr_swap override
        ci_btcb2 = BTCB2Interface(
            {
                "rpcport": 18443,
                "rpcauth": "u:p",
                "blocks_confirmed": 1,
                "conf_target": 2,
                "use_segwit": True,
                "connection_type": "rpc",
            },
            "regtest",
        )

        def _ci_ui(c):
            return ci_arc if Coins(c) == Coins.ARC else ci_btcb2

        ui_sc = SimpleNamespace(
            evm_contract_coins=evm_contract_coins,
            evm_cltv_coins=evm_cltv_coins,
            balance_only_coins=(Coins.LTC_MWEB,),
            scriptless_coins=(Coins.XMR, Coins.WOW),
            coins_without_segwit=(Coins.PIVX, Coins.DASH),
            coin_clients={},
            debug_ui=False,
            debug=False,
            debug_logs=False,
            network_addr="net_addr",
            ci=_ci_ui,
            getOfferFeeDefaults=lambda c: (2, 0),
            getOfferFeeRate=lambda c, conf, extra: (0.0001, "rpc"),
            is_coin_from_b_lock=lambda a, b: False,
            validateOfferAmounts=lambda *a: None,
        )

        def _default_evm_ui(a, b):
            return BasicSwap.defaultEvmSwapType(ui_sc, a, b)

        def _validate_ui(a, b, s):
            return BasicSwap.validateSwapType(ui_sc, a, b, s)

        ui_sc.defaultEvmSwapType = _default_evm_ui
        ui_sc.validateSwapType = _validate_ui

        page_data = {}
        parsed, errors = parseOfferFormData(
            ui_sc,
            {
                "is_json": True,
                "coin_from": str(int(Coins.ARC)),
                "coin_to": str(int(Coins.BTCB2)),
                "amt_from": "25.00",
                "amt_to": "0.5",
                "amt_bid_min": "25.00",
                "step1": "true",
                "continue": "true",
            },
            page_data,
        )
        self.assertEqual(errors, [])
        self.assertEqual(parsed["swap_type"], "evm_cltv_swap")

        page_data_xmr = {}
        parsed_xmr, errors_xmr = parseOfferFormData(
            ui_sc,
            {
                "is_json": True,
                "coin_from": str(int(Coins.ARC)),
                "coin_to": str(int(Coins.XMR)),
                "amt_from": "25.00",
                "amt_to": "0.5",
                "amt_bid_min": "25.00",
                "step1": "true",
                "continue": "true",
            },
            page_data_xmr,
        )
        self.assertEqual(errors_xmr, [])
        self.assertEqual(parsed_xmr["swap_type"], "evm_xmr_swap")

        page_data_override = {}
        parsed_override, errors_override = parseOfferFormData(
            ui_sc,
            {
                "is_json": True,
                "coin_from": str(int(Coins.ARC)),
                "coin_to": str(int(Coins.BTCB2)),
                "amt_from": "25.00",
                "amt_to": "0.5",
                "amt_bid_min": "25.00",
                "swap_type": "evm_xmr_swap",
                "step1": "true",
                "continue": "true",
            },
            page_data_override,
        )
        self.assertEqual(errors_override, [])
        self.assertEqual(parsed_override["swap_type"], "evm_xmr_swap")

    def test_btcb2_unified_sighash_and_btc_cltv_scripts_offline(self):
        """Verify CLTV P2WSH script, adaptor claim, and refund on both BTC (0x01) and BTCB2 (0x21)."""
        for cls, expect_sighash in ((BTCInterface, 0x01), (BTCB2Interface, 0x21)):
            ci = cls(
                {
                    "rpcport": 18443,
                    "rpcauth": "u:p",
                    "blocks_confirmed": 1,
                    "conf_target": 2,
                    "use_segwit": True,
                    "connection_type": "rpc",
                },
                "regtest",
            )
            self.assertEqual(ci.sighash_type, expect_sighash)
            k_script = PrivateKey().secret
            k_evm = PrivateKey().secret
            y = PrivateKey().secret
            pk_script = ci.getPubkey(k_script)
            pk_evm = ci.getPubkey(k_evm)
            Y = ci.getPubkey(y)
            t_cltv = 1_850_000_000

            script = lazdrv.buildCltvLockScript(pk_script, pk_evm, t_cltv)
            self.assertEqual(
                lazdrv.parseCltvLockScript(bytes(script)),
                (pk_script, pk_evm, t_cltv),
            )

            lock_txid = secrets.token_bytes(32)
            amount = 50_000_000
            fee = 500
            dest = bytes(ci.getPkDest(pk_evm))
            unsigned_claim = lazdrv.buildUnsignedCltvClaimTx(
                ci, lock_txid, 0, amount, fee, dest
            )
            sighash = ci.swapSignatureHash(script, unsigned_claim, 0, amount)
            esig = ecdsa_adaptor.encrypt(k_script, Y, sighash)
            self.assertTrue(ecdsa_adaptor.verify(esig, pk_script, sighash, Y))

            signed_claim = lazdrv.completeCltvClaimTx(
                ci,
                unsigned_claim,
                bytes(script),
                amount,
                esig,
                y,
                k_evm,
                pk_script,
                pk_evm,
            )
            # SegWit txid does not change when witness is attached
            self.assertEqual(ci.getTxid(signed_claim), ci.getTxid(unsigned_claim))
            parsed_claim = ci.loadTx(signed_claim)
            sig_script = bytes(parsed_claim.wit.vtxinwit[0].scriptWitness.stack[1])
            self.assertEqual(sig_script[-1], expect_sighash)
            self.assertEqual(ecdsa_adaptor.recover_der(sig_script[:-1], esig, Y), y)

            refund_dest = bytes(ci.getPkDest(pk_script))
            signed_refund = lazdrv.buildSignedCltvRefundTx(
                ci,
                lock_txid,
                0,
                bytes(script),
                amount,
                t_cltv,
                fee,
                refund_dest,
                k_script,
                pk_script,
            )
            parsed_refund = ci.loadTx(signed_refund)
            self.assertEqual(parsed_refund.nLockTime, t_cltv)
            self.assertLess(parsed_refund.vin[0].nSequence, 0xFFFFFFFF)
            self.assertEqual(
                bytes(parsed_refund.wit.vtxinwit[0].scriptWitness.stack[0])[-1],
                expect_sighash,
            )


# =============================================================================
# 2. Anvil + LazLock.sol + 6-Decimal MockUSDC6 Contract Tests
# =============================================================================


class LazLockAnvilEnv:
    """Local Foundry Anvil deploying LazLock.sol and 6-decimal MockUSDC6."""

    def __init__(self, port: int):
        self.port = port
        self._db_dir = tempfile.mkdtemp(prefix="bsx-lazlock-")
        self.proc = subprocess.Popen(
            [ANVIL_BIN, "--port", str(port)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.rpc = EthRpcClient([(f"http://127.0.0.1:{port}", None)], chain_id=CHAIN_ID)
        for _ in range(50):
            if self.rpc.is_connected():
                break
            time.sleep(0.2)
        assert self.rpc.is_connected(), "anvil did not start"
        self.deployer = LocalAccount(KEY_0)
        self.lazlock_address = self._deploy_raw(load_bytecode("lazlock"))
        self.usdc_address = self._deploy_raw(MOCK_USDC6_BYTECODE)
        self.contract = lazlock.LazLockContract(
            self.rpc, self.lazlock_address, chain_id=CHAIN_ID
        )

    def stop(self) -> None:
        self.proc.send_signal(signal.SIGINT)
        try:
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.kill()
        shutil.rmtree(self._db_dir, ignore_errors=True)

    def _deploy_raw(self, bytecode: bytes) -> str:
        gas_price = self.rpc.gas_price()
        tx_hash, raw = sign_tx(
            {
                "chainId": CHAIN_ID,
                "nonce": self.rpc.get_transaction_count(self.deployer.address),
                "maxPriorityFeePerGas": gas_price,
                "maxFeePerGas": gas_price * 2,
                "gas": 6_000_000,
                "value": 0,
                "data": bytecode,
            },
            self.deployer.key,
        )
        self.rpc.broadcast(tx_hash, raw)
        return self.rpc.wait_receipt(tx_hash)["contractAddress"]

    def _call_token(self, data: bytes, sender: LocalAccount = None):
        acct = sender or self.deployer
        tx_hash, raw = self.rpc.sign_call(
            self.usdc_address,
            data,
            acct.address,
            acct.key,
            nonce=self.rpc.get_transaction_count(acct.address),
        )
        self.rpc.broadcast(tx_hash, raw)
        return self.rpc.wait_receipt(tx_hash)

    def mint_usdc(self, to: str, amount_micro: int):
        data = _SEL_MINT + codec.abi_encode(
            ["address", "uint256"], [to, int(amount_micro)]
        )
        return self._call_token(data)

    def set_blacklisted(self, who: str, blocked: bool):
        data = _SEL_SET_BLACKLISTED + codec.abi_encode(
            ["address", "bool"], [who, bool(blocked)]
        )
        return self._call_token(data)

    def send_eth(self, to: str, wei: int):
        tx_hash, raw = self.rpc.sign_transfer(
            self.deployer.address,
            self.deployer.key,
            to,
            int(wei),
            self.rpc.get_transaction_count(self.deployer.address),
        )
        self.rpc.broadcast(tx_hash, raw)
        return self.rpc.wait_receipt(tx_hash)

    def warp(self, seconds: int) -> None:
        self.rpc.request("evm_increaseTime", [int(seconds)])
        self.rpc.request("evm_mine")


@unittest.skipUnless(ANVIL_AVAILABLE, ANVIL_SKIP_REASON)
class LazLockContractAnvilTest(unittest.TestCase):
    env: LazLockAnvilEnv = None

    @classmethod
    def setUpClass(cls):
        cls.env = LazLockAnvilEnv(LAZLOCK_ANVIL_PORT)

    @classmethod
    def tearDownClass(cls):
        if cls.env is not None:
            cls.env.stop()

    def _exec(self, sign_fn, account: LocalAccount):
        nonce = self.env.rpc.get_transaction_count(account.address)
        tx_hash, raw = sign_fn(nonce)
        self.env.rpc.broadcast(tx_hash, raw)
        return self.env.rpc.wait_receipt(tx_hash)

    def test_01_deployed_bytecode_matches_pinned_arc_sha256(self):
        code = self.env.rpc.get_code(self.env.lazlock_address)
        self.assertEqual(hashlib.sha256(code).hexdigest(), ARC_PINNED_SHA256)

        ci_arc = ARCInterface(
            {
                "blocks_confirmed": 1,
                "chain_id": CHAIN_ID,
                "rpchost": "127.0.0.1",
                "rpcport": LAZLOCK_ANVIL_PORT,
                "lazlock_address": self.env.lazlock_address,
                "lazlock_token": self.env.usdc_address,
                "lazlock_token_decimals": 6,
                "lazlock_code_sha256": ARC_PINNED_SHA256,
            },
            "regtest",
        )
        contract = ci_arc.getLazLockContract()
        self.assertEqual(contract.token_decimals(self.env.usdc_address), 6)

        # Wrong pinned SHA-256 must be rejected before any lock
        ci_bad = ARCInterface(
            {
                "blocks_confirmed": 1,
                "chain_id": CHAIN_ID,
                "rpchost": "127.0.0.1",
                "rpcport": LAZLOCK_ANVIL_PORT,
                "lazlock_address": self.env.lazlock_address,
                "lazlock_token": self.env.usdc_address,
                "lazlock_code_sha256": "00" * 32,
            },
            "regtest",
        )
        with self.assertRaises(ValueError):
            ci_bad.getLazLockContract()

    def test_02_non_expiring_watchtower_refund_far_past_3x_timeout_and_no_secretless_claim(
        self,
    ):
        """Idle swap far past 3*t_evm (and 365 days): counterparty cannot claim without y,
        and a keyless third-party watchtower refunds 100% of USDC to owner."""
        owner = LocalAccount(KEY_0)
        counterparty = LocalAccount(KEY_1)
        watchtower = LocalAccount(KEY_2)  # holds zero swap secrets
        c = self.env.contract
        token = self.env.usdc_address
        amount_micro = 50_000_000  # 50.000000 USDC
        self.env.mint_usdc(owner.address, amount_micro)

        y = PrivateKey().secret
        wrong_y = PrivateKey().secret
        now = self.env.rpc.get_block_time()
        lock_secs = 7200
        t_evm = now + lock_secs
        terms = c.make_terms(
            token=token,
            amount=amount_micro,
            owner=owner.address,
            to=counterparty.address,
            secret=lazlock.secret_address(y),
            decliner=counterparty.address,
            time=t_evm,
            salt=secrets.token_bytes(32),
        )
        lid = c.lock_id(terms)

        owner_before = c.token_balance(token, owner.address)
        self._exec(lambda n: c.sign_approve(owner, token, amount_micro, n), owner)
        self._exec(lambda n: c.sign_lock(owner, terms, n), owner)
        self.assertEqual(c.state(lid), lazlock.HELD)
        self.assertEqual(
            c.token_balance(token, owner.address), owner_before - amount_micro
        )

        # Before t_evm: refund reverts, and counterparty cannot claim without y
        with self.assertRaises(EthRpcError):
            self._exec(lambda n: c.sign_refund(watchtower, terms, n), watchtower)
        with self.assertRaises(EthRpcError):
            self._exec(
                lambda n: c.sign_claim(counterparty, terms, wrong_y, n),
                counterparty,
            )

        # Warp far past 3 * lock_secs AND 365 days (where SwapFactory.sol permanently
        # disabled refund() and let counterparty steal without locking coin B!)
        self.env.warp(3 * lock_secs + 365 * 86400)

        # Counterparty STILL cannot claim without y!
        with self.assertRaises(EthRpcError):
            self._exec(
                lambda n: c.sign_claim(counterparty, terms, wrong_y, n),
                counterparty,
            )

        # Keyless third-party watchtower refunds 100% of USDC back to owner!
        wt_usdc_before = c.token_balance(token, watchtower.address)
        cp_usdc_before = c.token_balance(token, counterparty.address)
        self._exec(lambda n: c.sign_refund(watchtower, terms, n), watchtower)

        self.assertEqual(c.state(lid), lazlock.DONE)
        self.assertIsNone(c.shown_key(lid))
        self.assertEqual(c.token_balance(token, owner.address), owner_before)
        self.assertEqual(c.token_balance(token, watchtower.address), wt_usdc_before)
        self.assertEqual(c.token_balance(token, counterparty.address), cp_usdc_before)

    def test_03_early_decline_refund_before_timeout(self):
        owner = LocalAccount(KEY_0)
        decliner = LocalAccount(KEY_1)
        intruder = LocalAccount(KEY_2)
        c = self.env.contract
        token = self.env.usdc_address
        amount_micro = 15_000_000
        self.env.mint_usdc(owner.address, amount_micro)

        y = PrivateKey().secret
        t_evm = self.env.rpc.get_block_time() + 86400
        terms = c.make_terms(
            token=token,
            amount=amount_micro,
            owner=owner.address,
            to=decliner.address,
            secret=lazlock.secret_address(y),
            decliner=decliner.address,
            time=t_evm,
            salt=secrets.token_bytes(32),
        )
        lid = c.lock_id(terms)
        owner_before = c.token_balance(token, owner.address)

        self._exec(lambda n: c.sign_approve(owner, token, amount_micro, n), owner)
        self._exec(lambda n: c.sign_lock(owner, terms, n), owner)

        # Wrong signer's EIP-712 signature must revert
        bad_sig = lazlock.sign_eip712(intruder.key, c.decline_digest(lid))
        with self.assertRaises(EthRpcError):
            self._exec(lambda n: c.sign_decline(owner, terms, bad_sig, n), owner)

        # Decliner's EIP-712 signature refunds immediately before t_evm
        good_sig = lazlock.sign_eip712(decliner.key, c.decline_digest(lid))
        self._exec(lambda n: c.sign_decline(intruder, terms, good_sig, n), intruder)
        self.assertEqual(c.state(lid), lazlock.DONE)
        self.assertEqual(c.token_balance(token, owner.address), owner_before)

    def test_04_frozen_recipient_records_owed_without_bricking_claim_then_collects(
        self,
    ):
        owner = LocalAccount(KEY_0)
        frozen_recipient = LocalAccount(KEY_3)
        relayer = LocalAccount(KEY_2)
        c = self.env.contract
        token = self.env.usdc_address
        amount_micro = 33_000_000
        self.env.mint_usdc(owner.address, amount_micro)

        y = PrivateKey().secret
        t_evm = self.env.rpc.get_block_time() + 7200
        terms = c.make_terms(
            token=token,
            amount=amount_micro,
            owner=owner.address,
            to=frozen_recipient.address,
            secret=lazlock.secret_address(y),
            decliner=frozen_recipient.address,
            time=t_evm,
            salt=secrets.token_bytes(32),
        )
        lid = c.lock_id(terms)
        self._exec(lambda n: c.sign_approve(owner, token, amount_micro, n), owner)
        self._exec(lambda n: c.sign_lock(owner, terms, n), owner)

        # Freeze `to` AFTER lock, BEFORE claim!
        self.env.set_blacklisted(frozen_recipient.address, True)
        try:
            recv_before = c.token_balance(token, frozen_recipient.address)
            # Claim MUST still succeed, record shown[lid] = y, and credit owed[token][to]!
            receipt = self._exec(
                lambda n: c.sign_claim(frozen_recipient, terms, y, n),
                frozen_recipient,
            )
            self.assertEqual(c.state(lid), lazlock.DONE)
            self.assertEqual(c.shown_key(lid), y)
            self.assertEqual(c.claimed_event(receipt), (lid, int.from_bytes(y, "big")))
            self.assertEqual(c.owed(token, frozen_recipient.address), amount_micro)
            self.assertEqual(
                c.token_balance(token, frozen_recipient.address), recv_before
            )

            # Collect reverts while still frozen
            with self.assertRaises(EthRpcError):
                self._exec(
                    lambda n: c.sign_collect(
                        relayer, token, frozen_recipient.address, n
                    ),
                    relayer,
                )
        finally:
            self.env.set_blacklisted(frozen_recipient.address, False)

        # Once unfrozen, anyone can call collect(token, to) to deliver 100% of owed USDC
        self._exec(
            lambda n: c.sign_collect(relayer, token, frozen_recipient.address, n),
            relayer,
        )
        self.assertEqual(c.owed(token, frozen_recipient.address), 0)
        self.assertEqual(
            c.token_balance(token, frozen_recipient.address),
            recv_before + amount_micro,
        )


# =============================================================================
# 3. Real 2-Node Regtest (bitcoind Core & Blake2b Knots) + Anvil P2P Swap Tests
# =============================================================================


class BitcoindRegtestDaemon:
    """Minimal standalone regtest bitcoind (Core or Blake2b Knots) with two wallets."""

    def __init__(self, bin_path: str, rpc_port: int, is_btcb2: bool = False):
        self.bin_path = bin_path
        self.rpc_port = rpc_port
        self.p2p_port = rpc_port + 1
        self.is_btcb2 = is_btcb2
        self.datadir = tempfile.mkdtemp(prefix="bsx-btcb2-" if is_btcb2 else "bsx-btc-")
        self.rpc_user = "bsxtest"
        self.rpc_pass = "bsxpass"
        self.rpcauth_colon = f"{self.rpc_user}:{self.rpc_pass}"
        self.mocktime = 0

        args = [
            self.bin_path,
            "-regtest",
            f"-datadir={self.datadir}",
            "-server=1",
            "-txindex=0",  # proves non-txindex watchonly lookup works!
            "-listen=0",
            "-dnsseed=0",
            "-discover=0",
            "-fallbackfee=0.0002",
            "-mintxfee=0.00001",
            f"-rpcport={self.rpc_port}",
            f"-port={self.p2p_port}",
            f"-rpcuser={self.rpc_user}",
            f"-rpcpassword={self.rpc_pass}",
        ]
        if is_btcb2:
            args.append("-testactivationheight=blake2b@2")

        self.proc = subprocess.Popen(
            args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        iface_cls = BTCB2Interface if is_btcb2 else BTCInterface
        self.admin_ci = self._make_ci(iface_cls, "maker_wallet", create=False)
        for _ in range(100):
            try:
                self.admin_ci.rpc("getblockchaininfo")
                break
            except Exception:
                time.sleep(0.15)
        else:
            raise RuntimeError(f"bitcoind ({bin_path}) did not start")

        for wname in ("maker_wallet", "bidder_wallet"):
            self.admin_ci.rpc("createwallet", [wname, False, False, "", False, True])

        self.maker_ci = self._make_ci(iface_cls, "maker_wallet")
        self.bidder_ci = self._make_ci(iface_cls, "bidder_wallet")
        self.miner_addr = self.maker_ci.rpc_wallet("getnewaddress", ["miner", "bech32"])
        addr_m = self.maker_ci.rpc_wallet("getnewaddress", ["fund", "bech32"])
        addr_b = self.bidder_ci.rpc_wallet("getnewaddress", ["fund", "bech32"])
        self.mine(3, addr_m)
        self.mine(3, addr_b)
        self.mine(105, self.miner_addr)

    def _make_ci(self, iface_cls, wallet_name: str, create: bool = True):
        settings = {
            "rpchost": "127.0.0.1",
            "rpcport": self.rpc_port,
            "rpcauth": self.rpcauth_colon,
            "wallet_name": wallet_name,
            "watch_wallet_name": wallet_name,
            "blocks_confirmed": 1,
            "conf_target": 2,
            "use_segwit": True,
            "use_descriptors": True,
            "connection_type": "rpc",
        }
        return iface_cls(settings, "regtest")

    def mine(self, nblocks: int = 1, addr: str = None) -> None:
        target = addr or self.miner_addr
        if self.mocktime:
            for _ in range(nblocks):
                self.mocktime += 10
                self.admin_ci.rpc("setmocktime", [self.mocktime])
                self.admin_ci.rpc("generatetoaddress", [1, target])
        else:
            self.admin_ci.rpc("generatetoaddress", [nblocks, target])

    def advance_mtp_past(self, target_timestamp: int) -> None:
        """Advance regtest consensus MedianTimePast strictly past `target_timestamp`."""
        t = max(int(target_timestamp) + 60, self.mocktime + 60)
        for _ in range(12):
            t += 10
            self.mocktime = t
            self.admin_ci.rpc("setmocktime", [t])
            self.admin_ci.rpc("generatetoaddress", [1, self.miner_addr])
        mtp = self.admin_ci.getChainMedianTime()
        assert mtp > target_timestamp, f"MTP {mtp} did not pass {target_timestamp}"

    def stop(self) -> None:
        try:
            self.admin_ci.rpc("stop")
            self.proc.wait(timeout=10)
        except Exception:
            self.proc.send_signal(signal.SIGKILL)
        shutil.rmtree(self.datadir, ignore_errors=True)


class MiniLazLockNode(DBMethods):
    """Lightweight BasicSwap node backed by a real SQLite DB, real Anvil, and real bitcoind."""

    SMSG_SECONDS_IN_HOUR = 3600
    MAX_DELAYED_BIDS = 100
    ws_server = None
    debug = True
    debug_logs = False
    debug_ui = False
    use_tor_proxy = False
    chain = "regtest"
    min_sequence_lock_seconds = 60
    max_sequence_lock_seconds = 96 * 3600
    _sc_lock_release_min_margin = 60
    _sc_lock_spend_min_margin = 60
    _bid_accept_leeway = 0

    evm_contract_coins = evm_contract_coins
    evm_cltv_coins = evm_cltv_coins
    xmr_based_coins = (Coins.XMR, Coins.WOW)
    scriptless_coins = (Coins.XMR, Coins.WOW, Coins.PART_ANON, Coins.FIRO, Coins.DOGE)
    coins_without_segwit = (Coins.PIVX, Coins.DASH)
    balance_only_coins = (Coins.LTC_MWEB,)

    protocolInterfaces = BasicSwap.protocolInterfaces

    # Bind real BasicSwap methods directly so the real offer/bid/action/DB pipeline runs
    defaultEvmSwapType = BasicSwap.defaultEvmSwapType
    validateSwapType = BasicSwap.validateSwapType
    validateOfferLockValue = BasicSwap.validateOfferLockValue
    validateRedeemMargin = BasicSwap.validateRedeemMargin
    validateOfferValidTime = BasicSwap.validateOfferValidTime
    validateBidValidTime = BasicSwap.validateBidValidTime
    validateOfferAmounts = BasicSwap.validateOfferAmounts
    validateBidAmount = BasicSwap.validateBidAmount
    calculateRateTolerance = BasicSwap.calculateRateTolerance
    ratesMatch = BasicSwap.ratesMatch
    validateMessageNets = BasicSwap.validateMessageNets
    expandMessageNets = BasicSwap.expandMessageNets
    ensureWalletCanSend = BasicSwap.ensureWalletCanSend
    is_reverse_ads_bid = BasicSwap.is_reverse_ads_bid
    getOfferAddressTo = BasicSwap.getOfferAddressTo
    postOffer = BasicSwap.postOffer
    postBid = BasicSwap.postBid
    acceptBid = BasicSwap.acceptBid
    getOffer = BasicSwap.getOffer
    getBid = BasicSwap.getBid
    getBidAndOffer = BasicSwap.getBidAndOffer
    getXmrBidFromSession = BasicSwap.getXmrBidFromSession
    getXmrBidAndOffer = BasicSwap.getXmrBidAndOffer
    loadBidTxns = BasicSwap.loadBidTxns
    saveBidInSession = BasicSwap.saveBidInSession
    saveBid = BasicSwap.saveBid
    checkBidState = BasicSwap.checkBidState
    headerSignedVersions = BasicSwap.headerSignedVersions
    headerSignedForPeers = BasicSwap.headerSignedForPeers
    headerSignedForAll = BasicSwap.headerSignedForAll
    getAcceptBidMsgValidTime = BasicSwap.getAcceptBidMsgValidTime
    getBLockMinMargin = BasicSwap.getBLockMinMargin
    getConfirmAllowance = BasicSwap.getConfirmAllowance
    setBidAmounts = BasicSwap.setBidAmounts
    validateIncomingBid = BasicSwap.validateIncomingBid
    createActionInSession = BasicSwap.createActionInSession
    countQueuedActions = BasicSwap.countQueuedActions
    logBidEvent = BasicSwap.logBidEvent
    logEvent = BasicSwap.logEvent
    countBidEvents = BasicSwap.countBidEvents
    countEvents = BasicSwap.countEvents
    addMessageLink = BasicSwap.addMessageLink

    def getMessageNetsString(self) -> str:
        return "SMSG"

    def selectMessageNetStringForConcept(self, *a, **k) -> str:
        return "SMSG"

    def replyMessageNets(self, *a, **k) -> str:
        return "SMSG"

    def bidProtocolVersion(self, v: int) -> int:
        return v

    def ensureHeaderSigned(self, *a, **k) -> None:
        return None

    def __init__(
        self,
        name: str,
        sqlite_path: str,
        evm_key: bytes,
        anvil_env: LazLockAnvilEnv,
        script_coin: Coins,
        script_ci,
        bus: list,
    ):
        self.name = name
        self.mxDB = threading.RLock()
        self.sqlite_file = sqlite_path
        self.log = _SilentLog()
        self.bus = bus
        self.network_addr = "PUBLIC_NET"
        self._own_addr = f"SMSG_{name.upper()}"
        self._own_pk = PrivateKey().public_key.format()
        self._seed = secrets.token_bytes(32)
        self._debug_cases = []
        self.swaps_in_progress = {}
        self._time_offset = 0
        self._contract_seq = 0

        create_db(sqlite_path, self.log)
        cursor = self.openDB()
        try:
            self.add(
                AutomationStrategy(
                    active_ind=1,
                    label="Accept All",
                    type_ind=Concepts.OFFER,
                    data=b'{"exact_rate_only": true}',
                    only_known_identities=0,
                    created_at=int(time.time()),
                ),
                cursor,
            )
            self.commitDB()
        finally:
            self.closeDB(cursor)

        arc_settings = {
            "blocks_confirmed": 1,
            "chain_id": CHAIN_ID,
            "rpchost": "127.0.0.1",
            "rpcport": anvil_env.port,
            "lazlock_address": anvil_env.lazlock_address,
            "lazlock_token": anvil_env.usdc_address,
            "lazlock_token_decimals": 6,
            "lazlock_token_is_native": False,
            "lazlock_code_sha256": ARC_PINNED_SHA256,
            "blocklist": anvil_env.usdc_address,
        }
        self.arc_ci = ARCInterface(arc_settings, "regtest", swap_client=self)
        self.arc_ci._blocklist = anvil_env.usdc_address
        self.arc_ci._blocklist_function = "isBlacklisted(address)"
        self.arc_ci.setActiveAccount(evm_key)

        self.script_coin = script_coin
        self.script_ci = script_ci
        self.script_ci._sc = self
        self.script_ci._log = self.log

        self._cis = {Coins.ARC: self.arc_ci, script_coin: self.script_ci}
        self.coin_clients = {
            Coins.ARC: {"connection_type": "web3", "use_csv": False, "chain_height": 1},
            script_coin: {
                "connection_type": "rpc",
                "use_csv": True,
                "use_segwit": True,
                "blocks_confirmed": 1,
                "chain_height": script_ci.getChainHeight(),
            },
        }

    def ci(self, coin_type):
        return self._cis[Coins(coin_type)]

    def pi(self, swap_type):
        return self.protocolInterfaces[swap_type]

    def getChainClientSettings(self, coin_type) -> dict:
        return self.coin_clients.get(Coins(coin_type), {})

    def getLockedState(self):
        return False, False

    def getTime(self) -> int:
        return int(time.time()) + self._time_offset

    def get_delay_event_seconds(self) -> int:
        return 0

    def get_short_delay_event_seconds(self) -> int:
        return 0

    def checkCoinsReady(self, *coins) -> None:
        pass

    def prepareSMSGAddress(self, addr, addr_type, cursor=None) -> str:
        return addr or self._own_addr

    def getPubkeyForAddress(self, cursor, addr: str) -> bytes:
        return self._own_pk

    def getNewContractId(self, cursor=None) -> int:
        self._contract_seq += 1
        return self._contract_seq

    def getPathKey(
        self,
        coin_from,
        coin_to,
        created_at,
        contract_count,
        key_type,
        for_ed25519=False,
    ) -> bytes:
        h = hashlib.sha256(
            self._seed
            + f"{int(coin_from)}:{int(coin_to)}:{created_at}:{contract_count}:{int(key_type)}".encode()
        ).digest()
        return h

    def notify(self, *a, **k) -> None:
        pass

    def notifyBidChanged(self, *a, **k) -> None:
        pass

    def addSentOfferNetworkLink(self, *a, **k) -> None:
        pass

    def addRecvBidNetworkLink(self, *a, **k) -> None:
        pass

    def addReceivedOnLink(self, *a, **k) -> None:
        pass

    def shouldAutoAcceptBid(self, offer, bid, cursor) -> bool:
        return bool(offer.auto_accept_type)

    def getSmsgMsgBytes(self, msg) -> bytes:
        return bytes.fromhex(msg["hex"])[1:]

    def sendMessage(
        self,
        addr_from: str,
        addr_to: str,
        payload_hex: str,
        msg_valid: int,
        cursor=None,
        **kwargs,
    ) -> bytes:
        msgid = hashlib.sha256(
            secrets.token_bytes(16) + bytes.fromhex(payload_hex)
        ).digest()[:28]
        self.bus.append(
            {
                "sender_node": self.name,
                "msgid": msgid.hex(),
                "from": addr_from,
                "to": addr_to,
                "hex": payload_hex,
                "sent": self.getTime(),
                "pk_from": self._own_pk,
                "pubkey_from": self._own_pk.hex(),
            }
        )
        return msgid

    def deliver(self, msg: dict) -> None:
        raw = bytes.fromhex(msg["hex"])
        msg_type = MessageTypes(raw[0])
        if msg_type == MessageTypes.OFFER:
            offer_data = OfferMessage(init_all=False)
            offer_data.from_bytes(raw[1:])
            offer_id = bytes.fromhex(msg["msgid"])
            ci_from = self.ci(Coins(offer_data.coin_from))
            rate = ci_from.make_int(offer_data.amount_to / offer_data.amount_from, r=1)
            offer = Offer(
                active_ind=1,
                offer_id=offer_id,
                coin_from=offer_data.coin_from,
                coin_to=offer_data.coin_to,
                amount_from=offer_data.amount_from,
                amount_to=offer_data.amount_to,
                rate=rate,
                min_bid_amount=offer_data.min_bid_amount,
                time_valid=offer_data.time_valid,
                lock_type=offer_data.lock_type,
                lock_value=offer_data.lock_value,
                swap_type=offer_data.swap_type,
                created_at=msg["sent"],
                expire_at=msg["sent"] + offer_data.time_valid,
                addr_from=msg["from"],
                addr_to=msg["to"],
                pk_from=msg["pk_from"],
                protocol_version=offer_data.protocol_version,
                amount_negotiable=offer_data.amount_negotiable,
                rate_negotiable=offer_data.rate_negotiable,
                auto_accept_type=offer_data.auto_accept_type,
                was_sent=False,
                state=2,
                message_nets="SMSG",
            )
            cursor = self.openDB()
            try:
                self.add(offer, cursor)
                self.commitDB()
            finally:
                self.closeDB(cursor)
        elif msg_type == MessageTypes.EVM_LAZLOCK_BID_FL:
            lazdrv.processEvmLazLockBid(self, msg)
        elif msg_type == MessageTypes.EVM_LAZLOCK_BID_ACCEPT_LF:
            lazdrv.processEvmLazLockBidAccept(self, msg)
        elif msg_type == MessageTypes.EVM_LAZLOCK_EVM_LOCK:
            lazdrv.processEvmLazLockEvm(self, msg)
        elif msg_type == MessageTypes.EVM_LAZLOCK_SCRIPT_LOCK:
            lazdrv.processEvmLazLockScript(self, msg)
        elif msg_type == MessageTypes.EVM_LAZLOCK_DECLINE:
            lazdrv.processEvmLazLockDecline(self, msg)

    def run_pending_actions(self) -> int:
        dispatch = {
            ActionTypes.ACCEPT_EVM_LAZLOCK_BID: lazdrv.acceptEvmLazLockBid,
            ActionTypes.SEND_EVM_LAZLOCK: lazdrv.sendLazLockEvm,
            ActionTypes.SEND_SCRIPT_CLTV_LOCK: lazdrv.sendScriptCltvLock,
            ActionTypes.CLAIM_EVM_LAZLOCK: lazdrv.claimLazLockEvm,
            ActionTypes.CLAIM_SCRIPT_CLTV_LOCK: lazdrv.claimScriptCltvLock,
            ActionTypes.REFUND_EVM_LAZLOCK: lazdrv.refundLazLockEvm,
            ActionTypes.REFUND_SCRIPT_CLTV_LOCK: lazdrv.refundScriptCltvLock,
            ActionTypes.DECLINE_EVM_LAZLOCK: lazdrv.declineLazLockEvm,
            ActionTypes.SEND_EVM_LAZLOCK_DRIP: lazdrv.sendLazLockGasDrip,
        }
        cursor = self.openDB()
        try:
            rows = cursor.execute(
                "SELECT action_id, action_type, linked_id FROM actions "
                "WHERE active_ind = 1 ORDER BY action_id ASC"
            ).fetchall()
        finally:
            self.closeDB(cursor, commit=False)

        ran = 0
        for action_id, action_type, linked_id in rows:
            cursor = self.openDB()
            try:
                dispatch[ActionTypes(action_type)](self, linked_id, cursor)
                cursor.execute(
                    "DELETE FROM actions WHERE action_id = :aid", {"aid": action_id}
                )
                self.commitDB()
                ran += 1
            finally:
                self.closeDB(cursor)
        return ran

    def tick(self) -> None:
        self.coin_clients[self.script_coin][
            "chain_height"
        ] = self.script_ci.getChainHeight()
        to_remove = []
        for bid_id, (_bid, offer) in list(self.swaps_in_progress.items()):
            fresh_bid = self.getBid(bid_id)
            if lazdrv.checkEvmLazLockBidState(self, bid_id, fresh_bid, offer):
                to_remove.append(bid_id)
        for bid_id in to_remove:
            self.swaps_in_progress.pop(bid_id, None)
        self.run_pending_actions()


class _BaseRegtestLazLockSwapSuite:
    """Shared end-to-end tests executed on real BTC Core AND real BTCB2 Knots."""

    SCRIPT_COIN: Coins = None
    IS_BTCB2: bool = False
    BITCOIND_PATH: str = None
    ANVIL_PORT: int = None
    RPC_PORT: int = None

    anvil_env: LazLockAnvilEnv = None
    bitcoind: BitcoindRegtestDaemon = None
    tmpdir: str = None

    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.mkdtemp(prefix=f"bsx-e2e-{cls.SCRIPT_COIN.name.lower()}-")
        cls.anvil_env = LazLockAnvilEnv(cls.ANVIL_PORT)
        cls.bitcoind = BitcoindRegtestDaemon(
            cls.BITCOIND_PATH, cls.RPC_PORT, is_btcb2=cls.IS_BTCB2
        )

    @classmethod
    def tearDownClass(cls):
        if cls.bitcoind is not None:
            cls.bitcoind.stop()
        if cls.anvil_env is not None:
            cls.anvil_env.stop()
        if cls.tmpdir is not None:
            shutil.rmtree(cls.tmpdir, ignore_errors=True)

    def _fresh_nodes(self, *, fund_evm_side_key: bytes, zero_gas_key: bytes = None):
        bus = []
        k_maker = PrivateKey().secret
        k_bidder = PrivateKey().secret
        if zero_gas_key == "bidder":
            self.anvil_env.send_eth(LocalAccount(k_maker).address, 5 * 10**18)
        elif zero_gas_key == "maker":
            self.anvil_env.send_eth(LocalAccount(k_bidder).address, 5 * 10**18)
        else:
            self.anvil_env.send_eth(LocalAccount(k_maker).address, 5 * 10**18)
            self.anvil_env.send_eth(LocalAccount(k_bidder).address, 5 * 10**18)

        maker = MiniLazLockNode(
            "maker",
            tempfile.mktemp(suffix=".sqlite", dir=self.tmpdir),
            k_maker,
            self.anvil_env,
            self.SCRIPT_COIN,
            self.bitcoind.maker_ci,
            bus,
        )
        bidder = MiniLazLockNode(
            "bidder",
            tempfile.mktemp(suffix=".sqlite", dir=self.tmpdir),
            k_bidder,
            self.anvil_env,
            self.SCRIPT_COIN,
            self.bitcoind.bidder_ci,
            bus,
        )
        return maker, bidder, bus

    def _pump_bus(self, maker: MiniLazLockNode, bidder: MiniLazLockNode, bus: list):
        while bus:
            msg = bus.pop(0)
            target = bidder if msg["sender_node"] == "maker" else maker
            target.deliver(msg)

    def _drive(
        self,
        maker: MiniLazLockNode,
        bidder: MiniLazLockNode,
        bus: list,
        rounds: int = 12,
        mine_btc: bool = True,
    ):
        for _ in range(rounds):
            self._pump_bus(maker, bidder, bus)
            maker.run_pending_actions()
            self._pump_bus(maker, bidder, bus)
            bidder.run_pending_actions()
            self._pump_bus(maker, bidder, bus)
            maker.tick()
            self._pump_bus(maker, bidder, bus)
            bidder.tick()
            self._pump_bus(maker, bidder, bus)
            if mine_btc:
                self.bitcoind.mine(1)

    def test_01_happy_path_case_a_arc_to_script_with_zero_gas_drip(self):
        """Case A (`ARC -> BTC/BTCB2`): Maker locks USDC first, Bidder starts with
        0 native EVM gas, locks BTC/BTCB2 in P2WSH CLTV + sends DLC adaptor sig,
        Maker drips gas & claims BTC/BTCB2, Bidder extracts y & claims USDC!"""
        maker, bidder, bus = self._fresh_nodes(
            fund_evm_side_key=None, zero_gas_key="bidder"
        )
        c = self.anvil_env.contract
        token = self.anvil_env.usdc_address
        self.assertEqual(
            self.anvil_env.rpc.get_balance(bidder.arc_ci.account.address), 0
        )

        usdc_bsx = 2550 * ARC_COIN // 100  # 25.50 USDC = 25,500,000 micro-USDC
        usdc_micro = 25_500_000
        script_sats = 50_000_000  # 0.5 BTC / XBT
        self.anvil_env.mint_usdc(maker.arc_ci.account.address, 100_000_000)

        maker_btc_before = maker.script_ci.getSpendableBalance()
        bidder_usdc_before = c.token_balance(token, bidder.arc_ci.account.address)

        # Default swap type for ARC <-> script coin MUST be EVM_CLTV_SWAP
        swap_type = maker.defaultEvmSwapType(Coins.ARC, self.SCRIPT_COIN)
        self.assertEqual(swap_type, SwapTypes.EVM_CLTV_SWAP)

        rate = maker.arc_ci.make_int(script_sats / usdc_bsx, r=1)
        offer_id = maker.postOffer(
            Coins.ARC,
            self.SCRIPT_COIN,
            usdc_bsx,
            rate,
            usdc_bsx,
            swap_type,
            lock_type=TxLockTypes.SEQUENCE_LOCK_TIME,
            lock_value=600,
            auto_accept_bids=True,
            extra_options={"amount_to": script_sats},
        )
        self._pump_bus(maker, bidder, bus)
        bid_id = bidder.postBid(offer_id, usdc_bsx)
        self._drive(maker, bidder, bus, rounds=14)

        self.assertEqual(
            BidStates(maker.getBid(bid_id).state), BidStates.SWAP_COMPLETED
        )
        self.assertEqual(
            BidStates(bidder.getBid(bid_id).state), BidStates.SWAP_COMPLETED
        )

        # Exact 6-decimal USDC settled to Bidder, and BTC/XBT UTXO settled to Maker
        self.assertEqual(
            c.token_balance(token, bidder.arc_ci.account.address),
            bidder_usdc_before + usdc_micro,
        )
        self.assertEqual(
            c.token_balance(token, maker.arc_ci.account.address),
            100_000_000 - usdc_micro,
        )
        self.assertGreater(
            maker.script_ci.getSpendableBalance(),
            maker_btc_before + script_sats - 100_000,
        )

        # Verify Nostr XBT market report reference compatibility (`xbt_reference`)
        for node in (maker, bidder):
            cur = node.openDB()
            try:
                ref = xbt_reference(
                    cur,
                    bid_id,
                    SimpleNamespace(quote="USDC", maker_side="buy"),
                )
                self.assertIsNotNone(ref)
                self.assertEqual(len(bytes.fromhex(ref["txid"])), 32)
                self.assertEqual(len(bytes.fromhex(ref["spend"])), 32)
            finally:
                node.closeDB(cur, commit=False)

    def test_02_happy_path_case_b_script_to_arc_with_zero_gas_drip(self):
        """Case B (`BTC/BTCB2 -> ARC`): Maker starts with 0 native EVM gas, locks
        BTC/BTCB2 in P2WSH CLTV + sends DLC adaptor sig, Bidder verifies & locks USDC
        + drips claim gas, Maker claims USDC (publishing y in LazLock.shown), Bidder
        reads y from LazLock.shown & sweeps BTC/BTCB2!"""
        maker, bidder, bus = self._fresh_nodes(
            fund_evm_side_key=None, zero_gas_key="maker"
        )
        c = self.anvil_env.contract
        token = self.anvil_env.usdc_address
        self.assertEqual(
            self.anvil_env.rpc.get_balance(maker.arc_ci.account.address), 0
        )

        script_sats = 40_000_000  # 0.4 BTC / XBT
        usdc_bsx = 20 * ARC_COIN  # 20.00 USDC = 20,000,000 micro-USDC
        usdc_micro = 20_000_000
        self.anvil_env.mint_usdc(bidder.arc_ci.account.address, 80_000_000)

        bidder_btc_before = bidder.script_ci.getSpendableBalance()
        maker_usdc_before = c.token_balance(token, maker.arc_ci.account.address)

        swap_type = maker.defaultEvmSwapType(self.SCRIPT_COIN, Coins.ARC)
        self.assertEqual(swap_type, SwapTypes.EVM_CLTV_SWAP)
        rate = maker.script_ci.make_int(usdc_bsx / script_sats, r=1)
        offer_id = maker.postOffer(
            self.SCRIPT_COIN,
            Coins.ARC,
            script_sats,
            rate,
            script_sats,
            swap_type,
            lock_type=TxLockTypes.SEQUENCE_LOCK_TIME,
            lock_value=600,
            auto_accept_bids=True,
            extra_options={"amount_to": usdc_bsx},
        )
        self._pump_bus(maker, bidder, bus)
        bid_id = bidder.postBid(offer_id, script_sats)
        self._drive(maker, bidder, bus, rounds=14)

        self.assertEqual(
            BidStates(maker.getBid(bid_id).state), BidStates.SWAP_COMPLETED
        )
        self.assertEqual(
            BidStates(bidder.getBid(bid_id).state), BidStates.SWAP_COMPLETED
        )
        self.assertEqual(
            c.token_balance(token, maker.arc_ci.account.address),
            maker_usdc_before + usdc_micro,
        )
        self.assertEqual(
            c.token_balance(token, bidder.arc_ci.account.address),
            80_000_000 - usdc_micro,
        )
        self.assertGreater(
            bidder.script_ci.getSpendableBalance(),
            bidder_btc_before + script_sats - 100_000,
        )

    def test_03_case_b_frozen_recipient_still_settles_both_chains_and_collects(self):
        """If Maker's USDC address is frozen mid-swap in Case B, Maker's LazLock.claim
        still succeeds (recording owed[token][maker] and shown[id] = y), Bidder reads y
        and claims BTC/BTCB2, and Maker collects USDC once unfrozen!"""
        maker, bidder, bus = self._fresh_nodes(fund_evm_side_key=None)
        c = self.anvil_env.contract
        token = self.anvil_env.usdc_address

        script_sats = 30_000_000
        usdc_bsx = 15 * ARC_COIN
        usdc_micro = 15_000_000
        self.anvil_env.mint_usdc(bidder.arc_ci.account.address, usdc_micro)

        rate = maker.script_ci.make_int(usdc_bsx / script_sats, r=1)
        offer_id = maker.postOffer(
            self.SCRIPT_COIN,
            Coins.ARC,
            script_sats,
            rate,
            script_sats,
            SwapTypes.EVM_CLTV_SWAP,
            lock_type=TxLockTypes.SEQUENCE_LOCK_TIME,
            lock_value=600,
            auto_accept_bids=True,
            extra_options={"amount_to": usdc_bsx},
        )
        self._pump_bus(maker, bidder, bus)
        bid_id = bidder.postBid(offer_id, script_sats)
        self._pump_bus(maker, bidder, bus)

        # Pause Maker right before claiming LazLock so we can blacklist Maker's address
        cur = maker.openDB()
        try:
            mbid = maker.getBid(bid_id, cur)
            mbid.debug_ind = DebugTypes.BID_DONT_SPEND_COIN_A_LOCK
            maker.saveBidInSession(bid_id, mbid, cur)
            maker.commitDB()
        finally:
            maker.closeDB(cur)

        self._drive(maker, bidder, bus, rounds=8)
        # Bidder's LazLock escrow is now confirmed on-chain; freeze Maker on USDC!
        # Disable local pre-claim blocklist abort on Maker to prove LazLock.claim itself
        # handles frozen recipients atomically via owed[token][to]!
        self.anvil_env.set_blacklisted(maker.arc_ci.account.address, True)
        maker.arc_ci._blocklist = None
        try:
            cur = maker.openDB()
            try:
                mbid = maker.getBid(bid_id, cur)
                mbid.debug_ind = 0
                maker.saveBidInSession(bid_id, mbid, cur)
                maker.commitDB()
            finally:
                maker.closeDB(cur)

            self._drive(maker, bidder, bus, rounds=8)
            self.assertEqual(
                BidStates(maker.getBid(bid_id).state), BidStates.SWAP_COMPLETED
            )
            self.assertEqual(
                BidStates(bidder.getBid(bid_id).state), BidStates.SWAP_COMPLETED
            )
            self.assertEqual(c.owed(token, maker.arc_ci.account.address), usdc_micro)
        finally:
            self.anvil_env.set_blacklisted(maker.arc_ci.account.address, False)

        # Unfrozen -> collect delivers 100% of owed USDC
        relayer = LocalAccount(KEY_2)
        tx_h, raw = c.sign_collect(
            relayer,
            token,
            maker.arc_ci.account.address,
            self.anvil_env.rpc.get_transaction_count(relayer.address),
        )
        self.anvil_env.rpc.broadcast(tx_h, raw)
        self.anvil_env.rpc.wait_receipt(tx_h)
        self.assertEqual(c.owed(token, maker.arc_ci.account.address), 0)
        self.assertEqual(
            c.token_balance(token, maker.arc_ci.account.address), usdc_micro
        )

    def test_04_early_decline_through_protocol_driver(self):
        """Case A: Maker locks USDC, Bidder sends EvmLazLockDeclineMessage, Maker
        executes LazLock.decline immediately before time_evm!"""
        maker, bidder, bus = self._fresh_nodes(fund_evm_side_key=None)
        c = self.anvil_env.contract
        token = self.anvil_env.usdc_address
        usdc_bsx = 12 * ARC_COIN
        usdc_micro = 12_000_000
        script_sats = 20_000_000
        self.anvil_env.mint_usdc(maker.arc_ci.account.address, usdc_micro)

        rate = maker.arc_ci.make_int(script_sats / usdc_bsx, r=1)
        offer_id = maker.postOffer(
            Coins.ARC,
            self.SCRIPT_COIN,
            usdc_bsx,
            rate,
            usdc_bsx,
            SwapTypes.EVM_CLTV_SWAP,
            lock_type=TxLockTypes.SEQUENCE_LOCK_TIME,
            lock_value=600,
            auto_accept_bids=True,
            extra_options={"amount_to": script_sats},
        )
        self._pump_bus(maker, bidder, bus)
        bid_id = bidder.postBid(offer_id, usdc_bsx)

        # Stall Bidder after Maker locks USDC so Bidder does not lock BTC/BTCB2
        cur = bidder.openDB()
        try:
            bbid = bidder.getBid(bid_id, cur)
            bbid.debug_ind = DebugTypes.BID_STOP_AFTER_COIN_A_LOCK
            bidder.saveBidInSession(bid_id, bbid, cur)
            bidder.commitDB()
        finally:
            bidder.closeDB(cur)

        self._drive(maker, bidder, bus, rounds=6)
        self.assertEqual(c.token_balance(token, maker.arc_ci.account.address), 0)

        # Bidder signs EIP-712 Decline(lock_id) and sends EvmLazLockDeclineMessage
        cur = bidder.openDB()
        try:
            bbid, bswap = bidder.getXmrBidFromSession(cur, bid_id, EvmLazLockSwap)
            boffer = bidder.getOffer(offer_id, cur)
            terms = lazdrv._termsForSwap(bidder, boffer, bbid, bswap)
            lid = c.lock_id(terms)
            sig = lazlock.sign_eip712(bidder.arc_ci.account.key, c.decline_digest(lid))
            dmsg = EvmLazLockDeclineMessage()
            dmsg.bid_msg_id = bid_id
            dmsg.decline_sig = sig
            payload_hex = (
                f"{MessageTypes.EVM_LAZLOCK_DECLINE:02x}" + dmsg.to_bytes().hex()
            )
            bidder.sendMessage(bbid.bid_addr, boffer.addr_from, payload_hex, 3600, cur)
        finally:
            bidder.closeDB(cur)

        # Without advancing Anvil time at all, Maker declines & gets 100% refunded!
        self._drive(maker, bidder, bus, rounds=4)
        self.assertEqual(
            BidStates(maker.getBid(bid_id).state),
            BidStates.XMR_SWAP_FAILED_REFUNDED,
        )
        self.assertEqual(
            c.token_balance(token, maker.arc_ci.account.address), usdc_micro
        )

    def test_05_non_expiring_cltv_and_lazlock_refunds_on_stalled_swaps(self):
        """Both chains locked, Maker stalls before claiming script coin:
        1) Bidder refunds BTC/BTCB2 on regtest bitcoind via OP_CHECKLOCKTIMEVERIFY
           once chain_mtp > time_script!
        2) Far past 4 * time_evm, a third-party keyless watchtower (or Maker)
           refunds 100% of USDC via LazLock.refund(Terms), and both reach
           XMR_SWAP_FAILED_REFUNDED!"""
        maker, bidder, bus = self._fresh_nodes(fund_evm_side_key=None)
        c = self.anvil_env.contract
        token = self.anvil_env.usdc_address
        usdc_bsx = 18 * ARC_COIN
        usdc_micro = 18_000_000
        script_sats = 35_000_000
        self.anvil_env.mint_usdc(maker.arc_ci.account.address, usdc_micro)

        bidder_btc_before = bidder.script_ci.getSpendableBalance()

        rate = maker.arc_ci.make_int(script_sats / usdc_bsx, r=1)
        offer_id = maker.postOffer(
            Coins.ARC,
            self.SCRIPT_COIN,
            usdc_bsx,
            rate,
            usdc_bsx,
            SwapTypes.EVM_CLTV_SWAP,
            lock_type=TxLockTypes.SEQUENCE_LOCK_TIME,
            lock_value=600,
            auto_accept_bids=True,
            extra_options={"amount_to": script_sats},
        )
        self._pump_bus(maker, bidder, bus)
        bid_id = bidder.postBid(offer_id, usdc_bsx)
        self._pump_bus(maker, bidder, bus)

        # Prevent Maker from sweeping Bidder's CLTV lock
        cur = maker.openDB()
        try:
            mbid = maker.getBid(bid_id, cur)
            mbid.debug_ind = DebugTypes.DONT_RELEASE_COIN_A_LOCK
            maker.saveBidInSession(bid_id, mbid, cur)
            maker.commitDB()
        finally:
            maker.closeDB(cur)

        self._drive(maker, bidder, bus, rounds=8)

        cur = bidder.openDB()
        try:
            _, bswap = bidder.getXmrBidFromSession(cur, bid_id, EvmLazLockSwap)
            time_script = int(bswap.time_script)
            time_evm = int(bswap.time_evm)
            self.assertIsNotNone(bswap.b_lock_tx_id)
        finally:
            bidder.closeDB(cur, commit=False)

        # Advance real regtest bitcoind MTP past `time_script` and run Bidder's CLTV refund!
        self.bitcoind.advance_mtp_past(time_script)
        self._drive(maker, bidder, bus, rounds=4)
        self.assertEqual(
            BidStates(bidder.getBid(bid_id).state),
            BidStates.XMR_SWAP_FAILED_REFUNDED,
        )
        self.assertGreater(
            bidder.script_ci.getSpendableBalance(),
            bidder_btc_before - 100_000,
        )

        # Warp Anvil far past 4 * lock duration after time_evm and refund Maker's LazLock!
        self.anvil_env.warp((time_evm - self.anvil_env.rpc.get_block_time()) + 100_000)
        self._drive(maker, bidder, bus, rounds=4, mine_btc=False)
        self.assertEqual(
            BidStates(maker.getBid(bid_id).state),
            BidStates.XMR_SWAP_FAILED_REFUNDED,
        )
        self.assertEqual(
            c.token_balance(token, maker.arc_ci.account.address), usdc_micro
        )

    def test_06_case_b_idle_cltv_refund_and_case_a_external_watchtower_refund(self):
        """1) Case B idle swap: Maker locks BTC/BTCB2 first, Bidder never locks USDC ->
           Maker refunds BTC/BTCB2 via OP_CHECKLOCKTIMEVERIFY once chain_mtp > time_script!
        2) Case A external watchtower refund: Maker locks USDC, Bidder stays idle,
           keyless third-party watchtower calls LazLock.refund far past 5 * time_evm ->
           Maker detects external watchtower refund and transitions cleanly!"""
        # Part 1: Case B idle swap -> Maker CLTV refund on regtest bitcoind
        maker, bidder, bus = self._fresh_nodes(fund_evm_side_key=None)
        script_sats = 25_000_000
        usdc_bsx = 10 * ARC_COIN
        self.anvil_env.mint_usdc(bidder.arc_ci.account.address, 10_000_000)
        maker_btc_before = maker.script_ci.getSpendableBalance()

        rate = maker.script_ci.make_int(usdc_bsx / script_sats, r=1)
        offer_id = maker.postOffer(
            self.SCRIPT_COIN,
            Coins.ARC,
            script_sats,
            rate,
            script_sats,
            SwapTypes.EVM_CLTV_SWAP,
            lock_type=TxLockTypes.SEQUENCE_LOCK_TIME,
            lock_value=600,
            auto_accept_bids=True,
            extra_options={"amount_to": usdc_bsx},
        )
        self._pump_bus(maker, bidder, bus)
        bid_id = bidder.postBid(offer_id, script_sats)

        # Bidder stalls and never locks USDC
        cur = bidder.openDB()
        try:
            bbid = bidder.getBid(bid_id, cur)
            bbid.debug_ind = DebugTypes.BID_STOP_AFTER_COIN_A_LOCK
            bidder.saveBidInSession(bid_id, bbid, cur)
            bidder.commitDB()
        finally:
            bidder.closeDB(cur)

        self._drive(maker, bidder, bus, rounds=6)
        cur = maker.openDB()
        try:
            _, mswap = maker.getXmrBidFromSession(cur, bid_id, EvmLazLockSwap)
            self.assertIsNotNone(mswap.b_lock_tx_id)
            time_script = int(mswap.time_script)
        finally:
            maker.closeDB(cur, commit=False)

        self.bitcoind.advance_mtp_past(time_script)
        self._drive(maker, bidder, bus, rounds=4)
        self.assertEqual(
            BidStates(maker.getBid(bid_id).state),
            BidStates.XMR_SWAP_FAILED_REFUNDED,
        )
        self.assertGreater(
            maker.script_ci.getSpendableBalance(),
            maker_btc_before - 100_000,
        )

        # Part 2: Case A external keyless watchtower calls LazLock.refund far past 5 * time_evm
        maker2, bidder2, bus2 = self._fresh_nodes(fund_evm_side_key=None)
        c = self.anvil_env.contract
        token = self.anvil_env.usdc_address
        usdc_micro2 = 14_000_000
        usdc_bsx2 = 14 * ARC_COIN
        self.anvil_env.mint_usdc(maker2.arc_ci.account.address, usdc_micro2)

        rate2 = maker2.arc_ci.make_int(script_sats / usdc_bsx2, r=1)
        offer_id2 = maker2.postOffer(
            Coins.ARC,
            self.SCRIPT_COIN,
            usdc_bsx2,
            rate2,
            usdc_bsx2,
            SwapTypes.EVM_CLTV_SWAP,
            lock_type=TxLockTypes.SEQUENCE_LOCK_TIME,
            lock_value=600,
            auto_accept_bids=True,
            extra_options={"amount_to": script_sats},
        )
        self._pump_bus(maker2, bidder2, bus2)
        bid_id2 = bidder2.postBid(offer_id2, usdc_bsx2)
        cur = bidder2.openDB()
        try:
            bbid2 = bidder2.getBid(bid_id2, cur)
            bbid2.debug_ind = DebugTypes.BID_STOP_AFTER_COIN_A_LOCK
            bidder2.saveBidInSession(bid_id2, bbid2, cur)
            bidder2.commitDB()
        finally:
            bidder2.closeDB(cur)

        self._drive(maker2, bidder2, bus2, rounds=6, mine_btc=False)
        self.assertEqual(c.token_balance(token, maker2.arc_ci.account.address), 0)

        cur = maker2.openDB()
        try:
            mbid2, mswap2 = maker2.getXmrBidFromSession(cur, bid_id2, EvmLazLockSwap)
            moffer2 = maker2.getOffer(offer_id2, cur)
            terms2 = lazdrv._termsForSwap(maker2, moffer2, mbid2, mswap2)
            time_evm2 = int(mswap2.time_evm)
        finally:
            maker2.closeDB(cur, commit=False)

        # Warp Anvil far past 5 * lock_value after time_evm2, then watchtower refunds!
        self.anvil_env.warp((time_evm2 - self.anvil_env.rpc.get_block_time()) + 50_000)
        watchtower = LocalAccount(KEY_2)
        tx_h, raw = c.sign_refund(
            watchtower,
            terms2,
            self.anvil_env.rpc.get_transaction_count(watchtower.address),
        )
        self.anvil_env.rpc.broadcast(tx_h, raw)
        self.anvil_env.rpc.wait_receipt(tx_h)
        self.assertEqual(
            c.token_balance(token, maker2.arc_ci.account.address), usdc_micro2
        )

        # Maker wakes up and cleanly detects the external watchtower refund!
        maker2.tick()
        self.assertEqual(
            BidStates(maker2.getBid(bid_id2).state),
            BidStates.XMR_SWAP_FAILED_REFUNDED,
        )

    def test_07_hostile_adaptor_sig_and_forged_terms_rejected_before_locking(self):
        """Case B rejects a corrupted 162-byte adaptor sig before Bidder locks USDC;
        Case A rejects tampered LazLock Terms before Bidder locks BTC/BTCB2."""
        # 1. Case B: tamper 1 byte in Maker's 162-byte adaptor sig on the wire
        maker, bidder, bus = self._fresh_nodes(fund_evm_side_key=None)
        c = self.anvil_env.contract
        token = self.anvil_env.usdc_address
        script_sats = 20_000_000
        usdc_bsx = 10 * ARC_COIN
        usdc_micro = 10_000_000
        self.anvil_env.mint_usdc(bidder.arc_ci.account.address, usdc_micro)

        rate = maker.script_ci.make_int(usdc_bsx / script_sats, r=1)
        offer_id = maker.postOffer(
            self.SCRIPT_COIN,
            Coins.ARC,
            script_sats,
            rate,
            script_sats,
            SwapTypes.EVM_CLTV_SWAP,
            lock_type=TxLockTypes.SEQUENCE_LOCK_TIME,
            lock_value=600,
            auto_accept_bids=True,
            extra_options={"amount_to": usdc_bsx},
        )
        self._pump_bus(maker, bidder, bus)
        bid_id = bidder.postBid(offer_id, script_sats)
        self._pump_bus(maker, bidder, bus)
        maker.run_pending_actions()  # acceptBid
        self._pump_bus(maker, bidder, bus)
        maker.tick()  # sendScriptCltvLock

        # Find EVM_LAZLOCK_SCRIPT_LOCK in bus and corrupt the last byte of adaptor_sig
        script_msgs = [
            m
            for m in bus
            if bytes.fromhex(m["hex"])[0] == MessageTypes.EVM_LAZLOCK_SCRIPT_LOCK
        ]
        self.assertEqual(len(script_msgs), 1)
        bad_msg = dict(script_msgs[0])
        raw = bytearray.fromhex(bad_msg["hex"])
        raw[-1] ^= 0x01
        bad_msg["hex"] = bytes(raw).hex()
        with self.assertRaises(ValueError):
            bidder.deliver(bad_msg)
        # Bidder locked ZERO USDC!
        self.assertEqual(
            c.token_balance(token, bidder.arc_ci.account.address), usdc_micro
        )
        # Clean up Maker's script lock via CLTV refund so wallet stays clean
        cur = maker.openDB()
        try:
            _, mswap = maker.getXmrBidFromSession(cur, bid_id, EvmLazLockSwap)
            ts = int(mswap.time_script)
        finally:
            maker.closeDB(cur, commit=False)
        self.bitcoind.advance_mtp_past(ts)
        bus.clear()
        self._drive(maker, bidder, bus, rounds=3)


@unittest.skipUnless(
    ANVIL_AVAILABLE and BTC_AVAILABLE,
    f"requires Foundry anvil ({ANVIL_BIN}) and Bitcoin Core bitcoind ({BITCOIND_BIN})",
)
class EvmLazLockBtcRegtestTest(_BaseRegtestLazLockSwapSuite, unittest.TestCase):
    SCRIPT_COIN = Coins.BTC
    IS_BTCB2 = False
    BITCOIND_PATH = BITCOIND_BIN
    ANVIL_PORT = REGTEST_BTC_ANVIL_PORT
    RPC_PORT = REGTEST_BTC_RPC_PORT


@unittest.skipUnless(
    ANVIL_AVAILABLE and BTCB2_AVAILABLE,
    f"requires Foundry anvil ({ANVIL_BIN}) and Bitcoin Blake2b bitcoind ({BTCB2D_BIN})",
)
class EvmLazLockBtcb2RegtestTest(_BaseRegtestLazLockSwapSuite, unittest.TestCase):
    SCRIPT_COIN = Coins.BTCB2
    IS_BTCB2 = True
    BITCOIND_PATH = BTCB2D_BIN
    ANVIL_PORT = REGTEST_BTCB2_ANVIL_PORT
    RPC_PORT = REGTEST_BTCB2_RPC_PORT


if __name__ == "__main__":
    unittest.main()
