# -*- coding: utf-8 -*-

# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Bitcoin Blake2b shares Bitcoin's address encodings and pre-fork history."""

from basicswap.interface.btc.chainparams import params as bitcoin

FORK_HEIGHT = 961640
XBT_FORK_HASH = "0000000000000050c1e5f69672f459293be14f46e5a494e7a8c8541396f18eeb"

params = {
    "name": "bitcoinblake2b",
    "display_name": "Bitcoin Blake2b",
    "ticker": "XBT",
    "rate_ids": {"nonkyc.io": "BTCB2_USDT"},
    "core_binname": "bitcoind",
    "cli_binname": "bitcoin-cli",
    "electrum_per_chain_name": True,
    "electrum_explicit_servers": True,
    "message_magic": bitcoin["message_magic"],
    "blocks_target": 600,
    "decimal_places": 8,
    "has_segwit": True,
    "mainnet": dict(bitcoin["mainnet"], rpcport=29332),
    "regtest": dict(bitcoin["regtest"], rpcport=29443),
    "testnet": dict(
        bitcoin["testnet"],
        name="testnet4",
        rpcport=29333,
        genesis_hash="00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043",
    ),
}
