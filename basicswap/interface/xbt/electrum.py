# -*- coding: utf-8 -*-

# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Electrum handshake for the Bitcoin Blake2b fork."""

from basicswap.chainparams import Coins
from basicswap.interface.electrum_blockchain import hash_raw_header
from basicswap.interface.electrumx import ElectrumConnection
from basicswap.interface.xbt.chainparams import FORK_HEIGHT, params
from basicswap.interface.xbt.headers import XBTHeaderNet


def discovery_server(swap_client):
    from basicswap.wallet_backend import ElectrumBackend

    settings = swap_client.getChainClientSettings(Coins.XBT)
    return ElectrumBackend(
        Coins.XBT,
        swap_client.log,
        chain=swap_client.chain,
        clearnet_servers=settings.get("electrum_clearnet_servers"),
        onion_servers=settings.get("electrum_onion_servers"),
        proxy_host=swap_client.tor_proxy_host if swap_client.use_tor_proxy else None,
        proxy_port=swap_client.tor_proxy_port if swap_client.use_tor_proxy else None,
        cert_pins=swap_client.getElectrumCertPins(),
    )._server


class XBTElectrumConnection(ElectrumConnection):
    def connect(self):
        super().connect()
        try:
            self._verify_network()
        except Exception:
            self.disconnect()
            raise

    def _verify_network(self):
        self._version = self.call("server.version", ["BasicSwap", ["1.4", "1.8"]])
        if (
            not isinstance(self._version, list)
            or len(self._version) != 2
            or self._version[1]
            not in ("1.4", "1.4.1", "1.4.2", "1.4.3", "1.5", "1.6", "1.8")
        ):
            raise ValueError("Unsupported XBT Electrum protocol")
        network = "mainnet" if self._coin_name == "bitcoinblake2b" else "regtest"
        genesis = bytes.fromhex(self.call("blockchain.block.header", [0]))
        if (
            len(genesis) != 80
            or hash_raw_header(genesis) != params[network]["genesis_hash"]
        ):
            raise ValueError("Wrong XBT Electrum network")
        if network == "mainnet":
            raw = bytes.fromhex(self.call("blockchain.block.header", [FORK_HEIGHT]))
            XBTHeaderNet.check_fork_header(raw)

    def get_server_version(self):
        return self._version
