# Bitcoin Blake2b (XBT)

Use `basicswap-prepare --addcoin=bitcoinblake2b` to add XBT to an existing installation. On a new installation, include `bitcoinblake2b` in `--withcoins`. Select `bitcoin` for SHA-256 BTC and `monero` for XMR. Run BasicSwap and let the selected nodes synchronize before funding a wallet.

### Users of the earlier test build

The earlier test build used coin ID 19, which BasicSwap now assigns to ETH. This version uses ID 22. BasicSwap uses the coin ID in its wallet key derivation, saved trades, and swap messages. Complete or recover any pending trades and access existing XBT funds with the original build and its original data directory. Set up this version in a separate data directory and use it with peers on the same version. Editing the coin ID in an old configuration does not migrate wallets or trades.

## Connecting to the XBT chain

Knots RPC is the default. To use an existing Knots node, set `XBT_RPC_HOST` and `XBT_RPC_PORT` before running `basicswap-prepare`. Set `XBT_RPC_USER` and `XBT_RPC_PWD` if the node uses RPC credentials. XBT and BTC use separate wallet keys and data directories.

For a light wallet, add XBT with `basicswap-prepare --addcoin=bitcoinblake2b --xbt-mode=electrum`. On a fresh installation, use `--withcoins=bitcoinblake2b,monero` or `--withcoins=bitcoinblake2b,bitcoin` and the same mode option. Particl messaging and the other side of the swap retain their normal setup requirements.

Electrum mode signs locally and verifies the header chain, fork checkpoint and transaction inclusion. On a fresh connection BasicSwap tries Lazarus (`electrum.lazarus-xbt.xyz:50002`) first, then Paperclip (`pool.paperclip-xbt.xyz:50002`). Kilombino (`fulcrum.kilombino.com:17717`) and XorPool (`electrum.bitcoinxor.org:50002`) are additional fallbacks. All four use TLS. A public server can associate the scripts you query with your connection. To use your own XBT indexer, supply `--xbt-electrum-server=your-host:50002:ssl` with Electrum mode. The explicit server list replaces the public defaults. Testnet4 uses Knots RPC.

## Funding and swaps

XBT addresses look like Bitcoin addresses. Select the intended network in the sending wallet and use coins already separated onto that chain when funding from a wallet with pre-fork history. BasicSwap checks the XBT fork checkpoint on mainnet and uses unified signatures for XBT swap spends.

BasicSwap uses the last trade on NonKYC’s BTCB2/USDT market and the reported USDT/USD conversion for the XBT reference price. It combines this with the BTC or XMR USD price to suggest a pair rate. Inactive markets and trades older than 15 minutes are ignored at fetch time. You can enter your own rate when making an offer or disable NonKYC in the rate source settings. Both BTC/XBT and XMR/XBT settle on chain. Keep BasicSwap running through settlement or refund so the wallets can act within the time locks.
