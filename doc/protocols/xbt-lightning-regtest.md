# XBT Lightning swaps on regtest

This experiment runs two Bitcoin Blake2b LND peers and exercises BasicSwap's
on-chain wallets with disposable funds. All amounts are fixed test quotes.

| Pair | Settlement in the experiment |
| --- | --- |
| XBT Lightning ↔ on-chain XBT | The Lightning payment and XBT contract use the same payment hash. |
| XBT Lightning ↔ on-chain BTC | The Lightning payment and BTC contract use the same payment hash. The two quoted amounts and the two block heights are independent. |
| XBT Lightning ↔ on-chain XMR | A Lightning/XBT swap and a native BasicSwap XBT/XMR adaptor-signature trade run in sequence. The user controls the intermediate XBT output. Each leg settles separately. |

## Direct swaps

1. The Lightning payer chooses a fresh preimage and a key to claim the on-chain output. The on-chain funder creates a hold invoice for that hash and keeps a separate refund key.
2. The payer checks the invoice and starts the payment. Before funding, the funder checks the exact amount held, the earliest expiry across its accepted HTLCs, the on-chain network and the time available for a refund.
3. Once the funding output confirms, the recipient checks its script and value, rechecks the time remaining and spends it with their key and preimage. The funder reads the preimage from the confirmed spend of that outpoint and settles the invoice.
4. If the recipient makes no claim, the funder can spend the refund branch after the agreed block height. The test confirms the refund and cancels the held invoice. Neither Lightning peer transfers principal on this path.

The harness uses BasicSwap's existing contract script and each chain's signing
implementation. It budgets confirmations against each chain's own tip and LND's
automatic hold-cancellation threshold. The test miner controls both chains.
Independent mainnet chains can stall or reorg, and a preimage can become public
as soon as a claim enters a mempool. Production use would need persistent,
independent peers that monitor both legs, recover after restart, and handle
unconfirmed claims and channel force-closes. The experiment uses XBT LND and
swap-generated invoices. CLN interoperability and third-party invoices are open work.

## Monero and the intermediate wallet

In the Lightning-to-Monero direction, the test starts the user with an empty XBT
wallet. It confirms that the native BasicSwap bid's XBT lock spends the output
they claimed with their Lightning payment. In reverse, it directs the native
swap's XBT payout to a fresh user address and funds the Lightning contract
from that exact outpoint.

If no second trade is available, the user holds XBT and bears the exchange-rate
and on-chain fee exposure. A direct Lightning/XMR protocol would need a way
to recover locked XMR when an invoice expires without revealing a preimage.
The current native protocol obtains recovery information from XBT transactions.
See [XBT recovery](../coins/xbt.md) and the
[Monero Research Lab discussion](https://github.com/monero-project/research-lab/issues/63).

## Run the tests

Use Linux and a BasicSwap development environment. In the commands below,
`DEFAULT_TEST_BINDIR` is the existing BasicSwap test binary directory with
`bitcoin/`, `bitcoinblake2b/`, `particl/` and `monero/`. Set
`XBT_LND_BINDIR` to a directory containing the Blake2b builds of `lnd` and
`lncli`. The direct tests create and stop their own daemons.

```sh
export PYTHONPATH="$PWD"
export DEFAULT_TEST_BINDIR=/path/to/basicswap-test-binaries
export XBT_LND_BINDIR=/path/to/blake2b-lnd
suite=tests/basicswap/extended/lightning_swap
python -m pytest "$suite/test_ln.py" "$suite/test_chain.py" "$suite/test_regtest.py"
```

Run the composed route in its own pytest process. The existing BasicSwap
three-node harness needs its test ports free. Use a fresh directory for each run.

```sh
export TEST_PATH="$(mktemp -d)"
ln -s "$DEFAULT_TEST_BINDIR" "$TEST_PATH/bin"
export XMR_RPC_USER=xmr_user XMR_RPC_PWD=xmr_pwd
TEST_LN_XMR_ROUTE=1 python -m pytest "$suite/test_monero_route.py"
```
