# Using completed BasicSwap fills on an XBT market chart

This guide targets the per-fill feed in [draft PR #5](https://github.com/connorslab/basicswap/pull/5). A read-only service can subscribe to public Nostr relays and maintain its own trade history. Start with a participating maker’s public key, readable relay URLs, and the UTC time they enabled individual reporting. Verify their key through a known channel. A collector needs no wallet or BasicSwap credentials.

## Subscribe to completions

Use the same relays as the participating maker. Filter by kind, completion tag and the public keys you trust. Replace the example author and set `since` to the desired Unix second.

```json
["REQ","xbt-fills",{"kinds":[30078],"#t":["basicswap-swap-complete-v2"],"authors":["<64-character lowercase hex maker key>"],"since":1799395200}]
```

Process stored and live `EVENT` messages. `EOSE` marks the end of a relay’s initial replay. Keep listening afterward. On reconnect, overlap your stored history by seven days to pick up delayed publications. Relays can limit the number of stored results. For backfill, request smaller time ranges per maker, overlap the boundary second, and flag incomplete coverage if even one second hits a relay’s cap. Persist validated fills for charts longer than the relay or publisher retention window. Record relay errors separately from quiet trading periods.

## Verify each event

Verify the canonical Nostr event ID and Schnorr signature using a Nostr library. Check that the signer is an approved maker for the settlement time. The maker reports fills on its own offers in either direction. A signature authenticates the claim. Use a maker trust policy before including reported volume in a headline.

The following is **decoded example content**, suitable as a parsing fixture. Nostr carries it as a JSON string inside the signed envelope.

```json
{"fill_id":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","settled_at":1800000010,"pair":"XBT-BTC","xbt_units":200000000,"quote_units":400000,"maker_side":"sell"}
```

- Require kind `30078` and tags in the form `[["d","basicswap-swap-complete-v2:mainnet:<fill_id>"],["t","basicswap-swap-complete-v2"]]`. Match the 64 lowercase hex digits of the content ID to the coordinate.
- `settled_at` and `created_at` are the same integer Unix second. This is when the maker recorded completion. The parties may have agreed on the rate earlier. Accept settled events in the current minute or hour. The BasicSwap reader accepts the trailing seven days and rejects future timestamps.
- `pair` is `XBT-BTC`, `XBT-USDC_ARC`, or `XBT-XMR`. XBT is always the base, including when the maker sold the quote coin. Keep per-pair books. One BTC price and one USDC price have different units.
- `maker_side` is `buy` when the maker received XBT and `sell` when the maker supplied XBT. Label this explicitly as the maker’s side. Older fills omit the field and have unknown side. Candle colors follow open and close prices independently.
- `xbt_units` and `quote_units` are positive integers below 2^63, with 8 decimals for XBT, BTC, and BasicSwap USDC on Arc. XMR uses 12 decimals (piconero). Use a lossless JSON integer parser. Divide quote units by XBT units and divide by 10,000 for the XMR pair to get **quote per XBT**. The example is 2 XBT for 0.004 BTC, or 0.002 BTC per XBT. Keep integer amounts and decimal or rational arithmetic through aggregation.

## Deduplicate before updating volume

Use **(maker public key, fill ID)** within this feed as the storage key. Distinct fills can have identical timestamps, pairs, prices and amounts. One maker can fill the same offer several times. Each fill gets its own identifier, derived locally from the maker’s key and the private bid identifier. Raw bid IDs, transaction IDs and addresses are omitted. Relay deliveries and restarts of the same maker with the same signing key reproduce the same event ID.

One possible SQLite schema and upsert for **already verified** events follows. Supply `author` from the verified envelope. Key rotations should have explicit, non-overlapping effective settlement times for the old and new author. With a different signing key, the same fill can acquire a different identifier.

```sql
CREATE TABLE fills (
    author TEXT NOT NULL, fill_id TEXT NOT NULL, event_id TEXT NOT NULL,
    settled_at INTEGER NOT NULL, pair TEXT NOT NULL,
    xbt_units INTEGER NOT NULL CHECK (xbt_units > 0),
    quote_units INTEGER NOT NULL CHECK (quote_units > 0),
    maker_side TEXT CHECK (maker_side IN ('buy', 'sell')),
    PRIMARY KEY (author, fill_id)
);
CREATE INDEX fills_pair_time ON fills(pair, settled_at);

INSERT INTO fills VALUES
    (:author, :fill_id, :event_id, :settled_at, :pair, :xbt_units, :quote_units, :maker_side)
ON CONFLICT(author, fill_id) DO UPDATE SET
    event_id = excluded.event_id, settled_at = excluded.settled_at,
    pair = excluded.pair, xbt_units = excluded.xbt_units, quote_units = excluded.quote_units,
    maker_side = excluded.maker_side
WHERE excluded.settled_at > fills.settled_at OR
      (excluded.settled_at = fills.settled_at AND excluded.event_id < fills.event_id);
```

Ordinary retries are no-ops. If a maker signs conflicting payloads for one coordinate, log the conflict. BasicSwap follows the addressable-event rule above. Rebuild the old and new affected buckets from canonical rows if the winning payload changes. A site can also quarantine a maker pending review. Keep legacy hourly v1 data in a separate series or assign a non-overlapping cutover. Adding v1 totals to v2 fills over the same period can count a trade twice.

## Last settled price and OHLCV candles

For each pair, order unique fills by `(settled_at, author, fill_id)`. The tie-break is deterministic across collectors. Within one second, the true sequence is unknown. The final row gives the **last settled price**. Display its time and pair. A late arrival can change an older candle without becoming the latest price.

Choose any interval in seconds, for example 60, 300 or 3600. Assign each fill to the UTC half-open interval starting at `settled_at // interval * interval`. An event exactly at the ending boundary belongs in the next candle. For rows sorted as above:

| Field | Calculation |
| --- | --- |
| Open / close | First / last normalized quote-per-XBT price |
| High / low | Maximum / minimum of the individual fill prices |
| Base volume | Sum of XBT units divided by 100,000,000 |
| Quote volume | Sum of quote units divided by the quote asset’s scale |
| Fill count | Number of unique rows |
| VWAP | Total quote coins divided by total XBT |

For example, suppose the example fill above is followed 20 seconds later by 1 XBT for 0.003 BTC. In that minute the open and low are **0.002 BTC/XBT**, and the close, high and last settled price are **0.003 BTC/XBT**. Volume is **3 XBT**, turnover is **0.007 BTC**, count is **2** and VWAP is **0.00233333 BTC/XBT** rounded for display. Receiving both events again from a second relay leaves every value the same.

Update the current candle as fills arrive and mark it provisional. Recompute closed candles on late delivery and backfill. An empty interval has no observed trade price. If a UI carries forward a prior close, label it as carried forward and leave its reported trade count and volume at zero. A gap in relay coverage can also explain missing fills.

This Python example reads canonical SQLite rows for one pair and any whole-second interval. Supply aligned Unix-second bounds to request complete buckets. The result uses exact fractions so a chart API can round only when serializing.

```python
from fractions import Fraction
from itertools import groupby


def candles(db, pair, start, end, interval=60):
    if interval <= 0 or start % interval or end % interval:
        raise ValueError("Choose a positive interval and aligned bounds")
    rows = db.execute(
        """SELECT settled_at, xbt_units, quote_units FROM fills
           WHERE pair=? AND settled_at>=? AND settled_at<?
           ORDER BY settled_at, author, fill_id""",
        (pair, start, end),
    )
    for bucket, trades in groupby(rows, key=lambda row: row[0] // interval * interval):
        entries = list(trades)
        factor = 10_000 if pair == "XBT-XMR" else 1
        prices = [Fraction(quote, base * factor) for _, base, quote in entries]
        base_units = sum(base for _, base, _ in entries)
        quote_units = sum(quote for _, _, quote in entries)
        yield dict(start=bucket, open=prices[0], high=max(prices), low=min(prices),
                   close=prices[-1], count=len(prices), xbt_units=base_units,
                   quote_units=quote_units, vwap=Fraction(quote_units, base_units * factor))
```

## Combining venue data on xbt.live

Keep the per-pair last settled price and candles available alongside any composite. For a USD execution series, convert each fill’s quote turnover at a timestamped BTC/USD, USDC/USD, or XMR/USD rate at or before the settlement time. Compute USD OHLC from those individual converted prices. For VWAP, divide summed converted turnover by summed eligible XBT volume. Show missing FX coverage separately. BasicSwap accepts FX observations up to 24 hours old.

For comparison with the draft BasicSwap chart, join completed UTC hours to the [NonKYC XBT/USDT candle](https://api.nonkyc.io/api/v2/market/candles?symbol=XBT%2FUSDT&resolution=60&countBack=170&firstDataRequest=1) by interval. NonKYC supplies a start time in milliseconds, an XBT base volume and a USDT close. BasicSwap plots the composite at the **end** of the hour and treats USDT as a USD proxy.

```text
swap weight = reported swap XBT volume / (reported swap XBT volume + exchange XBT volume)
composite   = swap USD VWAP × swap weight + exchange close × (1 − swap weight)
```

For 2 XBT of eligible swaps at $120 and 8 XBT of exchange volume with a $100 close, the composite is **$104**. This combines a swap VWAP and an exchange close. It cannot reconstruct a combined OHLC candle. A valid zero-volume exchange candle gives eligible swaps full weight. If the exchange candle is missing, BasicSwap keeps the XBT.live reference alone. Independently sourced venues should each enter the composite once. If xbt.live already includes BasicSwap volume in its headline, use the underlying venue inputs when recomputing a blend.

Before promoting a site feed, replay the example twice, add two identical-looking fills with distinct IDs, test an interval boundary and reverse arrival order, and restart the collector. Check invalid signatures, disabled or rotated makers, conflicting coordinates, stale FX and an unavailable relay. Expose the last settlement time, source volumes, fill count, conversion source and data coverage so readers can judge what moved the chart.

The [maker guide](nostr-market.md) covers opt-in. The wire protocol follows [NIP-01](https://github.com/nostr-protocol/nips/blob/master/01.md) and [NIP-78](https://github.com/nostr-protocol/nips/blob/master/78.md).
