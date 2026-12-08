"""Bitcoin Blake2b/USD observations published by XBT.live."""
import json
import logging
import math
import threading
import time
from dataclasses import dataclass, field


@dataclass
class CachedHistory:
    points: list = field(default_factory=list)
    fetched: float = 0
    refresh_after: float = 0
    lock: threading.Lock = field(default_factory=threading.Lock)


class XbtPriceHistory:
    """Cache only the three public ranges. A slow feed never holds a swap or DB lock."""

    def __init__(self, read_url):
        self.read_url = read_url
        self._venue_lock = threading.Lock()
        self._venue_hours = {}
        self._venue_retry = 0
        self.ranges = {days: CachedHistory() for days in (1, 180, 365)}

    def nonkyc_hours(self):
        """Closed XBT/USDT candles, keyed by UTC closing timestamp in ms."""
        with self._venue_lock:
            now = time.time()
            if now >= self._venue_retry:
                self._venue_retry = now + 60
                try:
                    data = json.loads(self.read_url(
                        "https://api.nonkyc.io/api/v2/market/candles?"
                        "symbol=XBT/USDT&resolution=60&countBack=170&firstDataRequest=1",
                        timeout=6, headers={"Accept": "application/json"},
                    ))
                    hours = closed_nonkyc_hours(data, now)
                    if hours:
                        self._venue_hours = hours
                        self._venue_retry = min(now + 300, (int(now) // 3600 + 1) * 3600)
                except (ValueError, TypeError, OSError, TimeoutError) as exc:
                    logging.getLogger(__name__).warning("NonKYC candle feed unavailable: %s", exc)
            return self._venue_hours

    def get(self, days):
        if days not in self.ranges:
            raise ValueError("Unsupported XBT price chart range.")
        cache = self.ranges[days]
        with cache.lock:
            now = time.time()
            if now >= cache.refresh_after:
                try:
                    cache.points = get_xbt_history(self.read_url, days, now)
                    cache.fetched = now
                    cache.refresh_after = now + (300 if cache.points else 60)
                except (OSError, ValueError, TimeoutError) as exc:
                    logging.getLogger(__name__).warning("XBT price feed unavailable: %s", exc)
                    cache.refresh_after = now + 60
            if now - cache.fetched > 3600:
                return []
            earliest = (now - days * 86400) * 1000
            points = [p for p in cache.points if earliest <= p[0] <= now * 1000]
            return points if len(points) >= 2 else []


def closed_nonkyc_hours(data, now):
    if not isinstance(data, dict) or not isinstance(data.get("bars"), list):
        raise ValueError("Missing NonKYC candles")
    hours = {}
    for bar in data["bars"]:
        if not isinstance(bar, dict):
            continue
        start, price, volume = (bar.get(k) for k in ("time", "close", "volume"))
        if type(start) is not int or start % 3600000:
            continue
        end = start + 3600000
        if not (now - 7 * 86400) * 1000 <= end <= now * 1000:
            continue
        if type(volume) not in (int, float) or not math.isfinite(volume) or volume < 0:
            continue
        if type(price) not in (int, float) or not math.isfinite(price) or price <= 0:
            continue
        hours[end] = (price, volume)
    return hours


def get_xbt_history(read_url, days, now):
    period = {1: "24h", 180: "6m", 365: "1y"}.get(days)
    if period is None:
        raise ValueError("Unsupported XBT price chart range.")

    # The source may return its entire history regardless of the requested range.
    data = json.loads(read_url(
        f"https://xbt.live/api/series?m=price&p={period}", timeout=6,
        headers={"User-Agent": "BasicSwap/StartOS", "Accept": "application/json"},
    ))
    if not isinstance(data, dict) or data.get("m") != "price" or data.get("unit") != "usd" or not isinstance(data.get("points"), list):
        raise ValueError("Invalid Bitcoin Blake2b USD series.")

    first, last = (now - days * 86400) * 1000, now * 1000
    observations = {}
    for row in data["points"]:
        if not isinstance(row, list) or len(row) != 2:
            continue
        stamp, price = row
        if (type(stamp) is not int or not first <= stamp <= last
                or type(price) not in (int, float) or not math.isfinite(price) or price <= 0):
            continue
        observations[stamp] = price
    if len(observations) < 2:
        return []
    points = sorted(observations.items())
    if days == 1:
        return points
    # Retain the first observed sample and final actual observation of each UTC day.
    daily = {stamp // 86400000: (stamp, price) for stamp, price in points}
    return sorted(set([points[0], *daily.values()]))
