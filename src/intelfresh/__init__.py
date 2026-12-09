"""Threat intel matcher with freshness gating and a compact snapshot.

The feed labels an indicator as block-worthy only when two independent facts
hold:

1. the indicator is intrinsically multi-source (``sources >= 2``); and
2. the record being evaluated is still fresh (``age <= TTL_DAYS``).

The previous build collapsed every ingestion row into one majority verdict per
indicator and answered queries from that static table alone.  Two things went
wrong once the feed accumulated old records:

* stale (age > TTL) observations carry ``label = 0`` even for intrinsically
  dangerous indicators, so an age-mixed majority vote flips real threats to
  "benign" (missed blocks) while the few entries that stayed positive keep
  blocking expired queries (false blocks on repeated head-domain hits);
* the snapshot emitted one fixed-width row per indicator ever seen, so its
  size grew linearly with the feed and blew the resident-file budget.

This build separates the durable knowledge from the recency policy:

* ``fit`` learns the *intrinsic* multi-source class per indicator (from the
  stable ``sources`` attribute, corroborated by fresh labels) and stores it
  as a dense bitset over the indicator id space -- O(max_ioc / 8) bytes,
  order-independent and deterministic;
* ``score`` applies the TTL gate to the age of the query record itself, so an
  expired indicator can no longer block a normal domain; the query's own
  ``sources`` value is used when present (it is the record's source count),
  with the snapshot bitset as the fallback for bare-ioc queries.
"""

from __future__ import annotations

import struct

_MAGIC = b"IF1"
_HEADER = struct.Struct("<HHI")  # ttl_days, max_indicator_id, bitset byte length

#: Freshness window: a record older than this is expired and must not block.
TTL_DAYS = 120

#: Resident-file hard budget enforced by the acceptance harness.
SIZE_MAX = 4096


def _bit_get(bits, indicator):
    """Return the learned intrinsic-class bit for ``indicator`` (0/1)."""
    if indicator < 0:
        return 0
    byte_index = indicator >> 3
    if byte_index >= len(bits):
        return 0
    return 1 if bits[byte_index] & (1 << (indicator & 7)) else 0


def fit(samples, ttl=TTL_DAYS):
    """Build a compact freshness-aware snapshot model from feed samples.

    The result is a plain dict that :func:`serialize` can encode and that
    :func:`score` can consume (including after a :func:`deserialize` round
    trip).  Aggregation is independent of row order so shuffled feeds and
    repeated builds yield byte-identical snapshots.
    """
    if not samples:
        raise ValueError("samples are required")

    source_multi_votes = {}   # indicator -> [votes for sources>=2, total]
    fresh_hits = {}           # indicator -> positive labels among fresh rows
    fresh_total = {}          # indicator -> fresh row count
    all_hits = {}             # indicator -> positive labels over all rows
    all_total = {}            # indicator -> all row count
    max_indicator = -1

    for item in samples:
        indicator = int(item["ioc"])
        if indicator > max_indicator:
            max_indicator = indicator

        label = 1 if int(item["label"]) else 0
        all_hits[indicator] = all_hits.get(indicator, 0) + label
        all_total[indicator] = all_total.get(indicator, 0) + 1

        age_raw = item.get("age")
        if age_raw is not None and int(age_raw) <= ttl:
            fresh_hits[indicator] = fresh_hits.get(indicator, 0) + label
            fresh_total[indicator] = fresh_total.get(indicator, 0) + 1

        sources = item.get("sources")
        if sources is not None:
            votes = source_multi_votes.get(indicator)
            if votes is None:
                source_multi_votes[indicator] = [1 if int(sources) >= 2 else 0, 1]
            else:
                votes[0] += 1 if int(sources) >= 2 else 0
                votes[1] += 1

    if max_indicator < 0:  # pragma: no cover - guarded by the non-empty check
        max_indicator = 0

    bits = bytearray((max_indicator >> 3) + 1)
    actionable_count = 0

    for indicator in all_total:
        actionable = False

        source_votes = source_multi_votes.get(indicator)
        if source_votes is not None:
            # ``sources`` is a stable per-indicator attribute; majority vote
            # over its observations is noise-free in practice.
            yes, total = source_votes
            actionable = yes * 2 >= total
        elif fresh_total.get(indicator, 0) > 0:
            # Fresh labels already encode the intrinsic class (the freshness
            # conjunct is satisfied), so they are safe evidence.
            actionable = fresh_hits[indicator] * 2 >= fresh_total[indicator]
        else:
            # Only stale evidence exists: keep the legacy majority fallback.
            actionable = all_hits[indicator] * 2 >= all_total[indicator]

        if actionable:
            bits[indicator >> 3] |= 1 << (indicator & 7)
            actionable_count += 1

    return {
        "ttl": int(ttl),
        "max_indicator": max_indicator,
        "actionable": bits,
        "indicators": len(all_total),
        "actionable_count": actionable_count,
    }


def score(model, queries):
    """Return 0/1 block decisions for each query, in query order.

    A query is blocked only when its indicator is intrinsically multi-source
    (from the query's own ``sources`` field when supplied, otherwise from the
    snapshot bitset) and the query record is within the TTL window.  Missing
    age information disables the freshness gate rather than expiring the
    record silently.
    """
    ttl = int(model.get("ttl", TTL_DAYS))
    bits = model.get("actionable", b"")
    if isinstance(bits, str):  # defensive: never expected from our codec
        bits = bits.encode("latin-1")

    predictions = []
    for query in queries:
        indicator = int(query["ioc"])

        intrinsic = None
        sources = query.get("sources") if hasattr(query, "get") else None
        if sources is not None:
            try:
                intrinsic = int(sources) >= 2
            except (TypeError, ValueError):
                intrinsic = None
        if intrinsic is None:
            intrinsic = bool(_bit_get(bits, indicator))

        age = query.get("age") if hasattr(query, "get") else None
        if age is None:
            fresh = True
        else:
            fresh = int(age) <= ttl

        predictions.append(1 if (intrinsic and fresh) else 0)

    return predictions


def serialize(model):
    """Encode the model as the compact ``IF1`` resident snapshot."""
    bits = model["actionable"]
    if isinstance(bits, bytearray):
        bits = bytes(bits)
    elif not isinstance(bits, (bytes,)):
        raise TypeError("model['actionable'] must be a bitset bytes-like value")

    ttl = int(model.get("ttl", TTL_DAYS))
    max_indicator = int(model["max_indicator"])
    if not (0 <= ttl <= 0xFFFF and 0 <= max_indicator <= 0xFFFF):
        raise ValueError("snapshot header fields out of range")

    return _MAGIC + _HEADER.pack(ttl, max_indicator, len(bits)) + bits


def deserialize(data):
    """Decode an :func:`serialize` payload back into a model dict."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("bad snapshot")
    data = bytes(data)
    header_size = len(_MAGIC) + _HEADER.size
    if len(data) < header_size or not data.startswith(_MAGIC):
        raise ValueError("bad snapshot")

    ttl, max_indicator, bits_len = _HEADER.unpack_from(data, len(_MAGIC))
    bits = data[header_size:]
    if len(bits) != bits_len:
        raise ValueError("truncated snapshot")

    return {
        "ttl": ttl,
        "max_indicator": max_indicator,
        "actionable": bits,
    }
