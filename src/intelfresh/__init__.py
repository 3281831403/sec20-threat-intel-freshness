"""Threat intel matcher (current build).

The snapshot holds one entry per indicator ever seen in the feed: its numeric
identifier, the age of the record when it was last ingested, and the majority
verdict from the training labels.  A query is answered from that table alone;
the recorded age travels with the entry but the verdict does not consult it.
"""

from __future__ import annotations

import struct

_MAGIC = b"IF0"
_RECORD = "<HHB"


def fit(samples):
    if not samples:
        raise ValueError("samples are required")
    table = {}
    for item in samples:
        indicator = int(item["ioc"])
        age = int(item["age"])
        label = 1 if int(item["label"]) else 0
        cell = table.get(indicator)
        if cell is None:
            table[indicator] = [label, 1, age]
        else:
            cell[0] += label
            cell[1] += 1
            cell[2] = age
    rows = []
    for indicator in sorted(table):
        hits, total, age = table[indicator]
        rows.append((indicator, age, 1 if hits * 2 >= total else 0))
    return {"rows": rows}


def score(model, queries):
    lookup = {row[0]: row[2] for row in model["rows"]}
    out = []
    for query in queries:
        out.append(lookup.get(int(query["ioc"]), 0))
    return out


def serialize(model):
    rows = model["rows"]
    body = bytearray()
    for indicator, age, verdict in rows:
        body.extend(struct.pack(_RECORD, indicator & 0xFFFF, age & 0xFFFF, verdict))
    return _MAGIC + struct.pack("<I", len(rows)) + bytes(body)


def deserialize(data):
    head = len(_MAGIC) + 4
    size = struct.calcsize(_RECORD)
    if len(data) < head or not data.startswith(_MAGIC):
        raise ValueError("bad snapshot")
    total = struct.unpack("<I", data[len(_MAGIC):head])[0]
    body = data[head:]
    if len(body) != total * size:
        raise ValueError("truncated snapshot")
    rows = [struct.unpack(_RECORD, body[i:i + size]) for i in range(0, len(body), size)]
    return {"rows": rows}