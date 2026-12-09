"""Public acceptance tests for sec20-threat-intel-freshness."""

from __future__ import annotations

import random

from intelfresh import deserialize, fit, score, serialize

QUALITY_MIN = 0.85
SIZE_MAX = 4096

TTL = 120


def make_workload(seed, pool=3000, count=2600, probes=320, max_age=240, noise=0.02,
                  shuffle=False):
    rng = random.Random(seed)
    samples = []
    for _ in range(count):
        indicator = rng.randrange(pool)
        sources = 1 + (indicator % 3)
        age = rng.randrange(max_age)
        label = 1 if (sources >= 2 and age <= TTL) else 0
        if rng.random() < noise:
            label = 1 - label
        samples.append({"ioc": indicator, "sources": sources, "age": age, "label": label})
    queries = []
    truth = []
    for _ in range(probes):
        indicator = rng.randrange(pool)
        sources = 1 + (indicator % 3)
        age = rng.randrange(max_age)
        queries.append({"ioc": indicator, "sources": sources, "age": age})
        truth.append(1 if (sources >= 2 and age <= TTL) else 0)
    if shuffle:
        rng.shuffle(samples)
        order = list(range(probes))
        rng.shuffle(order)
        queries = [queries[index] for index in order]
        truth = [truth[index] for index in order]
    return {"samples": samples, "queries": queries, "truth": truth}


def quality_of(preds, truth):
    tp = fp = fn = 0
    for pred, actual in zip(preds, truth):
        if int(pred) and int(actual):
            tp += 1
        elif int(pred):
            fp += 1
        elif int(actual):
            fn += 1
    if tp == 0:
        return 0.0
    return (2.0 * tp) / (2.0 * tp + fp + fn)


def check_output(preds, queries):
    assert isinstance(preds, list)
    assert len(preds) == len(queries)
    for value in preds:
        assert isinstance(value, int) and not isinstance(value, bool)
        assert value in (0, 1)


def measure(seed, **options):
    workload = make_workload(seed, **options)
    payload = serialize(fit(workload["samples"]))
    preds = score(deserialize(payload), workload["queries"])
    check_output(preds, workload["queries"])
    return quality_of(preds, workload["truth"]), len(payload), payload


def assert_balanced(seed, **options):
    quality, size, _ = measure(seed, **options)
    assert quality >= QUALITY_MIN, "quality %.4f below %s" % (quality, QUALITY_MIN)
    assert size <= SIZE_MAX, "size %s above %s" % (size, SIZE_MAX)


CASES = {
    "stale_feed": dict(seed=221, pool=2600, count=2300, probes=320, max_age=240),
    "long_ages": dict(seed=322, pool=3000, count=2600, probes=340, max_age=360),
    "many_indicators": dict(seed=423, pool=4200, count=3000, probes=320, max_age=210),
    "rebuild": dict(seed=524, pool=2800, count=2400, probes=300, max_age=300),
    "shuffled_rows": dict(seed=625, pool=3200, count=2500, probes=320, max_age=270,
                          shuffle=True),
}


def test_stale_feed():
    assert_balanced(**CASES["stale_feed"])


def test_long_ages():
    assert_balanced(**CASES["long_ages"])


def test_many_indicators():
    assert_balanced(**CASES["many_indicators"])


def test_rebuild_is_deterministic():
    first = measure(**CASES["rebuild"])
    second = measure(**CASES["rebuild"])
    assert first[0] == second[0]
    assert first[1] == second[1]
    assert first[2] == second[2]
    assert_balanced(**CASES["rebuild"])


def test_shuffled_rows():
    assert_balanced(**CASES["shuffled_rows"])