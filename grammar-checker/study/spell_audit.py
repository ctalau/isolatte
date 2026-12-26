"""Review new spelling interventions and a random sample of proofreader changes."""

import json
import random
from hashlib import sha256

from study.spell_trial import CACHE, apply, combine, records, samples


def review():
    controls = samples()[528:]
    spell = records("spell")
    base = records("study-ensemble")
    groups = {}
    for mode in (
        "raw",
        "ctx",
        "hybrid",
        "deep-review",
        "deep-critic",
        "study-ensemble",
    ):
        choices = []
        local = mode in ("raw", "ctx", "hybrid")
        pred = None if local else records(mode)
        for r in controls:
            k, t = r["id"], r["text"]
            y = base[k]["corrected"]
            if local and y != t:
                continue
            corrected = (
                apply(t, combine(t, y, spell[k], mode))
                if local
                else pred[k]["corrected"]
            )
            if corrected != t:
                choices.append((t, corrected))
        if not local:
            choices = random.Random(67).sample(choices, 30)
        for pair in choices:
            groups.setdefault(pair, []).append(mode)
    rows = sorted(groups)
    random.Random(79).shuffle(rows)
    return rows, groups


if __name__ == "__main__":
    from checker.inline import difference

    rows, groups = review()
    with (CACHE / "audit-proof.txt").open("w") as f:
        for i, (t, y) in enumerate(rows):
            s = t
            for e in reversed(list(difference(t, y))):
                a, b = e["start"], e["end"]
                s = s[:a] + "[" + t[a:b] + "→" + e["replacement"] + "]" + s[b:]
            print(i, s, file=f)
    print(len(rows), sha256(json.dumps(rows).encode()).hexdigest())

# Clear damage only. Uncertain changes and discretionary rewrites stay unmarked.
DAMAGED = {
    4,
    5,
    6,
    10,
    14,
    15,
    16,
    18,
    19,
    20,
    22,
    24,
    26,
    29,
    33,
    37,
    38,
    40,
    42,
    43,
    44,
    47,
    48,
    49,
    50,
    52,
    55,
    56,
    57,
    58,
    59,
    60,
    62,
    63,
    65,
    69,
    71,
    75,
    76,
    77,
    78,
    80,
    83,
    85,
    86,
    88,
    89,
    95,
    96,
    98,
    100,
    104,
    105,
    107,
    108,
    109,
    111,
    113,
    115,
    116,
    118,
    119,
    120,
    122,
    123,
    126,
    127,
    128,
    130,
    131,
    132,
    133,
    134,
    135,
    137,
    140,
    141,
    142,
    145,
    146,
    148,
    151,
    152,
    153,
    154,
    156,
    157,
    159,
    160,
    161,
    163,
    164,
    165,
    167,
    168,
    169,
    171,
    173,
    176,
    178,
    179,
    183,
    184,
    186,
    188,
    189,
    191,
    193,
    194,
}
if __name__ == "__main__":
    from collections import Counter

    digest = sha256(json.dumps(rows).encode()).hexdigest()
    if digest != "6b62a32df12ff009514049b3c13216ebfb763f8d8261c0e7f435a6efb72797f2":
        raise ValueError("Different suggestions. Review the shuffled pairs anew.")
    totals = Counter(m for pair in rows for m in groups[pair])
    damage = Counter(m for i in DAMAGED for m in groups[rows[i]])
    print(totals, damage)
