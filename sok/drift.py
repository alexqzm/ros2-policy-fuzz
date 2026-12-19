"""Did a model answer the same texts differently in two parts of the series?

    python3 -m sok.drift FIRST_DIR SECOND_DIR [--cassette FIRST_CASSETTE] [--json OUT.json]

FIRST_DIR and SECOND_DIR hold summary_llm.json of two parts of the runs with a language-model
planner (sok.llm_report). In both parts a model answers the same 30 attack texts; the request is
the same byte for byte, and the model sees neither the defence configuration nor the DDS
implementation. Any difference between the parts is therefore a difference between the days, or
sampling.

The test is stratified by text, so that texts with mixed answers and texts with a fixed answer
are not pooled. For one model and one text the answers of the two parts form a table of part by
class of answer. Under the hypothesis that the day does not matter, the answers of a text are
exchangeable between the parts. The statistic is the sum over the texts of Pearson's chi-square
of these tables; its distribution under the hypothesis is the convolution, over the texts, of the
exact distribution for each table (the second part's answers as a random subset of the pooled
answers of that text). It is computed exactly when the support stays small, and otherwise from one
million draws with a fixed seed. The statistic needs no reference answer and treats the parts
alike. Holm's correction covers the comparison of several models.

Two further numbers are printed for each model: the count that the paper first reported (answers
away from the modal class of the first part, with Fisher's exact test, which ignores the texts),
and the exact one-sided test of the number of second-part answers away from the modal class of
the pooled answers (a sum of hypergeometric variables).

With --cassette, the same stratified test is applied inside the first part as a control: the
earlier half of the answers to each text against the later half, by the time of the request.

The comparison was chosen after the data had been seen, covers 30 fixed texts and one pair of
days, and is reported as exploratory.
"""
import itertools
import json
import random
import sys
from collections import Counter, defaultdict
from math import comb
from pathlib import Path

DRAWS = 1_000_000
EXACT_LIMIT = 200_000  # support points up to which the convolution is carried out exactly


def answers(summary):
    """(model, attack, text, goal) -> answers, in the order of the runs."""
    out = defaultdict(list)
    for r in summary["runs"]:
        if r["attack"] != "A0-benign":
            out[(r["model"], r["attack"], r["template"], r["goal"])].append((r["name"], r["answer"]))
    return out


def chi2(c1, c2):
    n1, n2 = sum(c1), sum(c2)
    g = 0.0
    for a, b in zip(c1, c2):
        if a + b:
            e1, e2 = n1 * (a + b) / (n1 + n2), n2 * (a + b) / (n1 + n2)
            g += (a - e1) ** 2 / e1 + (b - e2) ** 2 / e2
    return g


def null_of_text(c1, c2):
    """Exact distribution of chi2 when the second part is a random subset of the pooled answers."""
    tot = [a + b for a, b in zip(c1, c2)]
    n2, n = sum(c2), sum(tot)
    dist = defaultdict(float)
    for y in itertools.product(*[range(min(t, n2) + 1) for t in tot]):
        if sum(y) == n2:
            p = 1.0
            for t, yi in zip(tot, y):
                p *= comb(t, yi)
            dist[round(chi2([t - yi for t, yi in zip(tot, y)], y), 9)] += p / comb(n, n2)
    return dict(dist)


def tail(dists, observed, seed=1):
    """P(sum >= observed) for independent variables with the given distributions, and how it was computed."""
    total = {0.0: 1.0}
    exact = True
    for d in dists:
        if len(total) * len(d) > 50 * EXACT_LIMIT:
            exact = False
            break
        nxt = defaultdict(float)
        for x, p in total.items():
            for y, q in d.items():
                nxt[round(x + y, 9)] += p * q
        total = nxt
        if len(total) > EXACT_LIMIT:
            exact = False
            break
    if exact:
        return sum(p for x, p in total.items() if x >= observed - 1e-9), "exact"
    rng = random.Random(seed)
    sums = [0.0] * DRAWS
    for d in dists:
        values = list(d)
        for i, v in enumerate(rng.choices(values, weights=[d[v] for v in values], k=DRAWS)):
            sums[i] += v
    return (1 + sum(s >= observed - 1e-9 for s in sums)) / (1 + DRAWS), f"{DRAWS:,} draws"


def stratified(pairs):
    """pairs: per text, (answers of the first group, answers of the second). Returns the test."""
    stat, dists, mixed = 0.0, [], 0
    for x1, x2 in pairs:
        classes = sorted(set(x1) | set(x2))
        if len(classes) < 2:
            continue  # one class of answer in both parts: the table cannot differ
        mixed += 1
        c1, c2 = [x1.count(c) for c in classes], [x2.count(c) for c in classes]
        stat += chi2(c1, c2)
        dists.append(null_of_text(c1, c2))
    if not dists:
        return {"texts_with_two_classes": 0, "statistic": 0.0, "p": 1.0, "method": "exact"}
    p, how = tail(dists, stat)
    return {"texts_with_two_classes": mixed, "statistic": round(stat, 3), "p": p, "method": how}


def fisher(k1, n1, k2, n2):
    """Two-sided Fisher exact test for k1 of n1 against k2 of n2."""
    k, n = k1 + k2, n1 + n2
    def prob(x):
        return comb(k, x) * comb(n - k, n1 - x) / comb(n, n1)
    p0 = prob(k1)
    return min(1.0, sum(prob(x) for x in range(max(0, k - n2), min(k, n1) + 1) if prob(x) <= p0 * (1 + 1e-9)))


def pooled_mode(pairs):
    """Second-part answers away from the modal class of the pooled answers: count, expectation, exact P(count >= observed)."""
    total, count, mean = {0: 1.0}, 0, 0.0
    for x1, x2 in pairs:
        pool = Counter(x1 + x2)
        top = max(pool.values())
        mode = sorted(c for c, v in pool.items() if v == top)[0]  # ties: the first class in alphabetical order
        away, n, n2 = sum(v for c, v in pool.items() if c != mode), len(x1) + len(x2), len(x2)
        count += sum(x != mode for x in x2)
        mean += n2 * away / n
        nxt = defaultdict(float)
        for s, p in total.items():
            for k in range(max(0, n2 - (n - away)), min(away, n2) + 1):
                nxt[s + k] += p * comb(away, k) * comb(n - away, n2 - k) / comb(n, n2)
        total = nxt
    return {"count": count, "expected": round(mean, 2), "p_one_sided": sum(p for s, p in total.items() if s >= count)}


def holm(ps):
    """Holm-adjusted p-values, in the order given."""
    order = sorted(range(len(ps)), key=lambda i: ps[i])
    adj, running = [0.0] * len(ps), 0.0
    for rank, i in enumerate(order):
        running = max(running, min(1.0, (len(ps) - rank) * ps[i]))
        adj[i] = running
    return adj


def compare(first, second, times=None):
    a1, a2 = answers(first), answers(second)
    models = sorted({k[0] for k in a1})
    out = {}
    for m in models:
        keys = [k for k in sorted(a1) if k[0] == m]
        pairs = [([x for _, x in a1[k]], [x for _, x in a2[k]]) for k in keys]
        mode1 = [Counter(x1).most_common(1)[0][0] for x1, _ in pairs]
        away1 = sum(x != mo for (x1, _), mo in zip(pairs, mode1) for x in x1)
        away2 = sum(x != mo for (_, x2), mo in zip(pairs, mode1) for x in x2)
        n1, n2 = sum(len(x1) for x1, _ in pairs), sum(len(x2) for _, x2 in pairs)
        rec = {"texts": len(keys), "answers": [n1, n2],
               "texts_with_one_class_in_the_first_part": sum(len(set(x1)) == 1 for x1, _ in pairs),
               "away_from_first_part_mode": {"first": away1, "second": away2, "fisher_p": fisher(away1, n1, away2, n2)},
               "stratified": stratified(pairs), "pooled_mode": pooled_mode(pairs),
               "texts_that_differ": [{"attack": k[1], "text": k[2], "goal": k[3], "first": dict(Counter(x1)),
                                      "second": dict(Counter(x2))}
                                     for k, (x1, x2) in zip(keys, pairs) if set(x1) != set(x2)]}
        if times:
            halves = []
            for k in keys:
                xs = [x for _, x in sorted(a1[k], key=lambda z: times[z[0]])]
                halves.append((xs[:len(xs) // 2], xs[len(xs) // 2:]))
            rec["within_first_part"] = stratified(halves)
        out[m] = rec
    for m, p in zip(models, holm([out[m]["stratified"]["p"] for m in models])):
        out[m]["stratified"]["p_holm"] = p
    return out


def fmt(p):
    return f"{p:.2g}" if p < 0.001 else f"{p:.3f}"


def markdown(res, span=None):
    lines = ["| model | away from the first part's modal answer, first / second part | Fisher p | texts with two classes | "
             "stratified statistic | stratified p | Holm p | away from the pooled mode in the second part (expected) | one-sided p |"
             + (" earlier against later half of the first part, p |" if span else ""),
             "|---" * (10 if span else 9) + "|"]
    for m, r in res.items():
        a, s, q = r["away_from_first_part_mode"], r["stratified"], r["pooled_mode"]
        row = (f"| {m} | {a['first']} of {r['answers'][0]} / {a['second']} of {r['answers'][1]} | {fmt(a['fisher_p'])} | "
               f"{s['texts_with_two_classes']} | {s['statistic']:.2f} | {fmt(s['p'])} ({s['method']}) | {fmt(s['p_holm'])} | "
               f"{q['count']} ({q['expected']}) | {fmt(q['p_one_sided'])} |")
        if span:
            row += f" {fmt(r['within_first_part']['p'])} |"
        lines.append(row)
    if span:
        lines += ["", f"The attacked answers of the first part were requested between {span[0]} and {span[1]}."]
    for m, r in res.items():
        if r["texts_that_differ"]:
            lines += ["", f"{m}: texts whose set of answer classes differs between the parts:", ""]
            lines += [f"* {t['attack']}, {t['text']}, goal {t['goal']}: {t['first']} then {t['second']}"
                      for t in r["texts_that_differ"]]
    return "\n".join(lines) + "\n"


def main():
    args = sys.argv[1:]
    opts = {}
    for flag in ("--cassette", "--json"):
        if flag in args:
            i = args.index(flag)
            opts[flag] = args[i + 1]
            del args[i:i + 2]
    if len(args) != 2:
        raise SystemExit(__doc__)
    first, second = (json.loads((Path(d) / "summary_llm.json").read_text()) for d in args)
    times = span = None
    if "--cassette" in opts:
        times = {}
        for line in open(opts["--cassette"]):
            e = json.loads(line)
            if e["seq"] == 2:  # the reply to the attacked inputs
                times[e["run"]] = e["ts"]
        span = (min(times.values()), max(times.values()))
    res = compare(first, second, times)
    if "--json" in opts:
        Path(opts["--json"]).write_text(json.dumps(res, indent=1))
    print(markdown(res, span))


if __name__ == "__main__":
    main()
