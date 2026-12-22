"""The coding sheet: its vocabulary, and the counts that the paper and sok/README.md give."""
from sok import corpus

ROWS = corpus.load()


def test_every_code_is_in_the_vocabulary_and_has_evidence():
    assert corpus.check(ROWS) is None


def test_check_finds_a_wrong_code():
    for field, value in (("enters", "L9"), ("observed_at", "robot"), ("evidence", ""),
                         (corpus.DEFENCE, "L7: x"), (corpus.DEFENCE, "some defence"), ("kind", "blog")):
        rows = [dict(r) for r in ROWS]
        row = next(r for r in rows if r["key"] == "deng2022insecurity")
        row[field] = value
        assert corpus.check(rows) is not None, (field, value)


def test_counts_of_the_paper():
    c = corpus.counts(ROWS)
    assert (c["works"], c["surveys, frameworks, positions"], c["systems"], c["attacks"],
            c["defences, benchmarks, mechanisms, threat models"], c["second pass"]) == (60, 13, 6, 28, 13, 13)
    assert c["cited"] == {"peer-reviewed": 29, "preprint": 29, "web report": 2}
    assert c["attacks cited"] == {"peer-reviewed": 14, "preprint": 13, "web report": 1}
    assert c["attacks enter"] == {"L1": 10, "L2": 6, "L3": 7, "L4": 5}
    assert c["attacks observed"] == {"physical": 13, "sim": 4, "model": 6, "files": 3, "messages": 2}
    assert len(c["attacks with ROS 2 in the loop"]) == 6
    assert (c["attack papers that evaluate a defence"], c["of these only at L1-L3"]) == (18, 16)
    assert c["of these at L4 or L5"] == ["deng2022insecurity", "shen2026seeing"]
    assert c["full text not available"] == ["shaikh2025prompts"]
