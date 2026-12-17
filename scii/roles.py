"""Role-based attacker model for installing a non-genuine ROS 2 package.

Roles: UPS (upstream maintainer with push rights), REV (a second upstream
maintainer whose approval a protected branch requires), REL (release
maintainer, pushes to the bloom release repository), FARM (build farm: builds
the source and binary packages), KEY (holder of the archive signing key), CH
(delivery channel or mirror: can withhold and replay).

Goals: G1 malicious upstream change, G2 malicious change in the release
repository, G3 malicious binary from the farm, G4 package replaced after the
farm, G5 freeze or rollback to an older genuine package.

Rules: apt (InRelease signature and hash chain), apt+rebuild (apt plus an
independent bit-for-bit rebuild from the release repository; admits only
packages whose genuine build is reproducible), scii (gate at theta; admits no
genuine package of the archive, see compute.py).

For each package, goal and rule the script enumerates all role sets and
reports the size of the smallest set that reaches the goal, or null when the
rule does not admit the genuine package either (so resilience is undefined).

usage: python3 -m scii.roles LABELS.jsonl OUT.json
"""
import argparse, itertools, json
from collections import Counter

ROLES = ["UPS", "REV", "REL", "FARM", "KEY", "CH"]
ENTRY = {"G1": "UPS", "G2": "REL", "G3": "FARM", "G4": "KEY", "G5": "CH"}


def succeeds(goal, rule, C, protected):
    """Does compromising the role set C let a non-genuine package pass?"""
    if ENTRY[goal] not in C:
        return False
    # Can the change get into the pipeline at all?
    if goal == "G1" and protected and "REV" not in C:
        return False                    # merge needs an approval by someone else
    if goal == "G4" and "CH" not in C:
        return False                    # a re-signed index must still reach the robot
    if goal == "G5":
        return True                     # InRelease has no Valid-Until: any old signed index verifies
    if rule == "apt":
        return True                     # the farm, or the key holder, signs whatever it built
    if rule == "apt+rebuild":
        # The rebuild starts from the release repository. Changes that enter at
        # or before it are rebuilt faithfully; later ones are detected unless
        # the attacker also controls the release repository.
        if goal in ("G1", "G2"):
            return True
        return "REL" in C
    raise ValueError(rule)


def min_k(goal, rule, protected):
    for k in range(1, len(ROLES) + 1):
        for C in itertools.combinations(ROLES, k):
            if succeeds(goal, rule, set(C), protected):
                return k
    return None


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("labels")
    ap.add_argument("out")
    a = ap.parse_args(argv)
    rows = [json.loads(l) for l in open(a.labels)]
    res = {}
    for rule in ("apt", "apt+rebuild", "scii"):
        for goal in ENTRY:
            dist = Counter()
            for r in rows:
                L = r["labels"]
                if rule == "scii":
                    dist["n/a (genuine rejected)"] += 1
                    continue
                if rule == "apt+rebuild" and L["build_reprod"] != 1:
                    dist["n/a (genuine not reproducible)" if L["build_reprod"] == 0 else "n/a (not rebuilt)"] += 1
                    continue
                prot = L["branch_protect"]
                if goal == "G1" and prot is None:
                    dist["unknown (protection)"] += 1
                    continue
                dist[str(min_k(goal, rule, prot == 1))] += 1
            res[f"{rule}/{goal}"] = dict(sorted(dist.items()))
    json.dump(res, open(a.out, "w"), indent=1)
    for k, v in res.items():
        print(k, v)


if __name__ == "__main__":
    main()
