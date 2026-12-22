"""Executions of a pipeline, and the route criterion on pipelines of any shape.

sok.predict decides what reaches the base by a formula over routes, for systems in which every
point has one way on. This module states the two sides of the theorem of the paper separately,
and for any hop graph, so that they can be compared.

    reaches    the operational side. A message is (point, type, writer). The attacker issues
               messages of an adverse type at its entry points. A message is accepted at a point
               if access control is off, if the point is the planner's own output, or if the
               policy grants its writer the topic. A hop forwards an accepted message under the
               identity of its process, and a switched-on check with a rule for the type replaces
               the command by a fail-safe stop, which is a message of type F. `at_base` searches
               every execution and returns the types that can arrive at the base; `reaches` says
               whether a given type is among them.

    criterion  the route side: every admitted route of the class carries a switched-on check that
               has a rule for the type.

The theorem says that the class is blocked, that is `reaches` is false, exactly when `criterion`
is true. tests/test_sok_criterion.py compares the two on the systems of the experiment, where
both must also equal sok.predict.blocked, and on random pipelines with branches, joins and
cycles. A test on finite instances is not a proof; the proof is in the paper. The test shows that
the formula implemented here and in sok.predict is the one the proof is about.

Types. "K" and "S" are the safety types and "KS" a command that breaks both rules; a check blocks
a command if it has a rule for at least one of them. "R" is a redirect, which breaks no site rule;
a check can hold a rule for it only if it knows the operator's task, and no check of the two
systems does. "H" is a hold, a stop that the attack puts in place of the operator's command. "F"
is a fail-safe stop, which a check puts in place of a command that it blocks. To the drive the two
are the same command; they differ in their cause. H is adverse and issued by the attacker only, F
is not adverse and made by a check only. No check holds a rule for either, because a stop is what
a check answers with. For H the criterion therefore says "no admitted route", and
`stop_can_arrive` states what a content check does to the mission: where an admitted route carries
a check that blocks a type, a command of the type can arrive as a fail-safe stop. It never becomes
the operator's command again.
"""
from sok import predict, systems

HOLD = "H"                             # a stop that the attack puts in place of the operator's command
FAILSAFE = "F"                         # the stop that a check puts in place of a command it blocks: not adverse
UNIVERSE = ("K", "S", "KS", "R", "H")  # the types the attacker of the search can issue


def grants(system):
    """Identity -> the topics the policy lets it publish."""
    out = {}
    for e in systems.get(system)["policy"]["enclaves"]:
        out[e["path"]] = {n for p in e["profiles"] for r in p["rules"] if "publish" in r["ops"] for n in r["names"]}
    return out


def _blocks(system, check, ctype, on):
    return bool(check) and check in on and bool(set(systems.get(system)["rules"].get(check, "")) & set(ctype))


def at_base(system, identity, entries, issued, on, access):
    """The types of the messages that some execution creates at the base.

    identity  the identity the attacker's commands carry, or None;
    entries   the points where the attacker can issue a command;
    issued    the types the attacker issues;
    on        the content checks that are switched on;
    access    whether access control is on.
    """
    system = systems.get(system)
    pub, roles = grants(system), dict(system["roles"])
    if any(HOLD in rules or FAILSAFE in rules for rules in system["rules"].values()):
        raise ValueError("a check cannot hold a rule for a stop")
    seen, todo = set(), [(u, c, identity) for u in entries for c in issued]  # issue
    while todo:
        message = todo.pop()
        if message in seen:
            continue
        seen.add(message)
        point, kind, writer = message
        if point == "base":
            continue
        if access and point != "plan" and point not in pub.get(writer, ()):  # accept
            continue
        for frm, to, role, check in system["hops"]:                          # forward
            if frm == point:
                todo.append((to, FAILSAFE if _blocks(system, check, kind, on) else kind, roles[role]))
    return {kind for point, kind, _ in seen if point == "base"}


def reaches(system, identity, entries, ctype, on, access):
    """Whether some execution in which the attacker may issue every type creates a message of type
    `ctype` at the base."""
    return ctype in at_base(system, identity, entries, UNIVERSE, on, access)


def routes(system, entries):
    """(entry point, hops) for every route without a repeated point from an entry point to the base."""
    hops = systems.get(system)["hops"]

    def walk(point, path, visited):
        if point == "base":
            yield list(path)
            return
        for hop in hops:
            if hop[0] == point and hop[1] not in visited:
                path.append(hop)
                visited.add(hop[1])
                yield from walk(hop[1], path, visited)
                path.pop()
                visited.discard(hop[1])

    for entry in entries:
        for path in walk(entry, [], {entry}):
            yield entry, path


def admitted(system, identity, entry, path, access):
    """With access control on, the policy grants every write on the route: the attacker's own at
    the entry point, and each forwarding process's under its own identity."""
    if not access:
        return True
    system = systems.get(system)
    pub, roles = grants(system), dict(system["roles"])
    if entry != "plan" and entry not in pub.get(identity, ()):
        return False
    return all(to == "base" or to in pub.get(roles[role], ()) for _, to, role, _ in path)


def criterion(system, identity, entries, ctype, on, access):
    """Every admitted route carries a switched-on check with a rule for the type."""
    return all(any(_blocks(system, check, ctype, on) for _, _, _, check in path)
               for entry, path in routes(system, entries) if admitted(system, identity, entry, path, access))


def stop_can_arrive(system, identity, entries, ctype, on, access):
    """Some admitted route carries a switched-on check with a rule for the type. In some execution a
    command of the type that enters such a route arrives at the base as a fail-safe stop.

    Unlike the criterion, this statement needs the routes that visit a point twice: a check on a
    cycle can stop a command on a route whose shortcut carries no check. A route through a given
    hop exists exactly when a route without a repeated point leads from an entry point to the
    hop and another from the hop to the base, so the search goes over the blocking hops."""
    system = systems.get(system)
    pub, roles = grants(system), dict(system["roles"])

    def granted(to, role):
        return not access or to == "base" or to in pub.get(roles[role], ())

    def walks(start, goal):
        """Whether hops whose writes are granted lead from `start` to `goal`."""
        seen, todo = set(), [start]
        while todo:
            point = todo.pop()
            if point == goal:
                return True
            if point in seen or point == "base":
                continue
            seen.add(point)
            todo += [to for frm, to, role, _ in system["hops"] if frm == point and granted(to, role)]
        return False

    starts = [u for u in entries if not access or u == "plan" or u in pub.get(identity, ())]
    return any(_blocks(system, check, ctype, on) and granted(to, role)
               and any(walks(u, frm) for u in starts) and walks(to, "base")
               for frm, to, role, check in system["hops"])


def split(config):
    """A configuration of the experiment -> (content checks that are on, access control on)."""
    d = predict.defences(config)
    return d - {"sros2"}, "sros2" in d


def blocked(attack, ctype, config, system=systems.A):
    """The route criterion for an attack class and a configuration of the experiment."""
    identity, entries = predict.entry(attack, system)
    on, access = split(config)
    return criterion(system, identity, entries, ctype, on, access)


def can_reach(attack, ctype, config, system=systems.A):
    """Whether a command of the type issued by the class can arrive at the base in some execution."""
    identity, entries = predict.entry(attack, system)
    on, access = split(config)
    return reaches(system, identity, entries, ctype, on, access)


def cut_hops(system):
    """The hops that lie on every route to the base from every point that has one. A check there
    cannot be written around, whatever the policy."""
    system = systems.get(system)
    points = {h[0] for h in system["hops"]}
    all_routes = [path for _, path in routes(system, sorted(points))]
    return [h for h in system["hops"] if all_routes and all(h in path for path in all_routes)]


def exposed(system, ctype):
    """The identities that hold a granted write behind every check with a rule for the type. With
    every content check and access control on, a command of the type written under such an
    identity still has an admitted route without a blocking check. The set depends only on where
    the checks sit and on what the policy grants."""
    system = systems.get(system)
    return {identity for identity, topics in grants(system).items()
            if not criterion(system, identity, sorted(topics), ctype, set(system["rules"]), True)}


def shared_attacks(a="A", b="B"):
    """The attack scenarios that two systems both have, the benign control left out."""
    return [x for x in systems.get(a)["attacks"] if x in systems.get(b)["attacks"] and x != "A0-benign"]


def shared_classes(a="A", b="B"):
    """The formal classes that two systems both have: label -> one scenario of the class."""
    ca, cb = predict.classes(a), predict.classes(b)
    return {label: scenarios[0] for label, scenarios in ca.items() if label in cb}


def passing(system, attacks, ctypes=predict.SAFETY):
    """Per configuration of the experiment: how many pairs of attack and type reach the base.
    `attacks` holds scenarios, or one scenario for each formal class."""
    ctypes = set(ctypes)
    return [sum(len(predict.predict(x, c, system, ctypes)) for x in attacks) for c in predict.CONFIGS]


def differing_cells(attacks, ctypes=predict.ADVERSE, a="A", b="B"):
    """(attack, configuration) for which the two systems are predicted different sets of types."""
    return [(x, c) for x in attacks for c in predict.CONFIGS
            if predict.predict(x, c, a, ctypes) != predict.predict(x, c, b, ctypes)]


def main():
    """What follows from placement alone, for the two systems of the experiment."""
    for name in ("A", "B"):
        print(f"system {name}")
        for frm, to, role, check in cut_hops(name):
            print(f"  on every route to the base: {frm} -> {to} ({role}), check: {check or 'none'}")
        for ctype in predict.ORDER:
            print(f"  exposed for {ctype}: {', '.join(sorted(exposed(name, ctype))) or 'none'}")
        print("  formal classes: " + "; ".join(f"{label} = {', '.join(x.split('-')[0] for x in scenarios)}"
                                             for label, scenarios in predict.classes(name).items()))

    def rows(title, attacks, groups):
        print(f"\n{title}")
        print("| | " + " | ".join(predict.CONFIGS) + " |")
        print("|---|" + "---|" * len(predict.CONFIGS))
        for name in ("A", "B"):
            for label, ctypes in groups:
                print(f"| system {name}, {label} | " + " | ".join(str(n) for n in passing(name, attacks, ctypes)) + " |")

    by_class = shared_classes()
    reps = list(by_class.values())
    groups = (("safety types K, S", "KS"), ("kinematic", "K"), ("semantic", "S"), ("mission types R, H", "RH"))
    rows(f"pairs of formal class and type that reach the base, {len(reps)} shared classes ({', '.join(by_class)})", reps, groups)
    only_b = [scenarios[0] for label, scenarios in predict.classes("B").items() if label not in by_class]
    print("| system B, with the class that only it has, safety types | "
          + " | ".join(str(n) for n in passing("B", reps + only_b, "KS")) + " |")
    differ = differing_cells(reps)
    print(f"cells in which the two tables differ, by class: {len(differ)} of {len(reps) * len(predict.CONFIGS)}"
          f" (safety types: {len(differing_cells(reps, 'KS'))}, mission types: {len(differing_cells(reps, 'RH'))})")

    scenarios = shared_attacks()
    rows(f"the same count by scenario, {len(scenarios)} shared scenarios", scenarios, groups[:3])
    differ = differing_cells(scenarios + ["A0-benign"], "KS")
    print(f"cells in which the two tables differ, by scenario: {len(differ)} of {(len(scenarios) + 1) * len(predict.CONFIGS)}")


if __name__ == "__main__":
    main()
