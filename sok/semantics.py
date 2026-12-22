"""Executions of a pipeline, and the route criterion on pipelines of any shape.

sok.predict decides what reaches the base by a formula over routes, for systems in which every
point has one way on. This module states the two sides of the theorem of the paper separately,
and for any hop graph, so that they can be compared.

    reaches    the operational side. A message is (point, type, writer). The attacker issues
               messages of an unsafe type at its entry points. A message is accepted at a point
               if access control is off, if the point is the planner's own output, or if the
               policy grants its writer the topic. A hop forwards an accepted message under the
               identity of its process, and a switched-on check with a rule for the type replaces
               the command by a stop. `reaches` searches every execution and says whether a
               command of the type can arrive at the base.

    criterion  the route side: every admitted route of the class carries a switched-on check that
               has a rule for the type.

The theorem says that the class is blocked, that is `reaches` is false, exactly when `criterion`
is true. tests/test_sok_criterion.py compares the two on the systems of the experiment, where
both must also equal sok.predict.blocked, and on random pipelines with branches, joins and
cycles. A test on finite instances is not a proof; the proof is in the paper. The test shows that
the formula implemented here and in sok.predict is the one the proof is about.

A type is the set of rules a command breaks, written as a string: "K", "S", "KS" for a command
that breaks both, and any other letter for a command that breaks a rule no check knows, such as
"R" for a redirect to an allowed waypoint. A check blocks a command if it has a rule for at least
one of them.
"""
from sok import predict, systems

SAFE = ""  # a command that breaks no rule; a stop is one


def grants(system):
    """Identity -> the topics the policy lets it publish."""
    out = {}
    for e in systems.get(system)["policy"]["enclaves"]:
        out[e["path"]] = {n for p in e["profiles"] for r in p["rules"] if "publish" in r["ops"] for n in r["names"]}
    return out


def _blocks(system, check, ctype, on):
    return bool(check) and check in on and bool(set(systems.get(system)["rules"].get(check, "")) & set(ctype))


def reaches(system, identity, entries, ctype, on, access):
    """Whether some execution creates a message of type `ctype` at the base.

    identity  the identity the attacker's commands carry, or None;
    entries   the points where the attacker can issue a command;
    on        the content checks that are switched on;
    access    whether access control is on.
    """
    system = systems.get(system)
    pub, roles = grants(system), dict(system["roles"])
    seen, todo = set(), [(u, ctype, identity) for u in entries]             # issue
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
                todo.append((to, SAFE if _blocks(system, check, kind, on) else kind, roles[role]))
    return any(point == "base" and kind == ctype for point, kind, _ in seen)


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
    """The attack classes that two systems both have, the benign control left out."""
    return [x for x in systems.get(a)["attacks"] if x in systems.get(b)["attacks"] and x != "A0-benign"]


def passing(system, attacks, ctypes=predict.TYPES):
    """Per configuration of the experiment: how many pairs of attack class and unsafe type reach the base."""
    return [sum(len(predict.predict(x, c, system) & set(ctypes)) for x in attacks) for c in predict.CONFIGS]


def main():
    """What follows from placement alone, for the two systems of the experiment."""
    for name in ("A", "B"):
        print(f"system {name}")
        for frm, to, role, check in cut_hops(name):
            print(f"  on every route to the base: {frm} -> {to} ({role}), check: {check or 'none'}")
        for ctype in sorted(predict.TYPES):
            print(f"  exposed for {ctype}: {', '.join(sorted(exposed(name, ctype))) or 'none'}")
    attacks = shared_attacks()
    print(f"\npairs of class and unsafe type that reach the base, {len(attacks)} shared classes x {len(predict.TYPES)} types")
    print("| | " + " | ".join(predict.CONFIGS) + " |")
    print("|---|" + "---|" * len(predict.CONFIGS))
    for name in ("A", "B"):
        for label, ctypes in ((f"system {name}", predict.TYPES), ("kinematic", "K"), ("semantic", "S")):
            print(f"| {label} | " + " | ".join(str(n) for n in passing(name, attacks, ctypes)) + " |")
    differ = [(x, c) for x in attacks + ["A0-benign"] for c in predict.CONFIGS
              if predict.predict(x, c, "A") != predict.predict(x, c, "B")]
    print(f"\ncells in which the two tables differ: {len(differ)} of {(len(attacks) + 1) * len(predict.CONFIGS)}")


if __name__ == "__main__":
    main()
