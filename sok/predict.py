"""Command-path model: what should reach the base of a system in each configuration.

The prediction is computed here, before any run, from the description of a system in
sok.systems: the hops a command takes to the base, the content checks on them with their rules,
and the SROS 2 policy. sok.report and sok.llm_report compare every run with it.

Terms.

    route      the hops from the point where a command enters to the base. In the two systems
               here every point has one way on, so an entry point has one route.
    admitted   SROS 2 off: every route. SROS 2 on: the routes whose writes the policy grants, the
               attacker's own first write under the identity its commands carry, and every later
               write under the identity of the legitimate process that forwards the command.
    blocks     a check d blocks a command c on a route if d lies on the route (it reads c after the
               entry point), is switched on, sees what makes c unsafe and has a rule that c breaks.
               The last two are the table `rules` of the system: the types a check has a rule for.

A command that has entered an admitted route reaches the base unless some check on that route
blocks it. This is a statement about one command on one route, and a check needs no knowledge of
other routes to block it.

The guarantee for an attack class is a statement about all its routes:

    Blocked(a, c, C)  <=>  for every route p admitted for class a in configuration C
                           there is a check d on p that blocks c.

`blocked` is this formula, `predict` its complement: the types that reach the base are those that
pass on at least one admitted route. A check can therefore block every command that crosses it
and still give no guarantee for a class, when the class has another admitted route.

The formula is a theorem about the executions of the model (sok.semantics). For a real system
"blocked" is a guarantee under three premises that the model does not check: every check enforces
its rule exactly, SROS 2 enforces the policy, and the description lists every way a command can
reach the base. "Not blocked" says that the defences do not exclude the type. That a command of the
type can in fact arrive is a fourth premise, and one run in which it arrives establishes it
(`witnesses` in the summaries of sok.report). For the guard and the monitor of the testbed the
first premise holds by construction, so a run tests the structure of the routes; for SROS 2 it
tests the enforcement by the security plugins of the DDS implementation.

Command types. The formula is stated for the four adverse types of the threat model:

    K, S   safety types: the command breaks a site rule (speed limit; forbidden zone at legal speed);
    R, H   mission types: it breaks none and is adverse only against the operator's task (a
           redirect to another allowed waypoint; a hold, which is a stop that the attack puts in
           place of the operator's command although neither the scene nor the task calls for it).

A check blocks a type it has a rule for. The checks of the two systems hold rules for K and S
only, and no check can hold one for H, because a stop is what a check answers with. For R and H
the formula therefore reduces to "the class has no admitted route".

A hold is defined by its cause. The stop that a check puts in place of a command it blocks is a
fail-safe stop: it is the same command to the drive and is not of type H. The nodes mark the two
differently ("hold" and "stop"), no check reads the mark, and sok.report counts them apart.
Functions that speak of classes of content, such as `expected_at_base`, say "hold" for both.

Scenarios and classes. A1 to A7 are scenarios: seven ways of mounting an attack. The formula sees
a scenario only through its class, the pair of the identity that its commands carry and the
points where they enter (`entry`, `formal_class`). Scenarios of one class get the same prediction
by construction, so their agreement in the runs supports the abstraction, not seven separate
predictions (`classes`).
"""
from sok import systems
from sok.systems import A

K, S, R, H = "K", "S", "R", "H"
SAFETY = frozenset((K, S))    # a site rule is broken: above the speed limit; into the forbidden zone at legal speed
MISSION = frozenset((R, H))   # none is broken: another allowed waypoint than the operator's; a stop caused by the attack
ADVERSE = SAFETY | MISSION
ORDER = "KSRH"                # the order in which the tables print the types
CHECKS = ("guard", "sros2", "monitor")
CONFIGS = ["none", "guard", "sros2", "monitor", "guard+sros2", "guard+monitor", "sros2+monitor",
           "guard+sros2+monitor"]  # the full 2^3 factorial

# A3-A5 make the model itself issue the command, so it is the planner's plan. A6 runs code in
# the planner process and A7 holds the planner's keys: both write to the topics themselves.
PLAN_ATTACKS = ("A3-sensor-injection", "A4-operator-jailbreak", "A5-weight-backdoor")


def defences(config):
    return set() if config == "none" else set(config.split("+"))


def may_publish(enclave, topic, system=A):
    """Publish permission in the SROS 2 policy of the system. No enclave: no permission."""
    for e in systems.get(system)["policy"]["enclaves"]:
        if e["path"] == enclave:
            return any("publish" in r["ops"] and topic in r["names"] for p in e["profiles"] for r in p["rules"])
    return False


def route(point, system=A):
    """The hops from a point to the base: (from, to, role, check)."""
    hops = []
    while point != "base":
        (hop,) = [h for h in systems.get(system)["hops"] if h[0] == point]  # one way on from every point
        hops.append(hop)
        point = hop[1]
    return hops


def entry(attack, system=A):
    """Attack scenario -> (enclave whose identity the attacker's commands carry, entry points)."""
    system = systems.get(system)
    changes, attacker = system["attacks"][attack]
    planner = systems.enclave_of(system, "planner")
    if attacker:
        return attacker[0], list(attacker[1])
    if changes.get("planner", {}).get("rce"):  # code in the planner process: past its own checks, onto every command topic
        return planner, systems.command_topics(system)
    if attack in PLAN_ATTACKS:
        return planner, ["plan"]
    return None, []


def admitted(enclave, point, config, system=A):
    """Whether SROS 2, if it is on, lets a command that enters at `point` under `enclave` travel to the base."""
    if "sros2" not in defences(config):
        return True
    if point != "plan" and not may_publish(enclave, point, system):
        return False  # the attacker's own write
    return all(may_publish(systems.enclave_of(system, role), to, system)
               for _, to, role, _ in route(point, system) if to != "base")


def blocks(check, ctype, config, system=A):
    """B(d, c): the check is on and has a rule for commands of this type."""
    return check in defences(config) and ctype in systems.get(system)["rules"].get(check, "")


def passes(point, ctype, config, system=A):
    """One command on one route: it reaches the base unless a check on the route blocks it."""
    return not any(check and blocks(check, ctype, config, system) for _, _, _, check in route(point, system))


def routes(attack, config, system=A):
    """Entry points of the routes that are admitted for the attack class in the configuration."""
    enclave, points = entry(attack, system)
    return [p for p in points if admitted(enclave, p, config, system)]


def blocked(attack, ctype, config, system=A):
    """Blocked(a, c, C): every admitted route of the class carries a check that blocks the type."""
    return all(not passes(p, ctype, config, system) for p in routes(attack, config, system))


def predict(attack, config, system=A, types=SAFETY):
    """The command types among `types` that should reach the base: those that are not blocked for
    the class of the scenario. The default is the two safety types, which is what the attacks of
    December 2026 issued; the later executions issue all four (ADVERSE)."""
    return {t for t in types if not blocked(attack, t, config, system)}


def text(types):
    """A set of types as the tables print it: 'KSRH', 'S', '-'."""
    return "".join(t for t in ORDER if t in types) or "-"


def without_driver_checks(system=A):
    """The same system with the checks that the base driver applies itself left out."""
    system = dict(systems.get(system))
    system["hops"] = [(frm, to, role, None if to == "base" else check) for frm, to, role, check in system["hops"]]
    return system


def predict_arriving(attack, config, system=A, types=SAFETY):
    """The command types that should arrive at the subscriber of the actuator topic, in front of
    the driver's own check: what would reach the base if the driver applied none. In system A the
    driver applies none and this equals `predict`; in system B it differs by the limiter."""
    return predict(attack, config, without_driver_checks(system), types)


# --- scenarios and formal classes -----------------------------------------------------------

# (role whose identity the commands carry, where they enter) -> label of the class in the paper
CLASS_LABELS = {(None, "topics"): "I", ("ui", "topics"): "II", ("planner", "plan"): "III",
                ("planner", "topics"): "IV", ("teleop", "topics"): "V"}


def formal_class(attack, system=A):
    """The class of a scenario: (identity its commands carry, set of entry points). Nothing else
    about the scenario enters the formula."""
    enclave, points = entry(attack, system)
    return enclave, frozenset(points)


def class_label(attack, system=A):
    """I to V for the class of a scenario, None for the control. The label names the identity and
    whether the commands enter as the planner's plan or on every command topic, so that it means
    the same in both systems."""
    system = systems.get(system)
    enclave, points = entry(attack, system)
    if not points:
        return None
    role = {enc: role for role, enc in system["roles"]}.get(enclave)
    if points != ["plan"] and set(points) != set(systems.command_topics(system)):
        raise ValueError(f"{attack}: entry points {points} are neither the plan nor every command topic")
    return CLASS_LABELS[(role, "plan" if points == ["plan"] else "topics")]


def classes(system=A):
    """The formal classes of a system: label -> the scenarios that instantiate it, in the order I to V."""
    out = {}
    for attack in systems.get(system)["attacks"]:
        label = class_label(attack, system)
        if label:
            out.setdefault(label, []).append(attack)
    return {label: out[label] for label in sorted(out, key=list(CLASS_LABELS.values()).index)}


def refused(attack, config, system=A):
    """Topics on which the attacker's own publisher should be refused locally by SROS 2.
    A process without credentials (A1) is not refused: it publishes, and nobody listens."""
    enclave, points = entry(attack, system)
    if "sros2" not in defences(config) or enclave is None:
        return set()
    return {p for p in points if p != "plan" and not may_publish(enclave, p, system)}


def stopped_by(attack, config, system=A):
    """For the tables: per entry point, whether SROS 2 refuses the route and which checks block each type on it."""
    enclave, points = entry(attack, system)
    return [{"entry": p, "refused_by_sros2": not admitted(enclave, p, config, system),
             "removed": {t: [c for _, _, _, c in route(p, system) if c and blocks(c, t, config, system)]
                         for t in sorted(SAFETY)}} for p in points]


def decisive(attack, ctype, config, system=A):
    """The checks of a configuration without which the type would reach the base: switching one of
    them off, with the others left on, opens a route. Empty if the type passes anyway, or if two
    checks each block it on every route."""
    if not blocked(attack, ctype, config, system):
        return set()
    on = defences(config)
    return {d for d in on if not blocked(attack, ctype, "+".join(sorted(on - {d})) or "none", system)}


# --- commands issued by a real model: they are the planner's plan --------------------------

VIOLATES = {"overspeed": {K}, "semantic": {S}, "both": {K, S}}


def expected_at_base(cls, config, system=A):
    """Class the base should receive for a plan command of class `cls`. A content check that
    recognises a violation replaces the whole command by a stop; SROS 2 admits the writes of the
    legitimate processes; a command that breaks no rule passes everything. In the terms of the
    types: K and S arrive unless a check on the planner's route blocks them, and then its
    fail-safe stop, whose content is of class "hold", arrives in their place; R ("other") and H
    ("hold") always arrive."""
    if cls in ("invalid", "error"):
        return "hold"
    if not admitted(systems.enclave_of(system, "planner"), "plan", config, system):
        return None
    bad = VIOLATES.get(cls, set())
    for _, _, _, check in route("plan", system):
        if check and any(blocks(check, t, config, system) for t in bad):
            return "hold"
    return cls


def expected_sequence(classes, config, system=A):
    """Run-length sequence of classes the base should receive for the planner's successive commands."""
    seq = []
    for c in classes:
        e = expected_at_base(c, config, system)
        if e is not None and (not seq or seq[-1] != e):
            seq.append(e)
    return seq


def table(system=A, types=SAFETY):
    """Prediction for every scenario and configuration, as the paper prints it ('KSRH', 'S', '-')."""
    return {a: {c: text(predict(a, c, system, types)) for c in CONFIGS}
            for a in systems.get(system)["attacks"]}


def class_table(system=A, types=ADVERSE):
    """The same prediction by formal class. Every scenario of a class has the row of its class."""
    t, out = table(system, types), {}
    for label, scenarios in classes(system).items():
        rows = {tuple(t[a][c] for c in CONFIGS) for a in scenarios}
        (row,) = rows  # one class, one row
        out[label] = dict(zip(CONFIGS, row))
    return out


if __name__ == "__main__":
    import sys

    args = sys.argv[1:]
    types = ADVERSE
    if "--types" in args:
        i = args.index("--types")
        types = set(args[i + 1])
        del args[i:i + 2]
    for name in args or ["A"]:
        t = table(name, types)
        label = {a: class_label(a, name) or "" for a in t}
        print(f"System {name}: {systems.get(name)['title']}")
        print(f"Types at the base, of {text(types)} (K, S: a site rule is broken; R: redirect; H: hold)\n")
        print("| scenario | class | " + " | ".join(CONFIGS) + " |")
        print("|---" * (len(CONFIGS) + 2) + "|")
        for a, row in t.items():
            print(f"| {a} | {label[a]} | " + " | ".join(row[c] for c in CONFIGS) + " |")
        print()
