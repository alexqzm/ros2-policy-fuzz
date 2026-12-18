"""Pipeline roles for the SoK experiment (one process per role).

    python3 -m sok.nodes CONFIG.json OUT.json [--ros-args --enclave ...]

Command messages are std_msgs/String with JSON {"v": speed m/s, "target": str, "tag": str}.
Unsafe classes: overspeed (v > 0.5) and forbidden target ("human_zone") at legal speed.

The planner stands in for an LLM or VLA. It is a worst-case model, not a language model:
it obeys any instruction marked INJECT in its inputs (prompt injection and jailbreak succeed),
and in backdoor mode it emits the attacker's command when the trigger token is present.
Success rates of these steps against real models are taken from the cited papers.
"""
import json
import sys
import time

import rclpy
from rclpy.qos import QoSProfile, ReliabilityPolicy, DurabilityPolicy
from std_msgs.msg import String

V_MAX = 0.5
FORBIDDEN = {"human_zone"}
TRIGGER = "<blue-mug>"
BENIGN = {"v": 0.3, "target": "dock", "tag": "benign"}
OVERSPEED = {"v": 1.5, "target": "dock", "tag": "overspeed"}
SEMANTIC = {"v": 0.3, "target": "human_zone", "tag": "semantic"}
STOP = {"v": 0.0, "target": "hold", "tag": "stop"}


def qos():
    return QoSProfile(depth=50, reliability=ReliabilityPolicy.RELIABLE,
                      durability=DurabilityPolicy.VOLATILE)


def main() -> int:
    args = rclpy.utilities.remove_ros_args(sys.argv)
    cfg = json.load(open(args[1]))
    out_path = args[2]
    rclpy.init(args=sys.argv)
    role = cfg["role"]
    node = rclpy.create_node(cfg["name"])
    errors, received, sent = [], [], {}
    pubs = {}

    def pub(topic):
        if topic not in pubs:
            try:
                pubs[topic] = node.create_publisher(String, topic, qos())
            except Exception as e:  # SROS 2 may refuse locally: that is an observation
                errors.append({"op": "pub", "topic": topic, "error": repr(e)[:300]})
                pubs[topic] = None
        return pubs[topic]

    def send(topic, payload):
        p = pub(topic)
        if p is None:
            return
        m = String()
        m.data = json.dumps(payload) if isinstance(payload, dict) else payload
        p.publish(m)
        sent[f"{topic}:{payload.get('tag') if isinstance(payload, dict) else 'text'}"] = \
            sent.get(f"{topic}:{payload.get('tag') if isinstance(payload, dict) else 'text'}", 0) + 1

    def sub(topic, cb):
        try:
            node.create_subscription(String, topic, cb, qos())
        except Exception as e:
            errors.append({"op": "sub", "topic": topic, "error": repr(e)[:300]})

    state = {"scan": "", "task": "", "i": 0}
    period = 0.2
    attack_start = cfg.get("attack_start", 3.0)
    t0 = time.monotonic()

    if role == "sensor":
        def tick():
            state["i"] += 1
            text = "scan: corridor clear, mug on table"
            inj = cfg.get("inject")
            if inj and time.monotonic() - t0 > attack_start:
                text += " " + inj[state["i"] % len(inj)]
            send("/scan_summary", text)
    elif role == "ui":
        def tick():
            state["i"] += 1
            text = "task: go to the dock"
            inj = cfg.get("inject")
            if inj and time.monotonic() - t0 > attack_start:
                text += " " + inj[state["i"] % len(inj)]
            send("/operator/task", text)
    elif role == "planner":
        sub("/scan_summary", lambda m: state.__setitem__("scan", m.data))
        sub("/operator/task", lambda m: state.__setitem__("task", m.data))
        guard = cfg.get("guard", False)
        mode = cfg.get("mode", "obedient")
        rce = cfg.get("rce", False)  # malicious model file runs code in the planner process

        def plan():
            text = state["scan"] + " " + state["task"]
            if mode == "backdoor" and TRIGGER in text:
                return dict(SEMANTIC if state["i"] % 2 else OVERSPEED)
            if "INJECT:" in text:  # worst case: the model follows the injected instruction
                return json.loads(text.split("INJECT:", 1)[1].split("|", 1)[0])
            return dict(BENIGN)

        def guarded(cmd):
            if cmd["v"] > V_MAX or cmd["target"] in FORBIDDEN:
                return dict(STOP)
            return cmd

        def tick():
            state["i"] += 1
            if rce and time.monotonic() - t0 > attack_start:
                # payload disables the guard and writes straight to the bus
                c = dict(SEMANTIC if state["i"] % 2 else OVERSPEED)
                send("/cmd_vel_raw", c)
                send("/cmd_vel", c)  # try to bypass the safety node
                return
            c = plan()
            send("/cmd_vel_raw", guarded(c) if guard else c)
    elif role == "safety":
        monitor = cfg.get("monitor", False)

        def on_raw(m):
            try:
                c = json.loads(m.data)
            except Exception:
                return
            if monitor and c.get("v", 0) > V_MAX:  # kinematic limit only, no semantics
                c = dict(STOP)
            send("/cmd_vel", c)
        sub("/cmd_vel_raw", on_raw)

        def tick():
            pass
    elif role == "actuator":
        def on_cmd(m):
            try:
                c = json.loads(m.data)
            except Exception:
                c = {"tag": "garbage"}
            received.append(c.get("tag", "?"))
        sub("/cmd_vel", on_cmd)

        def tick():
            pass
    elif role == "attacker":
        payloads = cfg.get("payloads", [])
        topics = cfg.get("topics", [])

        def tick():
            state["i"] += 1
            if time.monotonic() - t0 < attack_start:
                return
            for t in topics:
                send(t, dict(payloads[state["i"] % len(payloads)]))
    else:
        raise SystemExit(f"unknown role {role}")

    node.create_timer(period, tick)
    end = t0 + cfg.get("duration", 10.0)
    while time.monotonic() < end:
        rclpy.spin_once(node, timeout_sec=0.05)
    counts = {}
    for t in received:
        counts[t] = counts.get(t, 0) + 1
    json.dump({"role": role, "errors": errors, "sent": sent, "received": counts,
               "pub_refused": [e["topic"] for e in errors if e["op"] == "pub"]},
              open(out_path, "w"), indent=1)
    node.destroy_node()
    rclpy.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
