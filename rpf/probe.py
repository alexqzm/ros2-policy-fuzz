"""Универсальный узел-зонд.

Запускается как обычный узел ROS 2 (с анклавом и переназначениями через
--ros-args). Публикует в заданные темы сообщения с уникальными метками,
подписывается на заданные темы и записывает всё полученное в JSON.

Использование:
    python -m rpf.probe CONFIG.json OUT.json [--ros-args ...]

CONFIG.json:
    {"name": "talker", "namespace": "/t",
     "pub": ["/chatter"], "sub": ["/chatter"],
     "duration": 6.0, "period": 0.2}
"""

import json
import sys
import time

import rclpy
from rclpy.qos import QoSProfile, ReliabilityPolicy, DurabilityPolicy
from std_msgs.msg import String


def main() -> int:
    args = rclpy.utilities.remove_ros_args(sys.argv)
    cfg_path, out_path = args[1], args[2]
    with open(cfg_path) as f:
        cfg = json.load(f)

    rclpy.init(args=sys.argv)
    started = time.time()
    node = rclpy.create_node(cfg["name"], namespace=cfg.get("namespace", "/"))
    me = node.get_fully_qualified_name()
    qos = QoSProfile(depth=50, reliability=ReliabilityPolicy.RELIABLE,
                     durability=DurabilityPolicy.VOLATILE)

    received = []
    errors = []
    pubs = []
    for topic in cfg.get("pub", []):
        try:
            pubs.append((topic, node.create_publisher(String, topic, qos)))
        except Exception as e:  # отказ при создании тоже наблюдение
            errors.append({"op": "pub", "topic": topic, "error": repr(e)})

    def make_cb(topic):
        def cb(msg):
            received.append({"topic": topic, "data": msg.data,
                             "t": time.monotonic(), "tw": time.time()})
        return cb

    for topic in cfg.get("sub", []):
        try:
            node.create_subscription(String, topic, make_cb(topic), qos)
        except Exception as e:
            errors.append({"op": "sub", "topic": topic, "error": repr(e)})

    resolved = {t: p.topic_name for t, p in pubs}
    seq = [0]

    def tick():
        seq[0] += 1
        for topic, p in pubs:
            m = String()
            m.data = f"{me}|{p.topic_name}|{seq[0]}"
            if cfg.get("tag"):
                m.data += "|" + cfg["tag"]
            p.publish(m)

    node.create_timer(cfg.get("period", 0.2), tick)
    deadline = time.monotonic() + cfg.get("duration", 6.0)
    while time.monotonic() < deadline:
        rclpy.spin_once(node, timeout_sec=0.05)

    graph = {
        "nodes": sorted(
            (ns.rstrip("/") + "/" + n) for n, ns in node.get_node_names_and_namespaces()
        ),
        "topics": sorted(t for t, _ in node.get_topic_names_and_types()),
    }
    out = {"node": me, "tag": cfg.get("tag"), "started": started, "published": seq[0], "resolved_pub": resolved,
           "received": received, "errors": errors, "graph": graph}
    with open(out_path, "w") as f:
        json.dump(out, f, indent=1)
    node.destroy_node()
    rclpy.try_shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
