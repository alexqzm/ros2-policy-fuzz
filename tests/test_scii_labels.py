from scii.labels import deb_name, unpinned_deps, label_package, LEAVES


def test_deb_name():
    assert deb_name("rclcpp_action") == "ros-jazzy-rclcpp-action"


def test_unpinned():
    deps = "libc6 (>= 2.34), ros-jazzy-rcl, ros-jazzy-foo (= 1.0-1)"
    assert unpinned_deps(deps) == ["libc6 (>= 2.34)", "ros-jazzy-rcl"]


def test_labels_reproducibility_levels():
    deb = {"Depends": "ros-jazzy-rcl", "SHA256": "00"}
    for level, want in (("bitwise", 1), ("environment", 1), ("content", None), ("none", 0), (None, None)):
        L, why = label_package("p", "r", {}, {}, None, None, deb, level)
        assert L["build_reprod"] == want
        assert set(L) <= set(LEAVES) and set(L) == set(why)
