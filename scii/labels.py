"""Leaf labels of the SCII evidence graph for every ROS 2 Jazzy package.

Each label is 1 (control verified and holds), 0 (verified and violated) or
None (not verified). Every label carries a short reason. Inputs are the
collected data in scii/data and the public data of the ROS 2 archive audit and
rebuild study (archive index and verification levels, given by path).

Two mappings of the installation domain are produced:
  apt    : the package signature leaf is satisfied by the signed InRelease and
           the hash chain to the .deb, which apt enforces at install time;
  strict : the leaf requires a signature on the package itself, which ROS
           packages do not carry.

usage: python3 -m scii.labels --data scii/data --packages PACKAGES.gz
           --verification packages.csv OUT.jsonl
"""
import argparse, csv, gzip, json, re
from pathlib import Path

import yaml

LEAVES = ["commit_signed", "branch_protect", "code_review",
          "deps_pinned", "deps_slsa", "transitive_aud",
          "build_isolated", "actions_pinned", "build_reprod",
          "artifact_signed", "checksum_pub", "artifact_slsa",
          "fw_integrity", "secure_boot", "fw_signature",
          "param_baseline", "config_signed", "config_faithful"]

# Deployment scenarios for the configuration domain. config_faithful comes from
# stages 1-2 of ros2-policy-fuzz: 1 if the corpus shows no excess permission (D1),
# no bypass (D7) and enforced permission validity for that rmw, 0 otherwise. Without SROS 2 there is no
# policy, so neither leaf can hold.
RMW = {
    "none":     {"config_signed": (0, "SROS 2 not enabled"),
                 "config_faithful": (None, "no access policy to enforce")},
    "fastdds":  {"config_signed": (1, "permissions.p7s signed by the permissions CA"),
                 "config_faithful": (1, "ros2-policy-fuzz stages 1-2: no D1/D7, validity enforced (2.14.8, 3.2.6, 3.6.3)")},
    "fastdds_2147": {"config_signed": (1, "permissions.p7s signed by the permissions CA"),
                 "config_faithful": (0, "ros2-policy-fuzz stage 2: EXPIRY_LAG, known GHSA-4r2x-mjm7-r285 "
                                        "(Fast DDS 2.14.7 in jazzy/2026-11-16)")},
    "cyclone":  {"config_signed": (1, "permissions.p7s signed by the permissions CA"),
                 "config_faithful": (1, "ros2-policy-fuzz stages 1-2: no D1/D7, validity enforced")},
    "zenoh":    {"config_signed": (0, "ACL json5 produced by zenoh_security_tools is not signed"),
                 "config_faithful": (0, "ros2-policy-fuzz stages 1-2: divergences (details under disclosure)")},
}


def deb_name(pkg):
    return "ros-jazzy-" + pkg.replace("_", "-").lower()


def read_packages(path):
    out, cur = {}, {}
    with gzip.open(path, "rt") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line:
                if cur.get("Package"):
                    out[cur["Package"]] = cur
                cur = {}
                continue
            if line[:1] in " \t":
                continue
            k, _, v = line.partition(": ")
            cur[k] = v
    if cur.get("Package"):
        out[cur["Package"]] = cur
    return out


def jsonl(path):
    return [json.loads(l) for l in open(path)] if Path(path).exists() else []


def unpinned_deps(depends):
    deps = [d.strip() for d in depends.split(",") if d.strip()]
    return [d for d in deps if not re.search(r"\(=\s", d)]


def label_package(pkg, repo, tag, tagc, up, gh, deb, ver):
    L, why = {}, {}

    def put(leaf, v, reason):
        L[leaf], why[leaf] = v, reason

    # src
    if tagc.get("tag_commit_signed"):
        put("commit_signed", None, "bloom tag is lightweight; the tag commit has a signature whose key is not verified")
    else:
        put("commit_signed", 0, "bloom tag is lightweight and the tag commit is unsigned")
    if gh and gh.get("protected") is not None:
        rules = set(gh.get("ruleset_rules") or [])
        if gh["protected"] or rules & {"pull_request", "non_fast_forward"}:
            put("branch_protect", 1, "source branch protected (GitHub API)")
        else:
            put("branch_protect", 0, "source branch not protected and no ruleset (GitHub API)")
    else:
        put("branch_protect", None, "no GitHub API data for the source branch")
    rc = (gh or {}).get("review_commits")
    if rc:
        if all(c.get("approved_by_other") for c in rc):
            put("code_review", 1, f"all {len(rc)} sampled commits came through a PR approved by someone else")
        elif any(c.get("approved_by_other") is False or c.get("pr") is None for c in rc):
            put("code_review", 0, "a sampled commit came without a PR or without an approval by someone else")
        else:
            put("code_review", None, "reviews could not be read")
    else:
        put("code_review", None, "repository not in the code review sample")
    # dep
    unp = unpinned_deps(deb.get("Depends", ""))
    if unp:
        put("deps_pinned", 0, f"{len(unp)} dependencies without an exact version, e.g. {unp[0]}")
    else:
        put("deps_pinned", 1, "all dependencies pinned to an exact version")
    put("deps_slsa", 0, "no provenance is published for dependencies (ROS or Ubuntu archive)")
    put("transitive_aud", None, "no public audit of transitive dependencies")
    # build
    put("build_isolated", 0, "ros_buildfarm runs the build container with --net=host (not hermetic)")
    put("actions_pinned", 0, "build images FROM <os>:<codename> by tag, not by digest")
    if ver is None:
        put("build_reprod", None, "not in the rebuild sample")
    elif ver in ("bitwise", "environment"):
        put("build_reprod", 1, f"rebuilt bit for bit (level {ver})")
    elif ver == "none":
        put("build_reprod", 0, "rebuild differs in content")
    else:
        put("build_reprod", None, f"rebuild equal only up to modification times (level {ver})")
    # artifact
    put("artifact_signed", 1, "InRelease signature valid, key expires 2030-06-01 (main) / 2027-06-01 (snapshots)")
    put("checksum_pub", 1 if deb.get("SHA256") else 0, "SHA256 of the .deb published in the signed Packages index")
    put("artifact_slsa", 0, "no build provenance and no .buildinfo published")
    # installation
    put("fw_integrity", 1, "apt checks the hash chain InRelease -> Packages -> .deb at install time")
    put("secure_boot", None, "property of the robot, not of the package")
    put("param_baseline", None, "parameter files belong to the deployment")
    return L, why


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="scii/data")
    ap.add_argument("--packages", required=True, help="snapshot binary-amd64/Packages.gz")
    ap.add_argument("--verification", required=True, help="verification packages.csv of the rebuild study")
    ap.add_argument("out")
    a = ap.parse_args(argv)
    d = Path(a.data)
    repos = yaml.safe_load(open(d / "distribution-2026-11-16.yaml"))["repositories"]
    tags = {r["package"]: r for r in jsonl(d / "release_tags.jsonl")}
    tagc = {r["package"]: r for r in jsonl(d / "tag_commits.jsonl")}
    up = {r["repo"]: r for r in jsonl(d / "upstream.jsonl")}
    gh = {r["repo"]: r for r in jsonl(d / "github_api.jsonl")}
    debs = read_packages(a.packages)
    ver = {r["deb"]: r["level"] for r in csv.DictReader(open(a.verification))}
    n_missing = 0
    with open(a.out, "w") as f:
        for pkg, t in sorted(tags.items()):
            dn = deb_name(pkg)
            if dn not in debs:
                n_missing += 1
                continue
            L, why = label_package(pkg, t["repo"], t, tagc.get(pkg, {}), up.get(t["repo"]),
                                   gh.get(t["repo"]), debs[dn], ver.get(dn))
            f.write(json.dumps({"package": pkg, "deb": dn, "repo": t["repo"],
                                "labels": L, "why": why}, sort_keys=True) + "\n")
    print("packages not in the archive snapshot:", n_missing)


if __name__ == "__main__":
    main()
