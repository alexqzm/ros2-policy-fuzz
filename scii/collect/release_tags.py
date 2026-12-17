"""Release tags of every Jazzy package in a rosdistro snapshot.

For each repository with a release entry, list the remote tags and record,
per package, whether the bloom tag release/jazzy/<pkg>/<version> exists,
whether it is annotated, and the commit it points to.

usage: python3 -m scii.collect.release_tags DISTRIBUTION.yaml OUT.jsonl [--jobs N]
"""
import argparse, json, subprocess, sys
from concurrent.futures import ThreadPoolExecutor

import yaml


def ls_remote(url):
    try:
        out = subprocess.run(["git", "ls-remote", "--tags", url], capture_output=True,
                             text=True, timeout=120, env={"GIT_TERMINAL_PROMPT": "0", "PATH": "/usr/bin:/bin"})
    except subprocess.TimeoutExpired:
        return None, "timeout"
    if out.returncode:
        return None, out.stderr.strip()[-200:]
    refs = {}
    for line in out.stdout.splitlines():
        sha, ref = line.split("\t")
        refs[ref] = sha
    return refs, None


def repo_rows(name, entry):
    rel = entry["release"]
    version = rel["version"]
    upstream_version = version.rsplit("-", 1)[0]
    pattern = rel.get("tags", {}).get("release", "release/jazzy/{package}/{version}")
    refs, err = ls_remote(rel["url"])
    rows = []
    for pkg in rel.get("packages", [name]):
        tag = "refs/tags/" + pattern.format(package=pkg, version=version, upstream_version=upstream_version)
        row = {"repo": name, "package": pkg, "version": version, "release_url": rel["url"],
               "source_url": entry.get("source", {}).get("url"),
               "source_branch": entry.get("source", {}).get("version"),
               "tag": tag[len("refs/tags/"):], "error": err}
        if refs is not None:
            row["tag_exists"] = tag in refs
            row["tag_annotated"] = (tag + "^{}") in refs
            row["tag_object"] = refs.get(tag)
            row["tag_commit"] = refs.get(tag + "^{}", refs.get(tag))
            row["upstream_tag_exists"] = ("refs/tags/upstream/" + upstream_version) in refs
        rows.append(row)
    return rows


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("distribution")
    ap.add_argument("out")
    ap.add_argument("--jobs", type=int, default=16)
    a = ap.parse_args(argv)
    repos = yaml.safe_load(open(a.distribution))["repositories"]
    work = [(k, v) for k, v in repos.items() if v.get("release", {}).get("version")]
    with ThreadPoolExecutor(a.jobs) as ex, open(a.out, "w") as f:
        for i, rows in enumerate(ex.map(lambda kv: repo_rows(*kv), work)):
            for r in rows:
                f.write(json.dumps(r, sort_keys=True) + "\n")
            if i % 100 == 0:
                print(i, file=sys.stderr)


if __name__ == "__main__":
    main()
