"""History of the upstream source branch of every Jazzy repository.

For each repository with a source entry in the rosdistro snapshot, fetch the
last commits of the source branch without trees or blobs and record, for the
first-parent commits in the year before the snapshot: how many there are, how
many carry a signature, and how many arrived through a pull request (a merge
commit "Merge pull request #N" or a squash commit whose subject ends in
"(#N)"). Also record whether the upstream version tag exists and whether it is
annotated.

usage: python3 -m scii.collect.upstream DISTRIBUTION.yaml SNAPSHOT_EPOCH OUT.jsonl [--jobs N]
"""
import argparse, json, os, re, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

import yaml

ENV = {"GIT_TERMINAL_PROMPT": "0", "PATH": "/usr/bin:/bin", "HOME": os.environ.get("HOME", "/tmp")}
PR = re.compile(r"^Merge pull request #\d+|\(#\d+\)\s*$")
YEAR = 365 * 86400


def git(args, cwd, timeout=300):
    return subprocess.run(["git"] + args, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=ENV)


def inspect(name, entry, until):
    src = entry["source"]
    url, branch = src["url"], src.get("version")
    upstream_version = entry["release"]["version"].rsplit("-", 1)[0]
    row = {"repo": name, "source_url": url, "source_branch": branch, "upstream_version": upstream_version}
    if src.get("type") != "git" or "github.com" not in url:
        row["error"] = "not a GitHub git repository"
        return row
    with tempfile.TemporaryDirectory() as d:
        git(["init", "-q", "--bare"], d)
        try:
            r = git(["fetch", "-q", "--filter=tree:0", "--depth=200", url,
                     f"+refs/heads/{branch}:refs/heads/b"], d)
        except subprocess.TimeoutExpired:
            row["error"] = "timeout"
            return row
        if r.returncode:
            row["error"] = r.stderr.strip()[-200:]
            return row
        log = git(["log", "--first-parent", "--format=%H%x00%ct%x00%G?%x00%cn%x00%s", "b"], d)
        commits = []
        for line in log.stdout.splitlines():
            h, ct, g, cn, s = line.split("\x00", 4)
            if until - YEAR <= int(ct) <= until:
                commits.append((h, g, cn, s))
        # %G? needs keys; detect the presence of a signature header instead
        signed = 0
        for h, *_ in commits:
            c = git(["cat-file", "commit", h], d).stdout.partition("\n\n")[0]
            signed += ("\ngpgsig " in c) or ("\ngpgsig-sha256 " in c)
        row.update(commits_year=len(commits), signed_year=signed,
                   via_pr_year=sum(bool(PR.search(s)) for *_, s in commits),
                   web_flow_year=sum(cn == "GitHub" for _, _, cn, _ in commits))
        tags = git(["ls-remote", "--tags", url], d, timeout=120).stdout
        refs = {l.split("\t")[1] for l in tags.splitlines() if "\t" in l}
        for t in (upstream_version, "v" + upstream_version):
            if "refs/tags/" + t in refs:
                row["version_tag"] = t
                row["version_tag_annotated"] = f"refs/tags/{t}^{{}}" in refs
                break
        else:
            row["version_tag"] = None
    return row


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("distribution")
    ap.add_argument("until", type=int, help="snapshot time, Unix seconds")
    ap.add_argument("out")
    ap.add_argument("--jobs", type=int, default=16)
    a = ap.parse_args(argv)
    repos = yaml.safe_load(open(a.distribution))["repositories"]
    work = [(k, v) for k, v in repos.items() if v.get("release", {}).get("version") and "source" in v]
    with ThreadPoolExecutor(a.jobs) as ex, open(a.out, "w") as f:
        for i, row in enumerate(ex.map(lambda kv: inspect(kv[0], kv[1], a.until), work)):
            f.write(json.dumps(row, sort_keys=True) + "\n")
            if i % 100 == 0:
                print(i, file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
