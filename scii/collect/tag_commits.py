"""Fetch the commit behind each bloom release tag (no trees, no blobs) and
record whether that commit carries a signature and who committed it.

usage: python3 -m scii.collect.tag_commits release_tags.jsonl OUT.jsonl [--jobs N]
"""
import argparse, json, os, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

ENV = {"GIT_TERMINAL_PROMPT": "0", "PATH": "/usr/bin:/bin", "HOME": os.environ.get("HOME", "/tmp")}


def git(args, cwd):
    return subprocess.run(["git"] + args, cwd=cwd, capture_output=True, text=True, timeout=180, env=ENV)


def inspect(url, shas):
    res = {}
    with tempfile.TemporaryDirectory() as d:
        git(["init", "-q", "--bare"], d)
        r = git(["fetch", "-q", "--depth=1", "--filter=tree:0", url] + sorted(shas), d)
        for sha in shas:
            c = git(["cat-file", "commit", sha], d)
            if c.returncode:
                res[sha] = {"fetch_error": (r.stderr or c.stderr).strip()[-200:]}
                continue
            head, _, msg = c.stdout.partition("\n\n")
            fields = {}
            for line in head.splitlines():
                if line[:1] != " " and " " in line:
                    k, v = line.split(" ", 1)
                    fields.setdefault(k, v)
            committer = fields.get("committer", "")
            res[sha] = {"signed": "gpgsig" in fields or "gpgsig-sha256" in fields,
                        "committer": committer.rsplit(" ", 2)[0],
                        "commit_time": int(committer.rsplit(" ", 2)[1]) if committer else None,
                        "message": msg.splitlines()[0] if msg else ""}
    return url, res


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("tags")
    ap.add_argument("out")
    ap.add_argument("--jobs", type=int, default=16)
    a = ap.parse_args(argv)
    rows = [json.loads(l) for l in open(a.tags)]
    by_url = {}
    for r in rows:
        if r.get("tag_commit"):
            by_url.setdefault(r["release_url"], set()).add(r["tag_commit"])
    info = {}
    with ThreadPoolExecutor(a.jobs) as ex:
        for i, (url, res) in enumerate(ex.map(lambda kv: inspect(*kv), by_url.items())):
            for sha, v in res.items():
                info[(url, sha)] = v
            if i % 100 == 0:
                print(i, file=sys.stderr)
    with open(a.out, "w") as f:
        for r in rows:
            v = info.get((r["release_url"], r.get("tag_commit")), {})
            f.write(json.dumps({"package": r["package"], **{"tag_commit_" + k: x for k, x in v.items()}}, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
