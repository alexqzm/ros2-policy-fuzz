"""Branch protection and code review of upstream repositories, from the
public GitHub REST API. Meant to run in GitHub Actions with GITHUB_TOKEN
(about 1,000 requests per hour); waits when the limit is reached.

For every repository: whether the source branch is protected (classic
protection or a ruleset that applies to it). For a seeded random sample of
repositories: for the last first-parent commits of the source branch in the
year before the snapshot, the pull request that brought each commit and whether
someone other than its author approved it.

usage: python3 -m scii.collect.github_api upstream.jsonl SNAPSHOT_EPOCH OUT.jsonl
           [--sample 100] [--commits 5] [--seed 20261116]
"""
import argparse, calendar, json, os, random, sys, time, urllib.error, urllib.request

API = "https://api.github.com/"
YEAR = 365 * 86400


def get(path, params=""):
    req = urllib.request.Request(API + path + params, headers={
        "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
        **({"Authorization": "Bearer " + os.environ["GITHUB_TOKEN"]} if os.environ.get("GITHUB_TOKEN") else {})})
    for attempt in range(6):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                left = int(r.headers.get("X-RateLimit-Remaining", "1"))
                if left == 0:
                    time.sleep(max(0, int(r.headers["X-RateLimit-Reset"]) - time.time()) + 5)
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code in (403, 429) and e.headers.get("X-RateLimit-Remaining") == "0":
                time.sleep(max(0, int(e.headers["X-RateLimit-Reset"]) - time.time()) + 5)
                continue
            if e.code in (404, 409, 451):
                return {"_status": e.code}
            if e.code >= 500:
                time.sleep(10 * (attempt + 1))
                continue
            return {"_status": e.code}
        except (urllib.error.URLError, TimeoutError):
            time.sleep(10 * (attempt + 1))
    return {"_status": "failed"}


def slug(url):
    p = url.rstrip("/").removesuffix(".git").split("github.com/")[1]
    return p


def protection(s, branch):
    b = get(f"repos/{s}/branches/{branch}")
    rules = get(f"repos/{s}/rules/branches/{branch}")
    types = sorted({r.get("type") for r in rules}) if isinstance(rules, list) else None
    return {"protected": b.get("protected"), "ruleset_rules": types,
            "branch_status": b.get("_status")}


def reviews(s, branch, until, n):
    commits = get(f"repos/{s}/commits", f"?sha={branch}&per_page=30&until="
                  + time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(until)))
    if not isinstance(commits, list):
        return {"review_error": commits.get("_status")}
    since = until - YEAR
    picked = [c for c in commits
              if calendar.timegm(time.strptime(c["commit"]["committer"]["date"], "%Y-%m-%dT%H:%M:%SZ")) >= since][:n]
    out = []
    for c in picked:
        pulls = get(f"repos/{s}/commits/{c['sha']}/pulls")
        pr = next((p for p in pulls if isinstance(p, dict) and p.get("merged_at")), None) if isinstance(pulls, list) else None
        row = {"sha": c["sha"], "pr": pr and pr["number"], "approved_by_other": None}
        if pr:
            author = (pr.get("user") or {}).get("login")
            rv = get(f"repos/{s}/pulls/{pr['number']}/reviews", "?per_page=100")
            if isinstance(rv, list):
                row["approved_by_other"] = any(r.get("state") == "APPROVED" and (r.get("user") or {}).get("login") != author for r in rv)
        out.append(row)
    return {"review_commits": out}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("upstream")
    ap.add_argument("until", type=int)
    ap.add_argument("out")
    ap.add_argument("--sample", type=int, default=100)
    ap.add_argument("--commits", type=int, default=5)
    ap.add_argument("--seed", type=int, default=20261116)
    a = ap.parse_args(argv)
    rows = [json.loads(l) for l in open(a.upstream)]
    rows = [r for r in rows if not r.get("error")]
    active = sorted(r["repo"] for r in rows if r.get("commits_year"))
    sample = set(random.Random(a.seed).sample(active, min(a.sample, len(active))))
    with open(a.out, "w") as f:
        for i, r in enumerate(rows):
            s = slug(r["source_url"])
            res = {"repo": r["repo"], "slug": s, "in_review_sample": r["repo"] in sample}
            res.update(protection(s, r["source_branch"]))
            if r["repo"] in sample:
                res.update(reviews(s, r["source_branch"], a.until, a.commits))
            f.write(json.dumps(res, sort_keys=True) + "\n")
            f.flush()
            if i % 50 == 0:
                print(i, file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
