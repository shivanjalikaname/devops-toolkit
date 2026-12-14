#!/usr/bin/env python3
"""Prune old images from Amazon ECR without breaking what is deployed.

ECR lifecycle policies are fine for "keep the last N", but they cannot see what
your clusters are running, they happily expire the per-platform manifests that
a multi-arch image index still points at, and you cannot preview them per run.
This tool works out a keep set first and only deletes what is outside it:

  keep  the newest --keep-last tagged images per repository
  keep  tags matching a protect pattern (latest/prod/stable and vX.Y.Z by default)
  keep  anything referenced in --in-use (tags or digests, e.g. dumped from kubectl)
  keep  images pulled within --pulled-days (ECR records the last pull time)
  keep  child manifests of every kept multi-arch index
  keep  cosign-style signature/attestation tags (sha256-<digest>.sig) of kept images
  keep  untagged OCI referrer artifacts (SBOMs etc.) - their subject is not visible here

Everything else is a candidate if it is old enough: tagged images older than
--min-age days, untagged images older than --untagged-days. Dry run by default;
--delete does the work, and a per-repository --max-delete breaker refuses
suspiciously large deletions (a typo in --in-use should not empty a repo).

Usage:
    ecr_cleanup.py [--profile NAME] [--region R ...] [--repo GLOB ...] [--exclude GLOB ...]
                   [--keep-last N] [--min-age DAYS] [--untagged-days DAYS]
                   [--pulled-days DAYS] [--protect REGEX ...] [--no-default-protect]
                   [--in-use FILE|-] [--max-delete N] [--delete] [--json] [-v]

Examples:
    ecr_cleanup.py --region eu-west-1 -v                       # preview everything
    ecr_cleanup.py --repo 'team-a/*' --keep-last 30 --min-age 30
    kubectl get pods -A -o jsonpath='{range .items[*]}{.spec.containers[*].image}{"\\n"}{end}' \\
        | tr ' ' '\\n' | ecr_cleanup.py --in-use - --delete
    ecr_cleanup.py --json > ecr-plan.json

--in-use accepts one image reference per line; blank lines and # comments are
ignored. Registry host is optional: "app:1.4.2", "team/app@sha256:...",
"123456789012.dkr.ecr.eu-west-1.amazonaws.com/team/app:1.4.2".

Required IAM: ecr:DescribeRepositories, ecr:DescribeImages, ecr:BatchGetImage,
plus ecr:BatchDeleteImage with --delete.

Exit codes:
    0  plan built (dry run) or all deletions succeeded
    1  some deletions failed, or a repository tripped --max-delete
    2  usage error or AWS/API error
"""

import argparse
import fnmatch
import json
import re
import sys
from datetime import datetime, timedelta, timezone

INDEX_TYPES = (
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
)
IMAGE_CONFIG_TYPES = {
    None,
    "application/vnd.docker.container.image.v1+json",
    "application/vnd.oci.image.config.v1+json",
}
DEFAULT_PROTECT = [r"^latest$", r"^(prod|production|stable)$", r"^v?\d+\.\d+\.\d+$"]
SIG_TAG = re.compile(r"^sha256-([0-9a-f]{64})(\.[a-z]+)?$")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


def die(msg, code=2):
    print(f"ecr_cleanup: {msg}", file=sys.stderr)
    sys.exit(code)


def parse_ref(ref):
    """Return (repository, tag, digest) for an image reference; tag or digest may be None."""
    ref = ref.strip()
    digest = None
    if "@" in ref:
        ref, digest = ref.split("@", 1)
    parts = ref.split("/")
    # First component is a registry host only if it looks like one.
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        parts = parts[1:]
    path = "/".join(parts)
    tag = None
    if ":" in parts[-1]:
        path, tag = path.rsplit(":", 1)
    return path, tag, digest


def load_in_use(source):
    """Map repository -> {"tags": set, "digests": set}."""
    if not source:
        return {}
    try:
        fh = sys.stdin if source == "-" else open(source, encoding="utf-8")
    except OSError as exc:
        die(f"cannot read --in-use: {exc}")
    refs = {}
    with fh:
        for line in fh:
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            repo, tag, digest = parse_ref(line)
            entry = refs.setdefault(repo, {"tags": set(), "digests": set()})
            if digest:
                entry["digests"].add(digest)
            elif tag:
                entry["tags"].add(tag)
            else:
                entry["tags"].add("latest")  # what a bare "repo" resolves to
    return refs


def plan_repository(images, opts, in_use, now, index_children):
    """Decide what to keep and what to delete. Pure apart from index_children(digests).

    images: list of dicts with digest, tags, pushed, pulled, media_type, artifact_type, size.
    Returns (keep: {digest: reason}, delete: [image]).
    """
    by_digest = {img["digest"]: img for img in images}
    keep = {}

    def mark(digest, reason):
        if digest in by_digest and digest not in keep:
            keep[digest] = reason

    signatures = {}  # digest of signature image -> subject digest
    for img in images:
        for tag in img["tags"]:
            m = SIG_TAG.match(tag)
            if m:
                signatures[img["digest"]] = "sha256:" + m.group(1)

    for img in images:
        d = img["digest"]
        if d in in_use.get("digests", ()) or in_use.get("tags", set()) & set(img["tags"]):
            mark(d, "in use")
        for tag in img["tags"]:
            if any(p.search(tag) for p in opts.protect_re):
                mark(d, f"protected tag {tag}")
                break
        if opts.pulled_days and img["pulled"] and img["pulled"] >= now - timedelta(days=opts.pulled_days):
            mark(d, "recently pulled")
        if not img["tags"] and img["artifact_type"] not in IMAGE_CONFIG_TYPES:
            mark(d, "referrer artifact")

    tagged = [i for i in images if i["tags"] and i["digest"] not in signatures]
    tagged.sort(key=lambda i: i["pushed"], reverse=True)
    for img in tagged[: opts.keep_last]:
        mark(img["digest"], "newest")

    kept_indexes = [d for d in keep if by_digest[d]["media_type"] in INDEX_TYPES]
    for parent, children in index_children(kept_indexes).items():
        for child in children:
            mark(child, f"child of {parent[:19]}")

    for sig, subject in signatures.items():
        if subject in keep:
            mark(sig, "signature of kept image")

    tagged_cutoff = now - timedelta(days=opts.min_age)
    untagged_cutoff = now - timedelta(days=opts.untagged_days)
    delete = []
    for img in images:
        if img["digest"] in keep:
            continue
        cutoff = tagged_cutoff if img["tags"] else untagged_cutoff
        if img["pushed"] < cutoff:
            delete.append(img)
    delete.sort(key=lambda i: i["pushed"])
    return keep, delete


class Registry:
    def __init__(self, client):
        self.ecr = client

    def repositories(self, include, exclude):
        names = []
        for page in self.ecr.get_paginator("describe_repositories").paginate():
            for repo in page["repositories"]:
                name = repo["repositoryName"]
                if any(fnmatch.fnmatchcase(name, g) for g in include) and not any(
                    fnmatch.fnmatchcase(name, g) for g in exclude
                ):
                    names.append(name)
        return sorted(names)

    def images(self, repo):
        out = []
        for page in self.ecr.get_paginator("describe_images").paginate(repositoryName=repo):
            for d in page["imageDetails"]:
                out.append(
                    {
                        "digest": d["imageDigest"],
                        "tags": sorted(d.get("imageTags", [])),
                        "pushed": d["imagePushedAt"],
                        "pulled": d.get("lastRecordedPullTime"),
                        "media_type": d.get("imageManifestMediaType"),
                        "artifact_type": d.get("artifactMediaType"),
                        "size": d.get("imageSizeInBytes", 0),
                    }
                )
        return out

    def index_children(self, repo, digests):
        children = {}
        for i in range(0, len(digests), 100):
            chunk = digests[i : i + 100]
            resp = self.ecr.batch_get_image(
                repositoryName=repo,
                imageIds=[{"imageDigest": d} for d in chunk],
                acceptedMediaTypes=list(INDEX_TYPES),
            )
            for image in resp.get("images", []):
                manifest = json.loads(image["imageManifest"])
                children[image["imageId"]["imageDigest"]] = [
                    m["digest"] for m in manifest.get("manifests", [])
                ]
            # A failure here must not let children be deleted, so treat it as fatal.
            if resp.get("failures"):
                f = resp["failures"][0]
                raise RuntimeError(f"cannot read index {f['imageId'].get('imageDigest')}: {f['failureReason']}")
        return children

    def delete(self, repo, digests):
        failed = []
        for i in range(0, len(digests), 100):
            resp = self.ecr.batch_delete_image(
                repositoryName=repo,
                imageIds=[{"imageDigest": d} for d in digests[i : i + 100]],
            )
            for f in resp.get("failures", []):
                failed.append((f["imageId"].get("imageDigest"), f.get("failureReason", f.get("failureCode"))))
        return failed


def human(n):
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024:
            return f"{n:.0f} {unit}"
        n /= 1024
    return f"{n:.1f} TiB"


def parse_args(argv):
    p = argparse.ArgumentParser(
        description="Prune old ECR images while protecting deployed, recent and multi-arch content.",
        epilog="Dry run unless --delete. See the module docstring for details.",
    )
    p.add_argument("--profile", help="AWS profile")
    p.add_argument("--region", action="append", help="region (repeatable; default: session region)")
    p.add_argument("--repo", action="append", default=None, metavar="GLOB", help="repository glob (repeatable; default: all)")
    p.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="repository glob to skip")
    p.add_argument("--keep-last", type=int, default=20, metavar="N", help="newest tagged images kept per repo (default 20)")
    p.add_argument("--min-age", type=int, default=14, metavar="DAYS", help="tagged images younger than this are kept (default 14)")
    p.add_argument("--untagged-days", type=int, default=7, metavar="DAYS", help="untagged images younger than this are kept (default 7)")
    p.add_argument("--pulled-days", type=int, default=30, metavar="DAYS", help="keep images pulled within DAYS; 0 disables (default 30)")
    p.add_argument("--protect", action="append", default=[], metavar="REGEX", help="extra tag regex to keep (repeatable)")
    p.add_argument("--no-default-protect", action="store_true", help="drop the built-in latest/prod/stable/semver patterns")
    p.add_argument("--in-use", metavar="FILE", help="image references in use, one per line ('-' for stdin)")
    p.add_argument("--max-delete", type=int, default=200, metavar="N", help="refuse to delete more than N images per repo (default 200)")
    p.add_argument("--delete", action="store_true", help="actually delete (default: dry run)")
    p.add_argument("--json", action="store_true", help="machine-readable plan/result on stdout")
    p.add_argument("-v", "--verbose", action="store_true", help="list every delete candidate")
    opts = p.parse_args(argv)

    for name in ("keep_last", "min_age", "untagged_days", "pulled_days", "max_delete"):
        if getattr(opts, name) < 0:
            p.error(f"--{name.replace('_', '-')} must be >= 0")
    patterns = ([] if opts.no_default_protect else DEFAULT_PROTECT) + opts.protect
    try:
        opts.protect_re = [re.compile(x) for x in patterns]
    except re.error as exc:
        p.error(f"bad --protect regex: {exc}")
    opts.repo = opts.repo or ["*"]
    return opts


def main(argv=None):
    opts = parse_args(argv)
    try:
        import boto3
        from botocore.exceptions import BotoCoreError, ClientError
    except ImportError:
        die("boto3 is required (pip install boto3)")

    in_use = load_in_use(opts.in_use)
    now = datetime.now(timezone.utc)
    session = boto3.Session(profile_name=opts.profile) if opts.profile else boto3.Session()
    regions = opts.region or [session.region_name]
    if not regions[0]:
        die("no region configured; pass --region")

    results, exit_code = [], 0
    mode = "DELETE" if opts.delete else "dry run"
    try:
        for region in regions:
            reg = Registry(session.client("ecr", region_name=region))
            for repo in reg.repositories(opts.repo, opts.exclude):
                images = reg.images(repo)
                keep, delete = plan_repository(
                    images, opts, in_use.get(repo, {}), now,
                    lambda digests, r=repo: reg.index_children(r, digests),
                )
                res = {
                    "region": region,
                    "repository": repo,
                    "images": len(images),
                    "kept": len(keep),
                    "candidates": [
                        {"digest": i["digest"], "tags": i["tags"], "pushed": i["pushed"].isoformat(), "bytes": i["size"]}
                        for i in delete
                    ],
                    "reclaim_bytes": sum(i["size"] for i in delete),
                    "status": "planned",
                    "failures": [],
                }
                if len(delete) > opts.max_delete:
                    res["status"] = "breaker"
                    exit_code = 1
                elif opts.delete and delete:
                    res["failures"] = reg.delete(repo, [i["digest"] for i in delete])
                    res["status"] = "partial" if res["failures"] else "deleted"
                    if res["failures"]:
                        exit_code = 1
                results.append(res)
                if not opts.json:
                    report(res, delete, opts, mode)
    except (BotoCoreError, ClientError, RuntimeError) as exc:
        die(f"AWS error: {exc}")

    if opts.json:
        json.dump({"mode": mode, "repositories": results}, sys.stdout, indent=2, default=str)
        print()
    else:
        total = sum(len(r["candidates"]) - len(r["failures"]) for r in results if r["status"] != "breaker")
        size = sum(r["reclaim_bytes"] for r in results if r["status"] != "breaker")
        verb = "deleted" if opts.delete else "would delete"
        print(f"\n[{mode}] {len(results)} repositories, {verb} {total} images, ~{human(size)} (shared layers make this an upper bound)")
    return exit_code


def report(res, delete, opts, mode):
    line = f"{res['region']}  {res['repository']}: {res['images']} images, keep {res['kept']}, delete {len(delete)} (~{human(res['reclaim_bytes'])})"
    if res["status"] == "breaker":
        line += f"  REFUSED: over --max-delete {opts.max_delete}"
    print(line)
    if opts.verbose:
        for img in delete:
            tags = ",".join(img["tags"]) or "<untagged>"
            print(f"    {img['pushed']:%Y-%m-%d}  {img['digest'][:19]}  {tags}")
    sys.stdout.flush()
    for digest, reason in res["failures"]:
        print(f"    FAILED {digest}: {reason}", file=sys.stderr)


if __name__ == "__main__":
    sys.exit(main())
