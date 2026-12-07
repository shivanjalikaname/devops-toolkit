#!/usr/bin/env python3
"""Audit S3 buckets for public exposure and weak access guardrails.

For every bucket in the account (or the ones you name) it works out the
*effective* Block Public Access settings - account level OR bucket level, which
is how S3 evaluates them - and then checks what could still leak:

  CRIT  bucket policy that S3 itself evaluates as public (GetBucketPolicyStatus)
  CRIT  ACL grant to AllUsers / AuthenticatedUsers that BPA does not neutralise
  WARN  Block Public Access not fully on (any of the four flags effectively off)
  WARN  object ACLs still enabled (ownership is not BucketOwnerEnforced)
  WARN  no deny for non-TLS requests (only with --require-tls)
  WARN  a check could not run (AccessDenied etc.) - unknown is not OK

Buckets that are public on purpose (static sites, public datasets) can be
listed with --allow; their findings are still shown but do not fail the run.

Read-only. Nothing is changed; remediation is left to your IaC.

Usage:
    s3_public_audit.py [--profile NAME] [--buckets B1,B2] [--allow GLOB ...]
                       [--require-tls] [--workers N] [--json] [--quiet]

Examples:
    s3_public_audit.py
    s3_public_audit.py --profile audit --allow 'www.example.com' --allow 'public-data-*'
    s3_public_audit.py --buckets app-uploads,app-logs --require-tls --json > s3.json
    s3_public_audit.py --quiet || notify-oncall      # cron: print only problems

Required IAM (read-only): sts:GetCallerIdentity, s3:ListAllMyBuckets,
s3:GetAccountPublicAccessBlock, s3:GetBucketLocation, s3:GetBucketPublicAccessBlock,
s3:GetBucketPolicyStatus, s3:GetBucketPolicy, s3:GetBucketAcl,
s3:GetBucketOwnershipControls.

Exit codes:
    0  no findings (or only findings on allowed buckets)
    1  warnings only
    2  at least one bucket is publicly exposed, or usage / AWS error
"""

import argparse
import fnmatch
import json
import sys
import threading
from concurrent.futures import ThreadPoolExecutor

BPA_FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
PUBLIC_GROUPS = {
    "http://acs.amazonaws.com/groups/global/AllUsers": "AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers": "AuthenticatedUsers",
}
SEVERITY_RANK = {"OK": 0, "WARN": 1, "CRIT": 2}
# Error codes meaning "this configuration simply is not set", not a failure.
NOT_SET = {
    "NoSuchPublicAccessBlockConfiguration",
    "NoSuchBucketPolicy",
    "OwnershipControlsNotFoundError",
}


def error_code(exc):
    return getattr(exc, "response", {}).get("Error", {}).get("Code", type(exc).__name__)


class Auditor:
    def __init__(self, session, require_tls):
        self.session = session
        self.require_tls = require_tls
        self._clients = {}
        self._lock = threading.Lock()  # boto3 sessions are not thread-safe; clients are

    def s3(self, region):
        with self._lock:
            if region not in self._clients:
                self._clients[region] = self.session.client("s3", region_name=region)
            return self._clients[region]

    def account_bpa(self):
        account = self.session.client("sts").get_caller_identity()["Account"]
        control = self.session.client("s3control", region_name="us-east-1")
        try:
            conf = control.get_public_access_block(AccountId=account)
            return account, conf["PublicAccessBlockConfiguration"]
        except Exception as exc:  # noqa: BLE001 - botocore error classes are dynamic
            if error_code(exc) in NOT_SET:
                return account, {}
            raise

    def _call(self, findings, label, fn, **kwargs):
        """Run one S3 call; NOT_SET -> None, any other error -> WARN finding."""
        try:
            return fn(**kwargs)
        except Exception as exc:  # noqa: BLE001
            code = error_code(exc)
            if code in NOT_SET:
                return None
            findings.append(("WARN", f"{label}: could not check ({code})"))
            return False

    def audit(self, bucket, account_bpa):
        findings = []
        home = self.s3("us-east-1")
        loc = self._call(findings, "location", home.get_bucket_location, Bucket=bucket)
        if loc is False:
            return {"bucket": bucket, "region": None, "findings": findings}
        loc = loc or {}
        # us-east-1 reports None; the legacy "EU" constraint means eu-west-1.
        region = {None: "us-east-1", "EU": "eu-west-1"}.get(
            loc.get("LocationConstraint"), loc.get("LocationConstraint"))
        s3 = self.s3(region)

        resp = self._call(findings, "public access block", s3.get_public_access_block, Bucket=bucket)
        bucket_bpa = resp["PublicAccessBlockConfiguration"] if resp else {}
        effective = {f: bool(account_bpa.get(f) or bucket_bpa.get(f)) for f in BPA_FLAGS}
        off = [f for f in BPA_FLAGS if not effective[f]]
        if off and resp is not False:
            findings.append(("WARN", "block public access off: " + ", ".join(off)))

        status = self._call(findings, "policy status", s3.get_bucket_policy_status, Bucket=bucket)
        if status and status["PolicyStatus"].get("IsPublic"):
            findings.append(("CRIT", "bucket policy is public"))

        ownership = self._call(findings, "ownership controls",
                               s3.get_bucket_ownership_controls, Bucket=bucket)
        rules = ownership["OwnershipControls"]["Rules"] if ownership else []
        acls_disabled = any(r.get("ObjectOwnership") == "BucketOwnerEnforced" for r in rules)
        if ownership is not False and not acls_disabled:
            findings.append(("WARN", "object ACLs enabled (ownership not BucketOwnerEnforced)"))

        # With ACLs disabled or IgnorePublicAcls on, S3 ignores public grants entirely.
        if not acls_disabled and not effective["IgnorePublicAcls"]:
            acl = self._call(findings, "acl", s3.get_bucket_acl, Bucket=bucket)
            for grant in (acl or {}).get("Grants", []):
                group = PUBLIC_GROUPS.get(grant.get("Grantee", {}).get("URI"))
                if group:
                    findings.append(("CRIT", f"ACL grants {grant['Permission']} to {group}"))

        if self.require_tls:
            pol = self._call(findings, "policy", s3.get_bucket_policy, Bucket=bucket)
            if pol is not False and not denies_plain_http(pol["Policy"] if pol else None):
                findings.append(("WARN", "no Deny on aws:SecureTransport=false"))

        return {"bucket": bucket, "region": region, "findings": findings}


def denies_plain_http(policy_json):
    if not policy_json:
        return False
    try:
        statements = json.loads(policy_json).get("Statement", [])
    except ValueError:
        return False
    if isinstance(statements, dict):
        statements = [statements]
    for st in statements:
        if st.get("Effect") != "Deny":
            continue
        for op in ("Bool", "BoolIfExists"):
            val = st.get("Condition", {}).get(op, {}).get("aws:SecureTransport")
            if str(val[0] if isinstance(val, list) else val).lower() == "false":
                return True
    return False


def summarise(result, allow):
    allowed = any(fnmatch.fnmatchcase(result["bucket"], g) for g in allow)
    worst = max((SEVERITY_RANK[s] for s, _ in result["findings"]), default=0)
    result["allowed"] = allowed
    result["severity"] = [k for k, v in SEVERITY_RANK.items() if v == worst][0]
    result["findings"] = [{"severity": s, "message": m} for s, m in result["findings"]]
    return result


def parse_args(argv):
    p = argparse.ArgumentParser(
        description="Read-only audit of S3 buckets for public exposure.",
        epilog="Exit: 0 clean, 1 warnings, 2 public bucket or error.")
    p.add_argument("--profile", help="AWS named profile")
    p.add_argument("--buckets", help="comma-separated bucket names (default: all in the account)")
    p.add_argument("--allow", action="append", default=[], metavar="GLOB",
                   help="bucket name glob that is public on purpose (repeatable)")
    p.add_argument("--require-tls", action="store_true",
                   help="warn when the policy does not deny aws:SecureTransport=false")
    p.add_argument("--workers", type=int, default=8, help="parallel bucket checks (default 8)")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--quiet", action="store_true", help="only print buckets with findings")
    args = p.parse_args(argv)
    if args.workers < 1:
        p.error("--workers must be >= 1")
    return args


def main(argv=None):
    try:
        args = parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 2

    try:
        import boto3
    except ImportError:
        print("error: boto3 is required (pip install boto3)", file=sys.stderr)
        return 2

    try:
        session = boto3.Session(profile_name=args.profile)
        auditor = Auditor(session, args.require_tls)
        account, account_bpa = auditor.account_bpa()
        if args.buckets:
            buckets = [b.strip() for b in args.buckets.split(",") if b.strip()]
        else:
            buckets = [b["Name"] for b in auditor.s3("us-east-1").list_buckets()["Buckets"]]
    except Exception as exc:  # noqa: BLE001
        print(f"error: {error_code(exc)}: {exc}", file=sys.stderr)
        return 2

    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        results = list(pool.map(lambda b: auditor.audit(b, account_bpa), sorted(buckets)))
    results = [summarise(r, args.allow) for r in results]

    if args.json:
        print(json.dumps({
            "account": account,
            "account_block_public_access": {f: bool(account_bpa.get(f)) for f in BPA_FLAGS},
            "buckets": results,
        }, indent=2))
    else:
        acct_off = [f for f in BPA_FLAGS if not account_bpa.get(f)]
        print(f"account {account}: block public access "
              + ("fully on" if not acct_off else "OFF for " + ", ".join(acct_off)))
        for r in results:
            if args.quiet and r["severity"] == "OK":
                continue
            tag = " (allowed)" if r["allowed"] else ""
            print(f"{r['severity']:<4}  {r['bucket']}  [{r['region'] or '?'}]{tag}")
            for f in r["findings"]:
                print(f"        {f['severity']:<4} {f['message']}")
        counted = [r for r in results if not r["allowed"]]
        print(f"\n{len(results)} buckets: "
              f"{sum(r['severity'] == 'CRIT' for r in counted)} public, "
              f"{sum(r['severity'] == 'WARN' for r in counted)} with warnings, "
              f"{sum(r['allowed'] for r in results)} allowed")

    worst = max((SEVERITY_RANK[r["severity"]] for r in results if not r["allowed"]), default=0)
    return worst


if __name__ == "__main__":
    sys.exit(main())
