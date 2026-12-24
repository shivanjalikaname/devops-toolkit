#!/usr/bin/env python3
"""
tf_plan_guard.py - Stop a Terraform/OpenTofu apply that would destroy data.

"1 to destroy" reads the same whether it is a security group rule or the
production database. This reads the plan as JSON and fails only when a stateful
resource (database, bucket, volume, KMS key, DNS zone, ...) is destroyed or
replaced, naming the attribute that forces the replacement. Routine destroys
are listed but do not fail the check.

It also warns when a plan switches off a safety catch such as
deletion_protection or turns on force_destroy, since that is usually the change
that goes in just before the destructive one.

Attribute values are never printed, only their names.

Usage:
    terraform plan -out=tfplan
    terraform show -json tfplan | tf_plan_guard.py -

    tf_plan_guard.py plan.json
    tf_plan_guard.py plan.json --max-destroy 10
    tf_plan_guard.py plan.json --protect 'aws_instance' --protect 'vault_*'
    tf_plan_guard.py plan.json --allow 'module.sandbox.*'
    tf_plan_guard.py plan.json --allow 'aws_s3_bucket.logs["eu"]' --json

--allow matches resource addresses, --protect and --unprotect match resource
types. Only * is special in patterns, so [0] and ["key"] can be written as is.

Exit codes: 0 OK, 1 a safety catch is being switched off,
2 protected resource destroyed, --max-destroy exceeded, or unusable input.

Needs only the standard library. Plan JSON contains secrets in clear text:
pipe it, or delete the file afterwards; don't keep it as a CI artifact.
"""

import argparse
import codecs
import json
import re
import sys

# Types where destroy means losing data, or an identity that cannot be recreated
# (key material, zone name servers, user pool ids).
PROTECTED_TYPES = [
    "aws_backup_vault",
    "aws_cloudwatch_log_group",
    "aws_cognito_user_pool",
    "aws_db_instance",
    "aws_docdb_cluster",
    "aws_dynamodb_table",
    "aws_ebs_volume",
    "aws_ecr_repository",
    "aws_efs_file_system",
    "aws_elasticache_replication_group",
    "aws_elasticsearch_domain",
    "aws_fsx_*",
    "aws_kinesis_stream",
    "aws_kms_key",
    "aws_msk_cluster",
    "aws_neptune_cluster",
    "aws_opensearch_domain",
    "aws_rds_cluster",
    "aws_redshift_cluster",
    "aws_route53_zone",
    "aws_s3_bucket",
    "aws_secretsmanager_secret",
    "aws_sqs_queue",
    "azurerm_container_registry",
    "azurerm_cosmosdb_account",
    "azurerm_dns_zone",
    "azurerm_key_vault",
    "azurerm_key_vault_key",
    "azurerm_managed_disk",
    "azurerm_mssql_database",
    "azurerm_mssql_server",
    "azurerm_mysql_flexible_server",
    "azurerm_postgresql_flexible_server",
    "azurerm_resource_group",
    "azurerm_storage_account",
    "azurerm_storage_container",
    "google_artifact_registry_repository",
    "google_bigquery_dataset",
    "google_bigquery_table",
    "google_bigtable_instance",
    "google_compute_disk",
    "google_dns_managed_zone",
    "google_filestore_instance",
    "google_kms_crypto_key",
    "google_project",
    "google_secret_manager_secret",
    "google_spanner_database",
    "google_spanner_instance",
    "google_sql_database",
    "google_sql_database_instance",
    "google_storage_bucket",
    "kubernetes_namespace*",
    "kubernetes_persistent_volume",
    "kubernetes_persistent_volume_claim*",
    "kubernetes_persistent_volume_v1",
]

# Attribute -> the value that leaves the resource exposed.
SAFETY_CATCHES = {
    "deletion_protection": False,
    "deletion_protection_enabled": False,
    "enable_deletion_protection": False,
    "purge_protection_enabled": False,
    "force_destroy": True,
    "force_delete": True,
    "skip_final_snapshot": True,
}

REASONS = {
    "replace_because_tainted": "tainted",
    "replace_by_request": "requested with -replace",
    "replace_by_triggers": "replace_triggered_by",
    "delete_because_no_resource_config": "no longer in the configuration",
    "delete_because_no_module": "module no longer in the configuration",
    "delete_because_count_index": "count index out of range",
    "delete_because_each_key": "for_each key removed",
    "delete_because_wrong_repetition": "count/for_each added or removed",
    "delete_because_no_move_target": "moved to an address not in the configuration",
}


class PlanError(Exception):
    pass


def pattern(text):
    # not fnmatch: it would read the [0] in an address as a character class
    return re.compile(".*".join(re.escape(part) for part in text.split("*")), re.DOTALL)


def load_plan(path):
    try:
        if path == "-":
            raw = sys.stdin.buffer.read()
        else:
            with open(path, "rb") as fh:
                raw = fh.read()
    except OSError as exc:
        raise PlanError(f"cannot read {path}: {exc.strerror}") from exc

    if raw.startswith(b"PK"):
        raise PlanError("this is a binary plan; convert it with: terraform show -json PLANFILE")
    # Windows PowerShell redirects as UTF-16
    utf16 = raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))
    try:
        plan = json.loads(raw.decode("utf-16" if utf16 else "utf-8-sig"))
    except ValueError as exc:
        raise PlanError("input is not JSON; expected the output of: terraform show -json PLANFILE") from exc

    # State JSON also has a format_version. Without this check a state file, or
    # the event stream from `plan -json`, would look like a plan with no changes.
    if not isinstance(plan, dict) or "planned_values" not in plan:
        raise PlanError("JSON is not a Terraform plan; expected the output of: terraform show -json PLANFILE")
    version = str(plan.get("format_version", ""))
    if version.split(".")[0] != "1":
        raise PlanError(f"unsupported plan format_version {version or '(missing)'}")
    if plan.get("errored"):
        raise PlanError("the plan ended with an error and is incomplete")
    return plan


def attr_path(path):
    out = ""
    for step in path:
        out += f"[{step}]" if isinstance(step, int) else f".{step}" if out else str(step)
    return out


def explain(rc):
    paths = [attr_path(p) for p in rc["change"].get("replace_paths") or []]
    if paths:
        return "forced by " + ", ".join(paths)
    if rc.get("deposed"):
        return "leftover object from an interrupted replacement"
    reason = rc.get("action_reason", "")
    return REASONS.get(reason, reason.replace("_", " "))


def disarmed(change):
    before, after = change.get("before") or {}, change.get("after") or {}
    unknown = change.get("after_unknown") or {}
    found = []
    for attr, exposed in SAFETY_CATCHES.items():
        if attr not in before or unknown.get(attr):
            continue
        was, now = before[attr], after.get(attr)
        if exposed:
            hit = now is True and was is not True
        else:
            # dropping the attribute shows up as null and means "off"
            hit = was is True and now is not True
        if hit:
            found.append(attr)
    return found


def evaluate(plan, protect, unprotect, allow):
    result = {"blocked": [], "allowed": [], "destroyed": [], "disarmed": [], "forgotten": []}
    used = set()

    for rc in plan.get("resource_changes") or []:
        if rc.get("mode") == "data":
            continue
        actions = rc["change"]["actions"]
        address, rtype = rc["address"], rc["type"]
        item = {"address": address, "type": rtype}

        if "delete" in actions:
            item["action"] = "replace" if "create" in actions else "destroy"
            item["reason"] = explain(rc)
            kind = "destroyed"
            if any(p.fullmatch(rtype) for p in protect) and not any(p.fullmatch(rtype) for p in unprotect):
                kind = "blocked"
        elif "forget" in actions:
            item["action"] = "forget"
            item["reason"] = "dropped from state, object kept"
            kind = "forgotten"
        elif "update" in actions and (attrs := disarmed(rc["change"])):
            item["action"] = "update"
            item["reason"] = "switches off protection: " + ", ".join(attrs)
            kind = "disarmed"
        else:
            continue

        if kind != "forgotten":
            hits = [text for text, rx in allow.items() if rx.fullmatch(address)]
            used.update(hits)
            if hits:
                kind = "allowed"
        result[kind].append(item)

    result["unused_allow"] = [text for text in allow if text not in used]
    return result


def print_text(result, over_limit, max_destroy, destroy_count):
    sections = [
        ("blocked", "BLOCKED - protected resources"),
        ("disarmed", "WARNING - safety catch switched off"),
        ("destroyed", "Other destroys"),
        ("allowed", "Allowed by --allow"),
        ("forgotten", "Removed from state only"),
    ]
    for key, title in sections:
        if not result[key]:
            continue
        print(f"{title} ({len(result[key])})")
        for item in result[key]:
            reason = f"  ({item['reason']})" if item["reason"] else ""
            print(f"  {item['action']:<8} {item['address']}{reason}")
        print()
    if over_limit:
        print(f"BLOCKED - {destroy_count} destroys exceed --max-destroy {max_destroy}\n")


def main():
    parser = argparse.ArgumentParser(
        description="Fail when a Terraform plan destroys or replaces stateful resources.",
        epilog="Exit codes: 0 OK, 1 safety catch switched off, 2 blocked or unusable input.",
    )
    parser.add_argument("plan", help="output of 'terraform show -json PLANFILE', or - for stdin")
    parser.add_argument("--allow", action="append", default=[], metavar="ADDRESS",
                        help="accept this change; address pattern, repeatable")
    parser.add_argument("--protect", action="append", default=[], metavar="TYPE",
                        help="also protect this resource type; pattern, repeatable")
    parser.add_argument("--unprotect", action="append", default=[], metavar="TYPE",
                        help="stop protecting this resource type; pattern, repeatable")
    parser.add_argument("--max-destroy", type=int, metavar="N",
                        help="block when more than N resources of any type are destroyed or replaced "
                             "(those matched by --allow don't count)")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args()
    if args.max_destroy is not None and args.max_destroy < 0:
        parser.error("--max-destroy must be 0 or more")

    try:
        plan = load_plan(args.plan)
        result = evaluate(
            plan,
            [pattern(p) for p in PROTECTED_TYPES + args.protect],
            [pattern(p) for p in args.unprotect],
            {p: pattern(p) for p in args.allow},
        )
    except PlanError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (KeyError, TypeError, AttributeError) as exc:
        # a gate must not pass on a plan it could not fully read
        print(f"error: unexpected plan structure ({type(exc).__name__}: {exc})", file=sys.stderr)
        return 2

    destroy_count = len(result["blocked"]) + len(result["destroyed"])
    over_limit = args.max_destroy is not None and destroy_count > args.max_destroy
    code = 2 if result["blocked"] or over_limit else 1 if result["disarmed"] else 0
    status = ("OK", "WARNING", "BLOCKED")[code]

    if args.json:
        print(json.dumps({"status": status, "destroy_count": destroy_count,
                          "max_destroy_exceeded": over_limit, **result}, indent=2))
    else:
        print_text(result, over_limit, args.max_destroy, destroy_count)
        print(f"{status}: {len(result['blocked'])} protected and {len(result['destroyed'])} other "
              f"resources destroyed or replaced, {len(result['disarmed'])} safety catches switched off")
    for text in result["unused_allow"]:
        print(f"note: --allow '{text}' matched nothing, remove it if it is stale", file=sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
