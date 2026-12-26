#!/usr/bin/env python3
"""
compose_audit.py - Find the risky parts of a docker compose project.

Reviews what compose will actually run, not the YAML as written: the file is
rendered with `docker compose config`, so overrides, extends, anchors, .env
values and services behind profiles are all covered. The daemon does not need
to be running, which makes it usable on a CI runner.

Usage:
    compose_audit.py                                    # project in the current directory
    compose_audit.py -f compose.yaml -f compose.prod.yaml
    compose_audit.py --env-file prod.env --min-level crit
    compose_audit.py -f compose.yaml --json

Rules:
    CRIT  privileged       privileged: true
    CRIT  runtime-socket   Docker/containerd/Podman socket mounted (:ro does not help)
    CRIT  data-port        database, cache or broker published on all interfaces
    CRIT  host-path        /, /etc, /root, ... mounted writable (WARN when read-only)
    CRIT  capability       capability that is root on the host (WARN for lesser ones)
    WARN  host-namespace   host network, pid, ipc or user namespace
    WARN  unconfined       seccomp or AppArmor switched off
    WARN  inline-secret    credential written in the file, including ${VAR:-default}
    WARN  floating-tag     image with no tag, or :latest
    WARN  memory-limit     no memory limit, one leak can take the host down
    INFO  log-rotation     json-file logs without max-size
    INFO  restart-policy   no restart policy, stays down after a reboot

Accept a finding next to the service it belongs to, with a reason:

    services:
      traefik:
        x-audit-ignore:
          runtime-socket: "routing from labels, host is single-tenant"

Accepted findings are listed with their reason and do not affect the exit code.
An entry without a reason is not honoured, and one that no longer matches
anything is reported so the list does not rot.

Exit codes: 0 OK (INFO only), 1 WARN found, 2 CRIT found, compose error or bad usage.

Needs Python 3.8+ and the compose v2 plugin with `config --no-env-resolution`
(developed against 2.35). Values of environment variables are never printed.
"""

import argparse
import json
import re
import subprocess
import sys

LEVELS = {"INFO": 0, "WARN": 1, "CRIT": 2}

RULES = {
    "privileged", "runtime-socket", "data-port", "host-path", "capability",
    "host-namespace", "unconfined", "inline-secret", "floating-tag",
    "memory-limit", "log-rotation", "restart-policy",
}

# Container ports of things that are often unauthenticated or never meant to
# face a network. Matched on the container side: remapping 5432 to 15432 hides
# nothing from a scanner.
DATA_PORTS = {
    1433: "SQL Server", 2181: "ZooKeeper", 2375: "Docker API", 2379: "etcd",
    3306: "MySQL", 5432: "PostgreSQL", 5672: "RabbitMQ", 5984: "CouchDB",
    6379: "Redis", 8086: "InfluxDB", 9042: "Cassandra", 9092: "Kafka",
    9200: "Elasticsearch", 11211: "Memcached", 15672: "RabbitMQ admin",
    27017: "MongoDB",
}

SOCKET_NAMES = ("docker.sock", "containerd.sock", "podman.sock", "crio.sock")
# Mounting the directory hands over the socket just the same.
SOCKET_DIRS = {"/run", "/var/run"}
HOST_PATHS = {"/", "/boot", "/dev", "/etc", "/proc", "/root", "/sys", "/var", "/var/lib/docker"}

CAPS_CRIT = {"ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_RAWIO", "DAC_READ_SEARCH"}
CAPS_WARN = {"BPF", "NET_ADMIN", "SYS_BOOT", "SYS_PTRACE", "SYS_TIME"}

SECRET_KEY = re.compile(
    r"(PASSWORD|PASSWD|PASSPHRASE|SECRET|TOKEN|API_?KEY|ACCESS_KEY|PRIVATE_KEY|SECRET_KEY)$", re.I)
URL_CREDS = re.compile(r"://[^/\s:@]*:([^/\s@]+)@")
SUBSTITUTION = re.compile(r"\$\{[^{}]*\}|\$[A-Za-z_]\w*")
DEFAULT_VALUE = re.compile(r"\$\{\w+:?-([^{}]+)\}")


class ComposeError(Exception):
    pass


def render(args, *flags):
    cmd = ["docker", "compose"]
    for path in args.file:
        cmd += ["-f", path]
    for path in args.env_file:
        cmd += ["--env-file", path]
    if args.project_directory:
        cmd += ["--project-directory", args.project_directory]
    cmd += ["--profile", "*", "config", "--format", "json", *flags]
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              encoding="utf-8", errors="replace", timeout=120)
    except FileNotFoundError:
        raise ComposeError("docker not found in PATH")
    except subprocess.TimeoutExpired:
        raise ComposeError("docker compose config timed out")
    if proc.returncode != 0:
        raise ComposeError(proc.stderr.strip() or "docker compose config failed")
    try:
        return json.loads(proc.stdout)
    except ValueError:
        raise ComposeError("docker compose config did not return JSON")


def host_path(source):
    """Bind source as a POSIX path; compose adds a drive letter on Windows."""
    path = re.sub(r"^[A-Za-z]:", "", source.replace("\\", "/"))
    return re.sub(r"/+", "/", path).rstrip("/") or "/"


def check_ports(svc):
    seen = set()
    for port in svc.get("ports") or []:
        target = port.get("target")
        if target not in DATA_PORTS or port.get("host_ip", "") not in ("", "0.0.0.0", "::"):
            continue
        published = port.get("published") or "a random port"
        if (target, published) in seen:  # tcp and udp of the same port
            continue
        seen.add((target, published))
        yield ("CRIT", "data-port",
               f"{DATA_PORTS[target]} ({target}) published on all interfaces as {published}; "
               "Docker's NAT rules bypass ufw, bind to 127.0.0.1 or drop the mapping")


def check_mounts(svc):
    for vol in svc.get("volumes") or []:
        if vol.get("type") != "bind":
            continue
        path = host_path(vol.get("source", ""))
        read_only = vol.get("read_only", False)
        if path.endswith(SOCKET_NAMES) or path in SOCKET_DIRS:
            note = "; read-only does not restrict the API" if read_only else ""
            yield "CRIT", "runtime-socket", f"{path} mounted, equivalent to root on the host{note}"
        elif path in HOST_PATHS:
            yield ("WARN" if read_only else "CRIT", "host-path",
                   f"host {path} mounted {'read-only' if read_only else 'writable'}")


def check_isolation(svc):
    if svc.get("privileged"):
        yield "CRIT", "privileged", "runs privileged, no isolation from the host"

    for cap in svc.get("cap_add") or []:
        name = re.sub(r"^CAP_", "", cap.upper())
        if name in CAPS_CRIT:
            yield "CRIT", "capability", f"cap_add {name} allows taking over the host"
        elif name in CAPS_WARN:
            yield "WARN", "capability", f"cap_add {name}"

    shared = [k for k in ("network_mode", "pid", "ipc", "userns_mode") if svc.get(k) == "host"]
    if shared:
        yield "WARN", "host-namespace", "shares host namespace: " + ", ".join(shared)

    for opt in svc.get("security_opt") or []:
        if re.search(r"[:=]unconfined$", opt):
            yield "WARN", "unconfined", f"security_opt {opt}"


def check_operations(name, svc, one_shot):
    image = svc.get("image", "")
    # With a build section the tag names our own output, so it is not a pull risk.
    if image and "build" not in svc and "@" not in image:
        _, _, tag = image.rsplit("/", 1)[-1].partition(":")
        if tag in ("", "latest"):
            yield "WARN", "floating-tag", f"{image} can change on any pull, pin a version"

    limits = ((svc.get("deploy") or {}).get("resources") or {}).get("limits") or {}
    if not svc.get("mem_limit") and not limits.get("memory"):
        yield "WARN", "memory-limit", "no memory limit"

    logging = svc.get("logging") or {}
    if (logging.get("driver") or "json-file") == "json-file" \
            and "max-size" not in (logging.get("options") or {}):
        yield "INFO", "log-rotation", "no max-size for logs, unless daemon.json sets a default"

    if "restart" not in svc and name not in one_shot and not svc.get("profiles"):
        yield "INFO", "restart-policy", 'no restart policy (set "no" if that is intended)'


def literal_part(value):
    """What is left of a raw value that is really written in the file."""
    value = value.replace("$$", "")
    defaults = ""
    while SUBSTITUTION.search(value):  # innermost first, for ${A:-${B}}
        defaults += "".join(DEFAULT_VALUE.findall(value))
        value = SUBSTITUTION.sub("", value)
    return value + defaults


def check_secrets(raw_svc):
    # Works on the uninterpolated file: once rendered, a value from .env and one
    # committed to git look the same.
    env = raw_svc.get("environment") or {}
    if isinstance(env, list):
        env = dict(item.partition("=")[::2] for item in env)
    for key, value in sorted(env.items()):
        if value is None:
            continue
        value = str(value)
        url = URL_CREDS.search(value)
        if url and literal_part(url.group(1)):
            yield "WARN", "inline-secret", f"{key} has a password in a URL written in the file"
        elif SECRET_KEY.search(key):
            literal = literal_part(value)
            # ALLOW_EMPTY_PASSWORD=yes and friends are switches, not secrets.
            if literal and literal.lower() not in ("true", "false", "yes", "no", "0", "1"):
                yield "WARN", "inline-secret", f"{key} is written in the file, use a secret or ${{{key}}}"


def apply_ignores(name, findings, ignores):
    if not isinstance(ignores, dict):
        ignores = {} if ignores is None else {str(ignores): None}
    fired = {f["rule"] for f in findings}
    for finding in findings:
        reason = ignores.get(finding["rule"])
        if isinstance(reason, str) and reason.strip():
            finding["accepted"] = reason.strip()

    for rule, reason in sorted(ignores.items()):
        if rule not in RULES:
            problem = ("WARN", f"x-audit-ignore: unknown rule {rule!r}, expected 'rule: reason'")
        elif not (isinstance(reason, str) and reason.strip()):
            problem = ("WARN", f"x-audit-ignore: {rule} has no reason, not honoured")
        elif rule not in fired:
            problem = ("INFO", f"x-audit-ignore: {rule} no longer matches, remove it")
        else:
            continue
        findings.append(dict(level=problem[0], service=name, rule="ignore-list", message=problem[1]))


def audit(resolved, raw):
    services = resolved.get("services") or {}
    one_shot = {
        dep for svc in services.values()
        for dep, spec in (svc.get("depends_on") or {}).items()
        if (spec or {}).get("condition") == "service_completed_successfully"
    }
    findings = []
    for name, svc in sorted(services.items()):
        raw_svc = (raw.get("services") or {}).get(name) or {}
        found = [
            dict(level=level, service=name, rule=rule, message=message)
            for check in (check_isolation(svc), check_mounts(svc), check_ports(svc),
                          check_secrets(raw_svc), check_operations(name, svc, one_shot))
            for level, rule, message in check
        ]
        # Read from the raw render: compose drops service x- keys from the other one.
        apply_ignores(name, found, raw_svc.get("x-audit-ignore"))
        findings += found
    return len(services), findings


def parse_args():
    parser = argparse.ArgumentParser(
        description="Audit a docker compose project for risky settings.",
        epilog="Rules, exceptions and exit codes are described in the file header.")
    parser.add_argument("-f", "--file", action="append", default=[], metavar="FILE",
                        help="compose file, repeatable, merged in order like docker compose -f")
    parser.add_argument("--env-file", action="append", default=[], metavar="FILE",
                        help="env file for interpolation, repeatable")
    parser.add_argument("--project-directory", metavar="DIR", help="base for relative paths")
    parser.add_argument("--min-level", choices=["info", "warn", "crit"], default="info",
                        help="ignore findings below this level (default: info)")
    parser.add_argument("--json", action="store_true", help="JSON output")
    return parser.parse_args()


def main():
    args = parse_args()
    try:
        resolved = render(args)
        raw = render(args, "--no-interpolate", "--no-env-resolution")
    except ComposeError as err:
        print(f"error: {err}", file=sys.stderr)
        return 2

    count, findings = audit(resolved, raw)
    if not count:
        print("error: no services in this project", file=sys.stderr)
        return 2

    floor = LEVELS[args.min_level.upper()]
    findings = [f for f in findings if LEVELS[f["level"]] >= floor]
    findings.sort(key=lambda f: ("accepted" in f, -LEVELS[f["level"]], f["service"]))
    active = [f for f in findings if "accepted" not in f]

    if args.json:
        print(json.dumps({"project": resolved.get("name"), "services": count,
                          "findings": findings}, indent=2))
    else:
        width = max((len(f["service"]) for f in findings), default=0)
        for f in findings:
            level = "ok" if "accepted" in f else f["level"]
            print(f"{level:<5} {f['service']:<{width}}  {f['rule']:<15} {f['message']}")
            if "accepted" in f:
                print(f"{'':<5} {'':<{width}}  {'':<15} accepted: {f['accepted']}")
        tally = ", ".join(f"{sum(f['level'] == lv for f in active)} {lv.lower()}"
                          for lv in ("CRIT", "WARN", "INFO"))
        print(f"\n{count} services: {tally}, {len(findings) - len(active)} accepted")

    return max((LEVELS[f["level"]] for f in active), default=0)


if __name__ == "__main__":
    sys.exit(main())
