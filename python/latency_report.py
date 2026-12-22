#!/usr/bin/env python3
"""HTTP latency report with a per-phase breakdown: where did the time go?

Sends a few sequential requests to each URL and reports success rate and
latency percentiles, split into the phases you actually debug separately:

    dns      name resolution
    connect  TCP handshake (network RTT, SYN drops, overloaded LB)
    tls      TLS handshake (cert chain size, OCSP, CPU on the terminator)
    ttfb     request sent -> first response byte (the application itself)

"The site is slow" turns into "TTFB p95 is 1.8s while connect is 4ms", which
is a very different conversation from "DNS takes 900ms on this runner".

Requests go straight to the origin (HTTP_PROXY and friends are ignored on
purpose, so you measure the path you think you are measuring). Only the
status line and headers are read; body download time is not included.
Redirects are not followed - a 301 is a valid, fast answer.

Usage:
    latency_report.py [options] URL ...
    latency_report.py -f urls.txt [--json]

Options:
    -f, --file FILE       read URLs from FILE (one per line, '#' comments)
    -n, --count N         requests per URL (default 5)
    -i, --interval SEC    pause between requests to the same URL (default 1)
    -t, --timeout SEC     per-phase socket timeout (default 5)
    -m, --method M        HTTP method (default GET; HEAD for heavy pages)
    -s, --expect CODES    acceptable status codes, e.g. "200,204" or "2xx,3xx"
                          (default 2xx,3xx)
    --warn-ms MS          WARN when total p95 exceeds MS (default 800)
    --crit-ms MS          CRIT when total p95 exceeds MS (default 2000)
    --loss-warn PCT       WARN when failed requests exceed PCT (default 0)
    --loss-crit PCT       CRIT when failed requests exceed PCT (default 50)
    -k, --insecure        skip certificate verification (timing still counts)
    --cafile FILE         trust this CA bundle (internal PKI, TLS-inspecting proxy)
    -w, --workers N       URLs probed in parallel (default 8)
    --json                machine-readable output

Examples:
    latency_report.py https://example.com
    latency_report.py -n 20 -i 0.5 --warn-ms 300 https://api.example.com/healthz
    latency_report.py -f endpoints.txt -m HEAD --json > latency.json

Exit codes:
    0  all URLs within thresholds
    1  at least one URL over a WARN threshold
    2  at least one URL over a CRIT threshold, completely unreachable, or bad usage
"""

import argparse
import json
import socket
import ssl
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

OK, WARN, CRIT = 0, 1, 2
LABELS = {OK: "OK", WARN: "WARN", CRIT: "CRIT"}
PHASES = ("dns", "connect", "tls", "ttfb", "total")
USER_AGENT = "latency-report/1.0"


class ProbeError(Exception):
    def __init__(self, phase, message):
        super().__init__(message)
        self.phase = phase


def parse_expect(spec):
    """'200,2xx' -> predicate on an int status code."""
    exact, classes = set(), set()
    for part in filter(None, (p.strip().lower() for p in spec.split(","))):
        if len(part) == 3 and part.endswith("xx") and part[0] in "12345":
            classes.add(int(part[0]))
        elif part.isdigit() and 100 <= int(part) <= 599:
            exact.add(int(part))
        else:
            raise ValueError(f"bad status code spec: {part!r}")
    if not exact and not classes:
        raise ValueError("empty --expect")
    return lambda code: code in exact or code // 100 in classes


def parse_url(url):
    parts = urlsplit(url if "://" in url else "https://" + url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"unsupported URL: {url!r}")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    default_port = port == (443 if parts.scheme == "https" else 80)
    host_hdr = parts.hostname if default_port else f"{parts.hostname}:{port}"
    if ":" in parts.hostname and not default_port:
        host_hdr = f"[{parts.hostname}]:{port}"
    return parts.scheme, parts.hostname, port, path, host_hdr


def probe_once(url, method, timeout, ssl_ctx):
    """One request. Returns (status_code, {phase: ms}) or raises ProbeError."""
    scheme, host, port, path, host_hdr = parse_url(url)
    t = {}
    start = time.perf_counter()

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ProbeError("dns", exc.strerror or str(exc)) from None
    t["dns"] = time.perf_counter()

    sock, last_err = None, None
    for family, stype, proto, _, addr in infos:
        s = socket.socket(family, stype, proto)
        s.settimeout(timeout)
        try:
            s.connect(addr)
            sock = s
            break
        except OSError as exc:
            last_err = exc
            s.close()
    if sock is None:
        reason = "timeout" if isinstance(last_err, socket.timeout) else str(last_err)
        raise ProbeError("connect", reason)
    t["connect"] = time.perf_counter()

    try:
        if scheme == "https":
            try:
                sock = ssl_ctx.wrap_socket(sock, server_hostname=host)
            except ssl.SSLCertVerificationError as exc:
                raise ProbeError("tls", exc.verify_message or str(exc)) from None
            except (ssl.SSLError, OSError) as exc:
                raise ProbeError("tls", str(exc) or type(exc).__name__) from None
        t["tls"] = time.perf_counter()

        request = (
            f"{method} {path} HTTP/1.1\r\n"
            f"Host: {host_hdr}\r\n"
            f"User-Agent: {USER_AGENT}\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n\r\n"
        )
        try:
            sock.sendall(request.encode("ascii"))
            first = sock.recv(1)
            if not first:
                raise ProbeError("ttfb", "connection closed before response")
            t["ttfb"] = time.perf_counter()
            head = first
            while b"\r\n" not in head and len(head) < 8192:
                chunk = sock.recv(1024)
                if not chunk:
                    break
                head += chunk
        except socket.timeout:
            raise ProbeError("ttfb", "timeout waiting for response") from None
        except OSError as exc:
            raise ProbeError("ttfb", str(exc)) from None
    finally:
        sock.close()

    status_line = head.split(b"\r\n", 1)[0].decode("latin-1")
    fields = status_line.split()
    if len(fields) < 2 or not fields[0].startswith("HTTP/") or not fields[1].isdigit():
        raise ProbeError("ttfb", f"not an HTTP response: {status_line[:60]!r}")

    marks = {"dns": start, "connect": t["dns"], "tls": t["connect"], "ttfb": t["tls"]}
    timings = {p: (t[p] - marks[p]) * 1000 for p in ("dns", "connect", "tls", "ttfb")}
    timings["total"] = (t["ttfb"] - start) * 1000
    return int(fields[1]), timings


def percentile(values, pct):
    """Nearest-rank percentile; fine for the handful of samples we take."""
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, -(-len(ordered) * pct // 100))
    return ordered[int(rank) - 1]


def probe_url(url, args, expect, ssl_ctx):
    samples, failures = [], []
    for i in range(args.count):
        if i:
            time.sleep(args.interval)
        try:
            code, timings = probe_once(url, args.method, args.timeout, ssl_ctx)
        except ProbeError as exc:
            failures.append({"phase": exc.phase, "error": str(exc)})
            continue
        if not expect(code):
            failures.append({"phase": "status", "error": f"HTTP {code}"})
            continue
        samples.append(dict(timings, status=code))

    stats = {}
    for phase in PHASES:
        values = [s[phase] for s in samples]
        stats[phase] = {
            "p50": percentile(values, 50),
            "p95": percentile(values, 95),
            "max": max(values) if values else None,
        }

    loss = 100.0 * len(failures) / args.count
    p95 = stats["total"]["p95"]
    reasons = []
    if not samples:
        state = CRIT
        reasons.append("all requests failed")
    else:
        state = OK
        if loss > args.loss_crit:
            state = CRIT
            reasons.append(f"{loss:.0f}% failed")
        elif loss > args.loss_warn:
            state = WARN
            reasons.append(f"{loss:.0f}% failed")
        if p95 > args.crit_ms:
            state = CRIT
            reasons.append(f"p95 {p95:.0f}ms > {args.crit_ms:g}ms")
        elif p95 > args.warn_ms:
            state = max(state, WARN)
            reasons.append(f"p95 {p95:.0f}ms > {args.warn_ms:g}ms")
        slowest = max(("dns", "connect", "tls", "ttfb"), key=lambda p: stats[p]["p50"])
        if reasons:
            reasons.append(f"slowest phase: {slowest}")

    errors = sorted({f"{f['phase']}: {f['error']}" for f in failures})
    return {
        "url": url,
        "state": LABELS[state],
        "exit": state,
        "requests": args.count,
        "ok": len(samples),
        "loss_pct": round(loss, 1),
        "status_codes": sorted({s["status"] for s in samples}),
        "latency_ms": {
            p: {k: (round(v, 1) if v is not None else None) for k, v in s.items()}
            for p, s in stats.items()
        },
        "reasons": reasons,
        "errors": errors,
    }


def fmt_ms(value):
    return "-" if value is None else f"{value:.0f}"


def print_table(results):
    header = ("STATE", "OK", "DNS", "CONN", "TLS", "TTFB", "P50", "P95", "MAX", "URL")
    rows = []
    for r in results:
        lat = r["latency_ms"]
        rows.append((
            r["state"], f"{r['ok']}/{r['requests']}",
            fmt_ms(lat["dns"]["p50"]), fmt_ms(lat["connect"]["p50"]),
            fmt_ms(lat["tls"]["p50"]), fmt_ms(lat["ttfb"]["p50"]),
            fmt_ms(lat["total"]["p50"]), fmt_ms(lat["total"]["p95"]),
            fmt_ms(lat["total"]["max"]), r["url"],
        ))
    widths = [max(len(str(row[i])) for row in rows + [header]) for i in range(len(header))]
    line = "  ".join(f"{{:<{w}}}" if i in (0, 9) else f"{{:>{w}}}" for i, w in enumerate(widths))
    print(line.format(*header).rstrip())
    for row in rows:
        print(line.format(*row).rstrip())
    print("(phase columns are p50 in ms)")
    for r in results:
        notes = r["reasons"] + r["errors"]
        if notes:
            print(f"\n{r['state']} {r['url']}")
            for n in notes:
                print(f"  - {n}")


def load_urls(args):
    urls = list(args.urls)
    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            for raw in fh:
                line = raw.split("#", 1)[0].strip()
                if line:
                    urls.append(line)
    return list(dict.fromkeys(urls))


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="HTTP latency report with DNS/connect/TLS/TTFB breakdown.",
        epilog="Exit: 0 OK, 1 warning, 2 critical/unreachable/usage.",
    )
    ap.add_argument("urls", nargs="*", metavar="URL")
    ap.add_argument("-f", "--file")
    ap.add_argument("-n", "--count", type=int, default=5)
    ap.add_argument("-i", "--interval", type=float, default=1.0)
    ap.add_argument("-t", "--timeout", type=float, default=5.0)
    ap.add_argument("-m", "--method", default="GET", type=str.upper)
    ap.add_argument("-s", "--expect", default="2xx,3xx")
    ap.add_argument("--warn-ms", type=float, default=800)
    ap.add_argument("--crit-ms", type=float, default=2000)
    ap.add_argument("--loss-warn", type=float, default=0)
    ap.add_argument("--loss-crit", type=float, default=50)
    ap.add_argument("-k", "--insecure", action="store_true")
    ap.add_argument("--cafile")
    ap.add_argument("-w", "--workers", type=int, default=8)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    try:
        expect = parse_expect(args.expect)
        urls = load_urls(args)
        if not urls:
            ap.error("no URLs given")
        for u in urls:
            parse_url(u)
    except (ValueError, OSError) as exc:
        ap.error(str(exc))
    if args.count < 1 or args.timeout <= 0 or args.interval < 0 or args.workers < 1:
        ap.error("--count/--workers must be >= 1, --timeout > 0, --interval >= 0")
    if args.warn_ms > args.crit_ms or args.loss_warn > args.loss_crit:
        ap.error("warn thresholds must not exceed crit thresholds")
    if not args.method.isalpha():
        ap.error(f"bad method: {args.method!r}")

    try:
        ssl_ctx = ssl.create_default_context(cafile=args.cafile)
    except (OSError, ssl.SSLError) as exc:
        ap.error(f"--cafile: {exc}")
    if args.insecure:
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE

    with ThreadPoolExecutor(max_workers=min(args.workers, len(urls))) as pool:
        results = list(pool.map(lambda u: probe_url(u, args, expect, ssl_ctx), urls))

    worst = max(r["exit"] for r in results)
    if args.json:
        json.dump({"state": LABELS[worst], "results": results}, sys.stdout, indent=2)
        print()
    else:
        print_table(results)
    return worst


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(2)
