#!/usr/bin/env python3
"""
Reusable repository hygiene gate for kaze (run locally and in CI).
Scans all git-tracked files (`git ls-files`) for:
  - Forbidden secret/private files (.env, *.secret, *.pem, *.key, *.db, wrangler.local.toml, private ops dirs)
  - Embedded private keys, live caller tokens, signed lease credentials, or Tailscale auth keys
  - Non-example email addresses, non-example *.ts.net tailnets, non-example *.cloudflareaccess.com tenants
  - Real public IPv4 host literals, CGNAT/Tailnet (100.64.0.0/10) host literals, and non-example RFC1918 host literals
  - Real non-zero UUIDs and live healthcheck ping UUIDs outside tests/ and lockfiles
  - Operator-specific local home directory paths (/home/<name>, /Users/<name>) or host-specific ops paths
"""

import argparse
import ipaddress
import os
import re
import subprocess
import sys
from pathlib import Path

ALLOWED_ENV_NAMES = {".env.example"}
FORBIDDEN_DIR_PREFIXES = ("ops/", "briefs/", "research/", "review/", ".kaze-bootstrap/")
FORBIDDEN_EXACT_PATHS = {"MEMORY.md"}

ALLOWED_TAILNET_SUFFIXES = (
    "example.ts.net",
    "your-tailnet.ts.net",
    "tail01234.ts.net",
)

ALLOWED_CF_ACCESS_HOSTS = {
    "your-team.cloudflareaccess.com",
    "team.cloudflareaccess.com",
    "example.cloudflareaccess.com",
}

ALLOWED_EMAIL_SUFFIXES = (
    "@example.com",
    ".example.com",
    "@example.invalid",
    ".example.invalid",
    "@users.noreply.github.com",
    ".service",
)

# Documented example subnets & well-known public resolvers allowed as host literals:
ALLOWED_PRIVATE_NETS = (
    ipaddress.ip_network("192.168.100.0/24"),  # documented example isolated VLAN subnet
    ipaddress.ip_network("10.200.0.0/30"),     # documented example WireGuard point-to-point tunnel
)
ALLOWED_PUBLIC_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),      # RFC 5737 TEST-NET-1
    ipaddress.ip_network("198.51.100.0/24"),   # RFC 5737 TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),    # RFC 5737 TEST-NET-3
)
ALLOWED_EXACT_IPS = {
    ipaddress.IPv4Address("0.0.0.0"),
    ipaddress.IPv4Address("127.0.0.1"),
    ipaddress.IPv4Address("127.0.0.11"),       # Docker embedded DNS resolver
    ipaddress.IPv4Address("1.1.1.1"),          # Cloudflare public DNS example
    ipaddress.IPv4Address("8.8.8.8"),          # Google public DNS example
    ipaddress.IPv4Address("9.9.9.9"),          # Quad9 public DNS example
    ipaddress.IPv4Address("93.184.216.34"),    # IANA example.com documentation IP
    ipaddress.IPv4Address("169.254.169.254"),  # Cloud metadata documentation IP (referenced in SSRF docs)
}
CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")

TAILNET_RE = re.compile(r"\b(?:[A-Za-z0-9_-]+\.)+ts\.net\b", re.IGNORECASE)
CF_ACCESS_RE = re.compile(r"\b[A-Za-z0-9_-]+\.cloudflareaccess\.com\b", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
# Matches IPv4 literals (optionally with /prefix); negative lookbehind avoids version prefixes like v1.2.3.4
IPV4_RE = re.compile(r"(?<![A-Za-z0-9._-])(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?(?![0-9.])")
UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
PEM_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
CALLER_TOKEN_RE = re.compile(r"\bkz_[0-9a-f]{8}\.[A-Za-z0-9_-]{24,}\b")
LEASE_PASS_RE = re.compile(r"\bv1\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{40,}\b")
TSKEY_RE = re.compile(r"\btskey-[a-z]+-[A-Za-z0-9_-]{10,}\b")
HC_PING_RE = re.compile(r"hc-ping\.com/[0-9a-f-]{8,}", re.IGNORECASE)
HOME_PATH_RE = re.compile(r"(?:^|[\s\"'=(:])(/(?:home|Users)/[a-zA-Z0-9._-]+)")
ALLOWED_HOME_PATHS = {"/home/user", "/home/kaze", "/home/admin", "/Users/user"}
HOST_OPS_PATH_RE = re.compile("/" + "etc/pve/|/" + "var/lib/vz/snippets/")


def is_test_or_lockfile(rel_path: str) -> bool:
    name = rel_path.rsplit("/", 1)[-1]
    if name == "package-lock.json":
        return True
    parts = rel_path.split("/")
    if "tests" in parts or name.endswith("_test.go") or name.endswith(".test.ts"):
        return True
    return False


def classify_ipv4_violation(ip_str: str) -> str | None:
    try:
        ip = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return None

    if ip in ALLOWED_EXACT_IPS:
        return None
    if any(ip in net for net in ALLOWED_PUBLIC_NETS):
        return None
    if any(ip in net for net in ALLOWED_PRIVATE_NETS):
        return None

    if ip in CGNAT_NET:
        return f"CGNAT/Tailnet (100.64.0.0/10) host IP: {ip_str}"
    if ip.is_private:
        return f"private RFC1918 host IP: {ip_str}"
    if ip.is_loopback:
        return f"non-standard loopback IP: {ip_str}"
    if ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return f"special-use IPv4 host IP: {ip_str}"
    return f"non-example public IPv4 address: {ip_str}"


def scan_file_content(
    rel_path: str,
    text: str,
    extra_regexes: list[tuple[str, re.Pattern[str]]],
) -> list[str]:
    failures: list[str] = []
    name = rel_path.rsplit("/", 1)[-1]

    # Hard secret checks (apply everywhere)
    if PEM_KEY_RE.search(text):
        failures.append(f"private key header found in {rel_path}")

    for m in TSKEY_RE.finditer(text):
        if "dummy" not in m.group(0).lower():
            failures.append(f"tailscale auth key found in {rel_path}")

    if HC_PING_RE.search(text):
        failures.append(f"live healthchecks ping URL found in {rel_path}")

    in_test_or_lock = is_test_or_lockfile(rel_path)

    if not in_test_or_lock:
        if CALLER_TOKEN_RE.search(text):
            failures.append(f"caller token pattern found outside tests in {rel_path}")
        if LEASE_PASS_RE.search(text):
            failures.append(f"signed lease credential pattern found outside tests in {rel_path}")

        # Tailnet hostnames
        for host in TAILNET_RE.findall(text):
            if not any(host.lower().endswith(sfx) for sfx in ALLOWED_TAILNET_SUFFIXES):
                failures.append(f"non-example tailnet hostname in {rel_path}: {host}")

        # Cloudflare Access tenant hostnames
        for host in CF_ACCESS_RE.findall(text):
            if host.lower() not in ALLOWED_CF_ACCESS_HOSTS:
                failures.append(f"non-example Cloudflare Access domain in {rel_path}: {host}")

        # Emails
        if name != "LICENSE":
            for email in EMAIL_RE.findall(text):
                if not any(email.lower().endswith(sfx) for sfx in ALLOWED_EMAIL_SUFFIXES):
                    failures.append(f"non-example email address in {rel_path}: {email}")

        # IPv4 host literals (public, CGNAT/Tailnet, RFC1918) — skip CIDR definitions with /prefix
        for m in IPV4_RE.finditer(text):
            ip_str, prefix = m.group(1), m.group(2)
            if prefix is not None:
                continue
            reason = classify_ipv4_violation(ip_str)
            if reason:
                failures.append(f"{reason} in {rel_path}")

        # Non-zero UUIDs
        for m in UUID_RE.finditer(text):
            uid = m.group(0).lower()
            if uid == "00000000-0000-0000-0000-000000000000":
                continue
            failures.append(f"non-zero UUID in {rel_path}: {uid}")

        # Personal local home directory paths & hypervisor host paths
        for m in HOME_PATH_RE.finditer(text):
            if m.group(1) not in ALLOWED_HOME_PATHS:
                failures.append(f"personal home path in {rel_path}: {m.group(1)}")

        if HOST_OPS_PATH_RE.search(text):
            failures.append(f"host-specific hypervisor ops path in {rel_path}")

    for label, rx in extra_regexes:
        if rx.search(text):
            failures.append(f"extra pattern ({label}) matched in {rel_path}")

    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description="kaze OSS repository hygiene gate")
    parser.add_argument(
        "--extra-patterns-file",
        help="Optional newline-delimited regex file for local pre-push private-string checks",
    )
    parser.add_argument(
        "--check-file",
        action="append",
        default=[],
        help="Optional explicit file path(s) to scan instead of git ls-files (useful for self-tests)",
    )
    args = parser.parse_args()

    extra_regexes: list[tuple[str, re.Pattern[str]]] = []
    if args.extra_patterns_file:
        for raw_line in Path(args.extra_patterns_file).read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            extra_regexes.append((line, re.compile(line, re.IGNORECASE)))

    if args.check_file:
        tracked = list(args.check_file)
    else:
        tracked = subprocess.check_output(["git", "ls-files"], text=True).splitlines()

    failures: list[str] = []

    for rel_path in tracked:
        name = rel_path.rsplit("/", 1)[-1]

        # 1. Forbidden files / private ops overlays
        if not args.check_file:
            if rel_path in FORBIDDEN_EXACT_PATHS or rel_path.startswith(FORBIDDEN_DIR_PREFIXES):
                failures.append(f"forbidden private file tracked: {rel_path}")
                continue
            if name not in ALLOWED_ENV_NAMES:
                if name == ".env" or name.startswith(".env.") or name.endswith(".env"):
                    failures.append(f"tracked env file: {rel_path}")
                elif name.endswith((".secret", ".pem", ".key", ".p12")):
                    failures.append(f"tracked secret/key file: {rel_path}")
                elif name == "wrangler.local.toml" or name == ".dev.vars":
                    failures.append(f"tracked local deploy file: {rel_path}")
                elif re.search(r"\.db($|[.-])", name):
                    failures.append(f"tracked database file: {rel_path}")

        if not os.path.isfile(rel_path):
            continue
        try:
            text = Path(rel_path).read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        failures.extend(scan_file_content(rel_path, text, extra_regexes))

    if failures:
        print("Hygiene check FAILED:", file=sys.stderr)
        for item in sorted(set(failures)):
            print(f"  - {item}", file=sys.stderr)
        return 1

    print(f"Hygiene check PASSED ({len(tracked)} tracked files scanned, 0 violations).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
