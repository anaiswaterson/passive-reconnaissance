#!/usr/bin/env python3
"""
passive_recon.py - Passive reconnaissance in a single script.

Features:
  * WHOIS lookup
  * DNS records (dig / nslookup style), user chooses the record types
  * Subdomain enumeration via crt.sh (Certificate Transparency)
  * "Important" subdomains selected by a wordlist, sorted by certificate dates
  * Optional subdomain takeover check (sends HTTP requests - active!)
  * Save the output to a file

Usage examples:
  python passive_recon.py example.com --all
  python passive_recon.py example.com --whois
  python passive_recon.py example.com --dns A MX TXT
  python passive_recon.py example.com --subs --wordlist words.txt
  python passive_recon.py example.com --subs --takeover
  python passive_recon.py example.com --all -o report.txt

Install:
  pip install requests dnspython python-whois

Only use it on domains you are allowed to test.
"""

import argparse
import os
import re
import sys
import time
from datetime import datetime, timezone

import requests
import dns.resolver
import whois

DNS_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]
NEW_DAYS = 30  # a certificate newer than this many days is "NEW"

DEFAULT_KEYWORDS = [
    "admin", "internal", "corp", "vpn", "backup", "dev", "test", "staging",
    "uat", "db", "jenkins", "git", "sql", "api", "portal", "sso", "auth",
    "ftp", "old", "beta", "mail", "smtp",
]

# service (part of the CNAME target) -> fingerprint shown when the project does not exist
TAKEOVER_FINGERPRINTS = {
    "github.io": "There isn't a GitHub Pages site here",
    "herokuapp.com": "No such app",
    "amazonaws.com": "NoSuchBucket",
    "azurewebsites.net": "404 Web Site not found",
    "surge.sh": "project not found",
    "readme.io": "Project doesnt exist",
}


# ---------------------------------------------------------------- OUTPUT
class Tee:
    """Writes everything printed to the screen and to a file at the same time."""

    def __init__(self, path):
        self.terminal = sys.stdout
        self.file = open(path, "w", encoding="utf-8")

    def write(self, text):
        self.terminal.write(text)
        self.file.write(text)

    def flush(self):
        self.terminal.flush()
        self.file.flush()

    def close(self):
        self.file.close()


def banner(title):
    print("\n" + "=" * 60)
    print(title)
    print("=" * 60)


# ------------------------------------------------------------- WORDLIST
def load_wordlist(path):
    """One keyword per line. Lines starting with # are ignored."""
    if not path:
        return DEFAULT_KEYWORDS
    if not os.path.isfile(path):
        print(f"[!] Wordlist not found: {path}. Using default keywords.")
        return DEFAULT_KEYWORDS
    with open(path, encoding="utf-8", errors="ignore") as f:
        words = [line.strip().lower() for line in f
                 if line.strip() and not line.startswith("#")]
    print(f"[+] Loaded {len(words)} keywords from {path}")
    return words


# ---------------------------------------------------------------- WHOIS
def do_whois(domain):
    banner(f"[WHOIS] {domain}")
    try:
        w = whois.whois(domain)
        fields = ["domain_name", "registrar", "creation_date", "expiration_date",
                  "updated_date", "name_servers", "status", "emails", "org", "country"]
        for f in fields:
            val = w.get(f)
            if val:
                if isinstance(val, (list, set)):
                    val = ", ".join(str(v) for v in val)
                print(f"{f:<16}: {val}")
    except Exception as e:
        print(f"[!] WHOIS failed: {e}")


# -------------------------------------------------------- DIG / NSLOOKUP
def do_dns(domain, record_types):
    banner(f"[DNS] {domain}  ->  {', '.join(record_types)}")
    resolver = dns.resolver.Resolver()
    for rtype in record_types:
        try:
            answers = resolver.resolve(domain, rtype)
            print(f"\n;; {rtype} records (TTL {answers.rrset.ttl})")
            for r in answers:
                print(f"   {r.to_text()}")
        except dns.resolver.NoAnswer:
            print(f"\n;; {rtype}: no records")
        except dns.resolver.NXDOMAIN:
            print(f"[!] Domain {domain} does not exist")
            return
        except Exception as e:
            print(f"\n;; {rtype}: error ({e})")


# ------------------------------------------------------------ SUBDOMAINS
def parse_date(s):
    try:
        return datetime.fromisoformat(s.replace("Z", "")).replace(tzinfo=timezone.utc)
    except Exception:
        return None


def get_subdomains_crtsh(domain):
    """Returns dict: subdomain -> (not_after, not_before) of its latest certificate."""
    found = {}
    entries = None
    for attempt in range(3):  # crt.sh is sometimes slow / returns 502
        try:
            r = requests.get("https://crt.sh/",
                             params={"q": f"%.{domain}", "output": "json"},
                             timeout=60)
            r.raise_for_status()
            entries = r.json()
            break
        except Exception as e:
            print(f"[!] crt.sh attempt {attempt + 1}/3 failed: {e}")
            time.sleep(3)
    if entries is None:
        return found

    for entry in entries:
        not_before = parse_date(entry.get("not_before", ""))
        not_after = parse_date(entry.get("not_after", ""))
        for name in entry.get("name_value", "").split("\n"):
            name = name.strip().lower().lstrip("*.")
            if name != domain and not name.endswith("." + domain):
                continue
            old = found.get(name)
            if old is None or (not_after and (old[0] is None or not_after > old[0])):
                found[name] = (not_after, not_before)
    return found


def matched_keywords(sub, domain, keywords):
    """Keywords from the wordlist that appear as a whole part of the subdomain."""
    prefix = sub[: -len(domain)].rstrip(".")
    if not prefix:
        return []
    parts = re.split(r"[.\-_]", prefix)
    return [w for w in keywords if w in parts]


def check_takeover(sub):
    """Returns a description if the subdomain looks takeover-able, else None."""
    try:
        answers = dns.resolver.resolve(sub, "CNAME")
    except Exception:
        return None
    for rdata in answers:
        target = str(rdata.target).rstrip(".").lower()
        for service, fingerprint in TAKEOVER_FINGERPRINTS.items():
            if target.endswith(service):
                try:
                    resp = requests.get(f"http://{sub}", timeout=10)
                    if fingerprint.lower() in resp.text.lower():
                        return f"{service} -> {target}"
                except requests.RequestException:
                    return f"{service} -> {target} (no HTTP response)"
    return None


def do_subdomains(domain, keywords, takeover):
    banner(f"[SUBDOMAINS] {domain}  (source: crt.sh)")

    subs = get_subdomains_crtsh(domain)
    if not subs:
        print("[!] No subdomains found.")
        return

    now = datetime.now(timezone.utc)
    important = []
    for sub, (not_after, not_before) in subs.items():
        hits = matched_keywords(sub, domain, keywords)
        if not hits:
            continue
        expired = bool(not_after and not_after < now)
        new = bool(not_before and (now - not_before).days <= NEW_DAYS)

        if expired:
            key = (0, not_after.timestamp(), sub)        # oldest expiry first
        elif new:
            key = (1, -not_before.timestamp(), sub)      # newest first
        else:
            key = (2, 0, sub)
        important.append((key, sub, not_after, hits, expired, new))

    important.sort(key=lambda x: x[0])

    print(f"\nTotal found: {len(subs)} | Important: {len(important)}\n")
    print("--- IMPORTANT SUBDOMAINS ---")
    if not important:
        print("None matched the wordlist.")
    for _, sub, not_after, hits, expired, new in important:
        tag = "EXPIRED" if expired else ("NEW" if new else "ACTIVE")
        exp = not_after.strftime("%Y-%m-%d") if not_after else "?"
        print(f"[{tag:<7}] {sub:<45} expires: {exp}  ({', '.join(hits)})")

    print("\n--- ALL SUBDOMAINS ---")
    for s in sorted(subs):
        print(f"   {s}")

    if takeover:
        print("\n--- TAKEOVER CHECK (sends HTTP requests) ---")
        found_any = False
        for s in sorted(subs):
            result = check_takeover(s)
            if result:
                found_any = True
                print(f"[!] POSSIBLE TAKEOVER: {s}  ({result})")
        if not found_any:
            print("Nothing suspicious.")


# ------------------------------------------------------------------ MAIN
def main():
    p = argparse.ArgumentParser(description="Passive recon in one script")
    p.add_argument("domain", help="target domain, e.g. example.com")
    p.add_argument("--all", action="store_true", help="run whois, dns, subs")
    p.add_argument("--whois", action="store_true", help="run WHOIS")
    p.add_argument("--dns", nargs="*", metavar="TYPE",
                   help=f"DNS records (e.g. A MX TXT). No value = all. Options: {' '.join(DNS_TYPES)}")
    p.add_argument("--subs", action="store_true", help="enumerate subdomains via crt.sh")
    p.add_argument("--wordlist", help="keywords file (one word per line)")
    p.add_argument("--takeover", action="store_true",
                   help="check CNAMEs for takeover (sends HTTP requests, needs --subs or --all)")
    p.add_argument("-o", "--output", help="save the output to a file, e.g. report.txt")
    args = p.parse_args()
    

    domain = args.domain.lower().strip()

    if not (args.all or args.whois or args.dns is not None or args.subs):
        p.print_help()
        sys.exit(1)

    tee = None
    if args.output:
        tee = Tee(args.output)
        sys.stdout = tee

    try:
        print("[!] Use only on domains you are authorized to test.")
        if args.all or args.whois:
            do_whois(domain)

        if args.all or args.dns is not None:
            types = [t.upper() for t in args.dns] if args.dns else DNS_TYPES
            do_dns(domain, types)

        if args.all or args.subs:
            do_subdomains(domain, load_wordlist(args.wordlist), args.takeover)
    finally:
        if tee:
            sys.stdout = tee.terminal
            tee.close()
            print(f"\n[+] Output saved to {args.output}")


if __name__ == "__main__":
    main()
