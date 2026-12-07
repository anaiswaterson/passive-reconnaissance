# passive-reconnaissance
Passive reconnaissance tool: WHOIS, DNS, and subdomain discovery via crt.sh

A single-file Python tool for **passive reconnaissance**. Give it a domain and it gathers WHOIS data, DNS records, and subdomains from public sources, then highlights the subdomains that deserve a closer look.

> ⚠️ For educational purposes and authorized security testing only. See the [Disclaimer](#disclaimer).

## Features

- **WHOIS lookup**: registrar, creation/expiry dates, name servers, contact info
- **DNS records** (dig / nslookup style): you choose which record types to query (`A`, `AAAA`, `MX`, `NS`, `TXT`, `CNAME`, `SOA`)
- **Subdomain discovery** using Certificate Transparency logs ([crt.sh](https://crt.sh))
- **Important subdomain detection** driven by your own wordlist (e.g. `admin`, `vpn`, `staging`, `jenkins`)
- **Smart ordering** of important subdomains based on certificate dates:
  1. `EXPIRED`: certificate expired (oldest first), often forgotten assets
  2. `NEW`: certificate issued in the last 30 days (newest first)
  3. `ACTIVE`: everything else
- **Subdomain takeover check** (optional, see [below](#subdomain-takeover-check))
- **Save output** to a file while still printing it to the terminal

## Installation

```bash
git clone https://github.com/anaiswaterson/passive-recon.git
cd passive-recon

python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

Requires Python 3.8+. Dependencies: `requests`, `dnspython`, `python-whois`.

## Usage

```bash
# Run WHOIS + DNS + subdomain enumeration
python passive_recon.py example.com --all

# WHOIS only
python passive_recon.py example.com --whois

# Specific DNS records only
python passive_recon.py example.com --dns A MX TXT

# All DNS record types
python passive_recon.py example.com --dns

# Subdomains with a custom wordlist
python passive_recon.py example.com --subs --wordlist words.txt

# Everything, saved to a file
python passive_recon.py example.com --all --wordlist words.txt -o report.txt

# Include the takeover check (active, must be requested explicitly)
python passive_recon.py example.com --subs --takeover
```

### Options

| Option | Description |
|---|---|
| `domain` | Target domain (e.g. `example.com`) |
| `--all` | Run WHOIS, DNS, and subdomain enumeration (does **not** include `--takeover`) |
| `--whois` | Run WHOIS lookup |
| `--dns [TYPE ...]` | Query DNS records. No value = all types |
| `--subs` | Enumerate subdomains via crt.sh |
| `--wordlist FILE` | Keywords file used to flag important subdomains |
| `--takeover` | Check CNAMEs for possible subdomain takeover (sends HTTP requests) |
| `-o, --output FILE` | Save output to a file |

## Example output

Real output from running `python passive_recon.py nmap.org --all` (`nmap.org` explicitly permits testing):

```
============================================================
[WHOIS] nmap.org
============================================================
domain_name     : nmap.org, NMAP.ORG
registrar       : DYNADOT LLC
creation_date   : 1999-01-18 05:00:00
name_servers    : ns1.linode.com, ns2.linode.com, ns3.linode.com, ...

============================================================
[DNS] nmap.org  ->  A, AAAA, MX, NS, TXT, CNAME, SOA
============================================================

;; A records
   50.116.1.184

;; MX records
   1 ASPMX.L.GOOGLE.COM.
   5 ALT1.ASPMX.L.GOOGLE.COM.
   ...

============================================================
[SUBDOMAINS] nmap.org  (source: crt.sh)
============================================================

Total found: 5 | Important: 0

--- ALL SUBDOMAINS ---
   issues.nmap.org
   nmap.org
   svn.nmap.org
   www.nmap.org
   www.svn.nmap.org
```

When subdomains match your wordlist, they appear like this:

```
--- IMPORTANT SUBDOMAINS ---
[EXPIRED] old-vpn.target.com        expires: 2022-03-10  (old, vpn)
[NEW    ] staging-api.target.com    expires: 2027-02-01  (staging, api)
[ACTIVE ] admin.target.com          expires: 2027-01-12  (admin)
```

See [`sample-report.txt`](sample-report.txt) for a full report.

## Wordlist format

A plain text file with one keyword per line. Lines starting with `#` are ignored.

```
# access
vpn
remote

# dev / test
dev
staging
uat

# admin
admin
panel
```

A subdomain is marked **important** when one of its parts (split on `.`, `-`, `_`) exactly matches a keyword. For example, `dev-api.example.com` matches `dev` and `api`, but `badminton.example.com` does **not** match `admin`.

If `--wordlist` is not given, a small built-in list is used.

> Tip: large brute-force lists (such as those in SecLists) contain thousands of ordinary words and will flag almost everything. A short, hand-picked list works best.

## Subdomain takeover check

A subdomain takeover can happen when a subdomain's DNS `CNAME` points to an external service (GitHub Pages, Heroku, S3, ...) whose resource no longer exists. Anyone could then claim that resource and serve content on the victim's domain.

With `--takeover`, the tool:

1. Looks up the `CNAME` of every discovered subdomain.
2. If it points to a known service, requests the page and looks for that service's "not found" fingerprint.
3. Reports matches as `POSSIBLE TAKEOVER`.

Results are **suspicions that need manual verification**. This check sends HTTP requests to the target, so it is an *active* check. It is never run by `--all` and only runs when you pass `--takeover`. The fingerprint list is small and changes over time; see [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz) for an up-to-date reference.

## How it works

| Feature | Source | Contacts the target? |
|---|---|---|
| WHOIS | WHOIS servers | No |
| DNS records | Your DNS resolver | No |
| Subdomains | crt.sh (public CT logs) | No |
| Takeover check | HTTP request to each subdomain | **Yes** |

## Roadmap

- [ ] JSON output
- [ ] Group repeated subdomain patterns (`user1`, `user2`, ...)
- [ ] More takeover fingerprints
- [ ] Additional passive sources

## Disclaimer

This tool is intended for educational purposes and authorized security testing only. Only use it against domains and systems you own or have explicit written permission to test.

The author assumes no liability and is not responsible for any misuse or damage caused by this tool. You are solely responsible for complying with all applicable laws.

## License

Released under the [MIT License](LICENSE).

## Author

**anaiswaterson**: Cybersecurity engineering student
