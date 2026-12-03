
# DNSRecon

DNSRecon is a Python port of a Ruby script that I wrote to learn the language and about DNS in early 2007. 
This time I wanted to learn about Python and extend the functionality of the original tool and in the process re-learn how DNS works and how could it be used in the process of a security assessment and network troubleshooting. 

This script provides the ability to perform:
* Check all NS Records for Zone Transfers.
* Enumerate General DNS Records for a given Domain (MX, SOA, NS, A, AAAA, SPF and TXT).
* Perform common SRV Record Enumeration.
* Top Level Domain (TLD) Expansion.
* Check for Wildcard Resolution.
* Brute Force subdomain and host A and AAAA records given a domain and a wordlist.
* Perform a PTR Record lookup for a given IP Range or CIDR.
* Check a DNS Server Cached records for A, AAAA and CNAME Records provided a list of host records in a text file to check..

# Installation

## Requirements
DNSRecon requires Python 3.14 or higher.

## Using uv (Recommended)

1. Install uv if you haven't already:
   ```bash
   curl -LsSf https://astral.sh/uv/install.sh | sh
   ```

2. Clone the repository:
   ```bash
   git clone https://github.com/darkoperator/dnsrecon.git
   cd dnsrecon
   ```

3. Install dependencies and create virtual environment:
   ```bash
   uv sync
   ```

4. Run DNSRecon:
   ```bash
   uv run dnsrecon
   ```

## Development

To install development dependencies:
```bash
uv sync --extra dev
```

To run tests:
```bash
uv run pytest
```

To regenerate the man page (`man/dnsrecon.1`) after changing CLI options:
```bash
uv run python tools/generate_manpage.py
```
CI also regenerates it automatically on release tags and on pushes to `master` that change the CLI.

To run linting and formatting:
```bash
uv run ruff check
```
```bash
uv run ruff format
```

## Encrypted Name Servers

`-n` accepts DNS over TLS, HTTPS and QUIC endpoints as well as plain IP addresses:

```bash
uv run dnsrecon -d example.com -n tls://1.1.1.1
```
```bash
uv run dnsrecon -d example.com -n https://cloudflare-dns.com/dns-query
```
```bash
uv run dnsrecon -d example.com -n quic://dns.adguard-dns.com
```

DNS over TLS works out of the box. DNS over HTTPS and QUIC need optional dependencies:
`uv sync --extra doh --extra doq` (or `pip install "dnsrecon[doh,doq]"`).
Without `-n`, `--ddr` asks the system resolvers for their Designated Resolvers (RFC 9462)
and switches to their encrypted endpoints when they can be verified.

## NSEC3 Enumeration

Zones signed with NSEC3 cannot be walked like NSEC zones, but their hashed names can be
collected and cracked offline. `-t nsec3` queries names that hash into the gaps of the chain
seen so far until the chain is complete (or a query budget is used up), then hashes every word
of the dictionary (`-D`) under the zone and resolves the matches. Hashes that were not cracked
are included in the output (with salt and iterations) for offline cracking:

```bash
uv run dnsrecon -d example.com -t nsec3 -D subdomains.txt --json nsec3.json
```

## Shodan Netblock Expansion

DNSRecon can use Shodan to expand netblocks discovered during standard enumeration from SPF (`-s`) and/or WHOIS (`-w`) data.

### CLI examples

Passive Shodan enrichment (uses SPF + WHOIS netblocks):

```bash
uv run dnsrecon -d example.com -t std -s -w --shodan --shodan-key "$SHODAN_API_KEY"
```

Active validation of Shodan results (re-resolves hosts and confirms they still match the queried netblock):

```bash
uv run dnsrecon -d example.com -t std -s -w --shodan --shodan-active --shodan-key "$SHODAN_API_KEY"
```

You can also set the API key via environment variable instead of `--shodan-key`:

```bash
export SHODAN_API_KEY="your-shodan-api-key"
uv run dnsrecon -d example.com -t std -s -w --shodan
```

### REST API examples

Start the REST API:

```bash
uv run restdnsrecon
```

Call `/general_enum` with Shodan expansion enabled:

```bash
curl -s \
  -H "X-Shodan-Api-Key: $SHODAN_API_KEY" \
  "http://127.0.0.1:5000/general_enum?domain=example.com&do_spf=true&do_whois=true&do_shodan=true"
```

Enable active validation in the API:

```bash
curl -s \
  -H "X-Shodan-Api-Key: $SHODAN_API_KEY" \
  "http://127.0.0.1:5000/general_enum?domain=example.com&do_spf=true&do_whois=true&do_shodan=true&shodan_active=true"
```

REST API `thread_num` values are limited to `1..100`. API `wordlist` parameters may reference bundled files in `dnsrecon/data` or files under directories listed in `DNSRECON_WORDLIST_DIRS` using the platform path separator. Configure only dedicated wordlist directories; do not point `DNSRECON_WORDLIST_DIRS` at broad paths such as `/`, a home directory, or other locations containing sensitive files.

```bash
export DNSRECON_WORDLIST_DIRS="/opt/dnsrecon-wordlists:/srv/shared-wordlists"
```

## Packaging Versions
[![Packaging status](https://repology.org/badge/vertical-allrepos/dnsrecon.svg)](https://repology.org/project/dnsrecon/versions)
