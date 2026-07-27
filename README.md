# Network Config Analyzer (`nca`)

CLI tool for analyzing Cisco **IOS-XR** and **NX-OS** running configs.

- Obfuscates secrets before analysis or output
- Builds a structured inventory (interfaces, VRFs, BGP, OSPF, ACLs, …)
- Emits a rule-based findings report
- Answers structured questions against that inventory (no LLM, no network calls)

## Requirements

- Python 3.11+

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Quick start

```bash
# Overall analysis (Rich report)
nca analyze path/to/config.txt

# Force platform + JSON output
nca analyze path/to/config.txt --platform iosxr --json

# Structured questions
nca ask path/to/config.txt "list interfaces in VRF CUST-A"
nca ask path/to/config.txt "show bgp neighbors"
nca ask path/to/config.txt "show findings severity high"

# Secrets-only redaction
nca redact path/to/config.txt -o redacted.txt
```

Try the bundled samples:

```bash
nca analyze tests/fixtures/sample_iosxr.txt
nca analyze tests/fixtures/sample_nxos.txt
nca ask tests/fixtures/sample_nxos.txt "count interfaces"
```

## How it works

```
Config file → platform detect → secret redact → parse → analyze / ask → CLI output
```

1. **Detect** platform (`auto`, or `--platform iosxr|nxos`)
2. **Redact** secrets in memory
3. **Parse** into a normalized model
4. **Analyze** with deterministic rules, or **ask** structured queries

### Platform detection

`--platform auto` (default) scores XR vs NX markers:

| IOS-XR | NX-OS |
|--------|-------|
| `RP/0`, `Bundle-Ether`, `route-policy`, `prefix-set`, root `vrf` | `feature`, `vrf context`, `port-channel`, `vpc domain` |

### Secret obfuscation

Values are replaced with stable placeholders such as `<REDACTED:PASSWORD>`, `<REDACTED:KEY>`, `<REDACTED:COMMUNITY>`, and `<REDACTED:PEM>`.

Covered patterns include:

- `password` / `secret` / `key` / `key-string` / `pre-shared-key`
- `snmp-server community …`
- `username … password|secret …`
- TACACS/RADIUS keys
- BGP neighbor passwords
- OSPF `message-digest-key … md5 …`
- `enable secret` / `enable password`
- PEM private-key blocks
- `crypto isakmp|ikev2 key` lines

### Inventory extracted

- Hostname, platform
- VRFs (and route-targets when present)
- Interfaces: name, description, VRF, IPv4/IPv6, shutdown, switchport mode (NX), bundle/LAG
- BGP process (ASN, router-id, cluster-id, address-families, networks, redistribute)
- BGP neighbors (peer-group/neighbor-group, RR client, next-hop-self, ebgp-multihop, max-prefix, timers, policies)
- Bundle-Ether / port-channel LAGs (members, LACP mode, min-links, MTU, orphan/single-member)
- OSPF processes (router-id, areas, interfaces, networks, auth, stub/NSSA, redistribute, passive)
- **ACLs** with entries, permit/deny, any-any detection, and apply sites
- **Prefix-sets** with members and RPL references
- **Route-policies (RPL)** with body, pass/drop/apply, prefix-set refs, usage
- **Route-maps** (NX-OS) with match/set and usage
- NTP / SNMP / AAA presence flags
- NX-OS `feature` list

### Analysis findings

Severity-tagged rules, including:

- Missing NTP or AAA
- SNMP community strings present
- **BGP**: no router-id/AF, shut peers, missing remote-as/update-source, eBGP without multihop, RR without cluster-id, unused peer-groups, missing policies
- **LAG**: no members, single member, mode on/mixed, min-links too high, member shut/IP/VRF mismatch, undefined aggregate
- **OSPF**: no router-id/area 0, empty process, missing interfaces, no auth, shut/no-IP interfaces, redistribute, reference-bandwidth
- Management interfaces in the default VRF
- Interfaces shutdown-with-IP, missing description, or missing address
- Duplicate interface descriptions / overlapping IPv4
- **ACL**: empty, unused, permit any any, deny-only
- **RPL**: empty, unused, unconditional pass/drop, missing prefix-set / apply target
- **Route-map**: unused, permit with no match
- NX feature inventory

### Supported `ask` queries

All queries answer from the **config file only** — there is no device connection, so anything that requires live/runtime state (BGP session status, uptime, prefix counts, interface counters, etc.) is out of scope. For example, `show bgp neighbors` returns the *configured* neighbor statements (remote-as, update-source, route-maps, peer-group, shutdown, …), not live session state the way the IOS EXEC command of the same name would.

BGP neighbor parsing only recognizes explicit static `neighbor <address>` statements. Dynamic/passive peering configured via `bgp listen range <prefix> neighbor-group <name>` (IOS-XR) or equivalent subnet-based dynamic-capable neighbors is **not** parsed, so `show bgp neighbors` will return nothing for BGP processes that peer exclusively via listen ranges.

Parsing relies on standard indented `show running-config` output. IOS-XR's `show running-config formal` (a flat dump that repeats the full command path on every line instead of indenting child commands) is not supported and will silently yield empty inventories for anything nested — LAG members, BGP neighbor details, OSPF interfaces, ACL entries, etc. `nca` detects this pattern heuristically and prints a warning; re-collect with plain `show running-config` if you see it.

| Query | Example |
|-------|---------|
| List interfaces | `list interfaces` / `list interfaces in VRF CUST-A` |
| Show VRFs | `show vrf` |
| Show BGP | `show bgp` / `show bgp neighbors` / `show bgp neighbor 10.0.0.2` |
| Show peer-groups | `show bgp peer-groups` |
| Show LAGs | `show bundles` / `show bundle Bundle-Ether10` / `show port-channel port-channel10` |
| Show OSPF | `show ospf` / `show ospf CORE` / `show ospf interfaces` / `show ospf areas` |
| Show ACLs | `show acls` / `show acl BLOCK-RFC1918` |
| Show prefix-sets | `show prefix-sets` / `show prefix-set PS-CUST-A` |
| Show RPL | `show rpl` / `show route-policy IBGP-IN` |
| Show route-maps | `show route-maps` / `show route-map RM-IBGP-IN` |
| Show findings | `show findings` / `show findings severity high` |
| Hostname | `what is the hostname` |
| Interface state | `is interface Ethernet1/1 shutdown` |
| Counts | `count interfaces` / `count acls` / `count route-policies` |
| Search | `search CUST-A` |

Unrecognized questions print the supported query help.

## Project layout

```
src/nca/
  cli.py           # Typer commands: analyze, ask, redact
  detect.py        # Platform detection
  redact.py        # Secret obfuscation
  models.py        # Normalized dataclasses
  policy.py        # ACL / prefix-set / RPL / route-map helpers
  bgp.py           # BGP process / neighbor / peer-group helpers
  ospf.py          # OSPF process / area / interface helpers
  lag.py           # Bundle-Ether / port-channel correlation
  pipeline.py      # load → redact → parse → analyze
  analyze.py       # Rule-based findings
  ask.py           # Structured question router
  parsers/
    iosxr.py
    nxos.py
tests/
  fixtures/        # Sample IOS-XR and NX-OS configs
```

## Development

```bash
source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

## License

MIT
