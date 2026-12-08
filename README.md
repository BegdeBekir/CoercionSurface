# CoercionSurface

[![CI](https://github.com/BegdeBekir/CoercionSurface/actions/workflows/ci.yml/badge.svg)](https://github.com/BegdeBekir/CoercionSurface/actions/workflows/ci.yml) ![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

**Map the authentication-coercion surface — MS-RPRN (PrinterBug), MS-EFSR (PetitPotam), MS-DFSNM (DFSCoerce), MS-FSRVP (ShadowCoerce), MS-EVEN and the WebClient service — by pipe open and RPC bind only, without ever triggering an authentication.**

Coerced authentication is the first half of most NTLM-relay and delegation attacks: a single RPC call makes a
server — ideally a domain controller — authenticate with its machine account to the attacker, who relays it to
LDAP, to AD CS Web Enrollment (ESC8) or to an SMB host without signing, or captures its TGT on an
unconstrained-delegation host.

Proof-of-concept tools answer "is it vulnerable?" by actually coercing the target. CoercionSurface answers the same
question safely enough to run on production DCs: for each interface it opens the named pipe over SMB and sends a
DCE/RPC **bind** — nothing else. A bind that is accepted means the coercion interface is reachable from your
position; no coercing function is ever called, so the target never authenticates anywhere. It tests an anonymous
session and, with `-u`, an authenticated one, and also detects a running WebClient service (HTTP coercion that SMB
signing does not protect). SMB 2/3 with signing, NTLM and DCE/RPC are built in; no third-party package.

Step **16** of the internal network pentest toolkit — see [the full list](#the-toolkit).

## What it finds

| Check | Severity | What it means |
|---|---|---|
| `coerce-rprn` | high / medium | MS-RPRN (Print Spooler) bind accepted — PrinterBug (high when anonymous) |
| `coerce-efsr` | high / medium | MS-EFSR bind accepted on efsrpc / lsarpc / netlogon / samr — PetitPotam |
| `coerce-dfsnm` | high / medium | MS-DFSNM bind accepted — DFSCoerce |
| `coerce-fsrvp` | high / medium | MS-FSRVP bind accepted — ShadowCoerce |
| `coerce-even` | medium / low | MS-EVEN bind accepted — CheeseOunce |
| `coerce-webclient` | medium | WebClient service running (\pipe\DAV RPC SERVICE present) |

## How it works

Per host and session (anonymous first, then `-u` if given): SMB negotiate, session setup, tree connect to `IPC$`,
CREATE of the named pipe, one DCE/RPC bind PDU for the interface UUID and version, close. The bind result tells
*reachable* (accepted), *bind rejected* (the pipe exists but the interface is not served — e.g. MS-EFSR on a
patched or non-Windows host), *access denied* or *not present*. A bind proves reachability, not exploitability:
patched hosts may still filter the coercing functions, and the finding says so.

## Install

Python 3.10 or newer.

```bash
pip install git+https://github.com/BegdeBekir/CoercionSurface
```

Or download the wheel from the [latest release](https://github.com/BegdeBekir/CoercionSurface/releases/latest) and `pip install` it. Without installing: `python -m coercionsurface …` from a checkout.

## Usage

```bash
# anonymous, a few hosts
coercionsurface 10.0.0.10 10.0.0.11

# all SMB hosts from PortProbe, with an account, only what is reachable
coercionsurface --from scan.json -u alice -p 'Summer2026!' -d CORP --reachable-only -o coerce.json

# only the spooler, across a subnet
coercionsurface 10.0.0.0/24 --only rprn
```

Example output (from the [test lab](#tested-against)):

```text
HOST        INTERFACE                         TECHNIQUE                 STATUS         SESSION    DETAIL
----------  --------------------------------  ------------------------  -------------  ---------  --------------------------------------------------
10.77.0.10  MS-RPRN (Print Spooler)           PrinterBug / SpoolSample  reachable      anonymous  bind accepted
10.77.0.10  MS-EFSR on \pipe\efsrpc           PetitPotam                not present               pipe not present (0xc0000034)
10.77.0.10  MS-EFSR on \pipe\lsarpc           PetitPotam                bind rejected             provider rejection (abstract syntax not supported)
10.77.0.10  MS-DFSNM (DFS Namespace)          DFSCoerce                 reachable      anonymous  bind accepted
10.77.0.10  MS-FSRVP (File Server VSS Agent)  ShadowCoerce              not present               pipe not present (0xc0000034)
10.77.0.10  MS-EVEN (EventLog)                CheeseOunce               reachable      anonymous  bind accepted
10.77.0.10  WebClient service                 WebDAV (HTTP) coercion    not running

SEVERITY  TARGET          FINDING
--------  --------------  ------------------------------------------------------------------------
HIGH      10.77.0.10:445  MS-RPRN (Print Spooler) reachable anonymously (PrinterBug / SpoolSample)
HIGH      10.77.0.10:445  MS-DFSNM (DFS Namespace) reachable anonymously (DFSCoerce)
MEDIUM    10.77.0.10:445  MS-EVEN (EventLog) reachable anonymously (CheeseOunce)
```

### Tool options

| Option | Meaning |
|---|---|
| `-u / -p / -d / -H` | optional domain account: adds an authenticated session |
| `--only rprn efsr dfsnm fsrvp even` | test only these interfaces |
| `--reachable-only` | table shows only reachable interfaces and running WebClient |
| `--smb-port` | SMB port (default 445) |

### Common options

Every tool in the toolkit shares these.

| Option | Meaning |
|---|---|
| `TARGET …` | IPs, hostnames, CIDR (`10.0.0.0/24`), ranges (`10.0.0.1-50`) or `host:port` |
| `-iL FILE` | read targets from a file, one per line (`-` = stdin) |
| `--from JSON` | take targets from another tool's `-o results.json` (HostSweep, PortProbe, …) |
| `--exclude LIST` | IPs / networks / names never to touch |
| `--max-hosts N` | refuse to run on more hosts than this (default 65536) |
| `-c N` / `--rate N` / `-t SEC` | parallelism, new connections per second, network timeout |
| `-o FILE` | write `.json`, `.jsonl`, `.csv` or `.md` (repeatable) |
| `--format json\|jsonl\|csv` | machine output on stdout instead of the table |
| `--min-severity LEVEL` / `--findings-only` | filter what is shown |
| `-q` / `--debug` / `--no-color` | quiet, per-host errors, plain output |

## Output

The table goes to stdout and progress to stderr, so `> file` keeps only results. With `-o` you get:

- **`.json`** — everything: results, findings (check id, severity, evidence, remediation) and a severity summary. Other tools read it with `--from`.
- **`.csv`** — the results table, safe to open in Excel (cells starting with `= + - @` are escaped).
- **`.md`** — findings and results as Markdown tables, ready to paste into a report.
- **`.jsonl`** — one result per line, for `jq` and log pipelines.

## Chaining

```bash
hostsweep 10.0.0.0/24 -o hosts.json
coercionsurface --from hosts.json -o coerce.json
ldapaudit --from hosts.json; adcsaudit 10.0.0.10 -u alice -p ...; delegationaudit 10.0.0.10 -u alice -p ...   # where the coerced authentication can go
```

## Safety

No coercing RPC function is ever called: the tool sends only DCE/RPC bind PDUs, so targets never authenticate to anyone. Safe on production domain controllers.

- Scope is explicit: nothing is scanned that is not on the command line, in `-iL` or in `--from`, and `--exclude` always wins.
- `--rate`, `-c` and `-t` keep the load predictable on fragile networks.
- Use it only on networks you are authorised to test.

## Tested against

A Docker lab (`10.77.0.0/24`) with a Samba AD domain controller, Samba file servers (SMB1 with signing off, and SMB3 with signing required), Redis, MongoDB, PostgreSQL, MySQL, Memcached, Apache 2.4.49, nginx 1.18 with TLS 1.0, Tomcat 8.5, a legacy host with vsftpd, telnet, SNMP and weak SSH, and xrdp — plus a real Windows 11 24H2 host. Tested against the lab Samba DC and file servers: Samba serves MS-RPRN, MS-DFSNM and MS-EVEN (and MS-FSRVP on the file server) but not MS-EFSR, which the tool reports as a rejected bind on lsarpc / samr.

## The toolkit

One tool per step of an internal network penetration test. Each one does one job, reads the previous one's JSON with `--from`, and writes findings with severity, evidence and remediation.

| # | Tool | Finds |
|---|---|---|
| 1 | [HostSweep](https://github.com/BegdeBekir/HostSweep) | Live hosts, NetBIOS names, domain controllers, MAC vendors |
| 2 | [PortProbe](https://github.com/BegdeBekir/PortProbe) | Open TCP/UDP ports with service, product and version |
| 4 | [LegacyWindows](https://github.com/BegdeBekir/LegacyWindows) | End-of-life Windows (2000 … 2012 R2, old 10/11), SMBv1, MS17-010 |
| 5 | [VersionHunter](https://github.com/BegdeBekir/VersionHunter) | End-of-life software and versions with known critical CVEs |
| 6 | [SMBAudit](https://github.com/BegdeBekir/SMBAudit) | SMB signing, SMB1, null sessions, guest access, readable / writable shares |
| 7 | [ShareSecrets](https://github.com/BegdeBekir/ShareSecrets) | Passwords, keys, vaults, unattend files and backups inside readable shares |
| 8 | [GPPHunter](https://github.com/BegdeBekir/GPPHunter) | GPP cpassword (MS14-025) and passwords in logon scripts on SYSVOL / NETLOGON |
| 9 | [LDAPAudit](https://github.com/BegdeBekir/LDAPAudit) | LDAP signing, LDAPS channel binding, anonymous search, cleartext binds |
| 10 | [ADPosture](https://github.com/BegdeBekir/ADPosture) | AD password policy, krbtgt age, privileged groups, risky account flags, stale and EOL objects |
| 11 | [KerberosAudit](https://github.com/BegdeBekir/KerberosAudit) | AS-REP roastable and Kerberoastable accounts, DES / RC4 on the KDC, accounts without AES keys |
| 12 | [DelegationAudit](https://github.com/BegdeBekir/DelegationAudit) | Unconstrained, constrained (protocol transition) and resource-based delegation paths |
| 13 | [ADCSAudit](https://github.com/BegdeBekir/ADCSAudit) | AD CS: ESC1, ESC2, ESC3, ESC4, ESC5, ESC8, ESC9, ESC13, ESC15 |
| 14 | [LAPSAudit](https://github.com/BegdeBekir/LAPSAudit) | LAPS coverage, stopped rotation, who can read local admin passwords |
| 15 | [MAQCheck](https://github.com/BegdeBekir/MAQCheck) | MachineAccountQuota, SeMachineAccountPrivilege, CreateChild ACEs, user-created computers |
| 16 | **CoercionSurface** | PrinterBug, PetitPotam, DFSCoerce, ShadowCoerce, MS-EVEN, WebClient — detected, never triggered |
| 17 | [ZeroLogonCheck](https://github.com/BegdeBekir/ZeroLogonCheck) | Non-destructive CVE-2020-1472 (ZeroLogon) test |
| 18 | [RPCMap](https://github.com/BegdeBekir/RPCMap) | Anonymous RPC endpoint-mapper inventory with interface names, roles and attack surface |
| 19 | [RelaySurface](https://github.com/BegdeBekir/RelaySurface) | NTLM relay targets: SMB signing, DC LDAP signing / LDAPS channel binding, HTTP(S) NTLM endpoints |
| 20 | [RDPAudit](https://github.com/BegdeBekir/RDPAudit) | NLA, Standard RDP Security, TLS and certificate, OS build, BlueKeep-era hosts |
| 21 | [WinRMAudit](https://github.com/BegdeBekir/WinRMAudit) | WinRM / OMI listeners: Basic and CredSSP auth, unauthenticated Identify, OMIGOD, OS build, certificate |
| 22 | [WSUSAudit](https://github.com/BegdeBekir/WSUSAudit) | WSUS over HTTP, client update policy in Group Policy, user-proxy detection, CVE-2025-59287 surface |
| 23 | [NameResAudit](https://github.com/BegdeBekir/NameResAudit) | LLMNR / NBT-NS / mDNS: passive capture of poisonable queries, responders per host, GPO check |
| 24 | [WPADCheck](https://github.com/BegdeBekir/WPADCheck) | WPAD: wpad.<domain> in DNS and what it serves, PAC servers, LLMNR fall-through, DisableWpad policy |
| 25 | [IPv6Audit](https://github.com/BegdeBekir/IPv6Audit) | Unmanaged IPv6: DHCPv6 clients with no DHCPv6 server (mitm6), router advertisements, DHCPv6 servers, IPv6 GPO |
| 26 | [DNSAudit](https://github.com/BegdeBekir/DNSAudit) | DNS servers: zone transfer (AXFR), unsigned dynamic updates, open recursion, version / end-of-life BIND |
| 27 | [DHCPAudit](https://github.com/BegdeBekir/DHCPAudit) | DHCP servers on the segment (rogue / multiple) and what they hand out: WPAD, DNS, WINS / node type, PXE |
| 28 | [SNMPAudit](https://github.com/BegdeBekir/SNMPAudit) | Vendor-default SNMP communities, what they expose (Windows users, process command lines), writable communities, SNMPv3 engine |
| 29 | [InfraAudit](https://github.com/BegdeBekir/InfraAudit) | Cisco Smart Install, device configs on TFTP, HSRP / VRRP without real authentication |
| 30 | [IPMIAudit](https://github.com/BegdeBekir/IPMIAudit) | BMC / IPMI on UDP 623: cipher suite 0, IPMI 2.0 RAKP hash exposure, anonymous login, IPMI 1.5 weak auth |

## License

MIT — see [LICENSE](LICENSE).
