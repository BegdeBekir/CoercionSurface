"""CoercionSurface — which authentication-coercion RPC interfaces each host exposes (PrinterBug / MS-RPRN,
PetitPotam / MS-EFSR, DFSCoerce / MS-DFSNM, ShadowCoerce / MS-FSRVP, MS-EVEN) and whether the WebClient service
runs, anonymously and with an account. It only opens the named pipe and binds to the interface: no coercing
function is ever called, so no host is made to authenticate anywhere."""
from __future__ import annotations

import functools
import struct
from dataclasses import dataclass

from . import __version__
from . import _core as core
from . import _epm as epm
from . import _smb as smb

ALL_DIALECTS = (0x0202, 0x0210, 0x0300, 0x0302, 0x0311)


@dataclass(frozen=True)
class Iface:
    key: str
    name: str
    technique: str
    pipe: str
    uuid: str
    major: int
    minor: int = 0


IFACES = [
    Iface("rprn", "MS-RPRN (Print Spooler)", "PrinterBug / SpoolSample", "spoolss", "12345678-1234-abcd-ef00-0123456789ab", 1),
    Iface("efsr-efsrpc", "MS-EFSR on \\pipe\\efsrpc", "PetitPotam", "efsrpc", "df1941c5-fe89-4e79-bf10-463657acf44d", 1),
    Iface("efsr-lsarpc", "MS-EFSR on \\pipe\\lsarpc", "PetitPotam", "lsarpc", "c681d488-d850-11d0-8c52-00c04fd90f7e", 1),
    Iface("efsr-netlogon", "MS-EFSR on \\pipe\\netlogon", "PetitPotam", "netlogon", "c681d488-d850-11d0-8c52-00c04fd90f7e", 1),
    Iface("efsr-samr", "MS-EFSR on \\pipe\\samr", "PetitPotam", "samr", "c681d488-d850-11d0-8c52-00c04fd90f7e", 1),
    Iface("dfsnm", "MS-DFSNM (DFS Namespace)", "DFSCoerce", "netdfs", "4fc742e0-4a10-11cf-8273-00aa004ae673", 3),
    Iface("fsrvp", "MS-FSRVP (File Server VSS Agent)", "ShadowCoerce", "FssagentRpc", "a8e0653c-2744-4389-a61d-7373df8b2292", 1),
    Iface("even", "MS-EVEN (EventLog)", "CheeseOunce", "eventlog", "82273fdc-e32a-18c3-3f78-827929dc23ea", 0),
]
WEBCLIENT_PIPE = "DAV RPC SERVICE"
EFSRPC_UUID = "df1941c5-fe89-4e79-bf10-463657acf44d"       # MS-EFSR registers this uuid (not the lsarpc alias) on TCP
SEVERITY = {"rprn": ("high", "medium"), "efsr": ("high", "medium"), "dfsnm": ("high", "medium"), "fsrvp": ("high", "medium"),
            "even": ("medium", "low")}
REMEDIATION = {
    "rprn": "Disable the Print Spooler where printing is not needed (always on DCs).",
    "efsr": "Install the PetitPotam updates, block MS-EFSR with RPC filters and enable EPA / signing on relay targets.",
    "dfsnm": "Block MS-DFSNM with RPC filters on DCs.",
    "fsrvp": "Remove the File Server VSS Agent Service where it is not needed.",
    "even": "Block remote MS-EVEN with RPC filters if not needed.",
}


def connect(host: str, args, label: str):
    c = smb.SMB2(host, args.smb_port, args.timeout)
    try:
        c.negotiate(ALL_DIALECTS)
        if label == "user":
            nthash = bytes.fromhex(args.hashes.split(":")[-1]) if args.hashes else b""
            c.login(args.user, args.password or "", args.domain or "", nthash)
        else:
            c.login("", "")
        c.enable_signing()
        return c
    except (smb.SMBError, OSError, ConnectionError, struct.error, ValueError) as e:
        core.debug("%s: %s session: %s" % (host, label, e))
        c.close()
        return None


def probe_iface(c, tid: int, i: Iface) -> tuple[str, str]:
    """('open' | 'no-pipe' | 'denied' | 'rejected', detail)."""
    try:
        fid = c.open_pipe(tid, i.pipe)
    except smb.SMBError as e:
        if e.status == 0xC0000022:
            return "denied", "pipe access denied"
        return "no-pipe", "pipe not present (0x%08x)" % e.status
    try:
        ok, why = smb.bind_result(c.transceive(tid, fid, smb.dcerpc_bind(i.uuid, i.major, i.minor)))
        return ("open", "bind accepted") if ok else ("rejected", why)
    except smb.SMBError as e:
        return "rejected", "bind failed (0x%08x)" % e.status
    finally:
        try:
            c.close_file(tid, fid)
        except (smb.SMBError, OSError):
            pass


def pipe_exists(c, tid: int, name: str) -> bool | None:
    try:
        fid = c.open_pipe(tid, name)
    except smb.SMBError as e:
        return None if e.status == 0xC0000022 else False
    try:
        c.close_file(tid, fid)
    except (smb.SMBError, OSError):
        pass
    return True


def tcp_probe(host: str, args, state: dict) -> bool:
    """Interfaces the endpoint mapper lists on ncacn_ip_tcp, bound without authentication (the coercing call is not made).
    Returns whether the endpoint mapper answered."""
    try:
        eps = epm.dump(host, args.epm_port, args.timeout)
    except (OSError, ConnectionError, struct.error, ValueError) as e:
        core.debug("%s: endpoint mapper: %s" % (host, e))
        return False
    for i in IFACES:
        if args.only and i.key.split("-")[0] not in args.only:
            continue
        if state.get(i.key, ("",))[0] == "open":
            continue
        if i.key.startswith("efsr") and i.key != "efsr-efsrpc":
            continue                                        # one TCP endpoint serves every EFSR alias
        uid = EFSRPC_UUID if i.key.startswith("efsr") else i.uuid
        ports = epm.tcp_ports(host, uid, eps=eps)
        if not ports:
            continue
        try:
            c = epm.TCPRPC(host, ports[0], uid, i.major, i.minor, args.timeout)
        except (OSError, ConnectionError, struct.error) as e:
            core.debug("%s: tcp/%d: %s" % (host, ports[0], e))
            continue
        try:
            if c.ok:
                state[i.key] = ("open", "bind accepted on tcp/%d" % ports[0], "tcp")
            elif i.key not in state or state[i.key][0] == "no-pipe":
                state[i.key] = ("rejected", "tcp/%d: %s" % (ports[0], c.why), "tcp")
        finally:
            c.close()
    return True


def audit(host: str, args):
    sessions = ["anonymous"] + (["user"] if args.user else [])
    state: dict = {}
    webclient = None
    reached = False
    for label in sessions:
        c = connect(host, args, label)
        if not c:
            continue
        try:
            tid = c.tree_connect("IPC$").tree_id
        except (smb.SMBError, OSError, ConnectionError, struct.error) as e:
            core.debug("%s: IPC$ (%s): %s" % (host, label, e))
            c.close()
            continue
        reached = True
        try:
            for i in IFACES:
                if args.only and i.key.split("-")[0] not in args.only:
                    continue
                if state.get(i.key, ("",))[0] == "open":
                    continue
                st, why = probe_iface(c, tid, i)
                prev = state.get(i.key)
                if prev is None or st == "open" or (prev[0] == "no-pipe" and st != "no-pipe"):
                    state[i.key] = (st, why, label)
            if webclient is None or webclient is False:
                w = pipe_exists(c, tid, WEBCLIENT_PIPE)
                webclient = w if w is not None else webclient
        finally:
            c.close()
    if not args.no_tcp and (args.tcp or not reached):
        reached = tcp_probe(host, args, state) or reached
    if not reached:
        return None
    rows, findings = [], []
    for i in IFACES:
        if i.key not in state:
            continue
        st, why, label = state[i.key]
        rows.append({"host": host, "interface": i.name, "technique": i.technique, "pipe": "\\pipe\\" + i.pipe,
                     "status": {"open": "reachable", "no-pipe": "not present", "denied": "access denied", "rejected": "bind rejected"}[st],
                     "session": label if st == "open" else "", "detail": why})
    rows.append({"host": host, "interface": "WebClient service", "technique": "WebDAV (HTTP) coercion", "pipe": "\\pipe\\" + WEBCLIENT_PIPE,
                 "status": "running" if webclient else ("not running" if webclient is False else "unknown"), "session": "", "detail": ""})
    by_tech: dict = {}
    for i in IFACES:
        s = state.get(i.key)
        if s and s[0] == "open":
            by_tech.setdefault(i.technique, []).append((i, s[2]))
    for tech, items in by_tech.items():
        first = items[0][0]
        fam = first.key.split("-")[0]
        anon = any(lbl == "anonymous" for _, lbl in items)
        tcp_only = all(lbl == "tcp" for _, lbl in items)
        proto = first.name.split(" on ")[0]
        pipes = ", ".join(("its TCP endpoint" if lbl == "tcp" else "\\pipe\\" + i.pipe) for i, lbl in items)
        detail = ("%s accepted a DCE/RPC bind to %s on %s%s. %s can make this host authenticate (as its machine account) "
                  "to an attacker; relayed to LDAP, AD CS Web Enrollment (ESC8) or SMB without signing, or captured by an "
                  "unconstrained-delegation host, that is often domain compromise when the host is a DC. The coercing "
                  "function itself was not called." % (host, proto, pipes, " without any credentials" if anon else
                                                        (" (unauthenticated bind over TCP; whether the call itself needs an "
                                                         "account was not tested)" if tcp_only else " with a domain account"), tech))
        findings.append(core.Finding(host, 445, "coerce-" + fam, "%s reachable%s (%s)" % (proto, " anonymously" if anon else "", tech),
                                     SEVERITY[fam][0 if anon else 1], detail,
                                     {"technique": tech, "pipes": [i.pipe for i, lbl in items if lbl != "tcp"], "anonymous": anon,
                                      "tcp": tcp_only or any(lbl == "tcp" for _, lbl in items)}, REMEDIATION[fam]))
    if webclient:
        findings.append(core.Finding(host, 445, "coerce-webclient", "WebClient service running (HTTP coercion)", "medium",
                                     "The WebClient (WebDAV) service is running on %s. Coerced authentication can be sent over HTTP, "
                                     "which is not protected by SMB signing and can be relayed to LDAP / AD CS." % host,
                                     {"pipe": WEBCLIENT_PIPE}, "Disable the WebClient service where WebDAV is not needed."))
    return rows, findings


async def run(args) -> int:
    targets = core.build_targets(args, services=("smb", "microsoft-ds"), ports=(445,))
    hosts = list(dict.fromkeys(t.host for t in targets))
    report = core.Report("coercionsurface", __version__, targets=len(hosts))
    res = await core.run_all(hosts, functools.partial(audit, args=args), args.concurrency, args.rate, args.quiet, "hosts")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    if args.reachable_only:
        report.results = [r for r in report.results if r["status"] in ("reachable", "running")]
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("interface", "INTERFACE"), ("technique", "TECHNIQUE"), ("status", "STATUS"), ("session", "SESSION"),
           ("detail", "DETAIL")]


def parser():
    p = core.base_parser("coercionsurface", "Authentication-coercion surface: MS-RPRN, MS-EFSR, MS-DFSNM, MS-FSRVP, MS-EVEN and the "
                         "WebClient service — by pipe open and RPC bind only, nothing is triggered.", __version__,
                         epilog="examples:\n  coercionsurface 10.0.0.10 10.0.0.11\n"
                                "  coercionsurface --from hosts.json -u alice -p 'Summer2026!' -d CORP --reachable-only -o coerce.json")
    a = p.add_argument_group("credentials (optional)")
    a.add_argument("-u", "--user", help="domain user (adds an authenticated session)")
    a.add_argument("-p", "--password")
    a.add_argument("-d", "--domain", default="")
    a.add_argument("-H", "--hashes", help="NT hash instead of a password")
    g = p.add_argument_group("options")
    g.add_argument("--only", nargs="+", choices=("rprn", "efsr", "dfsnm", "fsrvp", "even"), help="test only these interfaces")
    g.add_argument("--reachable-only", action="store_true", help="table shows only reachable interfaces / running WebClient")
    g.add_argument("--smb-port", type=int, default=445)
    g.add_argument("--tcp", action="store_true", help="also bind the interfaces on their TCP endpoints (endpoint mapper), not only "
                   "when SMB is unreachable")
    g.add_argument("--no-tcp", action="store_true", help="never use the endpoint mapper / TCP endpoints")
    g.add_argument("--epm-port", type=int, default=135)
    p.set_defaults(timeout=5.0, concurrency=16)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
