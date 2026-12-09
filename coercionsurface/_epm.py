"""DCE/RPC endpoint mapper client (MS-RPCE / C706 ept_lookup over ncacn_ip_tcp port 135), unauthenticated."""
from __future__ import annotations

import socket
import struct
import uuid
from dataclasses import dataclass, field

EPM_UUID = "e1af8308-5d1f-11c9-91a4-08002b14a0fa"
NDR_UUID = "8a885d04-1ceb-11c9-9fe8-08002b104860"
EPT_S_NOT_REGISTERED = 0x16C9A0D6

KNOWN = {  # uuid -> (short name, description, role / risk tag)
    "12345678-1234-abcd-ef00-0123456789ab": ("MS-RPRN", "Print Spooler", "coercion"),
    "76f03f96-cdfd-44fc-a22c-64950a001209": ("MS-PAR", "Print Spooler (async)", "coercion"),
    "c681d488-d850-11d0-8c52-00c04fd90f7e": ("MS-EFSR", "Encrypting File System (lsarpc)", "coercion"),
    "df1941c5-fe89-4e79-bf10-463657acf44d": ("MS-EFSR", "Encrypting File System (efsrpc)", "coercion"),
    "4fc742e0-4a10-11cf-8273-00aa004ae673": ("MS-DFSNM", "DFS Namespace management", "coercion"),
    "a8e0653c-2744-4389-a61d-7373df8b2292": ("MS-FSRVP", "File Server VSS Agent", "coercion"),
    "82273fdc-e32a-18c3-3f78-827929dc23ea": ("MS-EVEN", "EventLog (legacy)", "coercion"),
    "f6beaff7-1e19-4fbb-9f8f-b89e2018337c": ("MS-EVEN6", "EventLog", ""),
    "86d35949-83c9-4044-b424-db363231fd0c": ("MS-TSCH", "Task Scheduler (ITaskSchedulerService)", "remote-exec"),
    "378e52b0-c0a9-11cf-822d-00aa0051e40f": ("MS-TSCH", "Task Scheduler (SASec)", "remote-exec"),
    "1ff70682-0a51-30e8-076d-740be8cee98b": ("MS-TSCH", "Task Scheduler (ATSvc)", "remote-exec"),
    "367abb81-9844-35f1-ad32-98f038001003": ("MS-SCMR", "Service Control Manager", "remote-exec"),
    "338cd001-2244-31f1-aaaa-900038001003": ("MS-RRP", "Remote Registry", "remote-exec"),
    "12345778-1234-abcd-ef00-0123456789ab": ("MS-LSAT", "LSA (lsarpc)", ""),
    "12345778-1234-abcd-ef00-0123456789ac": ("MS-SAMR", "Security Account Manager", ""),
    "12345678-1234-abcd-ef00-01234567cffb": ("MS-NRPC", "Netlogon", "dc"),
    "e3514235-4b06-11d1-ab04-00c04fc2dcd2": ("MS-DRSR", "Directory Replication (DRSUAPI)", "dc"),
    "3919286a-b10c-11d0-9ba8-00c04fd92ef5": ("MS-DSSP", "Directory Services Setup", "dc"),
    "50abc2a4-574d-40b3-9d66-ee4fd5fba076": ("MS-DNSP", "DNS Server management", "dns"),
    "91ae6020-9e3c-11cf-8d7c-00aa00c091be": ("MS-ICPR", "Certificate Services request (ICertPassage)", "ca"),
    "d99e6e70-fc88-11d0-b498-00a0c90312f3": ("MS-CSRA", "Certificate Services (ICertRequestD)", "ca"),
    "6bffd098-a112-3610-9833-46c3f87e345a": ("MS-WKST", "Workstation service", ""),
    "4b324fc8-1670-01d3-1278-5a47bf6ee188": ("MS-SRVS", "Server service", ""),
    "99fcfec4-5260-101b-bbcb-00aa0021347a": ("MS-DCOM", "DCOM IObjectExporter", ""),
    "4d9f4ab8-7d1c-11cf-861e-0020af6e7c57": ("MS-DCOM", "DCOM IActivation", ""),
    "000001a0-0000-0000-c000-000000000046": ("MS-DCOM", "DCOM IRemoteSCMActivator", ""),
    "894de0c0-0d55-11d3-a322-00c04fa321a1": ("MS-RSP", "Remote Shutdown", ""),
    "6b5bdd1e-528c-422c-af8c-a4079be4fe48": ("MS-FASP", "Firewall and Advanced Security", ""),
    "897e2e5f-93f3-4376-9c9c-fd2277495c27": ("MS-FRS2", "DFS Replication", "dc"),
    "f5cc59b4-4264-101a-8c59-08002b2f8426": ("MS-FRS1", "File Replication Service", "dc"),
    "a4f1db00-ca47-1067-b31f-00dd010662da": ("MS-OXCRPC", "Exchange (EMSMDB)", "exchange"),
    "1544f5e0-613c-11d1-93df-00c04fd7bd09": ("MS-OXABREF", "Exchange address book referral", "exchange"),
    "5a7b91f8-ff00-11d0-a9b2-00c04fb6e6fc": ("MS-MSRP", "Messenger", ""),
    "8d0ffe72-d252-11d0-bf8f-00c04fd9126b": ("MS-CRYPT", "Crypto services (IKeySvc)", ""),
    "12b81e99-f207-4a4c-85d3-77b42f76fd14": ("MS-SECLOGON", "Secondary Logon", ""),
    "c9ac6db5-82b7-4e55-ae8a-e464ed7b4277": ("MS-SAMS", "Server-side SAM / IIS", ""),
    "0767a036-0d22-48aa-ba69-b619480f38cb": ("MS-PCQ", "Performance counters", ""),
    "d95afe70-a6d5-4259-822e-2c84da1ddb0d": ("MS-RSP", "Windows shutdown (WindowsShutdown)", ""),
    "2f59a331-bf7d-48cb-9ec5-7c090d76e8b8": ("MS-LREC", "Live remote event capture", ""),
    "3dde7c30-165d-11d1-ab8f-00805f14db40": ("MS-BKRP", "BackupKey (DPAPI)", "dc"),
    "afa8bd80-7d8a-11c9-bef4-08002b102989": ("MGMT", "RPC remote management", ""),
    "e1af8308-5d1f-11c9-91a4-08002b14a0fa": ("EPM", "Endpoint mapper", ""),
}


def tower(iface: str, major: int, minor: int, proto: int, rhs: bytes) -> bytes:
    """Builds a protocol tower (used by tests and fakes)."""
    floors = [(b"\x0d" + uuid.UUID(iface).bytes_le + struct.pack("<H", major), struct.pack("<H", minor)),
              (b"\x0d" + uuid.UUID(NDR_UUID).bytes_le + struct.pack("<H", 2), struct.pack("<H", 0)),
              (b"\x0b", struct.pack("<H", 0)), (bytes([proto]), rhs), (b"\x09", b"\x00\x00\x00\x00")]
    out = struct.pack("<H", len(floors))
    for lhs, r in floors:
        out += struct.pack("<H", len(lhs)) + lhs + struct.pack("<H", len(r)) + r
    return out

PROTO = {0x07: "tcp", 0x08: "udp", 0x09: "ip", 0x0F: "np", 0x10: "lrpc", 0x11: "netbios", 0x1F: "http", 0x0B: "ncacn", 0x0C: "ncadg",
         0x0D: "uuid"}


@dataclass
class Endpoint:
    uuid: str
    version: str
    annotation: str = ""
    bindings: list = field(default_factory=list)   # "tcp/49667", "np/\\pipe\\lsass", "http/593", "lrpc/..."

    @property
    def name(self) -> str:
        return KNOWN.get(self.uuid, ("", "", ""))[0]

    @property
    def description(self) -> str:
        return KNOWN.get(self.uuid, ("", self.annotation, ""))[1] or self.annotation

    @property
    def tag(self) -> str:
        return KNOWN.get(self.uuid, ("", "", ""))[2]


def bind_pdu(iface: str, major: int, minor: int = 0, call_id: int = 1) -> bytes:
    ctx = struct.pack("<HBB", 0, 1, 0) + uuid.UUID(iface).bytes_le + struct.pack("<HH", major, minor) + \
        uuid.UUID(NDR_UUID).bytes_le + struct.pack("<I", 2)
    body = struct.pack("<HHIB3x", 4280, 4280, 0, 1) + ctx
    return struct.pack("<BBBBIHHI", 5, 0, 11, 3, 0x10, 16 + len(body), 0, call_id) + body


def request_pdu(opnum: int, stub: bytes, call_id: int) -> bytes:
    return struct.pack("<BBBBIHHIIHH", 5, 0, 0, 3, 0x10, 24 + len(stub), 0, call_id, len(stub), 0, opnum) + stub


def lookup_stub(handle: bytes, max_ents: int = 200) -> bytes:
    # inquiry_type RPC_C_EP_ALL_ELTS, object NULL, Ifid NULL, vers_option RPC_C_VERS_ALL, entry_handle, max_ents
    return struct.pack("<IIII", 0, 0, 0, 1) + handle + struct.pack("<I", max_ents)


def parse_tower(t: bytes) -> tuple[str, str, list]:
    """(uuid, version, [binding strings])."""
    n = struct.unpack_from("<H", t, 0)[0]
    p, floors = 2, []
    for _ in range(n):
        ll = struct.unpack_from("<H", t, p)[0]
        lhs = t[p + 2:p + 2 + ll]
        p += 2 + ll
        rl = struct.unpack_from("<H", t, p)[0]
        rhs = t[p + 2:p + 2 + rl]
        p += 2 + rl
        floors.append((lhs, rhs))
    if not floors or floors[0][0][:1] != b"\x0d":
        return "", "", []
    iface = str(uuid.UUID(bytes_le=floors[0][0][1:17]))
    major = struct.unpack_from("<H", floors[0][0], 17)[0]
    minor = struct.unpack_from("<H", floors[0][1], 0)[0] if len(floors[0][1]) >= 2 else 0
    binds = []
    for lhs, rhs in floors[3:]:
        proto = lhs[0] if lhs else -1
        kind = PROTO.get(proto, "0x%02x" % proto)
        if proto in (0x07, 0x08, 0x1F) and len(rhs) >= 2:
            binds.append("%s/%d" % (kind, struct.unpack(">H", rhs[:2])[0]))
        elif proto in (0x0F, 0x10, 0x11):
            binds.append("%s/%s" % (kind, rhs.rstrip(b"\x00").decode("latin-1")))
    return iface, "%d.%d" % (major, minor), binds


def parse_lookup(stub: bytes) -> tuple[bytes, list[Endpoint], int]:
    """(next entry_handle, endpoints, status) from an ept_lookup response stub."""
    handle = stub[0:20]
    num = struct.unpack_from("<I", stub, 20)[0]
    p = 24
    _max, _off, actual = struct.unpack_from("<III", stub, p)
    p += 12
    heads = []
    for _ in range(actual):
        obj = stub[p:p + 16]
        ref = struct.unpack_from("<I", stub, p + 16)[0]
        p += 20
        _off2, alen = struct.unpack_from("<II", stub, p)
        p += 8
        ann = stub[p:p + alen].rstrip(b"\x00").decode("latin-1", "replace")
        p += alen
        p += (4 - p % 4) % 4
        heads.append((obj, ref, ann))
    eps = []
    for _obj, ref, ann in heads:
        if not ref:
            continue
        tlen = struct.unpack_from("<I", stub, p)[0]
        p += 8  # tower_length + conformance max_count
        tower = stub[p:p + tlen]
        p += tlen
        p += (4 - p % 4) % 4
        try:
            iface, ver, binds = parse_tower(tower)
        except (struct.error, ValueError):
            continue
        if iface:
            eps.append(Endpoint(iface, ver, ann, binds))
    status = struct.unpack_from("<I", stub, len(stub) - 4)[0]
    del num
    return handle, eps, status


def _recv_pdu(s: socket.socket) -> bytes:
    hdr = b""
    while len(hdr) < 16:
        chunk = s.recv(16 - len(hdr))
        if not chunk:
            raise ConnectionError("RPC connection closed")
        hdr += chunk
    frag = struct.unpack_from("<H", hdr, 8)[0]
    body = b""
    while len(body) < frag - 16:
        chunk = s.recv(frag - 16 - len(body))
        if not chunk:
            raise ConnectionError("RPC connection closed")
        body += chunk
    return hdr + body


def _call(s: socket.socket, pdu: bytes) -> bytes:
    """Sends a request and reassembles a (possibly fragmented) response; returns the stub."""
    s.sendall(pdu)
    stub = b""
    while True:
        r = _recv_pdu(s)
        ptype, flags = r[2], r[3]
        if ptype == 3:
            raise ConnectionError("RPC fault 0x%08x" % struct.unpack_from("<I", r, 24)[0])
        if ptype != 2:
            raise ConnectionError("unexpected PDU type %d" % ptype)
        auth_len = struct.unpack_from("<H", r, 10)[0]
        end = len(r) - (auth_len + 8 if auth_len else 0)
        stub += r[24:end]
        if flags & 0x02:  # last fragment
            return stub


def dump(host: str, port: int = 135, timeout: float = 5.0, limit: int = 2000) -> list[Endpoint]:
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall(bind_pdu(EPM_UUID, 3))
        ack = _recv_pdu(s)
        if ack[2] != 12:
            raise ConnectionError("endpoint mapper bind rejected")
        handle, out, call = b"\x00" * 20, [], 2
        while len(out) < limit:
            stub = _call(s, request_pdu(2, lookup_stub(handle), call))
            call += 1
            handle, eps, status = parse_lookup(stub)
            out += eps
            if status != 0 or handle == b"\x00" * 20 or not eps:
                break
        return out


def merge(eps: list[Endpoint]) -> list[Endpoint]:
    """One entry per (uuid, version) with all bindings and the first non-empty annotation."""
    by: dict = {}
    for e in eps:
        k = (e.uuid, e.version)
        if k not in by:
            by[k] = Endpoint(e.uuid, e.version, e.annotation, [])
        m = by[k]
        m.annotation = m.annotation or e.annotation
        for b in e.bindings:
            if b not in m.bindings:
                m.bindings.append(b)
    return list(by.values())


# --- unauthenticated ncacn_ip_tcp client (for interfaces reached through the endpoint mapper) -------------------------

def bind_ack_result(pdu: bytes) -> tuple[bool, str]:
    """(accepted, reason) from a bind_ack (12) / bind_nak (13) PDU."""
    if len(pdu) < 24:
        return False, "short PDU"
    if pdu[2] == 13:
        return False, "bind_nak (reason %d)" % struct.unpack_from("<H", pdu, 16)[0]
    if pdu[2] != 12:
        return False, "PDU type %d" % pdu[2]
    sec_len = struct.unpack_from("<H", pdu, 24)[0]
    p = 26 + sec_len
    p += (-p) % 4
    if p + 8 > len(pdu):
        return False, "short bind_ack"
    result, reason = struct.unpack_from("<HH", pdu, p + 4)
    return (result == 0), ("accepted" if result == 0 else "provider rejection (reason %d)" % reason)


class TCPRPC:
    """One interface bound on a TCP endpoint, no authentication (auth level NONE)."""

    def __init__(self, host: str, port: int, iface: str, major: int, minor: int = 0, timeout: float = 5.0):
        self.s = socket.create_connection((host, port), timeout=timeout)
        self.s.settimeout(timeout)
        self.call_id = 1
        self.s.sendall(bind_pdu(iface, major, minor, self.call_id))
        self.ok, self.why = bind_ack_result(_recv_pdu(self.s))

    def call(self, opnum: int, stub: bytes) -> bytes:
        self.call_id += 1
        return _call(self.s, request_pdu(opnum, stub, self.call_id))

    def close(self) -> None:
        try:
            self.s.close()
        except OSError:
            pass


def tcp_ports(host: str, iface: str, timeout: float = 5.0, port: int = 135, eps: list | None = None) -> list[int]:
    """TCP ports the endpoint mapper lists for one interface uuid (empty when it is not registered on TCP)."""
    eps = dump(host, port, timeout) if eps is None else eps
    out = []
    for e in eps:
        if e.uuid.lower() != iface.lower():
            continue
        for b in e.bindings:
            if b.startswith("tcp/") and b[4:].isdigit() and int(b[4:]) not in out:
                out.append(int(b[4:]))
    return out
