import argparse
import struct

from coercionsurface import _smb as smb
from coercionsurface import cli


def bind_ack(result=0, reason=0, sec=b"\\PIPE\\spoolss\x00"):
    body = struct.pack("<HHI", 4280, 4280, 0x1234) + struct.pack("<H", len(sec)) + sec
    pad = (4 - (16 + len(body)) % 4) % 4
    body += b"\x00" * pad + struct.pack("<B3x", 1) + struct.pack("<HH", result, reason) + b"\x00" * 20
    return struct.pack("<BBBBIHHI", 5, 0, 12, 3, 0x10, 16 + len(body), 0, 1) + body


class FakeSMB:
    """pipes: {name: 'accept' | 'reject' | 'denied'}; anything else -> STATUS_OBJECT_NAME_NOT_FOUND."""

    def __init__(self, pipes):
        self.pipes = pipes
        self.calls = []

    def tree_connect(self, share):
        return argparse.Namespace(tree_id=1)

    def open_pipe(self, tid, name):
        mode = self.pipes.get(name)
        if mode is None:
            raise smb.SMBError(0xC0000034, "open")
        if mode == "denied":
            raise smb.SMBError(0xC0000022, "open")
        self.calls.append(("open", name))
        return name.encode()

    def transceive(self, tid, fid, data):
        assert data[2] == 11, "only bind PDUs may be sent"
        self.calls.append(("bind", fid.decode()))
        return bind_ack(0) if self.pipes[fid.decode()] == "accept" else bind_ack(2, 1)

    def close_file(self, tid, fid):
        pass

    def close(self):
        pass


def args(**kw):
    a = argparse.Namespace(user=None, password=None, domain="", hashes=None, smb_port=445, timeout=1, only=None, tcp=False, no_tcp=True, epm_port=135)
    a.__dict__.update(kw)
    return a


def test_bind_result_parsing():
    assert smb.bind_result(bind_ack(0)) == (True, "accepted")
    ok, why = smb.bind_result(bind_ack(2, 1))
    assert not ok and "abstract syntax" in why
    assert smb.bind_result(b"\x05\x00\x0d" + b"\x00" * 20) == (False, "bind_nak")
    assert smb.bind_result(b"") == (False, "empty response")


def test_anonymous_spooler_and_webclient(monkeypatch):
    fake = FakeSMB({"spoolss": "accept", "lsarpc": "reject", "netdfs": "denied", cli.WEBCLIENT_PIPE: "accept"})
    monkeypatch.setattr(cli, "connect", lambda host, a, label: fake)
    rows, findings = cli.audit("10.0.0.5", args())
    by = {f.check: f for f in findings}
    assert by["coerce-rprn"].severity == "high" and by["coerce-rprn"].evidence["anonymous"]
    assert "coerce-efsr" not in by and "coerce-dfsnm" not in by
    assert by["coerce-webclient"].severity == "medium"
    status = {r["interface"]: r["status"] for r in rows}
    assert status["MS-EFSR on \\pipe\\lsarpc"] == "bind rejected"
    assert status["MS-DFSNM (DFS Namespace)"] == "access denied"
    assert status["MS-FSRVP (File Server VSS Agent)"] == "not present"
    assert all(kind in ("open", "bind") for kind, _ in fake.calls)  # never a request PDU


def test_authenticated_only_is_medium(monkeypatch):
    sessions = {"anonymous": FakeSMB({}), "user": FakeSMB({"efsrpc": "accept", "lsarpc": "accept"})}
    monkeypatch.setattr(cli, "connect", lambda host, a, label: sessions[label])
    rows, findings = cli.audit("10.0.0.5", args(user="alice", password="x"))
    f = next(f for f in findings if f.check == "coerce-efsr")
    assert f.severity == "medium" and f.evidence["pipes"] == ["efsrpc", "lsarpc"]
    assert next(r for r in rows if r["interface"] == "MS-EFSR on \\pipe\\efsrpc")["session"] == "user"


def test_only_filter_and_even_severity(monkeypatch):
    monkeypatch.setattr(cli, "connect", lambda host, a, label: FakeSMB({"eventlog": "accept", "spoolss": "accept"}))
    rows, findings = cli.audit("10.0.0.5", args(only=["even"]))
    assert [f.check for f in findings] == ["coerce-even"] and findings[0].severity == "medium"


def test_unreachable_host(monkeypatch):
    monkeypatch.setattr(cli, "connect", lambda host, a, label: None)
    assert cli.audit("10.0.0.5", args()) is None


# --- final pass: interfaces on their TCP endpoints (endpoint mapper) -------------------------------------------------------
from coercionsurface import _epm as epm


EFSRPC_ROW = next(i.name for i in cli.IFACES if i.key == "efsr-efsrpc")
LSARPC_ROW = next(i.name for i in cli.IFACES if i.key == "efsr-lsarpc")


def test_tcp_endpoints_when_smb_unreachable(monkeypatch):
    eps = [epm.Endpoint(cli.EFSRPC_UUID, "1.0", "", ["tcp/49667"]),
           epm.Endpoint("12345678-1234-abcd-ef00-0123456789ab", "1.0", "", ["tcp/49670"])]
    monkeypatch.setattr(epm, "dump", lambda host, port, timeout: eps)

    class Bind:
        def __init__(self, host, port, uuid, major, minor, timeout):
            self.ok, self.why = (port == 49667), ("accepted" if port == 49667 else "provider rejection (reason 2)")

        def close(self):
            pass
    monkeypatch.setattr(epm, "TCPRPC", Bind)
    monkeypatch.setattr(cli, "connect", lambda host, a, label: None)
    rows, findings = cli.audit("10.0.0.5", args(no_tcp=False))
    by = {r["interface"]: r for r in rows}
    assert by[EFSRPC_ROW]["status"] == "reachable" and by[EFSRPC_ROW]["session"] == "tcp"
    assert by["MS-RPRN (Print Spooler)"]["status"] == "bind rejected"
    assert LSARPC_ROW not in by
    f = {x.check: x for x in findings}
    assert set(f) == {"coerce-efsr"} and f["coerce-efsr"].severity == "medium" and f["coerce-efsr"].evidence["tcp"]
    assert cli.audit("10.0.0.5", args(no_tcp=True)) is None
