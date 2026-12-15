#!/usr/bin/env python3
"""MosVM unit tests — pure helpers + API smoke against a throwaway instance.

Run: python3 tests/test_mosvm.py   (or pytest)
No real Mint host, no real credentials: SSH paths are tested for command
construction/validation only.
"""
import json, os, sys, tempfile, threading, time, urllib.request, urllib.error
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("MOSVM_DATA", tempfile.mkdtemp(prefix="mosvm-test-"))
os.environ.setdefault("MOSVM_HTTPS_PORT", "0")
import app  # noqa: E402

PASS = []
def check(name, cond, extra=""):
    PASS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (f" {extra}" if extra and not cond else ""))
    assert cond, name

VMX = '''.encoding = "UTF-8"
config.version = "8"
virtualHW.version = "19"
displayName = "Ubuntu Server 24.04"
guestOS = "ubuntu-64"
memsize = "4096"
numvcpus = "2"
firmware = "efi"
ethernet0.present = "TRUE"
ethernet0.connectionType = "nat"
ethernet0.virtualDev = "e1000e"
scsi0:0.present = "TRUE"
scsi0:0.fileName = "Ubuntu Server 24.04.vmdk"
RemoteDisplay.vnc.enabled = "TRUE"
RemoteDisplay.vnc.port = "5901"
'''

def test_parse_vmx():
    d = app.parse_vmx(VMX)
    check("parse displayName", d.get("displayname") == "Ubuntu Server 24.04")
    check("parse memsize", str(d.get("memsize")) == "4096")
    check("parse connectionType", d.get("ethernet0.connectiontype") == "nat")

def test_set_vmx_keys():
    out = app.set_vmx_keys(VMX, {"memsize": "8192", "numvcpus": "4",
                                 "RemoteDisplay.vnc.password": "s3cret"})
    d = app.parse_vmx(out)
    check("set memsize", str(d.get("memsize")) == "8192")
    check("set numvcpus", str(d.get("numvcpus")) == "4")
    check("add new key", d.get("remotedisplay.vnc.password") == "s3cret")
    check("no duplicate memsize", out.lower().count("memsize") == 1)

def test_build_vmx():
    text = app.build_vmx(name="Lab VM 01", guest_os="ubuntu-64", vcpus=2,
                         ram_mb=4096, disk_file="Lab VM 01.vmdk",
                         firmware="efi", network="bridged")
    d = app.parse_vmx(text)
    check("build displayName", d.get("displayname") == "Lab VM 01")
    check("build hw version conservative", str(d.get("virtualhw.version")) in ("19", "20"))
    check("build firmware", d.get("firmware") == "efi")

def test_validation():
    check("valid name", app.valid_vm_name("Ubuntu-24.04_Lab 01"))
    check("reject slash name", not app.valid_vm_name("../evil"))
    check("reject semicolon name", not app.valid_vm_name("vm; rm -rf /"))
    check("reject empty name", not app.valid_vm_name(""))
    check("valid snapshot", app.valid_snapshot_name("pre-patch 2026-12-15"))
    check("reject snapshot injection", not app.valid_snapshot_name("x`id`"))

def test_vmrun_command_quoting():
    cmd = app.vmrun_command("start", "/home/you/vmware/Lab VM/Lab VM.vmx",
                            "/usr/bin/vmrun")
    s = cmd if isinstance(cmd, str) else " ".join(cmd)
    check("vmrun -T ws", "-T" in s and "ws" in s)
    check("vmrun nogui", "nogui" in s)
    if isinstance(cmd, str):
        check("path quoted", "'/home/you/vmware/Lab VM/Lab VM.vmx'" in s)

def test_secrets_roundtrip():
    token = app.encrypt_secret("correct horse battery staple")
    check("secret not plaintext", "correct horse" not in token)
    check("secret roundtrip", app.decrypt_secret(token) == "correct horse battery staple")
    check("empty secret", app.decrypt_secret(app.encrypt_secret("")) == "")

def test_password_hash():
    h = app.hash_password("a-very-long-password")
    check("hash not plaintext", "a-very-long" not in h)
    check("password verifies", app.check_password("a-very-long-password", h))
    check("wrong password rejected", not app.check_password("nope-nope-nope", h))

def test_rbac():
    check("super admin all", set(app.role_permissions("Super Admin")) == set(app.PERMISSIONS))
    check("readonly cannot operate", "vms.operate" not in app.role_permissions("Read-only"))
    check("operator can operate", "vms.operate" in app.role_permissions("Operator"))
    check("operator cannot manage users", "users.manage" not in app.role_permissions("Operator"))
    check("vm admin cannot manage users", "users.manage" not in app.role_permissions("VM Admin"))

def test_api_smoke():
    app.init_db()
    server = app.make_server("127.0.0.1", 0) if hasattr(app, "make_server") else None
    if server is None:
        from http.server import ThreadingHTTPServer
        server = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True); t.start()
    base = f"http://127.0.0.1:{port}"
    def req(method, path, body=None, cookie=None):
        r = urllib.request.Request(base + path, method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Content-Type": "application/json",
                     **({"Cookie": cookie} if cookie else {})})
        try:
            with urllib.request.urlopen(r, timeout=10) as resp:
                return resp.status, json.loads(resp.read() or b"{}"), resp.headers
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}"), e.headers
    try:
        s, b, _ = req("GET", "/healthz"); check("healthz", s == 200 and b.get("status") == "ok")
        s, b, _ = req("GET", "/api/status")
        check("setup required first run", b.get("setup_required") is True)
        s, b, h = req("POST", "/api/setup", {"username": "admin",
                       "password": "test-password-123", "display_name": "Test Admin"})
        check("setup creates admin", s in (200, 201), str(b))
        cookie = (h.get("Set-Cookie") or "").split(";")[0]
        check("session cookie set", "mosvm_session=" in cookie)
        s, b, _ = req("POST", "/api/setup", {"username": "second",
                       "password": "test-password-123"})
        check("second setup rejected", s >= 400)
        s, b, _ = req("GET", "/api/overview", cookie=cookie)
        check("overview ok", s == 200 and "counts" in b and "vms" in b)
        check("no demo VMs seeded", b["counts"]["total"] == 0 and b["vms"] == [])
        host = b["host"]
        check("host prefilled address", host["address"] == "192.168.1.10")
        check("host prefilled user", host["ssh_user"] == "youruser")
        check("host prefilled vm folder",
              host["vm_folder"] == "/home/you/vmware")
        check("host not configured yet", not host["configured"])
        check("no secrets in overview", "password" not in json.dumps(host).lower()
              or host.get("has_password") is False)
        s, b, _ = req("GET", "/api/overview")
        check("unauth overview rejected", s in (401, 403))
        s, b, _ = req("POST", "/api/host/refresh", {}, cookie=cookie)
        check("refresh without host config rejected", s >= 400)
        s, b, _ = req("POST", "/api/reports/preview",
                      {"template": "inventory", "filters": {}}, cookie=cookie)
        check("report preview", s == 200 and "columns" in b)
        s, b, _ = req("POST", "/api/login", {"username": "admin",
                                             "password": "wrong-password"})
        check("bad login rejected", s in (401, 403))
    finally:
        server.shutdown()

def test_folders():
    folder = "/home/you/vmware"
    check("root VM folder is folder name not Unfiled",
          app.derive_vm_folder(f"{folder}/Ubuntu/Ubuntu.vmx", folder) == "vmware")
    check("group folder derived",
          app.derive_vm_folder(f"{folder}/Production/Web/Web.vmx", folder)
          == "Production")
    check("nested group folder derived",
          app.derive_vm_folder(f"{folder}/Lab/Network/Router/Router.vmx", folder)
          == "Lab/Network")
    vmls = '''
.index.itemCount = "5"
vmlist1.config = ""
vmlist1.DisplayName = "Production"
vmlist1.ParentID = "0"
vmlist1.ItemID = "10"
vmlist2.config = ""
vmlist2.DisplayName = "Servers"
vmlist2.ParentID = "10"
vmlist2.ItemID = "11"
vmlist3.config = "/home/you/vmware/Web/Web.vmx"
vmlist3.DisplayName = "Web"
vmlist3.ParentID = "11"
vmlist3.ItemID = "12"
vmlist4.config = "/home/you/vmware/Loose/Loose.vmx"
vmlist4.DisplayName = "Loose"
vmlist4.ParentID = "0"
vmlist4.ItemID = "13"
'''
    inv = app.parse_inventory_vmls(vmls)
    check("vmls folder path", inv.get(f"{folder}/Web/Web.vmx")
          == "Production/Servers", str(inv))
    check("inventory folder wins",
          app.derive_vm_folder(f"{folder}/Web/Web.vmx", folder, inv)
          == "Production/Servers")
    check("inventory root VM gets root folder",
          app.derive_vm_folder(f"{folder}/Loose/Loose.vmx", folder, inv)
          == "vmware")
    check("empty inventory safe", app.parse_inventory_vmls("") == {})

def test_refresh_enrichment_isolation():
    """A hung getGuestIPAddress/listSnapshots must not abort refresh."""
    import socket as _socket
    # ssh_exec timeout wording: command timeout, not connection timeout.
    class HangClient:
        def exec_command(self, command, timeout=None):
            raise _socket.timeout("timed out")
    try:
        app.ssh_exec(HangClient(), "/usr/bin/vmrun -T ws listSnapshots /x.vmx",
                     timeout=10)
        check("ssh_exec timeout raised", False)
    except app.SSHError as exc:
        check("ssh_exec command timeout wording",
              "command timed out after 10s" in str(exc), str(exc))
    # Isolated DB so the smoke test's empty state is untouched.
    old_db = app.DB_PATH
    app.DB_PATH = Path(tempfile.mkdtemp(prefix="mosvm-refresh-")) / "mosvm.db"
    folder = "/home/you/vmware"
    paths = [f"{folder}/VM {n}/VM {n}.vmx" for n in "ABCD"]
    def fake_exec(client, command, timeout=30):
        if "command -v vmrun" in command:
            return 0, "/usr/bin/vmrun\n", ""
        if "-iname '*.vmx'" in command:
            return 0, "\n".join(paths) + "\n", ""
        if "-iname '*.vmdk'" in command or "-iname '*.vmss'" in command:
            return 0, "", ""
        if "getGuestIPAddress" in command:
            if "VM A" in command:
                raise app.SSHError("SSH command timed out after 8s: "
                                   "/usr/bin/vmrun -T ws getGuestIPAddress")
            return 0, "10.0.0.50\n", ""
        if "listSnapshots" in command:
            if "VM C" in command:
                raise app.SSHError("SSH command timed out after 10s: "
                                   "/usr/bin/vmrun -T ws listSnapshots")
            return 0, "Total snapshots: 1\nsnap1\n", ""
        if command.strip().endswith("list"):
            return 0, "Total running VMs: 2\n" + "\n".join(paths[:2]) + "\n", ""
        if "/proc/loadavg" in command:
            return 0, ("0.50 0.40 0.30 1/100 123\n4\n"
                       "MemTotal: 16384000 kB\nMemFree: 4096000 kB\n"
                       "MemAvailable: 8192000 kB\nBuffers: 1000 kB\n"
                       "Cached: 2000 kB\n"
                       "/dev/sda1 100000000 50000000 50000000 50% /mnt\n"
                       "123456.00 654321.00\n"), ""
        return 0, "", ""
    orig = (app.ssh_connect, app.ssh_exec, app.sftp_read)
    try:
        app.init_db()
        with app.connect() as c:
            c.execute("UPDATE host_config SET configured=1,password_enc=? "
                      "WHERE id=1", (app.encrypt_secret("x"),))
            c.commit()
            app.ssh_connect = lambda cfg: (object(), "")
            app.ssh_exec = fake_exec
            app.sftp_read = lambda client, path: VMX
            result = app.refresh_host(c, {"username": "admin"})
            rows = c.execute("SELECT * FROM vms ORDER BY vmx_path").fetchall()
            host = app.get_host(c)
        check("refresh succeeds despite enrichment timeouts", result["ok"])
        check("all VMs imported", len(rows) == 4, str(len(rows)))
        check("found/running counts", result["found"] == 4
              and result["running"] == 2, str(result))
        check("warnings recorded", len(result["warnings"]) == 2,
              str(result["warnings"]))
        check("warning count in message", "2 enrichment warning" in result["message"])
        check("host stays connected", host["state"] == "connected"
              and not host["last_error"])
        check("host stats persisted early", host["mem_total_mb"] > 0
              and host["disk_total_gb"] > 0 and host["uptime_s"] > 0
              and host["last_seen"], str(dict(host)))
        check("healthy VM got IP + snapshots",
              rows[1]["ip"] == "10.0.0.50"
              and rows[1]["snapshot_count"] == 1)
        check("timed-out VM still present",
              rows[0]["state"] == "running"
              and rows[0]["ip_state"] == "Guest IP check timed out")
    finally:
        app.ssh_connect, app.ssh_exec, app.sftp_read = orig
        app.DB_PATH = old_db

def test_console_ws_rfb():
    # RFC6455 accept key (RFC example) + frame round-trip incl. masking,
    # fragmentation and a large payload.
    check("ws accept key", app.ws_accept_key("dGhlIHNhbXBsZSBub25jZQ==")
          == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
    def client_frame(payload, opcode=2, fin=True):
        mask = b"\x01\x02\x03\x04"
        header = bytearray([(0x80 if fin else 0) | opcode])
        n = len(payload)
        if n < 126: header.append(0x80 | n)
        elif n < 65536: header.append(0x80 | 126); header += n.to_bytes(2, "big")
        else: header.append(0x80 | 127); header += n.to_bytes(8, "big")
        return bytes(header) + mask + bytes(
            b ^ mask[i % 4] for i, b in enumerate(payload))
    dec = app.WSFrameDecoder()
    out = dec.feed(client_frame(b"hello"))
    check("ws masked frame", out == [(2, b"hello")], str(out))
    dec = app.WSFrameDecoder()
    out = dec.feed(client_frame(b"frag", fin=False)[:5])
    out += dec.feed(client_frame(b"frag", fin=False)[5:])
    out += dec.feed(client_frame(b"ment", opcode=0))
    check("ws fragmented frame", out == [(2, b"fragment")], str(out))
    big = bytes(range(256)) * 300
    dec = app.WSFrameDecoder()
    out = dec.feed(client_frame(big))
    check("ws large frame", out == [(2, big)])
    check("ws server frame", app.ws_encode_frame(b"hi", 2) == b"\x82\x02hi")
    # RFB handshake against a fake VNC server (VNC auth + None).
    import socket as _s, threading as _t
    def fake_server(sock, security):
        sock.sendall(b"RFB 003.008\n")
        assert sock.recv(12) == b"RFB 003.008\n"
        sock.sendall(bytes([1, security]))
        assert sock.recv(1) == bytes([security])
        if security == 2:
            challenge = bytes(range(16))
            sock.sendall(challenge)
            resp = sock.recv(16)
            assert resp == app.vnc_auth_response("secretpw", challenge), resp
        sock.sendall((0).to_bytes(4, "big"))
    for security, pw in ((2, "secretpw"), (1, "")):
        a, b = _s.socketpair()
        t = _t.Thread(target=fake_server, args=(b, security), daemon=True)
        t.start()
        banner, sec = app.rfb_server_handshake(a, pw)
        check(f"rfb handshake security {security}",
              banner == "RFB 003.008" and sec in ("vnc-auth", "none"))
        a.close(); b.close(); t.join(timeout=5)
    # Console tokens are one-time and bound to user+VM.
    tok = app.issue_console_token(1, 7)
    check("console token wrong vm rejected",
          not app.consume_console_token(tok, 1, 8))
    tok = app.issue_console_token(1, 7)
    check("console token ok once", app.consume_console_token(tok, 1, 7)
          and not app.consume_console_token(tok, 1, 7))

def test_console_preflight():
    # VNC enabled + running but nothing listening (enabled after the VM
    # had already powered on; guest restart does not reload the .vmx).
    class FakeTransport:
        def open_channel(self, *a, **k):
            raise Exception("ChannelException(2, 'Connect failed')")
    class FakeClient:
        def get_transport(self): return FakeTransport()
        def close(self): pass
    orig_connect, orig_host = app.ssh_connect, app.require_host
    app.ssh_connect = lambda cfg: (FakeClient(), "SHA256:test")
    app.require_host = lambda c: (None, {"address": "192.0.2.10"})
    try:
        vm = {"name": "Demo", "state": "running", "vnc_enabled": 1,
              "vnc_port": 5901}
        ok, detail = app.console_preflight(None, vm)
        check("console preflight refused not ok", not ok)
        check("console preflight explains power cycle",
              "full power off/on" in detail
              and "guest restart is not enough" in detail
              and "5901" in detail, detail)
        # Listening case: banner read succeeds.
        class FakeChannel:
            def settimeout(self, s): pass
            def recv(self, n): return b"RFB 003.008\n"[:n]
            def close(self): pass
        class FakeTransport2:
            def open_channel(self, *a, **k): return FakeChannel()
        class FakeClient2:
            def get_transport(self): return FakeTransport2()
            def close(self): pass
        app.ssh_connect = lambda cfg: (FakeClient2(), "SHA256:test")
        ok, detail = app.console_preflight(None, vm)
        check("console preflight listening ok", ok and "RFB" in detail)
        ok, detail = app.console_preflight(
            None, {"name": "Off", "state": "stopped", "vnc_enabled": 1,
                   "vnc_port": 5901})
        check("console preflight stopped vm", not ok and "not running" in detail)
    finally:
        app.ssh_connect, app.require_host = orig_connect, orig_host
    check("power_cycle action registered", "power_cycle" in app.VM_ACTIONS)

if __name__ == "__main__":
    test_parse_vmx(); test_set_vmx_keys(); test_build_vmx(); test_validation()
    test_vmrun_command_quoting(); test_secrets_roundtrip(); test_password_hash()
    test_rbac(); test_api_smoke(); test_folders()
    test_refresh_enrichment_isolation(); test_console_ws_rfb()
    test_console_preflight()
    failed = [n for n, ok in PASS if not ok]
    print(f"\n{len(PASS) - len(failed)}/{len(PASS)} checks passed")
    sys.exit(1 if failed else 0)
