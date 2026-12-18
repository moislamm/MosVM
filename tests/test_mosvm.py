#!/usr/bin/env python3
"""MosVM unit tests — pure helpers + API smoke against a throwaway instance.

Run: python3 tests/test_mosvm.py   (or pytest)
No real Workstation host, no real credentials: SSH paths are tested for command
construction/validation only.
"""
import json, os, sys, tempfile, threading, time, urllib.request, urllib.error
from pathlib import Path
from datetime import datetime, timedelta, timezone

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
    cmd = app.vmrun_command("start", "/home/you/VMWare/Lab VM/Lab VM.vmx",
                            "/usr/bin/vmrun")
    s = cmd if isinstance(cmd, str) else " ".join(cmd)
    check("vmrun -T ws", "-T" in s and "ws" in s)
    check("vmrun nogui", "nogui" in s)
    if isinstance(cmd, str):
        check("path quoted", "'/home/you/VMWare/Lab VM/Lab VM.vmx'" in s)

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
              host["vm_folder"] == "/home/you/VMWare")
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
    folder = "/home/you/VMWare"
    check("root VM folder is VMWare not Unfiled",
          app.derive_vm_folder(f"{folder}/Ubuntu/Ubuntu.vmx", folder) == "VMWare")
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
vmlist3.config = "/home/you/VMWare/Web/Web.vmx"
vmlist3.DisplayName = "Web"
vmlist3.ParentID = "11"
vmlist3.ItemID = "12"
vmlist4.config = "/home/you/VMWare/Loose/Loose.vmx"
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
          == "VMWare")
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
    folder = "/home/you/VMWare"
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
            return 0, "192.168.1.50\n", ""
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
              rows[1]["ip"] == "192.168.1.50"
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

# ------------------------------------------------------------- 1.1.0 tests
def _fresh_db(prefix):
    old = app.DB_PATH
    app.DB_PATH = Path(tempfile.mkdtemp(prefix=prefix)) / "mosvm.db"
    app.init_db()
    return old

def test_migration_from_102():
    """A 1.0.2-shaped DB migrates losslessly: host, secret, user, VMs."""
    import sqlite3 as _sq
    old_db = app.DB_PATH
    tmp = Path(tempfile.mkdtemp(prefix="mosvm-mig-"))
    app.DB_PATH = tmp / "mosvm.db"
    try:
        raw = _sq.connect(app.DB_PATH)
        raw.executescript("""
        CREATE TABLE settings(k TEXT PRIMARY KEY, v TEXT NOT NULL DEFAULT '');
        CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
          display_name TEXT NOT NULL DEFAULT '', email TEXT NOT NULL DEFAULT '',
          password_hash TEXT NOT NULL DEFAULT '', role TEXT NOT NULL DEFAULT 'Read-only',
          active INTEGER NOT NULL DEFAULT 1, failed_logins INTEGER NOT NULL DEFAULT 0,
          locked_until INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT '',
          last_login TEXT NOT NULL DEFAULT '');
        CREATE TABLE host_config(id INTEGER PRIMARY KEY CHECK(id=1),
          address TEXT NOT NULL DEFAULT '', port INTEGER NOT NULL DEFAULT 22,
          ssh_user TEXT NOT NULL DEFAULT '', auth_method TEXT NOT NULL DEFAULT 'password',
          password_enc TEXT NOT NULL DEFAULT '', key_enc TEXT NOT NULL DEFAULT '',
          key_pass_enc TEXT NOT NULL DEFAULT '', vm_folder TEXT NOT NULL DEFAULT '',
          iso_folder TEXT NOT NULL DEFAULT '', vmrun_path TEXT NOT NULL DEFAULT '',
          workstation_version TEXT NOT NULL DEFAULT '',
          host_key_fingerprint TEXT NOT NULL DEFAULT '',
          state TEXT NOT NULL DEFAULT 'unknown', last_seen TEXT NOT NULL DEFAULT '',
          last_error TEXT NOT NULL DEFAULT '', cpu_pct REAL NOT NULL DEFAULT 0,
          mem_pct REAL NOT NULL DEFAULT 0, mem_total_mb INTEGER NOT NULL DEFAULT 0,
          mem_used_mb INTEGER NOT NULL DEFAULT 0, disk_pct REAL NOT NULL DEFAULT 0,
          disk_total_gb REAL NOT NULL DEFAULT 0, disk_free_gb REAL NOT NULL DEFAULT 0,
          uptime_s INTEGER NOT NULL DEFAULT 0, configured INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE vms(id INTEGER PRIMARY KEY, vmx_path TEXT UNIQUE NOT NULL,
          name TEXT NOT NULL DEFAULT '', guest_os TEXT NOT NULL DEFAULT '',
          state TEXT NOT NULL DEFAULT 'stopped', ip TEXT NOT NULL DEFAULT '',
          ip_state TEXT NOT NULL DEFAULT '', vcpus INTEGER NOT NULL DEFAULT 0,
          ram_mb INTEGER NOT NULL DEFAULT 0, disk_gb REAL NOT NULL DEFAULT 0,
          network TEXT NOT NULL DEFAULT '', firmware TEXT NOT NULL DEFAULT 'bios',
          folder TEXT NOT NULL DEFAULT '', tags TEXT NOT NULL DEFAULT '[]',
          owner TEXT NOT NULL DEFAULT '', critical INTEGER NOT NULL DEFAULT 0,
          template INTEGER NOT NULL DEFAULT 0, health TEXT NOT NULL DEFAULT 'unknown',
          snapshot_count INTEGER NOT NULL DEFAULT 0,
          snapshots_json TEXT NOT NULL DEFAULT '[]', notes TEXT NOT NULL DEFAULT '',
          vnc_enabled INTEGER NOT NULL DEFAULT 0, vnc_port INTEGER,
          vnc_password_enc TEXT NOT NULL DEFAULT '', last_seen TEXT NOT NULL DEFAULT '',
          missing INTEGER NOT NULL DEFAULT 0);
        """)
        secret = app.encrypt_secret("host-password-xyz")
        raw.execute("INSERT INTO users(username,role,password_hash) "
                    "VALUES('mo','Super Admin','hash')")
        raw.execute(
            "INSERT INTO host_config(id,address,port,ssh_user,auth_method,"
            "password_enc,vm_folder,iso_folder,workstation_version,state,"
            "disk_pct,uptime_s,configured) VALUES(1,'192.168.1.10',22,"
            "'youruser','password',?,'/home/you/VMWare',"
            "'/home/you/VMWare','','connected',95,"
            "123456,1)", (secret,))
        for n in range(16):
            raw.execute(
                "INSERT INTO vms(vmx_path,name,state,folder) VALUES(?,?,?,?)",
                (f"/home/you/VMWare/VM{n}/VM{n}.vmx",
                 f"VM{n}", "running" if n < 5 else "stopped", "Active"))
        raw.commit(); raw.close()
        app.init_db()
        app.init_db()  # idempotent
        with app.connect() as c:
            host = app.get_host(c)
            check("migration host seeded", host["id"] == 1
                  and host["address"] == "192.168.1.10"
                  and host["configured"] == 1 and host["is_primary"] == 1)
            check("migration secret preserved",
                  host["password_enc"] == secret)
            check("migration autostart off by default",
                  host["autostart_on_boot"] == 0)
            check("migration prev_uptime seeded (no false boot)",
                  host["prev_uptime_s"] == 123456)
            vms = c.execute("SELECT * FROM vms").fetchall()
            check("migration 16 VMs on host 1",
                  len(vms) == 16 and all(v["host_id"] == 1 for v in vms))
            check("migration VM autostart off",
                  all(v["autostart"] == 0 for v in vms))
            check("migration user preserved",
                  c.execute("SELECT role FROM users WHERE username='mo'")
                  .fetchone()[0] == "Super Admin")
            check("migration no schedules/policies by default",
                  c.execute("SELECT COUNT(*) FROM schedules").fetchone()[0] == 0
                  and c.execute("SELECT COUNT(*) FROM snapshot_policies")
                  .fetchone()[0] == 0)
            # Same vmx_path on a second host must now be allowed.
            c.execute("INSERT INTO hosts(name,address,ssh_user,configured) "
                      "VALUES('Host B','192.0.2.20','bob',1)")
            c.execute("INSERT INTO vms(host_id,vmx_path,name) VALUES(2,?,?)",
                      ("/home/you/VMWare/VM0/VM0.vmx", "VM0-B"))
            c.commit()
            check("multi-host same path allowed",
                  app.counts(c)["total"] == 17
                  and app.counts(c, 1)["total"] == 16
                  and app.counts(c, 2)["total"] == 1)
            # Disk at 95% must raise a critical alert on evaluation.
            app.evaluate_alerts(c)
            alert = c.execute("SELECT * FROM alerts WHERE alert_key="
                              "'host_disk_pct:1'").fetchone()
            check("disk 95% critical alert",
                  alert is not None and alert["severity"] == "critical"
                  and alert["status"] == "active")
    finally:
        app.DB_PATH = old_db

def test_cron():
    from datetime import datetime as _dt
    check("cron daily next",
          app.cron_next_run("30 2 * * *", _dt(2026, 12, 15, 1, 0))
          == _dt(2026, 12, 15, 2, 30))
    check("cron daily rolls over",
          app.cron_next_run("30 2 * * *", _dt(2026, 12, 15, 3, 0))
          == _dt(2026, 12, 16, 2, 30))
    check("cron weekdays skips weekend",
          app.cron_next_run("0 9 * * 1-5", _dt(2026, 12, 18, 10, 0))
          == _dt(2026, 12, 21, 9, 0))  # Fri -> Mon
    check("cron step", app.cron_next_run("*/15 * * * *",
          _dt(2026, 12, 15, 10, 7)) == _dt(2026, 12, 15, 10, 15))
    check("cron sunday 0 and 7",
          app.cron_matches("0 9 * * 0", _dt(2026, 12, 20, 9, 0))
          and app.cron_matches("0 9 * * 7", _dt(2026, 12, 20, 9, 0)))
    check("cron preset daily",
          app.cron_from_preset("daily", "02:30") == "30 2 * * *")
    check("cron preset weekly mon",
          app.cron_from_preset("weekly", "02:00", 0) == "0 2 * * 1")
    for bad in ("61 * * * *", "* * * *", "x * * * *", "0 25 * * *"):
        try:
            app.parse_cron(bad)
            check(f"cron rejects {bad}", False)
        except app.ApiError:
            check(f"cron rejects {bad}", True)

def test_scheduler_claim_no_double_run():
    old_db = _fresh_db("mosvm-sched-")
    try:
        with app.connect() as c:
            cur = c.execute(
                "INSERT INTO schedules(name,action,target_type,vm_id,cron,"
                "enabled) VALUES('s','start','vm',1,'0 9 * * *',1)")
            sid = cur.lastrowid
            c.commit()
            check("claim first wins", app.claim_schedule(c, sid, "2026-12-15T09:00"))
            check("claim second loses (no double-run)",
                  not app.claim_schedule(c, sid, "2026-12-15T09:00"))
            check("claim next minute wins",
                  app.claim_schedule(c, sid, "2026-12-15T09:01"))
    finally:
        app.DB_PATH = old_db

def test_retention_safety():
    check("prune candidates keep-N",
          app.prune_candidates(["a", "b", "c", "d"], 2) == ["a", "b", "c"])
    check("prune candidates none needed",
          app.prune_candidates(["a"], 7) == [])
    old_db = _fresh_db("mosvm-policy-")
    orig = app.execute_snapshot_op
    deleted, created = [], []
    def fake_op(c, user, vm, op, name, ip=""):
        (created if op == "create" else deleted).append(name)
        return {"ok": True, "message": "fake"}
    try:
        app.execute_snapshot_op = fake_op
        with app.connect() as c:
            c.execute("INSERT INTO vms(host_id,vmx_path,name,state,"
                      "snapshots_json,snapshot_count) VALUES(1,'/vm/a.vmx',"
                      "'A','stopped',?,4)",
                      (json.dumps([{"name": n} for n in
                                   ("auto-1", "auto-2", "auto-3",
                                    "auto-manual-keep")]),))
            vm_id = c.execute("SELECT id FROM vms").fetchone()[0]
            cur = c.execute(
                "INSERT INTO snapshot_policies(name,target_type,vm_id,"
                "frequency,time_hhmm,keep_n,name_prefix,enabled) VALUES"
                "('nightly','vm',?,'daily','02:00',2,'auto',1)", (vm_id,))
            pid = cur.lastrowid
            for n in ("auto-1", "auto-2", "auto-3"):
                c.execute("INSERT INTO policy_snapshots(policy_id,vm_id,"
                          "snapshot_name,created_at) VALUES(?,?,?,?)",
                          (pid, vm_id, n, f"2026-12-1{n[-1]}T02:00:00"))
            c.commit()
            policy = c.execute("SELECT * FROM snapshot_policies WHERE id=?",
                               (pid,)).fetchone()
            dry = app.run_snapshot_policy(
                c, policy, {"username": "admin"}, dry_run=True)
            check("policy dry-run creates nothing",
                  created == [] and deleted == [] and dry["dry_run"])
            check("policy dry-run prune preview",
                  dry["plan"][0]["prune"] == ["auto-1", "auto-2"])
            result = app.run_snapshot_policy(
                c, policy, {"username": "admin"})
            check("policy created one snapshot", len(created) == 1)
            check("policy pruned only tracked oldest",
                  deleted == ["auto-1", "auto-2"], str(deleted))
            check("manual snapshot never pruned",
                  "auto-manual-keep" not in deleted
                  and "auto-3" not in deleted)
            active = [r[0] for r in c.execute(
                "SELECT snapshot_name FROM policy_snapshots WHERE "
                "status='active' ORDER BY id").fetchall()]
            check("policy tracked active = keep_n",
                  len(active) == 2 and "auto-3" in active)
            check("policy run recorded",
                  c.execute("SELECT COUNT(*) FROM policy_runs")
                  .fetchone()[0] == 1)
    finally:
        app.execute_snapshot_op = orig
        app.DB_PATH = old_db

def test_alert_dedupe_cooldown():
    old_db = _fresh_db("mosvm-alerts-")
    sent = []
    orig_dispatch = app.dispatch_alert_notification
    try:
        app.dispatch_alert_notification = lambda aid: sent.append(aid)
        with app.connect() as c:
            # No channel configured: dispatch itself must be a no-op.
            app.dispatch_alert_notification = orig_dispatch
            aid = app.raise_alert(c, "host_disk_pct:1", "warning",
                                  "host_threshold", "Disk high", "91%",
                                  host_id=1)
            time.sleep(0.3)
            row = c.execute("SELECT * FROM alerts WHERE id=?",
                            (aid,)).fetchone()
            check("no external send without configured channel",
                  not row["notified_at"] and not row["notify_status"])
            app.dispatch_alert_notification = lambda a: sent.append(a)
            app.raise_alert(c, "host_disk_pct:1", "warning",
                            "host_threshold", "Disk high", "91%", host_id=1)
            time.sleep(0.3)
            rows = c.execute("SELECT * FROM alerts WHERE alert_key="
                             "'host_disk_pct:1'").fetchall()
            check("alert deduped to one open row", len(rows) == 1
                  and rows[0]["occurrence_count"] == 1)
            c.execute("UPDATE alerts SET last_seen='2026-01-01T00:00:00+00:00' "
                      "WHERE id=?", (aid,)); c.commit()
            app.raise_alert(c, "host_disk_pct:1", "warning",
                            "host_threshold", "Disk high", "91%", host_id=1)
            check("alert occurrence counts episodes",
                  c.execute("SELECT occurrence_count FROM alerts WHERE id=?",
                            (aid,)).fetchone()[0] == 2)
            check("no re-notify within cooldown (already notified path)",
                  len(sent) <= 1, str(sent))
            # Ack suppresses notification even on escalation-free re-raise.
            c.execute("UPDATE alerts SET status='acked' WHERE id=?", (aid,))
            c.commit()
            sent.clear()
            app.raise_alert(c, "host_disk_pct:1", "warning",
                            "host_threshold", "Disk high", "92%", host_id=1)
            time.sleep(0.3)
            check("acked alert does not re-notify", sent == [])
            # Escalation notifies.
            app.raise_alert(c, "host_disk_pct:1", "critical",
                            "host_threshold", "Disk critical", "96%",
                            host_id=1)
            time.sleep(0.3)
            row = c.execute("SELECT * FROM alerts WHERE id=?",
                            (aid,)).fetchone()
            check("escalation updates severity",
                  row["severity"] == "critical")
            # Resolve then re-raise creates a fresh row.
            app.resolve_alert(c, "host_disk_pct:1")
            c.commit()
            app.raise_alert(c, "host_disk_pct:1", "warning",
                            "host_threshold", "Disk high", "91%", host_id=1)
            check("resolved then re-raised is new row",
                  c.execute("SELECT COUNT(*) FROM alerts WHERE alert_key="
                            "'host_disk_pct:1'").fetchone()[0] == 2)
            # Fake SMTP/webhook senders are only called when configured.
            calls = []
            orig_email, orig_hook = app.send_alert_email, app.send_alert_webhook
            app.send_alert_email = lambda cc, a: calls.append("email")
            app.send_alert_webhook = lambda cc, a: calls.append("webhook")
            try:
                app.dispatch_alert_notification = orig_dispatch
                new_id = c.execute(
                    "SELECT id FROM alerts WHERE status='active' "
                    "ORDER BY id DESC LIMIT 1").fetchone()[0]
                app.dispatch_alert_notification(new_id)
                check("unconfigured channels never called", calls == [])
                app.set_setting(c, "smtp_enabled", "1")
                app.set_setting(c, "smtp_host", "smtp.example.invalid")
                app.set_setting(c, "smtp_to", "mo@example.invalid")
                app.set_setting(c, "webhook_enabled", "1")
                app.set_setting(c, "webhook_url",
                                "https://example.invalid/hook")
                c.commit()
                app.dispatch_alert_notification(new_id)
                check("configured fake channels called",
                      calls == ["email", "webhook"], str(calls))
            finally:
                app.send_alert_email, app.send_alert_webhook = \
                    orig_email, orig_hook
    finally:
        app.dispatch_alert_notification = orig_dispatch
        app.DB_PATH = old_db

def test_autostart_order_and_boot_detect():
    check("boot detect uptime reset",
          app.detect_host_boot(100000, "connected", 300))
    check("boot detect normal refresh",
          not app.detect_host_boot(100000, "connected", 100600))
    check("boot detect offline->online small uptime",
          app.detect_host_boot(100000, "disconnected", 600))
    check("boot detect first sight",
          not app.detect_host_boot(0, "unknown", 300))
    old_db = _fresh_db("mosvm-autostart-")
    orig = app.execute_vm_action
    started = []
    try:
        app.execute_vm_action = lambda c, u, vm, a, ip="": (
            started.append(vm["name"]), {"ok": True, "message": "ok"})[1]
        with app.connect() as c:
            for name, order, state in (("second", 2, "stopped"),
                                       ("first", 1, "stopped"),
                                       ("already", 0, "running"),
                                       ("manual", 0, "stopped")):
                c.execute("INSERT INTO vms(host_id,vmx_path,name,state,"
                          "autostart,boot_order) VALUES(1,?,?,?,?,?)",
                          (f"/vm/{name}.vmx", name, state,
                           0 if name == "manual" else 1, order))
            c.commit()
            result = app.start_autostart_vms(
                c, {"username": "admin"}, 1, sleep_fn=lambda s: None)
            check("autostart order respected",
                  started == ["first", "second"], str(started))
            check("autostart skips running and non-autostart",
                  result["ok"] and len(result["results"]) == 3)
    finally:
        app.execute_vm_action = orig
        app.DB_PATH = old_db

def test_multihost_scoping():
    old_db = _fresh_db("mosvm-multihost-")
    try:
        with app.connect() as c:
            c.execute("INSERT INTO hosts(name,address,ssh_user,configured,"
                      "vm_folder) VALUES('Host B','192.0.2.20','bob',1,"
                      "'/home/bob/vmware')")
            for hid, name, folder in ((1, "A1", "Active"), (1, "A2", "Labs"),
                                      (2, "B1", "Active")):
                c.execute("INSERT INTO vms(host_id,vmx_path,name,state,"
                          "folder,tags) VALUES(?,?,?,'stopped',?,?)",
                          (hid, f"/vm/{name}.vmx", name, folder,
                           json.dumps(["PROD"])))
            c.commit()
            check("resolve folder target scoped by host",
                  [v["name"] for v in app.resolve_targets(
                      c, "folder", "Active", None, 2)] == ["B1"])
            check("resolve tag target across hosts",
                  len(app.resolve_targets(c, "tag", "prod", None, None)) == 3)
            hosts = app.public_hosts(c)
            check("public hosts counts",
                  hosts[0]["vm_count"] == 2 and hosts[1]["vm_count"] == 1)
            check("host secrets not in public host",
                  "password_enc" not in json.dumps(hosts))
            report = app.build_report(
                "inventory",
                vms=[app.public_vm(c, None, r) for r in
                     c.execute("SELECT * FROM vms").fetchall()],
                host=hosts[0], hosts=hosts, filters={"host_id": "2"})
            check("report host filter", len(report["rows"]) == 1
                  and report["rows"][0][1] == "Host B")
            cap = app.build_report(
                "host_capacity",
                vms=[app.public_vm(c, None, r) for r in
                     c.execute("SELECT * FROM vms").fetchall()],
                host=hosts[0], hosts=hosts)
            check("capacity report covers all hosts",
                  any("Host B" in str(r[0]) for r in cap["rows"]))
    finally:
        app.DB_PATH = old_db


def test_api_110():
    """API smoke for hosts/schedules/policies/alerts on a throwaway DB."""
    old_db = _fresh_db("mosvm-api110-")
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
        s, b, h = req("POST", "/api/setup", {"username": "admin",
                       "password": "test-password-123"})
        cookie = h.get("Set-Cookie", "").split(";")[0]
        if not cookie:
            s, b, h = req("POST", "/api/login", {"username": "admin",
                           "password": "test-password-123"})
            cookie = h.get("Set-Cookie", "").split(";")[0]
        s, b, _ = req("GET", "/api/hosts", cookie=cookie)
        check("api hosts list", s == 200 and len(b["hosts"]) == 1)
        s, b, _ = req("POST", "/api/hosts", {"name": "Host B",
            "address": "192.0.2.20", "ssh_user": "bob",
            "auth_method": "password", "password": "secret-pw-123",
            "vm_folder": "/home/bob/vmware"}, cookie=cookie)
        check("api host create", s == 200 and b["host"]["name"] == "Host B",
              str(b))
        check("api host secret not returned",
              "secret-pw-123" not in json.dumps(b))
        host_b = b["host"]["id"]
        # VM metadata on host B blocks removal without cascade.
        with app.connect() as c:
            c.execute("INSERT INTO vms(host_id,vmx_path,name,state) "
                      "VALUES(?,'/home/bob/vmware/X/X.vmx','X','stopped')",
                      (host_b,))
            c.commit()
        s, b, _ = req("DELETE", f"/api/hosts/{host_b}", {}, cookie=cookie)
        check("api host delete guarded", s == 409, str(b))
        s, b, _ = req("DELETE", f"/api/hosts/{host_b}",
                      {"cascade": True}, cookie=cookie)
        check("api host delete cascade", s == 200, str(b))
        # Schedules: invalid cron rejected, preset accepted.
        with app.connect() as c:
            c.execute("INSERT INTO vms(host_id,vmx_path,name,state) "
                      "VALUES(1,'/vm/Y/Y.vmx','Y','stopped')")
            vm_id = c.execute("SELECT id FROM vms").fetchone()[0]
            c.commit()
        s, b, _ = req("POST", "/api/schedules", {"name": "bad",
            "action": "start", "target_type": "vm", "vm_id": vm_id,
            "cron": "99 * * * *"}, cookie=cookie)
        check("api schedule bad cron rejected", s == 400, str(b))
        s, b, _ = req("POST", "/api/schedules", {"name": "morning start",
            "action": "start", "target_type": "vm", "vm_id": vm_id,
            "preset": "weekdays", "time": "08:00"}, cookie=cookie)
        check("api schedule preset", s == 200
              and b["schedule"]["cron"] == "0 8 * * 1-5"
              and b["schedule"]["next_run_at"], str(b))
        # Policies + dry-run.
        s, b, _ = req("POST", "/api/snapshot-policies", {"name": "nightly",
            "target_type": "vm", "vm_id": vm_id, "frequency": "daily",
            "time": "02:00", "keep_n": 3, "name_prefix": "auto"},
            cookie=cookie)
        check("api policy create", s == 200, str(b))
        pid = b["policy"]["id"]
        s, b, _ = req("POST", f"/api/snapshot-policies/{pid}/dry-run", {},
                      cookie=cookie)
        check("api policy dry-run", s == 200 and b["dry_run"]
              and b["plan"][0]["vm_name"] == "Y", str(b))
        # Alerts centre + ack.
        with app.connect() as c:
            app.update_host_fields(c, 1, {"configured": 1,
                "state": "connected", "last_seen": app.now_iso(),
                "disk_pct": 96.0})
            c.commit()
        s, b, _ = req("GET", "/api/alerts", cookie=cookie)
        crit = [a for a in b["alerts"] if a["severity"] == "critical"]
        check("api alerts disk crit", s == 200 and crit, str(b)[:300])
        s, b, _ = req("POST", f"/api/alerts/{crit[0]['id']}/ack", {},
                      cookie=cookie)
        check("api alert ack", s == 200 and b["alert"]["status"] == "acked")
        s, b, _ = req("GET", "/api/overview", cookie=cookie)
        check("api overview hosts+alerts badge",
              s == 200 and "hosts" in b and "active_alerts" in b["counts"])
        # RBAC: read-only cannot manage hosts/schedules.
        s, b, _ = req("POST", "/api/users", {"username": "reader",
            "password": "test-password-123", "role": "Read-only"},
            cookie=cookie)
        s, b, h = req("POST", "/api/login", {"username": "reader",
                       "password": "test-password-123"})
        rcookie = h.get("Set-Cookie", "").split(";")[0]
        s, b, _ = req("POST", "/api/hosts", {"address": "192.0.2.30",
            "ssh_user": "x", "vm_folder": "/vm"}, cookie=rcookie)
        check("api readonly cannot add host", s == 403, str(b))
        s, b, _ = req("POST", "/api/schedules", {"name": "x",
            "action": "start", "target_type": "vm", "vm_id": vm_id,
            "preset": "daily", "time": "08:00"}, cookie=rcookie)
        check("api readonly cannot add schedule", s == 403, str(b))
    finally:
        server.shutdown()
        app.DB_PATH = old_db



# ---------------------------------------------------------- 1.2.0 tests
def test_thumbnails():
    cmd = app.capture_screen_command("/usr/bin/vmrun",
                                     "/vm/Lab VM/Lab VM.vmx", "/tmp/t.png")
    check("captureScreen cmd", "captureScreen" in cmd and "-T ws" in cmd
          and "'/vm/Lab VM/Lab VM.vmx'" in cmd)
    check("thumb fresh inside ttl", app.thumbnail_fresh(1000, 120, 1100))
    check("thumb stale past ttl", not app.thumbnail_fresh(1000, 120, 1200))
    check("thumb no capture not fresh", not app.thumbnail_fresh(0, 120, 1000))
    png = app.placeholder_png(64, 36)
    check("placeholder is png", png.startswith(b"\x89PNG") and len(png) > 100)
    check("thumb cache path", str(app.thumb_cache_path(7)).endswith("vm-7.png"))

def test_131_lock_clone_thumb():
    msg = app.friendly_vmrun_error("Error: The file is already in use", "start")
    check("131 file-in-use plain", "Workstation GUI" in msg
          and "already in use" not in msg)
    msg2 = app.friendly_vmrun_error(
        "Anonymous guest operations are not allowed. You must call "
        "VixVM_LoginInGuest", "thumbnail")
    check("131 vix plain", "VixVM" not in msg2 and "Console" in msg2)
    import inspect
    src = inspect.getsource(app.capture_thumbnail)
    check("131 thumb no captureScreen", "capture_screen_command" not in src
          and "vnc_thumbnail_png" in src)
    src2 = inspect.getsource(app.execute_clone)
    check("131 clone preflight running", "running_vmx_paths" in src2
          and "cannot clone" in src2)
    check("131 clone cleanup partial", "rm -rf" in src2)
    check("131 start resilient", "start_vm_resilient" in
          inspect.getsource(app._power_cycle))

def test_history_trend():
    # 100 GB free shrinking 1 GB/day over 10 days -> ~90 days left.
    samples = [(i * 86400, 100 - i) for i in range(11)]
    tr = app.disk_full_trend(samples)
    check("trend days", tr and 85 < tr["days"] < 95, str(tr))
    check("trend rate", tr and abs(tr["rate_gb_per_day"] - 1) < 0.01)
    check("trend text", "disk full in ~" in app.trend_text(tr))
    check("trend insufficient samples",
          app.disk_full_trend([(0, 100), (86400, 99)]) is None)
    check("trend insufficient span",
          app.disk_full_trend([(0, 100), (60, 99), (120, 98)]) is None)
    growing = app.disk_full_trend([(i * 86400, 100 + i) for i in range(5)])
    check("trend growing honest", growing and not growing["shrinking"]
          and growing["days"] is None)
    old_db = _fresh_db("mosvm-hist-")
    try:
        now = app.now_ts()
        with app.connect() as c:
            for i in range(5):
                app.record_metric_sample(
                    c, 1, cpu_pct=10 + i, disk_free_gb=100 - i,
                    ts_epoch=now - (4 - i) * 86400)
            c.commit()
            series = app.history_series(c, host_id=1, hours=24 * 7)
            check("history series", len(series) == 5)
            pruned = app.prune_metric_samples(c, 2, now_epoch=now)
            c.commit()
            check("history retention prune", pruned == 2, str(pruned))
            check("history after prune",
                  len(app.history_series(c, host_id=1, hours=24 * 7)) == 3)
    finally:
        app.DB_PATH = old_db

def test_template_deploy_validation():
    src = {"template": 1, "folder": "Templates"}
    spec = app.validate_template_deploy(
        {"name": "web-01", "mode": "linked", "tags": "PROD, web",
         "customisation_notes": "set hostname", "start_after": True}, src)
    check("deploy spec", spec["name"] == "web-01"
          and spec["mode"] == "linked" and spec["tags"] == ["PROD", "web"]
          and spec["deploy_notes"] == "set hostname"
          and spec["start_after"] is True)
    check("deploy start default off",
          app.validate_template_deploy({"name": "x-1"}, src)["start_after"]
          is False)
    for body, source, label in (
            ({"name": "x"}, {"template": 0}, "non-template rejected"),
            ({"name": "../evil"}, src, "bad name rejected"),
            ({"name": "ok-1", "mode": "sideways"}, src, "bad mode rejected")):
        try:
            app.validate_template_deploy(body, source)
            check(label, False)
        except app.ApiError:
            check(label, True)

def test_iso_safety():
    check("iso name ok", app.valid_iso_name("ubuntu-24.04.1.iso"))
    check("iso name traversal rejected", not app.valid_iso_name("../x.iso"))
    check("iso name wrong ext", not app.valid_iso_name("x.img"))
    check("iso dest", app.iso_dest_path("/isos", "a.iso") == "/isos/a.iso")
    check("iso path under folder",
          app.check_iso_path("/isos/a.iso", "/isos") == "/isos/a.iso")
    for path, label in (("/etc/a.iso", "iso escape rejected"),
                        ("/isos/../etc/a.iso", "iso dotdot rejected"),
                        ("/isos/a.img", "iso ext rejected")):
        try:
            app.check_iso_path(path, "/isos"); check(label, False)
        except app.ApiError:
            check(label, True)
    check("iso upload guard ok",
          app.check_iso_upload("a.iso", 1000, 10**9) == "a.iso")
    try:
        app.check_iso_upload("a.iso", 10**10, 10**9)
        check("iso upload too big rejected", False)
    except app.ApiError as e:
        check("iso upload too big rejected", e.status == 413)
    listing = app.parse_iso_listing(
        "1000\t1700000000\t/isos/b.iso\n2000\t1700001000\t/isos/a.iso\n"
        "junk line\n")
    check("iso listing parse", [i["name"] for i in listing] == ["a.iso", "b.iso"]
          and listing[0]["size_bytes"] == 2000
          and listing[0]["modified_at"].startswith("2023-"))

def test_guest_ops():
    cmd = app.guest_op_command("/usr/bin/vmrun", "/vm/a/a.vmx", "mo",
                               "s3cret-pw", "run", program="/bin/echo",
                               args=["hello world"])
    check("guest run cmd", "runProgramInGuest" in cmd
          and "'hello world'" in cmd and "-gu mo" in cmd)
    cmd2 = app.guest_op_command("vmrun", "/vm/a/a.vmx", "mo", "pw",
                                "copy_in", host_path="/tmp/x",
                                guest_path="/home/mo/x")
    check("guest copy-in cmd", "copyFileFromHostToGuest" in cmd2)
    detail = app.guest_audit_detail("run", "/usr/bin/id", ["-u"], username="mo")
    check("guest audit no password", "s3cret" not in detail
          and "/usr/bin/id" in detail)
    long_detail = app.guest_audit_detail("run", "/bin/x", ["y" * 500])
    check("guest audit truncated", len(long_detail) <= 340)
    check("guest path posix", app.valid_guest_path("/home/mo/f"))
    check("guest path windows", app.valid_guest_path("C:\\Users\\mo\\f"))
    check("guest path relative rejected", not app.valid_guest_path("etc/passwd"))
    # Credential non-storage: per-op creds without remember stay unstored.
    old_db = _fresh_db("mosvm-guest-")
    try:
        with app.connect() as c:
            c.execute("INSERT INTO vms(host_id,vmx_path,name,state) "
                      "VALUES(1,'/vm/G/G.vmx','G','running')")
            vm = c.execute("SELECT * FROM vms").fetchone()
            user, _pw = app._guest_credentials(
                c, vm, {"username": "mo", "password": "per-op-pw"})
            fresh = c.execute("SELECT * FROM vms").fetchone()
            check("guest creds not stored by default",
                  user == "mo" and not fresh["guest_pass_enc"])
            app._guest_credentials(c, fresh, {"username": "mo",
                "password": "vault-pw", "remember": True})
            fresh = c.execute("SELECT * FROM vms").fetchone()
            check("guest vault opt-in encrypted",
                  fresh["guest_pass_enc"]
                  and "vault-pw" not in fresh["guest_pass_enc"]
                  and app.decrypt_secret(fresh["guest_pass_enc"]) == "vault-pw")
    finally:
        app.DB_PATH = old_db

def test_nic_disk_parse_edit():
    kv = app.parse_vmx(VMX + 'ethernet1.present = "TRUE"\n'
                       'ethernet1.connectionType = "custom"\n'
                       'ethernet1.vnet = "VMnet2"\n'
                       'ethernet1.virtualDev = "vmxnet3"\n'
                       'scsi0:1.present = "TRUE"\n'
                       'scsi0:1.fileName = "data.vmdk"\n'
                       'ide1:0.present = "TRUE"\n'
                       'ide1:0.deviceType = "cdrom-image"\n'
                       'ide1:0.fileName = "/isos/a.iso"\n')
    nics = app.parse_nics(kv)
    check("nic parse", len(nics) == 2 and nics[1]["label"] == "custom (VMnet2)"
          and nics[0]["connection_type"] == "nat")
    upd = app.nic_updates(0, {"connection_type": "bridged"}, existing=nics[0])
    check("nic edit updates", upd["ethernet0.connectionType"] == "bridged"
          and upd["ethernet0.vnet"] is None)
    upd2 = app.nic_updates(2, {"connection_type": "custom", "vnet": "8"})
    check("nic add custom", upd2["ethernet2.vnet"] == "VMnet8"
          and upd2["ethernet2.virtualDev"] == "e1000e")
    try:
        app.nic_updates(2, {"connection_type": "custom"})
        check("nic custom needs vnet", False)
    except app.ApiError:
        check("nic custom needs vnet", True)
    check("next nic index", app.next_nic_index(kv) == 2)
    rem = app.remove_nic_updates(kv, 1)
    check("nic remove updates", rem and all(v is None for v in rem.values())
          and "ethernet1.vnet" in rem)
    disks = app.parse_disks(kv)
    check("disk parse", [d["device"] for d in disks] == ["scsi0:0", "scsi0:1"])
    check("next disk device", app.next_disk_device(kv) == "scsi0:2")
    check("cdrom parse", app.parse_cdroms(kv)[0]["file"] == "/isos/a.iso")
    check("cdrom detach updates",
          app.cdrom_updates("ide1:0", None)["ide1:0.fileName"] is None)
    check("vdisk create cmd", "-c" in app.vdisk_create_command(
        "/usr/bin/vmware-vdiskmanager", "/vm/a/d.vmdk", 20)
        and "20GB" in app.vdisk_create_command("vd", "/vm/a/d.vmdk", 20))
    check("vdisk expand cmd", "-x" in app.vdisk_expand_command(
        "vd", "/vm/a/d.vmdk", 40, 20))
    try:
        app.vdisk_expand_command("vd", "/vm/a/d.vmdk", 10, 20)
        check("vdisk shrink rejected", False)
    except app.ApiError:
        check("vdisk shrink rejected", True)
    usage = app.parse_ps_vmware(
        " 12.5 1048576 /usr/lib/vmware/bin/vmware-vmx -s x /vm/Lab/Lab.vmx\n"
        "  1.0 1000 /usr/bin/other\n", ["/vm/Lab/Lab.vmx"])
    check("ps usage parse", usage["/vm/Lab/Lab.vmx"]["cpu_pct"] == 12.5
          and usage["/vm/Lab/Lab.vmx"]["mem_used_mb"] == 1024)

def test_api_120():
    old_db = _fresh_db("mosvm-api120-")
    from http.server import ThreadingHTTPServer
    server = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True); t.start()
    base = f"http://127.0.0.1:{port}"
    def req(method, path, body=None, cookie=None, raw=None, headers=None):
        r = urllib.request.Request(base + path, method=method,
            data=raw if raw is not None else
                 (json.dumps(body).encode() if body is not None else None),
            headers={"Content-Type": "application/json",
                     **({"Cookie": cookie} if cookie else {}),
                     **(headers or {})})
        try:
            with urllib.request.urlopen(r, timeout=10) as resp:
                data = resp.read()
                try:
                    return resp.status, json.loads(data or b"{}"), resp.headers
                except ValueError:
                    return resp.status, data, resp.headers
        except urllib.error.HTTPError as e:
            data = e.read()
            try:
                return e.code, json.loads(data or b"{}"), e.headers
            except ValueError:
                return e.code, data, e.headers
    try:
        s, b, h = req("POST", "/api/setup", {"username": "admin",
                       "password": "test-password-123"})
        cookie = h.get("Set-Cookie", "").split(";")[0]
        if not cookie:
            s, b, h = req("POST", "/api/login", {"username": "admin",
                           "password": "test-password-123"})
            cookie = h.get("Set-Cookie", "").split(";")[0]
        with app.connect() as c:
            c.execute("INSERT INTO vms(host_id,vmx_path,name,state,template,"
                      "folder,nics_json,disks_json) VALUES(1,"
                      "'/vm/T/T.vmx','Tpl','stopped',1,'Templates',?,?)",
                      (json.dumps([{"index": 0, "label": "nat",
                                    "connection_type": "nat"}]),
                       json.dumps([{"device": "scsi0:0",
                                    "file": "T.vmdk"}])))
            tpl_id = c.execute("SELECT id FROM vms").fetchone()[0]
            c.execute("INSERT INTO vms(host_id,vmx_path,name,state) "
                      "VALUES(1,'/vm/R/R.vmx','Run','stopped')")
            vm_id = c.execute("SELECT MAX(id) FROM vms").fetchone()[0]
            now = app.now_ts()
            for i in range(4):
                app.record_metric_sample(
                    c, 1, cpu_pct=20, mem_pct=50, disk_pct=60,
                    disk_free_gb=100 - i, ts_epoch=now - (3 - i) * 86400)
            c.commit()
        s, b, _ = req("GET", "/api/templates", cookie=cookie)
        check("api templates list", s == 200 and len(b["templates"]) == 1)
        s, b, _ = req("POST", f"/api/templates/{vm_id}/deploy",
                      {"name": "nope-1"}, cookie=cookie)
        check("api deploy non-template rejected", s == 400, str(b))
        s, b, _ = req("GET", "/api/history?hours=200", cookie=cookie)
        check("api history + trend", s == 200
              and len(b["host_samples"]) == 4 and b["trend"]
              and "disk full" in b["trend_text"], str(b)[:300])
        s, b, _ = req("GET", "/api/networks", cookie=cookie)
        check("api networks overview", s == 200
              and b["read_only"] is True
              and b["switches"][0]["name"] == "VMnet8"
              and b["switches"][0]["type"] == "nat"
              and b["networks"][0]["vms"][0]["vm_name"] == "Tpl")
        s, b, hdrs = req("GET", f"/api/vms/{vm_id}/thumbnail", cookie=cookie)
        check("api thumbnail placeholder png", s == 200
              and isinstance(b, bytes) and b.startswith(b"\x89PNG")
              and hdrs.get("X-MosVM-Thumbnail") == "placeholder")
        s, b, _ = req("GET", f"/api/vms/{vm_id}/nics", cookie=cookie)
        check("api nics list", s == 200 and b["nics"] == [])
        s, b, _ = req("DELETE", f"/api/vms/{tpl_id}/nics/0", {}, cookie=cookie)
        check("api nic remove needs approval", s == 202
              and b["approval_required"], str(b))
        s, b, _ = req("DELETE", f"/api/vms/{tpl_id}/disks/scsi0:0",
                      {"delete_file": False}, cookie=cookie)
        check("api disk remove needs approval", s == 202
              and b["approval_required"], str(b))
        s, b, _ = req("POST", f"/api/vms/{vm_id}/guest/run",
                      {"username": "mo", "password": "pw",
                       "program": "/bin/id"}, cookie=cookie)
        check("api guest run stopped vm 409", s == 409, str(b))
        s, b, _ = req("POST", f"/api/vms/{vm_id}/guest/vault",
                      {"username": "mo", "password": "vault-pw-123"},
                      cookie=cookie)
        check("api guest vault save", s == 200
              and "vault-pw-123" not in json.dumps(b))
        s, b, _ = req("GET", f"/api/vms/{vm_id}/guest", cookie=cookie)
        check("api guest info vault flag", s == 200 and b["has_vault"])
        s, b, _ = req("DELETE", f"/api/hosts/1/isos",
                      {"path": "/isos/a.iso"}, cookie=cookie)
        check("api iso delete needs confirm", s == 400, str(b))
        s, b, _ = req("POST", "/api/hosts/1/isos/upload?name=evil.img",
                      raw=b"x" * 10, cookie=cookie)
        check("api iso upload ext guard", s == 400, str(b))
        s, b, _ = req("POST", "/api/settings",
                      {"thumb_ttl_s": 60, "history_interval_s": 120},
                      cookie=cookie)
        check("api settings 120", s == 200 and b["thumb_ttl_s"] == 60
              and b["history_interval_s"] == 120)
        s, b, _ = req("POST", "/api/reports/preview",
                      {"template": "capacity_trend", "filters": {}},
                      cookie=cookie)
        check("api capacity trend report", s == 200 and b["rows"]
              and "disk full" in str(b["rows"]), str(b)[:300])
        # RBAC: read-only cannot guest/iso/network-edit.
        req("POST", "/api/users", {"username": "reader2",
            "password": "test-password-123", "role": "Read-only"},
            cookie=cookie)
        s, b, h = req("POST", "/api/login", {"username": "reader2",
                       "password": "test-password-123"})
        rcookie = h.get("Set-Cookie", "").split(";")[0]
        s, b, _ = req("POST", f"/api/vms/{vm_id}/guest/run",
                      {"username": "x", "password": "y", "program": "/bin/id"},
                      cookie=rcookie)
        check("api readonly cannot guest op", s == 403, str(b))
        s, b, _ = req("DELETE", "/api/hosts/1/isos",
                      {"path": "/isos/a.iso", "confirm": True},
                      cookie=rcookie)
        check("api readonly cannot delete iso", s == 403, str(b))
        s, b, _ = req("POST", f"/api/vms/{vm_id}/nics",
                      {"connection_type": "nat"}, cookie=rcookie)
        check("api readonly cannot add nic", s == 403, str(b))
    finally:
        server.shutdown()
        app.DB_PATH = old_db


def test_vnc_grab():
    import struct as _st
    class FakeChannel:
        def __init__(self, data):
            self.buf = data; self.sent = b""
        def recv(self, n):
            chunk, self.buf = self.buf[:n], self.buf[n:]
            return chunk
        def sendall(self, data):
            self.sent += data
    # Server: banner, security [none], result ok, ServerInit 2x1,
    # FramebufferUpdate 1 rect raw: red pixel, green pixel (B,G,R,x).
    server = (b"RFB 003.008\n" + bytes([1, 1]) + _st.pack(">I", 0)
              + _st.pack(">HH", 2, 1) + bytes(16) + _st.pack(">I", 4)
              + b"demo"
              + bytes([0, 0]) + _st.pack(">H", 1)
              + _st.pack(">HHHHi", 0, 0, 2, 1, 0)
              + bytes([0, 0, 255, 0, 0, 255, 0, 0]))
    ch = FakeChannel(server)
    png = app.vnc_grab_png(ch, "")
    check("vnc grab png", png.startswith(b"\x89PNG") and len(png) > 60)
    check("vnc grab requested raw update", bytes([3, 0]) in ch.sent)



def test_enterprise_pure():
    from datetime import datetime as _dt
    # Backup command construction + dry-run safety.
    cmd = app.rsync_backup_command("/vm/VM 1", "/nas/bk/VM-1/s1", True, True)
    check("rsync dry-run flag", "--dry-run" in cmd and "--itemize" in cmd)
    check("rsync excludes vmem/lck", "--exclude=*.vmem" in cmd
          and "--exclude=*.lck" in cmd)
    check("rsync paths quoted", "'/vm/VM 1/'" in cmd)
    cmd2 = app.rsync_backup_command("/vm/A", "/nas/A", False)
    check("rsync no vmem exclude when off", "'--exclude=*.vmem'" not in cmd2
          and "--dry-run" not in cmd2)
    tar = app.tar_backup_command("/vm/A B", "/nas/a.tar.gz", True)
    check("tar fallback quoted", "/nas/a.tar.gz" in tar and "'A B'" in tar
          and "--exclude=*.vmem" in tar)
    check("backup dest versioned",
          app.backup_dest_for("/nas/bk", "VM 1", "20261215-0200")
          == "/nas/bk/VM-1/20261215-0200")
    try:
        app.valid_abs_path("/etc", "target"); bad = False
    except app.ApiError:
        bad = True
    check("backup target rejects system dir", bad)
    # Retention: only catalogued complete sets, keep-N.
    rows = [{"id": i, "dest_path": f"/nas/VM/s{i}", "status": "complete"}
            for i in range(1, 6)]
    rows.append({"id": None, "dest_path": "/nas/VM/manual",
                 "status": "complete"})
    rows.append({"id": 99, "dest_path": "/nas/VM/failed",
                 "status": "failed"})
    cand = app.backup_retention_candidates(rows, 3, creating=1)
    check("backup retention keep-N", [c["id"] for c in cand] == [1, 2, 3])
    check("backup retention never manual/failed",
          all(c["id"] for c in cand))
    # Restore plan: new folder default, overwrite needs confirm.
    plan = app.restore_plan({"dest_path": "/nas/VM/s1"}, "VM restored",
                            "/vm", ["/vm/VM", "/vm/VM/VM.vmx"])
    check("restore to new folder", plan["dest_dir"] == "/vm/VM restored")
    try:
        app.restore_plan({"dest_path": "/nas/VM/s1"}, "VM", "/vm",
                         ["/vm/VM"]); bad = False
    except app.ApiError:
        bad = True
    check("restore collision refused", bad)
    try:
        app.restore_plan({"dest_path": "/nas/VM/s1"}, "VM", "/vm",
                         ["/vm/VM"], overwrite_live=True, confirm=False)
        bad = False
    except app.ApiError:
        bad = True
    check("restore overwrite needs confirm", bad)
    # Maintenance windows incl. overnight.
    win = {"days": [5, 6], "start_time": "22:00", "end_time": "06:00"}
    check("window overnight evening",
          app.in_change_window(win, _dt(2026, 12, 19, 23, 0)))  # Sat
    check("window overnight morning",
          app.in_change_window(win, _dt(2026, 12, 20, 5, 0)))   # Sun
    check("window outside",
          not app.in_change_window(win, _dt(2026, 12, 21, 12, 0)))  # Mon
    day = {"days": [0], "start_time": "09:00", "end_time": "17:00"}
    check("window same-day", app.in_change_window(day, _dt(2026, 12, 14, 10)))
    check("maintenance off never blocks",
          app.maintenance_decision("off", True, True, False)["allowed"])
    check("maintenance warn allows",
          app.maintenance_decision("warn", True)["warn"])
    check("maintenance block blocks",
          app.maintenance_decision("block", True)["blocked"])
    check("maintenance override reason allows",
          app.maintenance_decision("block", True, override_reason="fix")
          ["allowed"])
    # Chargeback.
    vms = [{"id": 1, "owner": "Mo", "folder": "Lab", "host_id": 1,
            "vcpus": 2, "ram_mb": 4096, "disk_gb": 40, "state": "running"},
           {"id": 2, "owner": "Mo", "folder": "Prod", "host_id": 1,
            "vcpus": 4, "ram_mb": 8192, "disk_gb": 80, "state": "stopped"},
           {"id": 3, "owner": "", "folder": "Lab", "host_id": 2,
            "vcpus": 1, "ram_mb": 1024, "disk_gb": 10, "state": "running"}]
    rates = {"vcpu": 10, "ram_gb": 5, "disk_gb": 0.5}
    check("vm monthly cost", app.vm_monthly_cost(vms[0], rates) == 60.0)
    grouped = app.chargeback_rows(vms, rates, "owner", {1: 100.0, 2: 0})
    mo = [g for g in grouped if g["group"] == "Mo"][0]
    check("chargeback group totals", mo["vms"] == 2
          and mo["monthly_cost"] == 180.0
          and mo["powered_on_hours_est"] == 100.0)
    hours, n = app.powered_on_hours(
        [(0, "running"), (3600, "running"), (7200, "stopped"),
         (100000, "running")], max_gap_s=1800)
    check("powered hours capped estimate", hours == 1.0 and n == 4)
    # API tokens.
    plain, prefix, digest = app.generate_api_token()
    check("token hashed", digest == app.hash_api_token(plain)
          and plain not in digest and plain.startswith("mosvm_"))
    row = {"token_hash": digest, "scope": "read", "revoked": 0,
           "expires_at": 0}
    check("token validates", app.validate_token_record(row, plain)[0])
    check("token wrong rejected",
          not app.validate_token_record(row, plain + "x")[0])
    check("token expired rejected", not app.validate_token_record(
        {**row, "expires_at": 100}, plain, now_epoch=200)[0])
    check("token revoked rejected", not app.validate_token_record(
        {**row, "revoked": 1}, plain)[0])
    check("token scope hierarchy",
          app.token_scope_allows("admin", "operate")
          and not app.token_scope_allows("read", "operate"))
    limiter = app.TokenRateLimiter(2)
    check("token rate limit", limiter.allow(1, 60000)
          and limiter.allow(1, 60001) and not limiter.allow(1, 60002)
          and limiter.allow(1, 60060))
    # Webhook signing.
    body = b'{"event":"vm.power"}'
    sig = app.webhook_signature("s3cret", body)
    check("webhook signature verifies",
          app.verify_webhook_signature("s3cret", body, sig))
    check("webhook signature rejects tamper",
          not app.verify_webhook_signature("s3cret", body + b"x", sig))
    check("webhook event match",
          app.webhook_event_matches(["vm.power"], "vm.power")
          and app.webhook_event_matches(["*"], "alert.raised")
          and not app.webhook_event_matches(["vm.power"], "alert.raised"))
    # TOTP RFC 6238 vectors (SHA1, secret "12345678901234567890").
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    check("totp rfc6238 t=59",
          app.totp_code(secret, 59, digits=8) == "94287082")
    check("totp rfc6238 t=1111111109",
          app.totp_code(secret, 1111111109, digits=8) == "07081804")
    check("totp verify window",
          app.verify_totp(secret, app.totp_code(secret, 100000), 100000)
          and not app.verify_totp(secret, "000000", 100000))
    check("otpauth uri", app.otpauth_uri("mo", secret).startswith(
        "otpauth://totp/MosVM%3Amo?secret="))
    codes = app.generate_recovery_codes(3)
    hashed = [app.hash_recovery_code(c) for c in codes]
    ok, remaining = app.check_recovery_code(codes[0].lower(), hashed)
    check("recovery code consumed", ok and len(remaining) == 2)
    # LDAP config / filter / group mapping / BER.
    check("ldap filter escape",
          app.ldap_user_filter("(uid={username})", "a*b(c)\\d")
          == r"(uid=a\2ab\28c\29\5cd)")
    check("ldap group role highest wins", app.role_for_groups(
        ["cn=ops,dc=x", "cn=admins,dc=x"],
        {"cn=ops,dc=x": "Operator", "admins": "VM Admin"}) == "VM Admin")
    try:
        app.validate_ldap_config({"enabled": 1, "server": "",
                                  "base_dn": "dc=x"}); bad = False
    except app.ApiError:
        bad = True
    check("ldap config validation", bad)
    try:
        app.parse_ldap_group_map({"g": "Root"}); bad = False
    except app.ApiError:
        bad = True
    check("ldap group map role validation", bad)
    bind = app.ldap_bind_request(1, "cn=admin,dc=x", "pw")
    check("ldap bind ber", bind[0] == 0x30 and b"cn=admin,dc=x" in bind)
    search = app.ldap_search_request(2, "dc=x", "(uid=mo)", ["memberOf"])
    check("ldap search ber", search[0] == 0x30 and b"memberOf" in search)
    resp = app._ber(0x30, app._ber_int(1) + app._ber(
        0x61, app._ber_int(0, 0x0A) + app._ber_str("") + app._ber_str("")))
    parsed = app.parse_ldap_message(resp)
    check("ldap bind response parse", parsed["result_code"] == 0
          and parsed["msg_id"] == 1)
    entry = app._ber(0x30, app._ber_int(2) + app._ber(0x64,
        app._ber_str("uid=mo,dc=x") + app._ber(0x30, app._ber(0x30,
            app._ber_str("memberOf") + app._ber(
                0x31, app._ber_str("cn=admins,dc=x"))))))
    parsed = app.parse_ldap_message(entry)
    check("ldap search entry parse",
          parsed["entries"][0]["dn"] == "uid=mo,dc=x"
          and parsed["entries"][0]["attributes"]["memberOf"]
          == ["cn=admins,dc=x"])
    # OVF + clone plan.
    check("ovf export command", app.ovftool_export_command(
        "/usr/bin/ovftool", "/vm/A/A.vmx", "/out/A.ova")
        == "/usr/bin/ovftool --overwrite /vm/A/A.vmx /out/A.ova")
    check("ovf import command", "--name=NewVM" in
          app.ovftool_import_command("ovftool", "/in/a.ovf", "/vm", "NewVM"))
    try:
        app.validate_ovf_path("/out/a.vmx"); bad = False
    except app.ApiError:
        bad = True
    check("ovf path validation", bad)
    check("ovftool version parse", app.parse_ovftool_version(
        "VMware ovftool 4.6.2 (build-123)") == "4.6.2")
    try:
        app.clone_plan({"host_id": 1}, 1, "Copy"); bad = False
    except app.ApiError:
        bad = True
    check("clone same-host refused", bad)
    try:
        app.clone_plan({"host_id": 1}, 2, "Copy", ["copy"]); bad = False
    except app.ApiError:
        bad = True
    check("clone name collision refused", bad)
    check("clone file filter", app.clone_file_included("a.vmdk")
          and not app.clone_file_included("a.vmem")
          and not app.clone_file_included("a.vmx.lck"))


def test_api_130():
    old_db = _fresh_db("mosvm-api130-")
    from http.server import ThreadingHTTPServer
    server = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True); t.start()
    base = f"http://127.0.0.1:{port}"
    def req(method, path, body=None, cookie=None, headers=None):
        r = urllib.request.Request(base + path, method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Content-Type": "application/json",
                     **({"Cookie": cookie} if cookie else {}),
                     **(headers or {})})
        try:
            with urllib.request.urlopen(r, timeout=15) as resp:
                return resp.status, json.loads(resp.read() or b"{}"), resp.headers
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}"), e.headers
    try:
        s, b, h = req("POST", "/api/setup", {"username": "admin",
                       "password": "test-password-123"})
        cookie = h.get("Set-Cookie", "").split(";")[0]
        if not cookie:
            s, b, h = req("POST", "/api/login", {"username": "admin",
                           "password": "test-password-123"})
            cookie = h.get("Set-Cookie", "").split(";")[0]
        with app.connect() as c:
            c.execute("INSERT INTO vms(host_id,vmx_path,name,state,owner,"
                      "vcpus,ram_mb,disk_gb,folder) VALUES(1,"
                      "'/vm/Lab1/Lab1.vmx','Lab1','stopped','Mo',2,4096,"
                      "40,'Lab')")
            vm_id = c.execute("SELECT id FROM vms").fetchone()[0]
            now = app.now_ts()
            for i in range(3):
                app.record_metric_sample(c, 1, vm_id=vm_id,
                                         ts_epoch=now - (2 - i) * 1800,
                                         state="running")
            c.commit()
        # Safe defaults.
        s, b, _ = req("GET", "/api/backups/jobs", cookie=cookie)
        check("api130 no backup jobs by default", s == 200 and b["jobs"] == [])
        s, b, _ = req("GET", "/api/maintenance", cookie=cookie)
        check("api130 maintenance off by default",
              b["settings"]["mode"] == "off" and not b["status"]["active"])
        s, b, _ = req("GET", "/api/api-tokens", cookie=cookie)
        check("api130 no tokens by default", b["tokens"] == [])
        s, b, _ = req("GET", "/api/webhooks", cookie=cookie)
        check("api130 no webhooks by default", b["endpoints"] == [])
        s, b, _ = req("GET", "/api/identity", cookie=cookie)
        check("api130 ldap+totp off by default",
              not b["ldap"]["enabled"] and not b["totp"]["enabled"])
        s, b, _ = req("GET", "/api/overview", cookie=cookie)
        check("api130 overview maintenance", "maintenance" in b)
        # Backup job create + dry-run (folder target, no SSH needed
        # only if no targets; use tag with no match).
        s, b, _ = req("POST", "/api/backups/jobs",
                      {"name": "bad", "target_type": "tag",
                       "target_value": "NOPE", "dest_path": "relative"},
                      cookie=cookie)
        check("api130 backup dest must be absolute", s == 400, str(b))
        s, b, _ = req("POST", "/api/backups/jobs",
                      {"name": "Nightly", "target_type": "tag",
                       "target_value": "NOPE", "dest_path": "/nas/backups",
                       "preset": "daily", "time": "02:00", "keep_n": 3},
                      cookie=cookie)
        check("api130 backup job create", s == 200 and b["job"]["cron"]
              == "0 2 * * *", str(b))
        job_id = b["job"]["id"]
        s, b, _ = req("POST", f"/api/backups/jobs/{job_id}/dry-run", {},
                      cookie=cookie)
        check("api130 backup dry-run no targets",
              s == 200 and b["dry_run"] and b["plan"] == [], str(b))
        # Maintenance block + override approval.
        req("POST", "/api/maintenance/settings",
            {"mode": "block", "global": True, "global_reason": "test",
             "override_approval": True}, cookie=cookie)
        s, b, _ = req("POST", f"/api/vms/{vm_id}/action",
                      {"action": "start"}, cookie=cookie)
        check("api130 maintenance blocks power", s == 409
              and "blocked" in b["error"], str(b))
        s, b, _ = req("POST", f"/api/vms/{vm_id}/action",
                      {"action": "start", "override_reason": "urgent fix"},
                      cookie=cookie)
        check("api130 override needs approval", s == 202
              and b["approval_required"], str(b))
        appr_id = b["approval_id"]
        s, b, _ = req("POST", f"/api/approvals/{appr_id}/reject",
                      {"reason": "no"}, cookie=cookie)
        check("api130 override rejected", s == 200, str(b))
        req("POST", "/api/maintenance/settings",
            {"mode": "off", "global": False, "override_approval": False},
            cookie=cookie)
        # Chargeback.
        s, b, _ = req("POST", "/api/chargeback/rates",
                      {"vcpu": 10, "ram_gb": 5, "disk_gb": 0.5,
                       "currency": "GBP"}, cookie=cookie)
        check("api130 rates save", s == 200, str(b))
        s, b, _ = req("GET", "/api/chargeback?group_by=owner&days=30",
                      cookie=cookie)
        check("api130 chargeback report", s == 200
              and b["summary"]["monthly_total"] == 60.0
              and "estimate" in b["summary"]["hours_note"], str(b)[:300])
        s, b, _ = req("POST", "/api/reports/preview",
                      {"template": "chargeback",
                       "filters": {"group_by": "folder"}}, cookie=cookie)
        check("api130 chargeback via reports", s == 200
              and b["rows"][0][0] == "Lab", str(b)[:200])
        # API tokens + v1.
        s, b, _ = req("POST", "/api/api-tokens",
                      {"name": "reader", "scope": "read"}, cookie=cookie)
        check("api130 token create shown once", s == 200
              and b["token"].startswith("mosvm_"), str(b)[:200])
        token, token_id = b["token"], b["id"]
        auth = {"Authorization": f"Bearer {token}"}
        s, b, _ = req("GET", "/api/v1/vms", headers=auth)
        check("api130 v1 read vms", s == 200 and len(b["vms"]) == 1)
        s, b, _ = req("POST", f"/api/v1/vms/{vm_id}/action",
                      {"action": "start"}, headers=auth)
        check("api130 v1 read token cannot operate", s == 403, str(b))
        s, b, _ = req("GET", "/api/v1/users", headers=auth)
        check("api130 v1 read token cannot admin", s == 403)
        s, b, _ = req("DELETE", f"/api/api-tokens/{token_id}", {},
                      cookie=cookie)
        check("api130 token revoke", s == 200)
        s, b, _ = req("GET", "/api/v1/vms", headers=auth)
        check("api130 revoked token rejected", s == 401)
        s, b, _ = req("GET", "/api/api-docs", cookie=cookie)
        check("api130 api docs", s == 200 and b["endpoints"])
        # Webhooks disabled by default + test delivery recorded.
        s, b, _ = req("POST", "/api/webhooks",
                      {"name": "hook", "url": "http://127.0.0.1:9/hook",
                       "events": ["vm.power"]}, cookie=cookie)
        check("api130 webhook created disabled", s == 200
              and not b["endpoint"]["enabled"] and b["secret"], str(b))
        wh_id = b["endpoint"]["id"]
        s, b, _ = req("POST", f"/api/webhooks/{wh_id}/test", {},
                      cookie=cookie)
        check("api130 webhook test recorded failure", s == 200
              and not b["ok"], str(b))
        s, b, _ = req("GET", "/api/webhooks/deliveries", cookie=cookie)
        check("api130 webhook delivery history",
              len(b["deliveries"]) == 1)
        # LDAP validation + failed test bind is honest, stays disabled.
        s, b, _ = req("POST", "/api/identity/ldap",
                      {"enabled": True, "server": "", "base_dn": "dc=x"},
                      cookie=cookie)
        check("api130 ldap invalid rejected", s == 400, str(b))
        s, b, _ = req("POST", "/api/identity/ldap",
                      {"enabled": False, "server": "127.0.0.1", "port": 9,
                       "base_dn": "dc=x", "bind_dn": "cn=a,dc=x",
                       "bind_password": "pw"}, cookie=cookie)
        check("api130 ldap save disabled", s == 200
              and not b["ldap"]["enabled"]
              and b["ldap"]["has_bind_password"], str(b))
        s, b, _ = req("POST", "/api/identity/ldap/test", {}, cookie=cookie)
        check("api130 ldap test bind honest failure", s == 200
              and not b["ok"], str(b))
        # OVF validation + clone same-host guard (no SSH touched).
        s, b, _ = req("POST", "/api/ovf/export",
                      {"vm_id": vm_id, "dest_path": "/out/a.vmx"},
                      cookie=cookie)
        check("api130 ovf export path validation", s == 400, str(b))
        s, b, _ = req("POST", f"/api/vms/{vm_id}/clone-cross-host",
                      {"dest_host_id": 1, "name": "Copy"}, cookie=cookie)
        check("api130 clone same host refused", s == 400, str(b))
        # TOTP enrol -> login enforcement -> recovery code.
        s, b, _ = req("POST", "/api/identity/totp/enrol", {}, cookie=cookie)
        secret = b["secret"]
        check("api130 totp enrol", s == 200 and b["otpauth_uri"]
              .startswith("otpauth://"), str(b)[:200])
        code = app.totp_code(secret)
        s, b, _ = req("POST", "/api/identity/totp/verify",
                      {"code": code}, cookie=cookie)
        check("api130 totp verify + recovery codes", s == 200
              and len(b["recovery_codes"]) == 8, str(b)[:200])
        recovery = b["recovery_codes"][0]
        req("POST", "/api/logout", {}, cookie=cookie)
        s, b, _ = req("POST", "/api/login", {"username": "admin",
                       "password": "test-password-123"})
        check("api130 login requires totp", s == 401
              and b.get("totp_required"), str(b))
        s, b, h = req("POST", "/api/login", {"username": "admin",
                       "password": "test-password-123",
                       "totp_code": app.totp_code(secret)})
        check("api130 login with totp", s == 200, str(b))
        cookie = h.get("Set-Cookie", "").split(";")[0]
        req("POST", "/api/logout", {}, cookie=cookie)
        s, b, h = req("POST", "/api/login", {"username": "admin",
                       "password": "test-password-123",
                       "totp_code": recovery})
        check("api130 login with recovery code", s == 200, str(b))
        cookie = h.get("Set-Cookie", "").split(";")[0]
        s, b, _ = req("POST", "/api/identity/totp/disable",
                      {"password": "test-password-123",
                       "code": app.totp_code(secret)}, cookie=cookie)
        check("api130 totp disable", s == 200, str(b))
    finally:
        server.shutdown()
        app.DB_PATH = old_db

def test_132_stale_tasks():
    from datetime import datetime, timedelta, timezone
    app.init_db()
    c = app.connect()
    now = datetime.now(timezone.utc)
    def ins(kind, action, vm_id, age_s, status="running"):
        ts = (now - timedelta(seconds=age_s)).isoformat()
        cur = c.execute(
            "INSERT INTO tasks(kind,vm_id,vm_name,action,status,progress,"
            "message,requested_by,created_at,started_at) "
            "VALUES(?,?,?, ?,?,10,'m','youruser',?,?)",
            (kind, vm_id, "demo-vm", action, status, ts, ts))
        c.commit(); return cur.lastrowid
    vm = {"id": 999001, "name": "demo-vm"}
    # fresh snapshot task blocks, message names kind+action
    t1 = ins("snapshot", "create", 999001, 60)
    try:
        app.ensure_no_running_task(c, vm, "power/clone operation")
        check("132 fresh task blocks", False)
    except app.ApiError as e:
        check("132 fresh task blocks", e.status == 409
              and "snapshot create" in e.message
              and "Clear stale" in e.message, e.message)
    # aged past snapshot timeout -> guard auto-expires it
    c.execute("UPDATE tasks SET created_at=?,started_at=? WHERE id=?",
              ((now - timedelta(seconds=7200)).isoformat(),) * 2 + (t1,))
    c.commit()
    app.ensure_no_running_task(c, vm, "power/clone operation")
    row = c.execute("SELECT status,message FROM tasks WHERE id=?",
                    (t1,)).fetchone()
    check("132 stale auto-expired by guard", row["status"] == "failed"
          and "Stale operation cleared" in row["message"], dict(row))
    # provision create (vm_id NULL) never blocks a VM power op
    ins("provision", "create", None, 60)
    app.ensure_no_running_task(c, vm, "power/clone operation")
    check("132 provision does not block vm", True)
    # startup reconcile force-clears all running
    t2 = ins("clone", "clone", 999001, 60)
    cleared = app.reconcile_stale_tasks(c, force_all=True)
    check("132 startup reconcile", t2 in cleared and c.execute(
        "SELECT status FROM tasks WHERE id=?", (t2,)).fetchone()[0]
        == "failed")
    # timeout table sanity
    check("132 timeouts", app.TASK_TIMEOUTS_S["power"] < app.TASK_TIMEOUTS_S["clone"])
    c.execute("DELETE FROM tasks WHERE vm_id=999001 OR vm_id IS NULL")
    c.commit(); c.close()


def test_133_vnc_reapply():
    import inspect
    # Ordering: shutdown -> re-apply keys -> start, in _power_cycle.
    src = inspect.getsource(app._power_cycle)
    check("133 cycle ordering shutdown<reapply<start",
          src.index('"shutdown"') < src.index("reapply_vnc_keys")
          < src.index("start_vm_resilient"))
    src2 = inspect.getsource(app.execute_vm_action)
    check("133 start reapply before start",
          src2.index("reapply_vnc_keys") < src2.index("start_vm_resilient"))
    # Functional: stripped .vmx gets keys restored, password kept.
    app.init_db()
    c = app.connect()
    written = {}
    orig = (app.sftp_read, app.sftp_write, app.backup_vmx)
    stripped = ('displayName = "demo-vm"\n'
                'memsize = "4096"\n')  # RemoteDisplay stripped
    app.sftp_read = lambda client, path: stripped
    app.sftp_write = lambda client, path, text: written.update(text=text)
    app.backup_vmx = lambda client, path: path + ".mosvm-backup-test"
    try:
        vm = {"id": 999002, "name": "demo-vm",
              "vmx_path": "/vm/demo-vm/demo-vm.vmx",
              "vnc_enabled": 1, "vnc_port": 5901,
              "vnc_password_enc": app.encrypt_secret("keep-me-pw")}
        changed = app.reapply_vnc_keys(c, None, vm,
                                       {"username": "youruser"})
        kv = app.parse_vmx(written.get("text", ""))
        check("133 reapply writes keys", changed
              and kv.get("remotedisplay.vnc.enabled") == "TRUE"
              and kv.get("remotedisplay.vnc.port") == "5901"
              and kv.get("remotedisplay.vnc.ip") == "127.0.0.1")
        check("133 reapply keeps password",
              kv.get("remotedisplay.vnc.password") == "keep-me-pw")
        # Already-correct .vmx: no rewrite.
        written.clear()
        app.sftp_read = lambda client, path: app.set_vmx_keys(stripped, {
            "RemoteDisplay.vnc.enabled": "TRUE",
            "RemoteDisplay.vnc.port": "5901",
            "RemoteDisplay.vnc.password": "keep-me-pw",
            "RemoteDisplay.vnc.ip": "127.0.0.1"})
        check("133 no rewrite when correct",
              app.reapply_vnc_keys(c, None, vm,
                                   {"username": "youruser"}) is False
              and not written)
        # Disabled in DB: never writes.
        vm_off = dict(vm, vnc_enabled=0)
        app.sftp_read = lambda client, path: stripped
        check("133 disabled no-op",
              app.reapply_vnc_keys(c, None, vm_off,
                                   {"username": "youruser"}) is False
              and not written)
        # Audit recorded without password.
        row = c.execute("SELECT detail FROM audit WHERE "
                        "action='vm.console.reapply' ORDER BY id DESC "
                        "LIMIT 1").fetchone()
        check("133 audit no password", row and "5901" in row[0]
              and "keep-me-pw" not in row[0], str(row))
    finally:
        app.sftp_read, app.sftp_write, app.backup_vmx = orig
        c.close()


def test_134_console_ws_http11():
    """Console WS upgrade must answer HTTP/1.1 101 (browsers abort an
    HTTP/1.0 101 handshake right after connect), relay RFB frames, and
    audit the disconnect reason + byte counts."""
    import base64 as _b64, hashlib as _hl, socket as _s
    import struct as _st, threading as _t
    from http.server import ThreadingHTTPServer as _Srv
    old_db = _fresh_db("mosvm-134-")
    orig_ssh = app.ssh_connect
    try:
        with app.connect() as c:
            c.execute("INSERT INTO users(id,username,password_hash,role,"
                      "active) VALUES(1,'mo','x','Super Admin',1)")
            tok = "test-session-token"
            c.execute("INSERT INTO sessions(token_hash,user_id,expires_at,"
                      "created_at) VALUES(?,?,?,?)",
                      (_hl.sha256(tok.encode()).hexdigest(), 1,
                       app.now_ts() + 3600, app.now_ts()))
            c.execute("INSERT OR REPLACE INTO host_config(id,address,port,"
                      "ssh_user,auth_method,password_enc,vm_folder,"
                      "configured) VALUES(1,'127.0.0.1',22,'u','password',"
                      "?,'/tmp',1)", (app.encrypt_secret("x"),))
            c.execute("UPDATE hosts SET address='127.0.0.1',ssh_user='u',"
                      "password_enc=?,vm_folder='/tmp',configured=1,"
                      "is_primary=1 WHERE id=1",
                      (app.encrypt_secret("x"),))
            c.execute("INSERT INTO vms(id,vmx_path,host_id,name,state,"
                      "vnc_enabled,vnc_port,vnc_password_enc) VALUES"
                      "(1,'/tmp/vm.vmx',1,'vm1','running',1,5901,?)",
                      (app.encrypt_secret(""),))
            c.commit()
        # Fake VNC server (security None) on a real TCP port.
        vnc = _s.socket(); vnc.setsockopt(_s.SOL_SOCKET,
                                           _s.SO_REUSEADDR, 1)
        vnc.bind(("127.0.0.1", 0)); vnc.listen(1)
        vnc_port = vnc.getsockname()[1]
        def vnc_thread():
            conn, _ = vnc.accept(); conn.settimeout(15)
            try:
                conn.sendall(b"RFB 003.008\n"); conn.recv(12)
                conn.sendall(bytes([1, 1])); conn.recv(1)
                conn.sendall(_st.pack(">I", 0))
                conn.recv(1)  # ClientInit
                name = b"vm1"
                conn.sendall(_st.pack(">HH", 64, 48) + bytes(
                    [32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0,
                     0, 0, 0]) + _st.pack(">I", len(name)) + name)
                while True:
                    data = conn.recv(4096)
                    if not data:
                        break
                    if 3 in data:  # update request somewhere in stream
                        fb = bytearray(4 + 12 + 64 * 48 * 4)
                        fb[2:4] = _st.pack(">H", 1)
                        fb[8:10] = _st.pack(">H", 64)
                        fb[10:12] = _st.pack(">H", 48)
                        conn.sendall(bytes(fb))
            except Exception:
                pass
        _t.Thread(target=vnc_thread, daemon=True).start()
        class FakeTransport:
            def open_channel(self, kind, dest, src, timeout=None):
                return _s.create_connection(("127.0.0.1", vnc_port),
                                             timeout=timeout)
        class FakeClient:
            def get_transport(self): return FakeTransport()
            def close(self): pass
        app.ssh_connect = lambda cfg: (FakeClient(), "fp")
        server = _Srv(("127.0.0.1", 0), app.Handler)
        port = server.server_address[1]
        _t.Thread(target=server.serve_forever, daemon=True).start()
        try:
            ctok = app.issue_console_token(1, 1)
            s = _s.create_connection(("127.0.0.1", port), timeout=10)
            key = _b64.b64encode(b"0123456789abcdef").decode()
            s.sendall((
                f"GET /api/vms/1/console/ws?token={ctok} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\nUpgrade: websocket\r\n"
                f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
                f"Sec-WebSocket-Version: 13\r\n"
                f"Cookie: mosvm_session={tok}\r\n"
                f"Origin: http://127.0.0.1:{port}\r\n\r\n").encode())
            s.settimeout(10)
            buf = bytearray()
            while b"\r\n\r\n" not in buf:
                chunk = s.recv(65536)
                assert chunk, "EOF during handshake"
                buf += chunk
            head, _, rest = bytes(buf).partition(b"\r\n\r\n")
            check("134 ws handshake HTTP/1.1 101",
                  head.startswith(b"HTTP/1.1 101"), head[:60])
            def masked(payload, opcode=2):
                mask = b"\x01\x02\x03\x04"; n = len(payload)
                h = bytearray([0x80 | opcode])
                if n < 126: h.append(0x80 | n)
                elif n < 65536:
                    h.append(0x80 | 126); h += _st.pack(">H", n)
                else:
                    h.append(0x80 | 127); h += _st.pack(">Q", n)
                return bytes(h) + mask + bytes(
                    b ^ mask[i % 4] for i, b in enumerate(payload))
            # Read frames until ServerInit seen; send ClientInit on ready,
            # then pixel-format/encodings/update; expect framebuffer bytes.
            buf = bytearray(rest); got_ready = got_init = False
            total_bin = 0; sent_init = sent_req = False
            deadline = time.time() + 10
            while time.time() < deadline and total_bin < 64 * 48 * 4:
                while True:
                    if len(buf) < 2: break
                    ln = buf[1] & 0x7F; off = 2
                    if ln == 126:
                        if len(buf) < 4: break
                        ln = _st.unpack(">H", buf[2:4])[0]; off = 4
                    elif ln == 127:
                        if len(buf) < 10: break
                        ln = _st.unpack(">Q", buf[2:10])[0]; off = 10
                    if len(buf) < off + ln: break
                    payload = bytes(buf[off:off + ln])
                    op = buf[0] & 0x0F; del buf[:off + ln]
                    if op == 1 and b'"ready"' in payload:
                        got_ready = True
                        if not sent_init:
                            s.sendall(masked(bytes([1]))); sent_init = True
                    elif op == 2:
                        total_bin += ln
                        if ln >= 24 and not sent_req:
                            got_init = True; sent_req = True
                            s.sendall(masked(bytes(
                                [0, 0, 0, 0, 32, 24, 0, 1, 0, 255, 0, 255,
                                 0, 255, 16, 8, 0, 0, 0, 0])))
                            s.sendall(masked(bytes([2, 0, 0, 3]) +
                                             _st.pack(">iii", 0, 1, -223)))
                            s.sendall(masked(bytes([3, 0]) +
                                             _st.pack(">HHHH", 0, 0, 64, 48)))
                if total_bin >= 64 * 48 * 4:
                    break
                chunk = s.recv(262144)
                assert chunk, "EOF mid-console-session"
                buf += chunk
            check("134 ws ready+init relayed", got_ready and got_init)
            check("134 ws framebuffer relayed",
                  total_bin >= 64 * 48 * 4, str(total_bin))
            s.sendall(masked(_st.pack(">H", 1000) + b"done", opcode=8))
            s.close()
            # Audit disconnect carries reason + bytes.
            detail = ""
            for _ in range(50):
                with app.connect() as c:
                    row = c.execute(
                        "SELECT detail FROM audit WHERE "
                        "action='vm.console.disconnect' ORDER BY id DESC "
                        "LIMIT 1").fetchone()
                if row:
                    detail = row[0]; break
                time.sleep(0.1)
            check("134 disconnect audit reason",
                  "browser closed WebSocket (code 1000: done)" in detail
                  and "bytes to browser" in detail, detail)
        finally:
            server.shutdown()
    finally:
        app.ssh_connect = orig_ssh
        app.DB_PATH = old_db
        app.init_db()


def test_135_insert_alignment_and_linked_clone():
    """1.3.5: clone INSERT had 18 values for 17 columns (linked clone
    died with OperationalError after vmrun succeeded); OVF export INSERT
    had 8 values for 9 columns. Audit every static INSERT in app.py for
    columns == values == placeholders/params, then run a linked clone
    end-to-end with a fake SSH/vmrun."""
    import ast as _ast, re as _re
    src = (Path(__file__).resolve().parent.parent / "app.py").read_text()
    tree = _ast.parse(src)
    def _const(node):
        if isinstance(node, _ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, _ast.BinOp) and isinstance(node.op, _ast.Add):
            a, b = _const(node.left), _const(node.right)
            if a is not None and b is not None:
                return a + b
        return None
    bad = []
    for node in _ast.walk(tree):
        if not (isinstance(node, _ast.Call) and node.args):
            continue
        s = _const(node.args[0])
        if not s or "INSERT INTO" not in s:
            continue
        m = _re.search(r"INSERT INTO\s+(\w+)\(([^)]*)\)\s*(.*)", s, _re.S)
        if not m:
            continue
        cols = [x for x in m.group(2).split(",") if x.strip()]
        vm = _re.search(r"VALUES\s*\((.*)\)\s*(ON CONFLICT.*)?$",
                        m.group(3), _re.S)
        if not vm:
            continue
        vals, parts, depth, quoted, cur = vm.group(1), [], 0, False, ""
        for ch in vals:
            if ch == "'":
                quoted = not quoted
            if not quoted:
                depth += (ch == "(") - (ch == ")")
                if ch == "," and depth == 0:
                    parts.append(cur); cur = ""; continue
            cur += ch
        parts.append(cur)
        npar = (len(node.args[1].elts)
                if len(node.args) > 1
                and isinstance(node.args[1], _ast.Tuple) else None)
        if len(cols) != len(parts) or (npar is not None
                                       and npar != vals.count("?")):
            bad.append((node.lineno, m.group(1), len(cols), len(parts),
                        vals.count("?"), npar))
    check("135 all static INSERTs aligned", not bad, str(bad))
    # Linked clone with fake SSH/vmrun.
    old_db = _fresh_db("mosvm-135-")
    orig = (app.ssh_connect, app.ssh_exec, app.resolve_vmrun,
            app.running_vmx_paths, app.note_fingerprint)
    cmds = []
    class _FakeClient:
        def close(self):
            pass
    def fake_exec(client, cmd, timeout=None):
        cmds.append(cmd)
        if cmd.startswith("test -e"):
            return 1, "", ""
        return 0, "ok", ""
    try:
        with app.connect() as c:
            c.execute("INSERT OR REPLACE INTO host_config(id,address,port,"
                      "ssh_user,auth_method,password_enc,vm_folder,"
                      "configured) VALUES(1,'192.0.2.10',22,'u','password',"
                      "?,'/vm',1)", (app.encrypt_secret("x"),))
            c.execute("UPDATE hosts SET address='192.0.2.10',ssh_user='u',"
                      "password_enc=?,vm_folder='/vm',configured=1,"
                      "is_primary=1 WHERE id=1",
                      (app.encrypt_secret("x"),))
            c.execute("INSERT INTO vms(id,host_id,vmx_path,name,guest_os,"
                      "state,vcpus,ram_mb,disk_gb,network,firmware,folder,"
                      "tags,owner) VALUES(1,1,'/vm/src/src.vmx','src',"
                      "'ubuntu-64','stopped',2,4096,20,'nat','efi','Labs',"
                      "'[]','mo')")
            c.commit()
            source = c.execute("SELECT * FROM vms WHERE id=1").fetchone()
            app.ssh_connect = lambda cfg: (_FakeClient(), "fp")
            app.ssh_exec = fake_exec
            app.resolve_vmrun = lambda client, cfg: "/usr/bin/vmrun"
            app.running_vmx_paths = lambda client, vmrun: set()
            app.note_fingerprint = lambda *a, **k: None
            user = {"id": 1, "username": "mo", "role": "Super Admin"}
            result = app.execute_clone(c, user, source, "src-linked",
                                       mode="linked", snapshot="base")
            row = c.execute("SELECT * FROM vms WHERE name='src-linked'"
                            ).fetchone()
            check("135 linked clone ok", result["ok"] and row is not None)
            check("135 linked clone vmrun args",
                  any("clone" in x and "linked" in x
                      and "-snapshot=base" in x for x in cmds), str(cmds))
            check("135 linked clone fields", row["state"] == "stopped"
                  and row["folder"] == "Labs" and row["owner"] == "mo"
                  and row["health"] == "ok")
            task = c.execute("SELECT status FROM tasks ORDER BY id DESC "
                             "LIMIT 1").fetchone()
            check("135 linked clone task success",
                  task and task[0] == "success", str(task))
            # Current-state linked clone: no snapshot picked -> MosVM
            # auto-snapshots first, then clones from it.
            cmds.clear()
            result2 = app.execute_clone(c, user, source, "src-current",
                                        mode="linked", snapshot=None)
            snap_cmds = [x for x in cmds if " snapshot " in x]
            clone_cmds = [x for x in cmds if " clone " in x]
            check("135 current-state linked clone ok", result2["ok"]
                  and "auto-snapshot mosvm-linked-" in result2["message"],
                  str(result2))
            check("135 auto-snapshot before clone", len(snap_cmds) == 1
                  and len(clone_cmds) == 1
                  and cmds.index(snap_cmds[0]) < cmds.index(clone_cmds[0])
                  and "-snapshot=mosvm-linked-" in clone_cmds[0],
                  str(cmds))
    finally:
        (app.ssh_connect, app.ssh_exec, app.resolve_vmrun,
         app.running_vmx_paths, app.note_fingerprint) = orig
        app.DB_PATH = old_db
        app.init_db()


def test_136_inventory_registration():
    """1.3.6: vmrun clone/create does not update inventory.vmls, so
    cloned VMs were invisible in the Workstation GUI library.
    Registration appends a vmlist entry only while the GUI is closed
    (GUI rewrites the file from memory), else queues it."""
    fixture = (
        '.encoding = "UTF-8"\n'
        'vmlist1.config = ""\n'
        'vmlist1.DisplayName = "Active"\n'
        'vmlist1.ParentID = "0"\n'
        'vmlist1.ItemID = "10"\n'
        'vmlist1.SeqID = "1"\n'
        'vmlist2.config = "/vm/Ubuntu/Ubuntu.vmx"\n'
        'vmlist2.DisplayName = "Ubuntu"\n'
        'vmlist2.ParentID = "10"\n'
        'vmlist2.ItemID = "11"\n'
        'vmlist2.SeqID = "2"\n')
    new, added = app.add_inventory_entry(
        fixture, "/vm/mosvm1/mosvm1.vmx", "mosvm1", folder="Active",
        is_clone=True)
    check("136 entry added", added)
    inv = app.parse_inventory_vmls(new)
    check("136 clone in Active folder", inv.get("/vm/mosvm1/mosvm1.vmx")
          == "Active", str(inv))
    check("136 existing entries preserved",
          inv.get("/vm/Ubuntu/Ubuntu.vmx") == "Active")
    again, added2 = app.add_inventory_entry(
        new, "/vm/mosvm1/mosvm1.vmx", "mosvm1", folder="Active")
    check("136 idempotent", not added2 and again == new)
    root_new, _ = app.add_inventory_entry(
        fixture, "/vm/Loose/Loose.vmx", "Loose", folder="VMWare")
    check("136 unknown folder registers at root",
          app.parse_inventory_vmls(root_new).get("/vm/Loose/Loose.vmx")
          == "")
    empty_new, added3 = app.add_inventory_entry(
        "", "/vm/A/A.vmx", "A")
    check("136 empty inventory created", added3
          and "/vm/A/A.vmx" in app.parse_inventory_vmls(empty_new))
    check("136 gui detected", app.workstation_gui_running(
        " 1234 /usr/lib/vmware/bin/vmware\n 99 /usr/lib/vmware/bin/"
        "vmware-vmx -x /vm/A/A.vmx"))
    check("136 vmx process is not gui", not app.workstation_gui_running(
        " 99 /usr/lib/vmware/bin/vmware-vmx -x /vm/A/A.vmx\n"
        " 100 /usr/sbin/vmware-authd"))
    # End-to-end register/queue with fake SFTP + ps.
    old_db = _fresh_db("mosvm-136-")
    orig_exec = app.ssh_exec
    files = {"/home/u/.vmware/inventory.vmls": fixture}
    gui = {"running": True}
    class _FH:
        def __init__(self, path, mode):
            self.path, self.mode, self.buf = path, mode, ""
        def read(self):
            return files[self.path].encode()
        def write(self, data):
            self.buf += data
        def __enter__(self):
            return self
        def __exit__(self, *a):
            if "w" in self.mode:
                files[self.path] = self.buf
    class _SFTP:
        def open(self, path, mode="r"):
            if "r" in mode and path not in files:
                raise FileNotFoundError(path)
            return _FH(path, mode)
        def close(self):
            pass
    class _Client:
        def open_sftp(self):
            return _SFTP()
        def close(self):
            pass
    def fake_exec(client, cmd, timeout=None):
        if cmd.startswith("ps "):
            return 0, (" 5 /usr/lib/vmware/bin/vmware"
                       if gui["running"] else ""), ""
        if cmd.startswith("cp -a"):
            return 0, "", ""
        return 0, "ok", ""
    app.ssh_exec = fake_exec
    try:
        with app.connect() as c:
            c.execute("INSERT INTO vms(host_id,vmx_path,name,folder,state) "
                      "VALUES(1,'/vm/mosvm1/mosvm1.vmx','mosvm1',"
                      "'Active','stopped')")
            c.commit()
            vm = c.execute("SELECT * FROM vms WHERE name='mosvm1'"
                           ).fetchone()
            cfg = {"ssh_user": "u", "vm_folder": "/vm", "host_id": 1}
            user = {"username": "mo"}
            r = app.register_vm_in_workstation(
                c, user, vm, client=_Client(), cfg=cfg, is_clone=True)
            check("136 queued while gui running",
                  r["status"] == "queued", str(r))
            check("136 inventory untouched while gui running",
                  files["/home/u/.vmware/inventory.vmls"] == fixture)
            row = c.execute("SELECT inventory_pending FROM vms "
                            "WHERE name='mosvm1'").fetchone()
            check("136 pending flag set", row[0] == 1)
            gui["running"] = False
            done = app.apply_pending_inventory(c, 1, _Client(), cfg)
            check("136 queue applied when gui closed",
                  done == ["mosvm1"], str(done))
            check("136 inventory now contains clone",
                  "/vm/mosvm1/mosvm1.vmx" in app.parse_inventory_vmls(
                      files["/home/u/.vmware/inventory.vmls"]))
            row = c.execute("SELECT inventory_registered,"
                            "inventory_pending FROM vms "
                            "WHERE name='mosvm1'").fetchone()
            check("136 registered flags", tuple(row) == (1, 0), str(row))
            r2 = app.register_vm_in_workstation(
                c, user, c.execute("SELECT * FROM vms WHERE "
                                   "name='mosvm1'").fetchone(),
                client=_Client(), cfg=cfg)
            check("136 already registered", r2["status"] == "already")
    finally:
        app.ssh_exec = orig_exec
        app.DB_PATH = old_db
        app.init_db()


def test_137_sticky_header_compact_menu():
    html = (Path(__file__).resolve().parent.parent / "index.html").read_text()
    check("137 sticky appheader", ".appheader{position:sticky;top:0" in html)
    check("137 strip inside header",
          '<div class="appheader" id="appHeader">' in html
          and html.index('id="appHeader"') < html.index('id="strip"')
          < html.index('id="layout"'))
    check("137 header height var", "--header-h" in html
          and "syncHeaderHeight" in html
          and "height:calc(100dvh - var(--header-h))" in html)
    check("137 scroll padding", "scroll-padding-top" in html)
    check("137 menu auto width", ".menu{position:absolute" in html
          and "width:max-content" in html and "min-width:210px" not in html)
    check("137 menu compact padding", "padding:4px 9px" in html)


def test_138_disk_label():
    html = (Path(__file__).resolve().parent.parent / "index.html").read_text()
    check("138 RAM labelled", "RAM ${esc(fmtRam(h.mem_used_mb))}" in html)
    check("138 VM disk mount labelled", "VM disk" in html and "h.disk_mount" in html)
    check("138 collect parses mount", 'stats["disk_mount"]' in (Path(__file__).resolve().parent.parent / "app.py").read_text())

def test_139_icon_full():
    html = (Path(__file__).resolve().parent.parent / "index.html").read_text()
    check("139 header icon contain", ".topbar .brand img{width:52px;height:52px;flex:0 0 auto;padding:5px;background:#e8ebee;border-radius:14px;object-fit:contain" in html)
    check("139 narrow icon contain", ".topbar .brand img{width:42px;height:42px;padding:4px;border-radius:11px}" in html)
    check("139 login icon contain", ".authcard .logo{width:96px;height:96px;padding:8px;background:#e8ebee;border-radius:24px;object-fit:contain" in html)
    check("139 no circular crop", "border-radius:9999px;object-fit:cover" not in html)

def test_1310_icon_padding():
    # Portrait artwork runs edge-to-edge; padded tile keeps cap/shoulders
    # inside the rounded corners with breathing room.
    html = (Path(__file__).resolve().parent.parent / "index.html").read_text()
    check("1310 header icon padded tile", "width:52px;height:52px;flex:0 0 auto;padding:5px;background:#e8ebee" in html)
    check("1310 narrow icon padded tile", "width:42px;height:42px;padding:4px" in html)
    check("1310 login icon padded tile", "width:96px;height:96px;padding:8px;background:#e8ebee" in html)
    check("1310 favicon padded asset", 'href="/favicon.png?v=' in html and (Path(__file__).resolve().parent.parent / "favicon.png").exists())
    check("1310 all logos authcard", html.count('class="logo"') == 4)

def test_1311_icon_asset_complete():
    # Deployed icon.png was truncated in transfer (177KB of 425KB): login
    # showed only cap/eyes strip. Asset must be a complete PNG (IEND) and
    # cache-busted so browsers drop the truncated cached copy.
    root = Path(__file__).resolve().parent.parent
    for name in ("icon.png", "favicon.png"):
        data = (root / name).read_bytes()
        check(f"1311 {name} complete PNG", data[:8] == b"\x89PNG\r\n\x1a\n" and b"IEND" in data[-16:])
    html = (root / "index.html").read_text()
    check("1311 icon cache-busted", "/icon.png?v=" in html)
    _dep = root / "deploy-mosvm.sh"
    check("1311 deploy checksum guard",
          not _dep.exists() or "CHECKSUM MISMATCH" in _dep.read_text())


def test_139_folder_reconcile():
    old_db = app.DB_PATH
    app.DB_PATH = Path(tempfile.mkdtemp(prefix="mosvm-folders-")) / "mosvm.db"
    folder = "/vm/VMWare"
    stale = f"{folder}/Stale/Stale.vmx"
    edited = f"{folder}/Edited/Edited.vmx"
    outside = "/elsewhere/Outside/Outside.vmx"
    inv = "\n".join([
        'vmlist1.config = "folder10"', 'vmlist1.DisplayName = "Active"',
        'vmlist1.ParentID = "0"', 'vmlist1.ItemID = "10"',
        f'vmlist2.config = "{stale}"', 'vmlist2.DisplayName = "Stale"',
        'vmlist2.ParentID = "10"', 'vmlist2.ItemID = "2"',
        f'vmlist3.config = "{edited}"', 'vmlist3.DisplayName = "Edited"',
        'vmlist3.ParentID = "10"', 'vmlist3.ItemID = "3"',
        f'vmlist4.config = "{outside}"', 'vmlist4.DisplayName = "Outside"',
        'vmlist4.ParentID = "10"', 'vmlist4.ItemID = "4"', ""])
    def fake_exec(client, command, timeout=30):
        if "command -v vmrun" in command:
            return 0, "/usr/bin/vmrun\n", ""
        if "-iname '*.vmx'" in command:
            return 0, stale + "\n" + edited + "\n", ""
        if command.startswith("test -f"):
            return (0 if "Outside" in command else 1), "", ""
        if command.strip().endswith("list"):
            return 0, "Total running VMs: 0\n", ""
        if "/proc/loadavg" in command:
            return 0, ("0.1 0.1 0.1 1/1 1\n2\nMemTotal: 8192000 kB\n"
                       "MemAvailable: 4096000 kB\n"
                       "/dev/sda1 100000000 1 99999999 1% /vm\n"
                       "100.0 1.0\n"), ""
        return 0, "Total snapshots: 0\n", ""
    orig = (app.ssh_connect, app.ssh_exec, app.sftp_read)
    try:
        app.init_db()
        with app.connect() as c:
            c.execute("UPDATE host_config SET configured=1,vm_folder=?,"
                      "ssh_user='demo',password_enc=? WHERE id=1",
                      (folder, app.encrypt_secret("x")))
            c.execute("INSERT INTO vms(host_id,vmx_path,name,state,folder) "
                      "VALUES(1,?,'Stale','stopped','Templates')", (stale,))
            c.execute("INSERT INTO vms(host_id,vmx_path,name,state,folder,"
                      "folder_edited) VALUES(1,?,'Edited','stopped',"
                      "'MyFolder',1)", (edited,))
            c.commit()
            app.ssh_connect = lambda cfg: (object(), "")
            app.ssh_exec = fake_exec
            app.sftp_read = lambda client, path: (
                inv if path.endswith("inventory.vmls") else VMX)
            result = app.refresh_host(c, {"username": "admin"})
            rows = {r["vmx_path"]: r for r in
                    c.execute("SELECT * FROM vms").fetchall()}
        check("139 refresh ok", result["ok"], str(result))
        check("139 inventory folder wins over stale",
              rows[stale]["folder"] == "Active", rows[stale]["folder"])
        check("139 MosVM-edited folder preserved",
              rows[edited]["folder"] == "MyFolder", rows[edited]["folder"])
        check("139 outside library VM imported",
              outside in rows and rows[outside]["folder"] == "Active",
              str(list(rows)))
    finally:
        app.ssh_connect, app.ssh_exec, app.sftp_read = orig
        app.DB_PATH = old_db


def test_140_wall_multi_console():
    # Console session limits: 4 per user, 8 total, release frees a slot.
    sids = [app.console_session_acquire(99, i) for i in range(4)]
    check("140 four panes ok", all(sids))
    check("140 fifth pane refused",
          app.console_session_acquire(99, 9) is None)
    app.console_session_release(sids[0])
    extra = app.console_session_acquire(99, 9)
    check("140 release frees slot", bool(extra))
    for sid in sids[1:] + [extra]:
        app.console_session_release(sid)
    check("140 sessions cleaned", app.console_session_counts() == 0)
    # Thumbnail failure backoff + shared capture + operate gate.
    import inspect
    src = inspect.getsource(app.capture_thumbnail)
    check("140 thumb shared lock", "_thumb_lock" in src
          and "shared" in src)
    check("140 thumb backoff", "THUMB_FAIL_BACKOFF_S" in src)
    check("140 thumb semaphore", "_thumb_semaphore" in src)
    check("140 thumb operate gate", "allow_capture" in src)
    # Frontend: wall + multi-console present, per-pane RFB sessions.
    html = (Path(__file__).resolve().parent.parent
            / "index.html").read_text()
    for needle in ("Screen wall", "Multi-console", "makeRfbSession",
                   "RFB_SESSIONS", "openConsolePane", "wall-open",
                   "pane-layout", "document.hidden", "wallInterval",
                   "Enable VNC"):
        check(f"140 ui {needle}", needle in html)
    check("140 single console kept", "consoleConnect" in html
          and "consoleCanvas" in html)
    check("140 version", tuple(map(int,app.VERSION.split("."))) >= tuple(map(int,"1.4.0".split("."))))



def test_141_console_sidebar_bottom():
    html = (Path(__file__).resolve().parent.parent
            / "index.html").read_text()
    # Console input fix: delegation to current session, reuse, rebind,
    # no inspector re-render under a live single console, focus outline.
    for needle in ("RFB_SESSIONS[key]||this", "rebindCanvases()",
                   "consoleLive", "updateRequest(false)",
                   "concanvas", ".concanvas:focus",
                   "aria-label=\"VM console screen"):
        check(f"141 console {needle}", needle in html)
    check("141 console no outline none on canvas",
          'id="consoleCanvas"' in html
          and "outline:none;cursor:crosshair" not in html)
    check("141 consoleConnect reuses session",
          "let sess=RFB_SESSIONS.single" in html)
    # Collapsible sidebar: toggle, aria, persistence, rail CSS, icons.
    for needle in ('id="sidebarToggle"', 'data-act="toggle-sidebar"',
                   "aria-expanded", "mosvm-sidebar", "sidebar-collapsed",
                   "PAGE_ICONS", "tree-ico", "tree-label",
                   "toggleSidebar", "applySidebar"):
        check(f"141 sidebar {needle}", needle in html)
    # Pinned bottom panel: independent centre scroll, resize handle,
    # keyboard resize, persisted height/collapsed.
    for needle in ('id="bottomResize"', 'role="separator"',
                   "mosvm-bottom-h", "mosvm-bottom-collapsed",
                   "setBottomHeight", "ArrowUp", "ArrowDown",
                   "#centre{flex:1 1 0", "overflow-y:auto",
                   "bottom-collapsed", "--bottom-h"):
        check(f"141 bottom {needle}", needle in html)
    check("141 version", tuple(map(int,app.VERSION.split("."))) >= tuple(map(int,"1.4.1".split("."))))
    check("141 icon cache-bust", "/icon.png?v=" in html
          and "/favicon.png?v=" in html)


def test_142_tree_sections():
    html = (Path(__file__).resolve().parent.parent
            / "index.html").read_text()
    for needle in ("treeSection(", "toggleTreeSection",
                   'data-act="toggle-tree-section"', "mosvm-tree-sections",
                   "tree-sec-head", "tree-sec-body", "tree-sec-chev",
                   "aria-controls=\"tree-sec-${key}\"",
                   ".sidebar-collapsed .tree button.tree-sec-head{display:none}",
                   ".sidebar-collapsed .tree-sec-body{display:block!important}"):
        check(f"142 section {needle}", needle in html)
    for key in ("inventory", "folders", "tags", "manage", "hosts"):
        check(f"142 section {key}",
              f"treeSection('{key}'" in html)
    check("142 version", tuple(map(int,app.VERSION.split("."))) >= tuple(map(int,"1.4.2".split("."))))
    check("142 icon cache-bust", "/icon.png?v=" in html
          and "/favicon.png?v=" in html)


def test_143_clone_display_name():
    """1.4.3: vmrun clone sets displayName="Clone of <source>";
    MosVM must set the chosen name and refresh must not clobber it."""
    import inspect as _inspect
    src = _inspect.getsource(app.execute_clone)
    check("143 clone sets displayName",
          "set_vm_display_name(client, dest_vmx, name)" in src)
    check("143 clone name_edited", "name_edited" in src)
    rsrc = _inspect.getsource(app.refresh_host)
    check("143 refresh no clobber",
          "name_repair" in rsrc and "clone of " in rsrc)
    inv = ('vmlist7.config = "/vm/boooo/boooo.vmx"\n'
           'vmlist7.DisplayName = "Clone of Ubuntu Server Clone"\n'
           'vmlist7.ParentID = "0"\n')
    new, changed = app.update_inventory_display_name(
        inv, "/vm/boooo/boooo.vmx", "boooo")
    check("143 inventory rename", changed
          and 'DisplayName = "boooo"' in new)
    # set_vm_display_name against a fake SFTP client.
    store = {"/vm/boooo/boooo.vmx":
             'displayName = "Clone of Ubuntu Server Clone"\n'
             'guestOS = "ubuntu-64"\n'}
    class _FH:
        def __init__(self, path, mode):
            self.path, self.mode = path, mode
        def read(self):
            return store[self.path].encode()
        def write(self, data):
            store[self.path] = data
        def __enter__(self):
            return self
        def __exit__(self, *a):
            pass
    class _SFTP:
        def open(self, path, mode="r"):
            return _FH(path, mode)
        def close(self):
            pass
    class _Client:
        def open_sftp(self):
            return _SFTP()
    orig_exec = app.ssh_exec
    app.ssh_exec = lambda c, cmd, timeout=None: (0, "", "")
    try:
        backup = app.set_vm_display_name(_Client(), "/vm/boooo/boooo.vmx",
                                         "boooo")
    finally:
        app.ssh_exec = orig_exec
    check("143 vmx displayName repaired",
          app.parse_vmx(store["/vm/boooo/boooo.vmx"]).get("displayname")
          == "boooo" and bool(backup))
    check("143 version", app.VERSION == "1.12.1")

def test_144_clone_custom_vmnet():
    """1.4.4: provision clone sent network/vmnet but execute_clone
    ignored them, so clones inherited the source NIC (VMnet12).
    Chosen custom VMnet must persist in .vmx, DB and public_vm."""
    for raw, want in [("5", "VMnet5"), ("vmnet2", "VMnet2"),
                      ("VMnet19", "VMnet19"), ("0", "VMnet0")]:
        spec = app.validate_network_spec("custom", raw)
        check(f"144 spec {raw}", spec == ("custom", want,
                                           f"custom ({want})"))
    check("144 unspecified keeps source",
          app.validate_network_spec("") is None
          and app.validate_network_spec(None) is None)
    try:
        app.validate_network_spec("custom", "")
        check("144 custom needs vmnet", False)
    except app.ApiError:
        check("144 custom needs vmnet", True)
    # apply_network_to_vmx against fake SFTP, starting from VMnet12.
    store = {"/vm/c/c.vmx": 'displayName = "c"\n'
             'ethernet0.present = "TRUE"\n'
             'ethernet0.connectionType = "custom"\n'
             'ethernet0.vnet = "VMnet12"\n'}
    class _FH:
        def __init__(self, path, mode):
            self.path, self.mode = path, mode
        def read(self):
            return store[self.path].encode()
        def write(self, data):
            store[self.path] = data
        def __enter__(self):
            return self
        def __exit__(self, *a):
            pass
    class _SFTP:
        def open(self, path, mode="r"):
            return _FH(path, mode)
        def close(self):
            pass
    class _Client:
        def open_sftp(self):
            return _SFTP()
        def close(self):
            pass
    orig_exec = app.ssh_exec
    app.ssh_exec = lambda c, cmd, timeout=None: (0, "", "")
    try:
        for want in ("VMnet5", "VMnet2", "VMnet19"):
            app.apply_network_to_vmx(_Client(), "/vm/c/c.vmx",
                                     "custom", want)
            kv = app.parse_vmx(store["/vm/c/c.vmx"])
            check(f"144 vmx {want}",
                  kv.get("ethernet0.vnet") == want
                  and kv.get("ethernet0.connectiontype") == "custom")
        app.apply_network_to_vmx(_Client(), "/vm/c/c.vmx", "nat")
        kv = app.parse_vmx(store["/vm/c/c.vmx"])
        check("144 vmx nat clears vnet",
              kv.get("ethernet0.connectiontype") == "nat"
              and "ethernet0.vnet" not in kv)
    finally:
        app.ssh_exec = orig_exec
    check("144 public vmnet",
          app._vmnet_of({"network": "custom (VMnet5)",
                         "nics_json": "[]"}) == "VMnet5")
    import inspect as _inspect
    src = _inspect.getsource(app.execute_clone)
    check("144 clone applies network",
          "apply_network_to_vmx" in src and "net_spec" in src)
    html = (Path(__file__).resolve().parent.parent
            / "index.html").read_text()
    check("144 ui keep source", "Keep source network" in html)
    check("144 version", app.VERSION == "1.12.1")

def test_145_inspector_collapse():
    """1.4.5: right inspector collapsible like left sidebar."""
    html = (Path(__file__).resolve().parent.parent
            / "index.html").read_text()
    for needle in ["mosvm-inspector", "inspectorCollapsed",
                   "toggle-inspector", "inspectorToggle",
                   "inspectorContent", "inspector-collapsed",
                   "aria-controls=\"inspectorContent\"",
                   "Expand inspector", "Collapse inspector",
                   "grid-template-columns:242px minmax(0,1fr) 44px",
                   ".inspector-collapsed #inspectorContent{display:none}"]:
        check(f"145 ui {needle[:32]}", needle in html)
    check("145 console preserved comment",
          "live console session/canvas survives" in html)
    check("145 version", app.VERSION == "1.12.1")

def test_146_path_browser():
    """1.4.6: remote path browser listing/filter/mkdir safety."""
    import stat as _stat
    class A:
        def __init__(self,n,mode,size=0,mtime=1700000000):
            self.filename=n;self.st_mode=mode;self.st_size=size;self.st_mtime=mtime
    attrs=[A("b.iso",_stat.S_IFREG|0o644,2048),A("sub",_stat.S_IFDIR|0o755),
           A("a.txt",_stat.S_IFREG|0o644,10),A("c.vmx",_stat.S_IFREG|0o644,5),
           A("d.ova",_stat.S_IFREG|0o644,99),A("..",_stat.S_IFDIR|0o755)]
    check("146 iso filter",[e["name"] for e in app.browse_entries("/x",attrs,"iso")]==["sub","b.iso"])
    check("146 dir only",[e["name"] for e in app.browse_entries("/x",attrs,"dir")]==["sub"])
    check("146 ova filter",[e["name"] for e in app.browse_entries("/x",attrs,"ova")]==["sub","d.ova"])
    check("146 vmx selectable",app.browse_entries("/x",attrs,"vmx")[1]["selectable"] is True)
    check("146 path norm",app.validate_browse_path("/a/b/../c")=="/a/c")
    for bad in ["relative/path","/a\x00b"]:
        try:
            app.validate_browse_path(bad);check("146 bad path",False)
        except app.ApiError:
            check("146 bad path",True)
    html=(Path(__file__).resolve().parent.parent/"index.html").read_text()
    for needle in ["browse-path","openPathPicker","/api/host/browse","Create folder","Use this folder"]:
        check(f"146 ui {needle}",needle in html)
    check("146 version",app.VERSION == "1.12.1")


def test_147_filters():
    import sqlite3
    c = sqlite3.connect(":memory:"); c.row_factory = sqlite3.Row
    c.executescript(app.SCHEMA)
    c.execute("INSERT INTO vms(vmx_path,name,host_id,folder,owner,tags) "
              "VALUES('/vm/web-01.vmx','web-01',1,'Production','ops','[\"LAB\"]')")
    c.execute("INSERT INTO vms(vmx_path,name,host_id,folder,owner,tags) "
              "VALUES('/vm/db-01.vmx','db-01',1,'Lab','dev','[\"PROD\"]')")
    for ts,user,act,obj in [
            ("2026-12-01T10:00:00+00:00","admin","vm.start","web-01"),
            ("2026-12-10T10:00:00+00:00","operator","vm.stop","db-01"),
            ("2026-12-15T10:00:00+00:00","admin","vm.start","db-01")]:
        c.execute("INSERT INTO audit(ts,username,action,obj,detail,ip) "
                  "VALUES(?,?,?,?,'','')",(ts,user,act,obj))
    where,args = app.build_filter_where(
        {"owner":"ops","action":"start"}, app.audit_filter_spec())
    rows,meta = app.paged(c,"SELECT a.* FROM audit a LEFT JOIN vms v "
                          "ON v.name=a.obj",where,args,"a.id DESC",1,50)
    check("147 audit owner+action filter", len(rows)==1 and meta["total"]==1)
    where,args = app.build_filter_where(
        {"from":"2026-12-05","to":"2026-12-31","user":"admin"},
        app.audit_filter_spec())
    rows,meta = app.paged(c,"SELECT a.* FROM audit a LEFT JOIN vms v "
                          "ON v.name=a.obj",where,args,"a.id DESC",1,1)
    check("147 audit date+user+pagination",
          meta["total"]==1 and meta["pages"]==1 and len(rows)==1)
    check("147 pagination parse", app.parse_pagination(
        {"page":"3","per_page":"9999"})==(3,500))
    html = (Path(__file__).resolve().parent.parent/"index.html").read_text()
    for needle in ["filterBar('audit'","filterBar('tasks'",
                   "filterBar('alerts'","filterBar('reports'",
                   "filterBar('schedRuns'","filterBar('polRuns'",
                   "filterBar('backupRuns'","Clear all","Save view",
                   "Export filtered CSV","v=1.12.1"]:
        check(f"147 ui {needle}", needle in html)
    check("147 version", app.VERSION == "1.12.1")

def test_148_telegram():
    check("148 quiet wrap", app.in_quiet_hours("22:00","07:00",
          app.datetime(2026,1,1,23,30)) and
          app.in_quiet_hours("22:00","07:00",app.datetime(2026,1,1,6,0)) and
          not app.in_quiet_hours("22:00","07:00",app.datetime(2026,1,1,12,0)))
    rule={"enabled":1,"trigger_kind":"alert","severity_min":"warning",
          "vm_filter":"web","folder":"","host_id":None,"owner":"",
          "pattern":"disk|failed"}
    ev={"trigger":"alert","severity":"critical","vm_name":"web-01",
        "title":"Disk failed","detail":""}
    check("148 rule match", app.telegram_rule_matches(rule,ev))
    check("148 rule severity", not app.telegram_rule_matches(
        {**rule,"severity_min":"critical"},{**ev,"severity":"warning"}))
    check("148 template", "web-01" in app.render_telegram_template(
        "{title} {vm}",{**ev,"title":"Hi"}))
    sent=[]
    class Resp:
        def __enter__(self): return self
        def __exit__(self,*a): return False
        def read(self,n=-1): return b'{"ok":true}'
    def fake_opener(req,timeout=15):
        sent.append((req.full_url,req.data)); return Resp()
    app.telegram_send("123:SECRETTOKEN","42","hello",opener=fake_opener)
    check("148 fake telegram api", sent and "sendMessage" in sent[0][0]
          and b'"chat_id": "42"' in sent[0][1])
    html=(Path(__file__).resolve().parent.parent/"index.html").read_text()
    for needle in ["Telegram notifications","My Telegram notifications",
                   "Send test message","Preview template","v=1.12.1"]:
        check(f"148 ui {needle}", needle in html)
    check("148 version", app.VERSION == "1.12.1")


def test_149_popout_console():
    """1.4.9: standalone pop-out console window at /console/<id>."""
    import hashlib as _hl, threading as _t
    from http.server import ThreadingHTTPServer as _Srv
    # Token carries its mode for the audit note; one-time use.
    tok = app.issue_console_token(5, 9, "popout")
    check("149 popout token mode",
          app.consume_console_token_mode(tok, 5, 9) == "popout")
    check("149 popout token one-time",
          app.consume_console_token_mode(tok, 5, 9) is None)
    tok = app.issue_console_token(5, 9, "bogus-mode")
    check("149 token mode normalised",
          app.consume_console_token_mode(tok, 5, 9) == "single")
    check("149 token bool compat",
          app.consume_console_token(app.issue_console_token(5, 9), 5, 9))
    # Pop-out sessions count toward the same per-user/total limits.
    sids = [app.console_session_acquire(77, i) for i in range(4)]
    check("149 popout counts toward limit",
          all(sids) and app.console_session_acquire(77, 9) is None)
    for sid in sids:
        app.console_session_release(sid)
    check("149 help mentions pop-out",
          "pop-out" in app.HELP["Console"]
          and "/console/<vm-id>" in app.HELP["Console"])
    old_db = _fresh_db("mosvm-149-")
    try:
        with app.connect() as c:
            for uid, name, role in ((1, "admin", "Super Admin"),
                                    (2, "reader", "Read-only"),
                                    (3, "oper", "Operator")):
                c.execute("INSERT INTO users(id,username,password_hash,"
                          "role,active) VALUES(?,?, 'x',?,1)",
                          (uid, name, role))
                c.execute("INSERT INTO sessions(token_hash,user_id,"
                          "expires_at,created_at) VALUES(?,?,?,?)",
                          (_hl.sha256(f"sess-{name}".encode()).hexdigest(),
                           uid, app.now_ts() + 3600, app.now_ts()))
            c.execute("INSERT INTO vms(id,vmx_path,host_id,name,state,"
                      "vnc_enabled,vnc_port) VALUES"
                      "(1,'/tmp/vm.vmx',1,'demo-vm','running',1,5901)")
            # Per-VM operate override denies the Operator.
            c.execute("INSERT INTO vm_permissions(vm_id,user_id,operate,"
                      "delete_perm) VALUES(1,3,0,0)")
            c.commit()
        server = _Srv(("127.0.0.1", 0), app.Handler)
        port = server.server_address[1]
        _t.Thread(target=server.serve_forever, daemon=True).start()
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        opener = urllib.request.build_opener(NoRedirect)
        def req(method, path, body=None, cookie=None):
            r = urllib.request.Request(
                f"http://127.0.0.1:{port}" + path, method=method,
                data=json.dumps(body).encode() if body is not None else None,
                headers={"Content-Type": "application/json",
                         **({"Cookie": cookie} if cookie else {})})
            try:
                with opener.open(r, timeout=10) as resp:
                    return resp.status, resp.read(), resp.headers
            except urllib.error.HTTPError as e:
                return e.code, e.read(), e.headers
        try:
            s, b, h = req("GET", "/console/1")
            check("149 popout unauth redirects to login", s == 302
                  and h.get("Location") == "/?next=%2Fconsole%2F1",
                  f"{s} {h.get('Location')}")
            s, b, h = req("GET", "/console/1",
                          cookie="mosvm_session=sess-admin")
            check("149 popout auth serves page", s == 200
                  and b"renderPopout" in b and b"popoutCanvas" in b, str(s))
            s, b, h = req("GET", "/console?vm=1",
                          cookie="mosvm_session=sess-admin")
            check("149 console query redirects", s == 302
                  and h.get("Location") == "/console/1",
                  f"{s} {h.get('Location')}")
            s, b, h = req("GET", "/console",
                          cookie="mosvm_session=sess-admin")
            check("149 console without vm 404", s == 404, str(s))
            s, b, h = req("POST", "/api/vms/1/console/token",
                          {"mode": "popout"},
                          cookie="mosvm_session=sess-reader")
            check("149 readonly token denied", s == 403, f"{s} {b[:80]}")
            s, b, h = req("POST", "/api/vms/1/console/token",
                          {"mode": "popout"},
                          cookie="mosvm_session=sess-oper")
            check("149 per-vm operate override token denied", s == 403,
                  f"{s} {b[:80]}")
        finally:
            server.shutdown()
    finally:
        app.DB_PATH = old_db
        app.init_db()
    html = (Path(__file__).resolve().parent.parent
            / "index.html").read_text()
    for needle in ("Open console in new window", "console-popout",
                   "pane-popout", "openConsolePopout", "renderPopout",
                   "POPOUT_VM_ID", "safeNext", "width=1280,height=860",
                   "blocked the console pop-out",
                   "document.title=vm.name", "popout-power-cycle",
                   "popout-connect", "popout-cad", "popout-fullscreen",
                   "Operate permission required", "v=1.12.1"):
        check(f"149 ui {needle}", needle in html)
    check("149 version", app.VERSION == "1.12.1")

def test_1410_state_key_collision():
    """1.4.10: scoped list filters must not overwrite VM filters.

    Regression: 1.4.7 added a second `filters:` key to the S state
    object; JS kept the last one, so S.filters.q was undefined,
    filteredVms() threw, clicking Virtual Machines left the previous
    page in the centre, and hard refresh showed 'SSH not configured'
    while the host was connected.
    """
    import re as _re
    html = (Path(__file__).resolve().parent.parent
            / "index.html").read_text()
    m = _re.search(r"const S=\{", html)
    check("1410 state object found", bool(m))
    # Scan top-level keys of the S object literal (brace depth 1),
    # skipping strings/template literals crudely via quote tracking.
    i = m.end(); depth = 1; keys = []; buf = ""
    in_str = None; esc = False
    while i < len(html) and depth > 0:
        ch = html[i]
        if in_str:
            if esc: esc = False
            elif ch == "\\": esc = True
            elif ch == in_str: in_str = None
        elif ch in "'\"`": in_str = ch
        elif ch in "{[(": depth += 1
        elif ch in "}])":
            depth -= 1
            if depth == 0: break
        elif depth == 1:
            buf += ch
            if ch == ",":
                km = _re.match(r"\s*([A-Za-z_][\w]*)\s*:", buf)
                if km: keys.append(km.group(1))
                buf = ""
        i += 1
    dupes = sorted({k for k in keys if keys.count(k) > 1})
    check("1410 no duplicate S keys", not dupes, f"dupes={dupes}")
    check("1410 vm filters intact",
          "filters:{q:'',state:'',folder:'',owner:'',health:'',tag:'',"
          "templateOnly:false}" in html)
    check("1410 scoped filters separate",
          "listFilters:{audit:{},tasks:{},alerts:{},reports:{}" in html)
    check("1410 no scoped S.filters refs",
          not _re.search(r"S\.filters(\[|\.(audit|tasks|alerts|reports))",
                         html))
    check("1410 filteredVms defensive",
          "String(f.q||'').trim()" in html)
    check("1410 centre error boundary",
          "This view failed to render" in html)
    check("1410 version", app.VERSION == "1.12.1")


def test_150_syslog():
    """1.5.0: syslog streaming out — validation, RFC5424/CEF format,
    filters, persistent queue + backpressure, fake UDP/TCP delivery,
    retry on failure, API RBAC (settings.manage)."""
    import socket as _sock
    # validation
    f = app.validate_syslog_destination(
        {"name": "Collector", "host": "192.168.1.50", "port": 514,
         "protocol": "UDP", "format": "rfc5424", "enabled": True})
    check("150 validate ok", f["protocol"] == "udp" and f["enabled"] == 1
          and f["facility"] == 16 and "audit" in f["sources"])
    for bad in ({"name": "", "host": "x"}, {"name": "a", "host": "a b"},
                {"name": "a", "host": "x", "port": 70000},
                {"name": "a", "host": "x", "protocol": "sctp"},
                {"name": "a", "host": "x", "format": "json"},
                {"name": "a", "host": "x", "facility": 99},
                {"name": "a", "host": "x", "sources": ["nope"]}):
        try:
            app.validate_syslog_destination(bad); ok = False
        except app.ApiError:
            ok = True
        check(f"150 validate rejects {bad}", ok)
    # RFC5424 format + structured data + redaction
    dest = dict(f)
    event = {"source": "alert", "tags": ["alert", "host_vm"],
             "title": "VM web-01 down", "detail": "password=hunter2 gone",
             "action": "vm_down", "username": "ops", "vm_id": 7,
             "vm_name": "web-01", "folder": "Active", "owner": "team-a",
             "host_id": 1, "host_name": "demo-host",
             "severity": "critical", "event_key": "alert:vm_down:7"}
    line = app.format_syslog(dest, event, hostname="mosvm-test",
                             ts="2026-12-16T21:55:00.000+00:00")
    check("150 rfc5424 pri", line.startswith("<130>1 "), line[:40])
    check("150 rfc5424 sd", '[mosvm@32473 source="alert"' in line
          and 'vm="web-01"' in line and 'owner="team-a"' in line)
    check("150 rfc5424 redacted", "hunter2" not in line)
    cef = app.format_syslog({**dest, "format": "cef"}, event)
    check("150 cef", cef.startswith("CEF:0|MosVM|MosVM|")
          and "|vm_down|VM web-01 down|9|" in cef
          and "cs1=web-01" in cef and "hunter2" not in cef)
    # matching / filters
    with app.connect() as c:
        app.init_db()
        c.execute("DELETE FROM syslog_queue")
        c.execute("DELETE FROM syslog_history")
        c.execute("DELETE FROM syslog_destinations")
        c.commit()
    check("150 default off no dests", app.queue_syslog_event(event) == 0)
    # fake UDP + TCP collectors
    udp = _sock.socket(_sock.AF_INET, _sock.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0)); udp_port = udp.getsockname()[1]
    udp.settimeout(5)
    tcp = _sock.socket(); tcp.setsockopt(_sock.SOL_SOCKET,
                                          _sock.SO_REUSEADDR, 1)
    tcp.bind(("127.0.0.1", 0)); tcp.listen(1)
    tcp_port = tcp.getsockname()[1]; tcp.settimeout(5)
    received = {}
    def _tcp_accept():
        conn, _ = tcp.accept()
        received["tcp"] = conn.recv(65536).decode()
        conn.close()
    tt = threading.Thread(target=_tcp_accept, daemon=True); tt.start()
    with app.connect() as c:
        for name, proto, port, sev, srcs in (
                ("udp-collector", "udp", udp_port, "info",
                 "audit,task,alert,host_vm"),
                ("tcp-collector", "tcp", tcp_port, "warning", "alert"),
                ("filtered-out", "udp", udp_port, "critical", "audit")):
            c.execute(
                "INSERT INTO syslog_destinations(name,enabled,host,port,"
                "protocol,format,facility,severity_min,sources,queue_max,"
                "created_at,updated_at) VALUES(?,1,'127.0.0.1',?,?,"
                "'rfc5424',16,?,?,1000,?,?)",
                (name, port, proto, sev, srcs, app.now_iso(), app.now_iso()))
        c.commit()
    check("150 queued to matching only", app.queue_syslog_event(event) == 2)
    sent, failed = app.drain_syslog_queue()
    check("150 drain sent", sent == 2 and failed == 0, f"{sent}/{failed}")
    data, _ = udp.recvfrom(65536)
    check("150 udp received", b"VM web-01 down" in data
          and b"hunter2" not in data)
    tt.join(timeout=5)
    check("150 tcp received", "VM web-01 down" in received.get("tcp", ""))
    with app.connect() as c:
        hist = c.execute("SELECT status,COUNT(*) n FROM syslog_history "
                         "GROUP BY status").fetchall()
        stats = c.execute("SELECT SUM(sent_count) s FROM "
                          "syslog_destinations").fetchone()[0]
    check("150 history sent", {r["status"]: r["n"] for r in hist}
          .get("sent") == 2)
    check("150 stats", stats == 2)
    # backpressure: tiny queue cap drops oldest, counted
    with app.connect() as c:
        c.execute("UPDATE syslog_destinations SET enabled=0")
        c.execute("INSERT INTO syslog_destinations(name,enabled,host,port,"
                  "protocol,format,facility,severity_min,sources,queue_max,"
                  "created_at,updated_at) VALUES('tiny',1,'127.0.0.1',"
                  "9,'udp','cef',16,'info','audit',10,?,?)",
                  (app.now_iso(), app.now_iso()))
        c.commit()
    audit_event = {"source": "audit", "tags": ["audit"], "title": "login",
                   "action": "auth.login", "username": "ops",
                   "severity": "info", "event_key": "audit:auth.login"}
    for _ in range(14):
        app.queue_syslog_event(audit_event)
    with app.connect() as c:
        depth = c.execute("SELECT COUNT(*) FROM syslog_queue").fetchone()[0]
        dropped = c.execute("SELECT dropped_count FROM "
                            "syslog_destinations WHERE name='tiny'"
                            ).fetchone()[0]
    check("150 backpressure cap", depth == 10, f"depth={depth}")
    check("150 backpressure counted", dropped == 4, f"dropped={dropped}")
    # failure -> retrying with backoff, not lost
    with app.connect() as c:
        c.execute("DELETE FROM syslog_queue")
        c.execute("UPDATE syslog_destinations SET enabled=0")
        c.execute("INSERT INTO syslog_destinations(name,enabled,host,port,"
                  "protocol,format,facility,severity_min,sources,queue_max,"
                  "created_at,updated_at) VALUES('dead',1,'127.0.0.1',"
                  "1,'tcp','rfc5424',16,'info','alert',100,?,?)",
                  (app.now_iso(), app.now_iso()))
        c.commit()
    app.queue_syslog_event(event)
    sent, failed = app.drain_syslog_queue()
    with app.connect() as c:
        row = c.execute("SELECT attempts,next_try FROM syslog_queue"
                        ).fetchone()
        hist = c.execute("SELECT status FROM syslog_history ORDER BY id "
                         "DESC LIMIT 1").fetchone()[0]
    check("150 retry kept", failed == 1 and row is not None
          and row["attempts"] == 1 and row["next_try"] > app.now_ts())
    check("150 retry history", hist == "retrying")
    # audit hook ignores syslog.* (loop guard)
    with app.connect() as c:
        check("150 loop guard",
              app._syslog_event_from_audit(c, "ops", "syslog.test",
                                           "x", "") is None)
        c.execute("DELETE FROM syslog_queue")
        c.execute("DELETE FROM syslog_destinations")
        c.commit()
    udp.close(); tcp.close()
    html = (Path(__file__).resolve().parent.parent
            / "index.html").read_text()
    for needle in ("Syslog streaming", "viewSyslog", "syslogForm",
                   "Send test", "Event sources", "Queue cap",
                   "Delivery history", "v=1.12.1"):
        check(f"150 ui {needle}", needle in html)
    check("150 version", app.VERSION == "1.12.1")


def test_160_palette_shortcuts_clipboard():
    """1.6.1: Ctrl+K command palette, keyboard shortcuts, console
    clipboard (RFB ClientCutText/ServerCutText + type-text fallback).
    Static UI checks plus the pure JS helpers executed under node."""
    import re as _re, shutil, subprocess
    html = (Path(__file__).resolve().parent.parent
            / "index.html").read_text()
    for needle in ("openPalette", "paletteCommands", "paletteSearch",
                   "fuzzyScore", "mosvm-palette-recent",
                   "Command palette", "Destructive actions still ask first",
                   "openShortcutsHelp", "Keyboard shortcuts",
                   "moveVmSelection", "sendCutText", "typeText",
                   "pasteFromBrowser", "copyGuestClipboard",
                   "ServerCutText", "ClientCutText",
                   "Paste to guest", "Type text", "Copy guest clipboard",
                   "pane-paste", "popout-paste", "console-paste",
                   "Ctrl+Shift+V", "Ctrl+Shift+C", "v=1.12.1"):
        check(f"160 ui {needle}", needle in html)
    # Palette commands are RBAC-filtered with the same checks as menus
    for needle in ("vmCan(v,'operate')", "vmCan(v,'delete')",
                   "can('vms.provision')", "pageVisible(p)"):
        check(f"160 rbac {needle}", needle in html)
    # Destructive palette actions route through vmAction (confirm +
    # approval flow), never a direct API call from the palette
    check("160 destructive via vmAction",
          "vmAction(v.id,action,null)" in html
          and "vmAction(v.id,'delete',null)" in html)
    # Shortcuts must not hijack typing/console
    check("160 shortcut typing guard",
          "const typing=inConsole" in html
          and "if(typing||S.modalOpen||PALETTE.open" in html)
    check("160 version", app.VERSION == "1.12.1")
    node = shutil.which("node")
    if node:
        script = _re.search(r"<script>(.*)</script>", html, _re.S).group(1)
        # Extract the pure helpers and exercise them headlessly
        helpers = []
        for name in ("fuzzyScore", "rfbU16", "rfbU32"):
            start = script.index("function " + name + "(")
            depth, end = 0, start
            for i in range(script.index("{", start), len(script)):
                depth += {"{": 1, "}": -1}.get(script[i], 0)
                if depth == 0:
                    end = i + 1
                    break
            check(f"160 extract {name}", end > start)
            helpers.append(script[start:end])
        harness = "\n".join(helpers) + """
const assert=require('assert');
// fuzzy: subsequence, ranking, no-match
assert(fuzzyScore('web','web-01')>fuzzyScore('web','a-web-server-01'));
assert(fuzzyScore('w1','web-01')>=0);
assert.strictEqual(fuzzyScore('zzz','web-01'),-1);
assert(fuzzyScore('start','Start — web-01')>
       fuzzyScore('start','Restart — db-01'));
// ClientCutText framing: type 6 + padding + u32 length + latin1
const t='hi \\u00e9';const bytes=[6,0,0,0,...rfbU32(t.length)];
for(let i=0;i<t.length;i++){const c=t.charCodeAt(i);
 bytes.push(c>255?63:c);}
assert.deepStrictEqual(bytes,[6,0,0,0,0,0,0,4,104,105,32,233]);
console.log('node-helpers-ok');
"""
        r = subprocess.run([node, "-e", harness],
                           capture_output=True, text=True, timeout=30)
        check("160 node helpers", r.returncode == 0
              and "node-helpers-ok" in r.stdout, r.stderr[:300])


def test_161_ctrl_v_paste_cli():
    """1.6.1: plain Ctrl+V intercepted -> ClientCutText + typed
    fallback for CLI guests; toggle restores raw Ctrl+V; other
    Ctrl combos untouched."""
    html = (Path(__file__).resolve().parent.parent
            / "index.html").read_text()
    for needle in ("pasteSmart", "pasteInterceptOn",
                   "mosvm-console-paste-intercept",
                   "Ctrl+V pastes here", "paste-intercept",
                   "releaseModifiers",
                   "works in CLI guests",
                   "sendCutText(t,{quiet:true})",
                   "typeText(t,{quiet:true})",
                   "v=1.12.1"):
        check(f"161 ui {needle}", needle in html)
    # Plain Ctrl+V intercepted only when setting on; Ctrl+Shift+V/C
    # always; no blanket Ctrl interception (Ctrl+C reaches guest)
    check("161 ctrl-v gated by setting",
          "!e.shiftKey&&lk==='v'&&pasteInterceptOn()" in html)
    check("161 ctrl-shift-vc kept",
          "e.shiftKey&&lk==='v'" in html
          and "e.shiftKey&&lk==='c'" in html)
    check("161 paste box uses smart paste",
          "return this.pasteSmart(entered)" in html
          and "return this.pasteSmart(text)" in html)
    check("161 version", app.VERSION == "1.12.1")


def test_170_host_actions():
    """1.7.0: host CLI terminal tokens/limits, diagnostics bundle with
    fake SSH, service actions (stale locks only), reboot/shutdown
    safeguards (typed confirm, approval, dry-run never executes)."""
    html = (Path(__file__).resolve().parent.parent
            / "index.html").read_text()
    for needle in ("hostActionsCard", "hostTermConnect", "termFeed",
                   "host-terminal", "Run diagnostics", "Export txt",
                   "Clear stale VM locks", "Reboot host",
                   "Type host name exactly", "transcript recording is",
                   "host-power", "diagQ", "v=1.12.1"):
        check(f"170 ui {needle}", needle in html)
    check("170 rbac host.manage vm-admin",
          "host.manage" in app.role_permissions("VM Admin")
          and "host.manage" not in app.role_permissions("Operator"))
    # terminal token one-time + session limits
    tok = app.issue_host_terminal_token(7, 3)
    check("170 term token ok", app.consume_host_terminal_token(tok, 7, 3))
    check("170 term token one-time",
          not app.consume_host_terminal_token(tok, 7, 3))
    sids = [app.host_terminal_acquire(99, 1) for _ in range(3)]
    check("170 term limit per user", sids[0] and sids[1] and sids[2] is None)
    for sid in sids: app.host_terminal_release(sid)
    # DB fixtures: configured host + one running VM
    with app.connect() as c:
        app.init_db()
        cur = c.execute(
            "INSERT INTO hosts(name,address,port,ssh_user,auth_method,"
            "vm_folder,iso_folder,vmrun_path,configured,is_primary) "
            "VALUES('demo-host','192.0.2.10',22,'demo','password',"
            "'/home/demo/vmware','/home/demo/vmware','/usr/bin/vmrun',1,0)")
        hid = cur.lastrowid
        c.execute("INSERT INTO vms(name,vmx_path,state,host_id) "
                  "VALUES('web-01','/home/demo/vmware/web-01/web-01.vmx',"
                  "'running',?)", (hid,))
        c.commit()
        user = {"id": 1, "username": "admin", "role": "Super Admin"}
        # diagnostics with fake SSH
        orig_exec = app.ssh_exec
        def fake_exec(client, command, timeout=30):
            if "journalctl" in command:
                return 1, "", "no journal access"
            if "list" in command and "vmrun" in command:
                return 0, "Total running VMs: 1\n/home/demo/vmware/web-01/web-01.vmx\n", ""
            return 0, "demo output for: " + command[:40], ""
        app.ssh_exec = fake_exec
        try:
            class FakeClient:
                def close(self): pass
            r = app.run_host_diagnostics(
                c, user, hid, client_factory=lambda cfg: (FakeClient(), ""))
            check("170 diag sections", len(r["run"]["sections"]) >= 10)
            check("170 diag warning section",
                  any(x["status"] == "warning" for x in r["run"]["sections"]))
            check("170 diag stored", c.execute(
                "SELECT COUNT(*) FROM host_diagnostics WHERE host_id=?",
                (hid,)).fetchone()[0] == 1)
            txt = app.diagnostics_export_text(r["run"])
            check("170 diag export txt", "Host identity" in txt
                  and "demo-host" in txt)
            # stale locks: running VM lock kept, orphan removed
            removed = []
            def lock_exec(client, command, timeout=30):
                if "command -v" in command:
                    return 0, "/usr/bin/vmrun\n", ""
                if command.endswith("list") or " list" in command:
                    return 0, ("Total running VMs: 1\n"
                               "/home/demo/vmware/web-01/web-01.vmx\n"), ""
                if "find" in command and ".lck" in command:
                    return 0, ("/home/demo/vmware/web-01/web-01.vmx.lck\n"
                               "/home/demo/vmware/old-01/old-01.vmx.lck\n"), ""
                if command.startswith("rm -rf"):
                    removed.append(command); return 0, "", ""
                return 0, "", ""
            app.ssh_exec = lock_exec
            r2 = app.execute_host_service_action(
                c, user, hid, "clear_stale_locks",
                client_factory=lambda cfg: (FakeClient(), ""))
            check("170 stale lock removed only orphan",
                  len(removed) == 1 and "old-01" in removed[0]
                  and "Cleared 1" in r2["message"])
            # typed confirmation enforced
            try:
                app.validate_host_power(c, hid, {"action": "reboot",
                                                 "confirm_name": "wrong"})
                check("170 typed confirm enforced", False)
            except app.ApiError:
                check("170 typed confirm enforced", True)
            row, action, clean, reason = app.validate_host_power(
                c, hid, {"action": "reboot", "confirm_name": "demo-host",
                         "clean_shutdown_vms": True, "reason": "patch"})
            check("170 typed confirm ok", action == "reboot" and clean)
            # dry-run NEVER touches SSH / executes
            def boom(cfg):
                raise AssertionError("dry-run must not connect")
            r3 = app.execute_host_power(c, user, hid, "reboot", True,
                                        "patch", dry_run=True,
                                        client_factory=boom)
            check("170 dry-run no execute", r3["dry_run"]
                  and "NOT executed" in r3["message"]
                  and r3["running_vms"] == ["web-01"])
            # approval flow payload/display name
            aid, created = app.create_approval(
                c, user, "host_power", None, "reboot",
                {"host_id": hid, "host_name": "demo-host",
                 "action": "reboot", "clean_shutdown_vms": True,
                 "reason": "patch"})
            arow = c.execute("SELECT * FROM approvals WHERE id=?",
                             (aid,)).fetchone()
            check("170 approval created", created
                  and arow["kind"] == "host_power"
                  and arow["vm_name"] == "demo-host"
                  and arow["status"] == "pending")
            # telegram/syslog mapping for host power
            c.execute("INSERT INTO telegram_settings(user_id,enabled) "
                      "VALUES(4242,1) ON CONFLICT(user_id) DO UPDATE "
                      "SET enabled=1")
            c.commit()
            ev = app._telegram_event_from_audit(
                c, "admin", "host.reboot", "demo-host", "scheduled")
            check("170 telegram host trigger", ev
                  and ev["trigger"] == "host"
                  and ev["severity"] == "critical")
        finally:
            app.ssh_exec = orig_exec
    check("170 version", app.VERSION == "1.12.1")


def test_180_enterprise_reports():
    """1.8.0: report builder options, charts, non-truncating PDF."""
    import re as _re, zlib as _zlib
    html = (Path(__file__).resolve().parent.parent / "index.html").read_text()
    for needle in ("Enterprise report builder", "reportChartSvg",
                   "data-report-opt", "data-report-section",
                   "My saved report templates", "report-apply",
                   "v=1.12.1"):
        check(f"180 ui {needle}", needle in html)
    opts = app.normalize_report_options(
        {"theme": "bogus", "palette": "sunset", "page_size": "Letter",
         "orientation": "landscape", "accent": "#ff0000",
         "sections": {"table": False}}, "inventory")
    check("180 options clamp", opts["theme"] == "midnight-teal"
          and opts["palette"] == "sunset" and opts["accent"] == "#ff0000"
          and opts["sections"]["table"] is False
          and opts["sections"]["charts"] is True)
    long_tail = "END-OF-LONG-VALUE-12345"
    vms = []
    for i in range(14):
        vms.append({
            "name": f"demo-vm-{i:02d}", "host_id": 1 + i % 2,
            "state": ["running", "stopped", "suspended"][i % 3],
            "guest_os": "Ubuntu Server 24.04 LTS 64-bit " + "x" * 60 +
                        long_tail,
            "ip": f"10.0.0.{10 + i}", "vcpus": 4, "ram_mb": 8192,
            "disk_gb": 120, "network": "custom (VMnet12)",
            "folder": ["Production", "Labs"][i % 2],
            "owner": ["platform", "network"][i % 2], "tags": ["prod"],
            "critical": i % 5 == 0, "template": False,
            "snapshot_count": i % 4,
            "snapshots": [{"name": f"s{j}"} for j in range(i % 4)],
            "health": "healthy", "missing": 0})
    hosts = [{"id": 1, "name": "demo-host-a", "address": "192.0.2.10",
              "state": "connected", "cpu_pct": 42, "mem_pct": 58,
              "disk_pct": 71, "disk_total_gb": 1800, "disk_free_gb": 520},
             {"id": 2, "name": "demo-host-b", "address": "192.0.2.11",
              "state": "connected", "cpu_pct": 27, "mem_pct": 39,
              "disk_pct": 54, "disk_total_gb": 1200, "disk_free_gb": 550}]
    audit = [{"ts": f"2026-12-{10 + i % 7:02d}T10:00:00+00:00",
              "username": ["admin", "operator"][i % 2],
              "action": ["vm.start", "snapshot.create"][i % 2],
              "obj": f"demo-vm-{i % 5:02d}", "detail": "ok"}
             for i in range(30)]
    alerts = [{"severity": s, "status": st, "category": c}
              for s, st, c in [("critical", "active", "disk"),
                               ("warning", "active", "cpu"),
                               ("info", "resolved", "host")]]
    backups = [{"vm_name": f"demo-vm-{i:02d}",
                "status": "complete" if i % 4 else "failed",
                "size_bytes": (i + 2) * 2 ** 30} for i in range(8)]
    samples = [{"ts": f"2026-12-{1 + i // 4:02d}T{(i % 4) * 6:02d}:00:00",
                "cpu_pct": 30 + i, "mem_pct": 45 + i // 2,
                "disk_pct": 60 + i // 3, "disk_free_gb": 700 - i * 6}
               for i in range(24)]
    report = app.build_report(
        "inventory", vms=vms, host=hosts[0], hosts=hosts, audit=audit,
        alerts=alerts, backups=backups, samples=samples,
        options={"company": "Demo Infrastructure",
                 "title": "December infrastructure review"})
    types = {c["type"] for c in report["charts"]}
    check("180 chart types", {"bar", "donut", "line", "area"} <= types,
          str(types))
    titles = [c["title"] for c in report["charts"]]
    for needle in ("VMs by state", "VMs by folder", "VMs by owner",
                   "Disk free history", "Alerts by severity",
                   "Backups by status"):
        check(f"180 chart {needle}", needle in titles)
    check("180 kpis+insights", len(report["kpis"]) >= 6
          and len(report["insights"]) >= 3)
    pdf = app.report_pdf(report, "admin")
    check("180 pdf header", pdf.startswith(b"%PDF-1.4")
          and b"/MediaBox [0 0 841.89 595.28]" in pdf)  # auto landscape
    # Decompress content streams and verify no truncation + structure.
    text = b""
    for m in _re.finditer(rb"stream\n(.*?)\nendstream", pdf, _re.S):
        try:
            text += _zlib.decompress(m.group(1)) + b"\n"
        except Exception:
            pass
    plain = text.decode("latin-1", "replace")
    check("180 pdf cover+toc", "December infrastructure review" in plain
          and "Contents" in plain and "Executive summary" in plain)
    tj = "".join(_re.findall(r"\((.*?)\) Tj", plain, _re.S))
    check("180 pdf no truncation",
          long_tail.replace("-", "") in tj.replace("-", "").replace(" ", ""))
    check("180 pdf page numbers", "Page 2 of" in plain
          and "Page 3 of" in plain)
    check("180 pdf table header repeats",
          plain.count("(Name)") >= 2 and "Columns 2-8 of 17" in plain)
    check("180 pdf colourful", plain.count(" rg") > 40)
    # Portrait + sections off + light theme still renders.
    pdf2 = app.report_pdf(report, "admin", options={
        "theme": "daylight", "orientation": "portrait",
        "sections": {"cover": False, "toc": False, "table": False}})
    check("180 pdf portrait no-cover",
          b"/MediaBox [0 0 595.28 841.89]" in pdf2)
    # Chargeback charts from groups.
    cb = app.build_report("chargeback", vms=vms, hosts=hosts)
    cb_titles = [c["title"] for c in cb["charts"]]
    check("180 chargeback charts", "Resources by group" in cb_titles
          and "VMs by group" in cb_titles, str(cb_titles))
    # CSV carries KPIs.
    check("180 csv kpis", "Virtual machines" in app.report_csv(report))
    check("180 version", app.VERSION == "1.12.1")


def test_190_patch_compliance_cache():
    """1.9.0: patch compliance + MosVM patch cache (model 2)."""
    import hashlib as _hl, io as _io
    from datetime import datetime as _dt, timezone as _tz, timedelta as _td
    html = (Path(__file__).resolve().parent.parent / "index.html").read_text()
    for needle in ("Patch compliance", "patch-check", "patch-remediate",
                   "patch-cache-prune", "patchPrefetchForm",
                   "MosVM patch cache (model 2)", "not a WSUS server",
                   "patch_compliance", "v=1.12.1"):
        check(f"190 ui {needle}", needle in html)
    check("190 version", app.VERSION == "1.12.1")
    check("190 perms", "patch.view" in app.role_permissions("Operator")
          and "patch.manage" in app.role_permissions("VM Admin")
          and "patch.manage" not in app.role_permissions("Operator"))
    apt = app.parse_apt_upgradable(
        "Listing... Done\n"
        "openssl/noble-security 3.0.13-1 amd64 [upgradable from: 3.0.2]\n"
        "curl/noble-updates 8.5.0 amd64 [upgradable from: 8.0]\n")
    check("190 apt parse", len(apt) == 2 and apt[0]["security"]
          and not apt[1]["security"])
    dnf = app.parse_dnf_check_update(
        "kernel.x86_64  6.8.1-1  updates\nbash.x86_64 5.2-1 baseos\n")
    check("190 dnf parse", len(dnf) == 2)
    linux = app.parse_linux_patch_output(
        "__MOSVM_OS__\nNAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"24.04\"\n"
        "__MOSVM_PM__\napt\n"
        "openssl/noble-security 3.0.13 amd64 [upgradable from: 3.0.2]\n"
        "__MOSVM_REBOOT__\nyes\n__MOSVM_LASTPATCH__\n"
        "-rw-r--r-- 1 root root 123 2026-12-01T10:00:00 /var/log/dpkg.log\n"
        "__MOSVM_END__\n")
    check("190 linux parse", linux["pending_count"] == 1
          and linux["security_count"] == 1 and linux["reboot_pending"]
          and linux["eol_status"] == "supported"
          and linux["last_patch_at"].startswith("2026-12-01"))
    win = app.parse_windows_patch_json(json.dumps({
        "os_name": "Microsoft Windows 10 Pro", "os_version": "10.0.19045",
        "pending_count": 2, "security_count": 1, "critical_count": 1,
        "reboot_pending": True, "last_patch_at": "2026-11-01T09:00:00",
        "packages": [{"name": "KB1", "security": True}]}))
    check("190 windows parse", win["family"] == "windows"
          and win["eol_status"] in ("eol", "eol-soon", "supported"))
    now = _dt(2026, 12, 17, tzinfo=_tz.utc)
    cfg = {"sla_critical_days": 7, "sla_important_days": 30}
    base = {"last_checked_at": now.isoformat(), "pending_count": 0,
            "security_count": 0, "reboot_pending": False,
            "eol_status": "supported"}
    check("190 rag green", app.patch_rag(base, cfg, now=now) == "green")
    check("190 rag unknown", app.patch_rag(None, cfg, now=now) == "unknown")
    old = (now - _td(days=10)).isoformat()
    check("190 rag red sla", app.patch_rag(
        {**base, "pending_count": 3, "security_count": 1,
         "critical_since": old, "pending_since": old},
        cfg, now=now) == "red")
    check("190 rag waived", app.patch_rag(
        {**base, "pending_count": 3}, cfg,
        waiver_until="2027-01-01", now=now) == "waived")
    check("190 cache allowlist",
          app.patch_cache_url_allowed(
              "https://archive.ubuntu.com/ubuntu/pool/x.deb",
              ["ubuntu.com"])
          and not app.patch_cache_url_allowed(
              "http://169.254.169.254/latest/meta-data", ["ubuntu.com"])
          and not app.patch_cache_url_allowed(
              "https://evil.example.com/x.deb", ["ubuntu.com"]))
    # DB-backed: settings defaults off, cache fetch/cap/sha, fake check.
    old_db, old_data = app.DB_PATH, app.DATA_DIR
    tmp = Path(tempfile.mkdtemp(prefix="mosvm-patch-"))
    app.DB_PATH = tmp / "mosvm.db"
    app.DATA_DIR = tmp
    try:
        app.init_db()
        with app.connect() as c:
            cfg2 = app.patch_settings(c)
            check("190 defaults off", not cfg2["enabled"]
                  and not cfg2["cache_enabled"]
                  and not cfg2["remediate_enabled"]
                  and cfg2["cache_cap_mb"] == 1024)
            f = app.validate_patch_settings(
                {"cache_enabled": True, "cache_cap_mb": 64}, cfg2)
            app.save_patch_settings(c, f)
            c.commit()
            payload = b"fake-deb-bytes" * 100
            digest = _hl.sha256(payload).hexdigest()
            class FakeResp(_io.BytesIO):
                headers = {"Content-Type": "application/vnd.debian.binary-package"}
            calls = []
            def opener(req):
                calls.append(req.full_url)
                return FakeResp(payload)
            item, hit = app.patch_cache_fetch(
                c, "https://archive.ubuntu.com/ubuntu/pool/demo.deb",
                digest, opener=opener)
            check("190 cache fetch", not hit
                  and item["sha256"] == digest
                  and item["size_bytes"] == len(payload))
            item2, hit2 = app.patch_cache_fetch(
                c, "https://archive.ubuntu.com/ubuntu/pool/demo.deb",
                digest, opener=opener)
            check("190 cache hit", hit2 and len(calls) == 1
                  and item2["hits"] >= 1)
            try:
                app.patch_cache_fetch(
                    c, "https://archive.ubuntu.com/ubuntu/pool/other.deb",
                    "0" * 64, opener=opener)
                check("190 cache sha mismatch", False)
            except app.ApiError as exc:
                check("190 cache sha mismatch", exc.status == 409)
            removed, freed = app.patch_cache_prune(c, force_all=True)
            check("190 cache purge", removed == 1 and freed == len(payload))
            # Fake-guest check + dry remediation (no live guest touched).
            c.execute(
                "INSERT OR REPLACE INTO hosts(id,name,address,configured) "
                "VALUES(1,'demo-host','192.0.2.10',1)")
            cur = c.execute(
                "INSERT INTO vms(vmx_path,host_id,name,guest_os,state,ip,"
                "folder,owner,tags,guest_user_enc,guest_pass_enc) "
                "VALUES('/vm/demo/demo.vmx',1,'demo-vm','ubuntu-64',"
                "'running','10.0.0.5','Labs','ops','[]',?,?)",
                (app.encrypt_secret("demo"), app.encrypt_secret("secret")))
            vm_id = cur.lastrowid
            c.commit()
            vm = c.execute("SELECT * FROM vms WHERE id=?",
                           (vm_id,)).fetchone()
            user = {"username": "admin", "role": "Super Admin"}
            dry = app.execute_patch_check(c, user, vm, dry_run=True)
            check("190 dry check", dry["ok"] and dry["dry_run"])
            res = app.execute_patch_check(
                c, user, vm,
                transport=lambda v, u, p: linux)
            check("190 fake check", res["ok"]
                  and res["patch"]["pending_count"] == 1
                  and res["patch"]["rag"] in ("amber", "red"))
            rows = app.patch_rows(c)
            check("190 rows+summary", len(rows) == 1
                  and app.patch_summary(rows)["pending_total"] == 1)
            plan = app.execute_patch_remediation(
                c, user, vm, {"dry_run": True})
            check("190 dry remediate", plan["ok"] and plan["dry_run"]
                  and plan["plan"]["snapshot_first"])
            try:
                app.execute_patch_remediation(c, user, vm, {})
                check("190 remediate off by default", False)
            except app.ApiError as exc:
                check("190 remediate off by default", exc.status == 403)
            report = app.build_report(
                "patch_compliance",
                vms=[{"id": vm_id, "name": "demo-vm", "state": "running",
                      "folder": "Labs", "owner": "ops", "host_id": 1}],
                patch=rows)
            titles = [ch["title"] for ch in report["charts"]]
            check("190 report charts", "Patch RAG status" in titles
                  and "Pending updates by VM" in titles)
            check("190 report pdf",
                  app.report_pdf(report, "admin").startswith(b"%PDF"))
    finally:
        app.DB_PATH, app.DATA_DIR = old_db, old_data


def test_1100_vswitch_tier1():
    """1.10.0: vSwitch Tier 1 read-only discovery."""
    html = (Path(__file__).resolve().parent.parent / "index.html").read_text()
    for needle in ("Virtual switches", "vswitch-discover",
                   "Tier 1 read-only", "Topology", "vswitchLabelForm",
                   "/api/networks/export", "v=1.12.1"):
        check(f"1100 ui {needle}", needle in html)
    check("1100 version", app.VERSION == "1.12.1")
    check("1101 bridge process parse",
          app.parse_vmnet_processes(
              "/usr/bin/vmnet-bridge -s 6 -n 12 -ieno1.12\n"
              "/usr/bin/vmnet-natd -c /etc/vmware/vmnet8/nat/nat.conf"
          )[12]["uplink_interface"] == "eno1.12")
    check("1101 netmap parse",
          app.parse_netmap('network12.device = "vmnet12"')[12]
          == "vmnet12")
    check("1100 discovery command read-only",
          "sudo" not in app.VSWITCH_DISCOVERY_COMMAND
          and "restart" not in app.VSWITCH_DISCOVERY_COMMAND
          and " tee " not in app.VSWITCH_DISCOVERY_COMMAND
          and "rm " not in app.VSWITCH_DISCOVERY_COMMAND
          and "cat /etc/vmware/networking"
          in app.VSWITCH_DISCOVERY_COMMAND)
    networking = (
        "VERSION = 1,0\n"
        "answer VNET_0_INTERFACE eno1\n"
        "answer VNET_1_HOSTONLY_NETMASK 255.255.255.0\n"
        "answer VNET_1_HOSTONLY_SUBNET 192.168.40.0\n"
        "answer VNET_1_DHCP yes\n"
        "answer VNET_1_VIRTUAL_ADAPTER yes\n"
        "answer VNET_8_NAT yes\n"
        "answer VNET_8_HOSTONLY_SUBNET 192.168.80.0\n"
        "answer VNET_8_HOSTONLY_NETMASK 255.255.255.0\n"
        "answer VNET_8_DHCP yes\n"
        "answer VNET_12_INTERFACE eno1.12\n"
        "answer VNET_30_INTERFACE eno1.30\n")
    sw = app.parse_vmware_networking(networking)
    check("1100 parse types", sw[0]["type"] == "bridged"
          and sw[1]["type"] == "host-only" and sw[1]["dhcp"]
          and sw[8]["type"] == "nat" and sw[8]["nat"]
          and sw[12]["type"] == "custom-bridged"
          and sw[12]["uplink_interface"] == "eno1.12")
    disc = app.parse_vswitch_discovery(
        networking + "\n__MOSVM_IPLINK__\n"
        "2: eno1: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP "
        "link/ether aa:bb:cc:dd:ee:01\n"
        "3: eno1.12@eno1: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 "
        "state UP link/ether aa:bb:cc:dd:ee:01 vlan protocol 802.1Q id 12\n"
        "4: vmnet12: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 "
        "state UNKNOWN link/ether aa:bb:cc:dd:ee:12\n"
        "__MOSVM_IPADDR__\n"
        "2: eno1 inet 10.0.0.2/24 brd 10.0.0.255 scope global eno1\n"
        "3: eno1.12 inet 10.0.12.2/24 scope global eno1.12\n"
        "__MOSVM_END__\n")
    ifaces = {i["name"]: i for i in disc["interfaces"]}
    check("1100 parse sub-if", ifaces["eno1.12"]["parent"] == "eno1"
          and ifaces["eno1.12"]["vlan_id"] == "12"
          and ifaces["eno1.12"]["is_subinterface"]
          and ifaces["eno1.12"]["addresses"] == ["10.0.12.2/24"])
    check("1100 vmnet for nic",
          app.vmnet_for_nic({"connection_type": "custom",
                             "vnet": "VMnet12"}) == 12
          and app.vmnet_for_nic({"connection_type": "nat"}) == 8
          and app.vmnet_for_nic({"connection_type": "bridged"}) == 0)
    old_db, old_data = app.DB_PATH, app.DATA_DIR
    tmp = Path(tempfile.mkdtemp(prefix="mosvm-vswitch-"))
    app.DB_PATH = tmp / "mosvm.db"; app.DATA_DIR = tmp
    try:
        app.init_db()
        with app.connect() as c:
            c.execute("INSERT OR REPLACE INTO hosts(id,name,address,"
                      "configured) VALUES(1,'demo-host','192.0.2.10',1)")
            c.execute("UPDATE host_config SET configured=1, "
                      "address='192.0.2.10'")
            c.execute(
                "INSERT INTO vms(vmx_path,host_id,name,state,folder,"
                "nics_json) VALUES('/vm/web/web.vmx',1,'web-01',"
                "'running','Production',?)",
                (json.dumps([{"index": 0, "connection_type": "custom",
                              "vnet": "VMnet12",
                              "label": "custom (VMnet12)",
                              "address": "aa:bb:cc:dd:ee:99",
                              "virtual_dev": "vmxnet3"}]),))
            c.commit()
            user = {"username": "admin", "role": "Super Admin"}
            fake = (networking + "\n__MOSVM_IPLINK__\n"
                    "2: eno1: <UP> mtu 1500 state UP "
                    "link/ether aa:bb:cc:dd:ee:01\n"
                    "3: eno1.12@eno1: <UP> mtu 1500 state UP "
                    "link/ether aa:bb:cc:dd:ee:01 "
                    "vlan protocol 802.1Q id 12\n"
                    "__MOSVM_IPADDR__\n__MOSVM_END__\n")
            results = app.discover_vswitches(
                c, user, transport=lambda h: fake)
            check("1100 discover fake", results[0]["ok"]
                  and results[0]["switches"] == 5)
            c.execute(
                "INSERT INTO vswitch_labels(host_id,vmnet,label,notes,"
                "updated_by,updated_at) VALUES(1,12,'Production LAN',"
                "'VLAN 12','admin','2026-12-17T00:00:00')")
            c.commit()
            view = app.build_vswitch_view(c)
            by_num = {s["vmnet"]: s for s in view["switches"]}
            check("1100 view merge", by_num[12]["label"] == "Production LAN"
                  and by_num[12]["uplink_parent"] == "eno1"
                  and by_num[12]["uplink_vlan"] == "12"
                  and by_num[12]["vm_count"] == 1
                  and by_num[12]["vms"][0]["vm_name"] == "web-01"
                  and view["read_only"])
            csv_out = app.vswitch_export_csv(view)
            check("1100 export csv", "Production LAN" in csv_out
                  and "eno1.12" in csv_out and "web-01" in csv_out)
    finally:
        app.DB_PATH, app.DATA_DIR = old_db, old_data


def test_1102_manage_groups():
    """1.10.2: Manage menu regrouped into collapsible sub-sections;
    every PAGES item in exactly one group, empty groups hidden."""
    import re as _re
    html = (Path(__file__).resolve().parent.parent
            / "index.html").read_text()
    pages_block = html.split("const PAGES=[", 1)[1].split("];", 1)[0]
    page_ids = _re.findall(r"\['([a-z]+)','", pages_block)
    groups_block = html.split("const MANAGE_GROUPS=[", 1)[1].split("function pageVisible", 1)[0]
    grouped = []
    for _key, _label, items in _re.findall(
            r"\['([a-z]+)','([^']+)',\[([^\]]+)\]\]", groups_block):
        grouped += _re.findall(r"'([a-z]+)'", items)
    check("1102 every page grouped once",
          sorted(grouped) == sorted(page_ids)
          and len(grouped) == len(set(grouped)) == len(page_ids))
    for label in ("Workloads", "Infrastructure", "Operations",
                  "Monitoring", "Access", "Integrations", "System"):
        check(f"1102 group {label}", f"'{label}'" in groups_block)
    for needle in ("manageGroupsHtml()", "managePageBtn(",
                   "treeSection('manage-'+key",
                   "if(!items.length)return '';",
                   "pages.filter(p=>pageVisible(p))",
                   "treeSection('manage','Manage',manageGroupsHtml())",
                   "manage-group-body", "tree-sec-head.sub",
                   "mosvm-tree-sections"):
        check(f"1102 {needle}", needle in html)
    check("1102 version", app.VERSION == "1.12.1")
    check("1102 icon cache-bust", "v=1.12.1" in html)


def test_1103_api_object_body_and_vault_save():
    """1.10.3: api() JSON-stringifies plain-object bodies (patch actions
    passed objects -> fetch sent "[object Object]" -> 400 request body
    must be JSON); explicit Save-credentials-to-vault button."""
    html = (Path(__file__).resolve().parent.parent
            / "index.html").read_text()
    for needle in ("typeof opts.body==='object'",
                   "body:JSON.stringify(opts.body)",
                   "data-act=\"guest-vault-save\"",
                   "Save credentials to vault",
                   "act==='guest-vault-save'",
                   "/guest/vault'"):
        check(f"1103 {needle}", needle in html)
    # every patch action still present and routed through api()
    for needle in ("/api/patch/check", "/check'", "/remediate'",
                   "/api/patch/waivers", "/api/patch/settings",
                   "/api/patch/cache/prefetch", "/api/patch/cache/prune"):
        check(f"1103 patch route {needle}", needle in html)
    check("1103 version", app.VERSION == "1.12.1")
    check("1103 icon cache-bust", "v=1.12.1" in html)


def test_1110_live_patch_progress():
    """1.11.4: streaming patch progress, parsers, safe cancel, UI."""
    html = (Path(__file__).resolve().parent.parent
            / "index.html").read_text()
    for needle in ("Live patch progress", "patchLiveHtml",
                   "patch-output", "patch-cancel", "schedulePatchPoll",
                   "Cancel unavailable at this stage", "ETA",
                   "v=1.12.1"):
        check(f"1110 ui {needle}", needle in html)
    check("1110 version", app.VERSION == "1.12.1")
    apt = app.parse_patch_progress(
        "Get:3 http://archive.ubuntu.com/ubuntu noble-updates/main "
        "amd64 openssl amd64 3.0.13 [1,234 kB]")
    check("1110 apt download parse", apt["stage"] == "download"
          and apt["package"] == "openssl")
    inst = app.parse_patch_progress("Setting up curl (8.5.0-2) ...")
    check("1110 apt install parse", inst["stage"] == "install"
          and inst["package"] == "curl")
    pct = app.parse_patch_progress("Progress: [ 42%]")
    check("1110 apt percent parse", pct["percent"] == 42)
    dnf = app.parse_patch_progress(
        "  Installing       : kernel-6.8.1-1.x86_64        3/12")
    # dnf counter form is (3/12): pkg in download/install lists
    dnf2 = app.parse_patch_progress("(3/12): kernel-6.8.1-1.x86_64.rpm")
    check("1110 dnf parse", dnf2["percent"] == 25
          and "kernel" in dnf2["package"])
    win = app.parse_patch_progress("Installing update KB5034441 65%")
    check("1110 windows parse", win["stage"] == "install"
          and win["package"] == "KB5034441" and win["percent"] == 65)

    old_db, old_data = app.DB_PATH, app.DATA_DIR
    tmp = Path(tempfile.mkdtemp(prefix="mosvm-patch-live-"))
    app.DB_PATH = tmp / "mosvm.db"
    app.DATA_DIR = tmp
    orig_transport = app.patch_transport_linux
    orig_snapshot = app.execute_snapshot_op
    try:
        app.init_db()
        with app.connect() as c:
            c.execute(
                "INSERT OR REPLACE INTO hosts(id,name,address,configured) "
                "VALUES(1,'demo-host','192.0.2.10',1)")
            cur = c.execute(
                "INSERT INTO vms(vmx_path,host_id,name,guest_os,state,ip,"
                "folder,owner,tags,guest_user_enc,guest_pass_enc) "
                "VALUES('/vm/demo/demo.vmx',1,'demo-vm','ubuntu-64',"
                "'running','10.0.0.5','Labs','ops','[]',?,?)",
                (app.encrypt_secret("demo"),
                 app.encrypt_secret("secret")))
            vm_id = cur.lastrowid
            c.commit()
            vm = c.execute("SELECT * FROM vms WHERE id=?",
                           (vm_id,)).fetchone()
            user = {"username": "admin", "role": "Super Admin"}

            # Reporter: download -> install flips cancel_safe off.
            run_id, task_id = app._patch_start_run(
                c, user, vm, "remediate", snapshot_name="snap1")
            prog = app.PatchProgress(c, run_id, task_id, "remediate")
            prog.stage_to("download", 12, "Downloading", cancel_safe=True)
            prog.line("Get:1 http://archive.ubuntu.com/ubuntu "
                      "noble-updates/main amd64 openssl amd64 3.0.13")
            prog.line("Progress: [ 50%]")
            row = c.execute("SELECT * FROM patch_runs WHERE id=?",
                            (run_id,)).fetchone()
            check("1110 live download state",
                  row["stage"] == "download"
                  and row["current_package"] == "openssl"
                  and row["progress"] > 12 and row["cancel_safe"] == 1
                  and "openssl" in row["output"])
            prog.line("Setting up openssl (3.0.13) ...")
            row = c.execute("SELECT * FROM patch_runs WHERE id=?",
                            (run_id,)).fetchone()
            check("1110 install not cancel-safe",
                  row["stage"] == "install" and row["cancel_safe"] == 0)
            prog.finish("success", "done")
            pub = app.patch_run_public(
                c, c.execute("SELECT * FROM patch_runs WHERE id=?",
                             (run_id,)).fetchone(), with_events=True)
            task = c.execute("SELECT * FROM tasks WHERE id=?",
                             (task_id,)).fetchone()
            check("1110 finish events+task", pub["progress"] == 100
                  and pub["stage"] == "complete" and pub["events"]
                  and task["status"] == "success"
                  and task["progress"] == 100 and "openssl" in task["output"])

            # Safe-point cancellation during download.
            run2, task2 = app._patch_start_run(c, user, vm, "remediate")
            prog2 = app.PatchProgress(c, run2, task2, "remediate")
            prog2.stage_to("download", 15, "Downloading",
                           cancel_safe=True)
            c.execute("UPDATE patch_runs SET cancel_requested=1 "
                      "WHERE id=?", (run2,))
            c.commit()
            try:
                prog2.line("Get:2 http://archive.ubuntu.com/ubuntu "
                           "noble/main amd64 curl amd64 8.5.0")
                check("1110 safe cancel raises", False)
            except app.PatchCancelled:
                check("1110 safe cancel raises", True)
            prog2.finish("cancelled", "cancelled at safe point")

            # Fake-guest streaming check end to end.
            def fake_linux(vm_, u, p, command, timeout=180,
                           on_line=None, cancel_check=None):
                if "apt-get" in command:
                    for ln in (
                            "Get:1 http://archive.ubuntu.com/ubuntu "
                            "noble-updates/main amd64 openssl amd64 3.0.13",
                            "Progress: [ 80%]",
                            "Unpacking openssl (3.0.13) ...",
                            "Setting up openssl (3.0.13) ..."):
                        if on_line:
                            on_line(ln)
                    return 0, "patched\n", ""
                out = ("__MOSVM_OS__\nNAME=\"Ubuntu\"\nID=ubuntu\n"
                       "VERSION_ID=\"24.04\"\n__MOSVM_PM__\napt\n"
                       "__MOSVM_REBOOT__\nno\n__MOSVM_LASTPATCH__\n"
                       "__MOSVM_END__\n")
                if on_line:
                    for ln in out.splitlines():
                        on_line(ln)
                return 0, out, ""
            app.patch_transport_linux = fake_linux
            app.execute_snapshot_op = lambda *a, **k: {"ok": True}
            res = app.execute_patch_check(c, user, vm)
            check("1110 streaming check", res["ok"]
                  and res["patch"]["pending_count"] == 0)
            crow = c.execute("SELECT * FROM patch_runs WHERE id=?",
                             (res["run_id"],)).fetchone()
            check("1110 check progress stored",
                  crow["progress"] == 100 and crow["stage"] == "complete"
                  and "__MOSVM_OS__" in crow["output"]
                  and crow["task_id"] == res["task_id"])

            # Fake remediation: snapshot/download/install/recheck stages.
            app.set_setting(c, "patch_remediate_enabled", "1")
            c.commit()
            rem = app.execute_patch_remediation(
                c, user, vm, {"override_reason": "test window",
                              "reboot_if_needed": False, "wait_s": 0})
            check("1110 streaming remediate", rem["ok"]
                  and rem["snapshot_name"].startswith("mosvm-prepatch-"))
            stages = [r[0] for r in c.execute(
                "SELECT DISTINCT stage FROM patch_run_events "
                "WHERE run_id=?", (rem["run_id"],)).fetchall()]
            check("1110 remediate stages",
                  {"snapshot", "download", "install", "recheck",
                   "complete"} <= set(stages))
            rrow = c.execute("SELECT * FROM patch_runs WHERE id=?",
                             (rem["run_id"],)).fetchone()
            check("1110 remediate output+package",
                  rrow["progress"] == 100
                  and rrow["current_package"] == "openssl"
                  and "Setting up openssl" in rrow["output"])
    finally:
        app.patch_transport_linux = orig_transport
        app.execute_snapshot_op = orig_snapshot
        app.DB_PATH, app.DATA_DIR = old_db, old_data


def test_1111_snapshot_timeout_and_prepatch_reuse():
    """1.11.4: 30-min snapshot timeout, verify-on-timeout via
    listSnapshots, recent pre-patch snapshot reuse, elapsed heartbeat."""
    old_db, old_data = app.DB_PATH, app.DATA_DIR
    tmp = Path(tempfile.mkdtemp(prefix="mosvm-snap-timeout-"))
    app.DB_PATH = tmp / "mosvm.db"
    app.DATA_DIR = tmp
    orig = {k: getattr(app, k) for k in
            ("ssh_connect", "resolve_vmrun", "ssh_exec",
             "execute_snapshot_op", "patch_transport_linux",
             "refresh_vm_snapshots_live")}
    try:
        app.init_db()
        with app.connect() as c:
            c.execute(
                "INSERT OR REPLACE INTO hosts(id,name,address,configured,"
                "vm_folder) VALUES(1,'demo-host','192.0.2.10',1,'/vm')")
            c.execute("UPDATE host_config SET configured=1,"
                      "vm_folder='/vm',address='192.0.2.10' WHERE id=1")
            cur = c.execute(
                "INSERT INTO vms(vmx_path,host_id,name,guest_os,state,ip,"
                "folder,owner,tags,guest_user_enc,guest_pass_enc,"
                "snapshots_json) VALUES('/vm/demo/demo.vmx',1,'demo-vm',"
                "'ubuntu-64','running','10.0.0.5','Labs','ops','[]',?,?,"
                "'[]')",
                (app.encrypt_secret("demo"), app.encrypt_secret("secret")))
            vm_id = cur.lastrowid
            c.commit()
            vm = c.execute("SELECT * FROM vms WHERE id=?",
                           (vm_id,)).fetchone()
            user = {"username": "admin", "role": "Super Admin"}

            # Default + configurable timeout.
            check("1111 default snapshot timeout 30min",
                  app.snapshot_timeout_s(c) == 1800)
            check("1111 patch settings defaults",
                  app.patch_settings(c)["snapshot_timeout_minutes"] == 30
                  and app.patch_settings(c)["prepatch_reuse_hours"] == 24)
            f = app.validate_patch_settings(
                {"snapshot_timeout_minutes": 45,
                 "prepatch_reuse_hours": 12}, app.patch_settings(c))
            app.save_patch_settings(c, f); c.commit()
            check("1111 configurable snapshot timeout",
                  app.snapshot_timeout_s(c) == 2700
                  and app.patch_settings(c)["prepatch_reuse_hours"] == 12)
            app.set_setting(c, "snapshot_timeout_minutes", "30")
            app.set_setting(c, "prepatch_reuse_hours", "24")
            c.commit()

            # Fake slow snapshot: SSH times out, vmrun actually
            # completed -> verified via listSnapshots, success.
            seen = {}
            state = {"snaps": []}
            def fake_exec(client, cmd, timeout=30):
                if "listSnapshots" in cmd:
                    return 0, ("Total snapshots: %d\n" % len(state["snaps"])
                               + "\n".join(state["snaps"]) + "\n"), ""
                seen["timeout"] = timeout
                seen["cmd"] = cmd
                if "deleteSnapshot" in cmd:
                    state["snaps"] = []
                else:
                    state["snaps"] = ["slow-snap"]
                raise app.SSHError(
                    f"SSH command timed out after {timeout}s: vmrun")
            app.ssh_connect = lambda cfg: (object(), "SHA256:demo")
            app.resolve_vmrun = lambda client, cfg: "/usr/bin/vmrun"
            app.ssh_exec = fake_exec
            res = app.execute_snapshot_op(c, user, vm, "create",
                                          "slow-snap")
            check("1111 slow snapshot verified success",
                  res["ok"] and "verified via listSnapshots"
                  in res["message"] and seen["timeout"] == 1800)
            task = c.execute("SELECT * FROM tasks WHERE id=?",
                             (res["task_id"],)).fetchone()
            check("1111 slow snapshot task success",
                  task["status"] == "success")
            # Delete timeout verified by absence.
            res2 = app.execute_snapshot_op(c, user, vm, "delete",
                                           "slow-snap")
            check("1111 slow delete verified success",
                  res2["ok"] and "verified" in res2["message"])
            # Unverified timeout still fails honestly.
            def fake_exec_missing(client, cmd, timeout=30):
                if "listSnapshots" in cmd:
                    return 0, "Total snapshots: 0\n", ""
                raise app.SSHError("SSH command timed out after 1800s")
            app.ssh_exec = fake_exec_missing
            try:
                app.execute_snapshot_op(c, user, vm, "create", "ghost")
                check("1111 unverified timeout fails", False)
            except app.ApiError as exc:
                check("1111 unverified timeout fails",
                      "could not be verified" in exc.message
                      and "may still be running" in exc.message)
            app.ssh_exec = orig["ssh_exec"]
            app.ssh_connect = orig["ssh_connect"]
            app.resolve_vmrun = orig["resolve_vmrun"]

            # Reuse selection: age window, newest wins, disabled=0.
            now = datetime.now(timezone.utc)
            def snap_name(hours_ago):
                return "mosvm-prepatch-" + (
                    now - timedelta(hours=hours_ago)).strftime(
                        "%Y%m%d-%H%M%S")
            recent, older, stale = snap_name(1), snap_name(5), snap_name(72)
            snaps = [{"name": older}, {"name": stale},
                     {"name": recent}, {"name": "manual"}]
            reuse = app.find_reusable_prepatch(c, vm, 24, snaps=snaps,
                                               now=now)
            check("1111 reuse newest recent",
                  reuse and reuse["name"] == recent
                  and reuse["age_hours"] < 2)
            check("1111 reuse disabled at 0",
                  app.find_reusable_prepatch(c, vm, 0, snaps=snaps,
                                             now=now) is None)
            check("1111 reuse stale excluded",
                  app.find_reusable_prepatch(
                      c, vm, 24, snaps=[{"name": stale}], now=now) is None)
            # A successful patch after the snapshot blocks reuse.
            c.execute(
                "INSERT INTO patch_runs(vm_id,vm_name,kind,status,"
                "dry_run,started_at,finished_at) VALUES(?,?,'remediate',"
                "'success',0,?,?)",
                (vm_id, "demo-vm", app.now_iso(), app.now_iso()))
            c.commit()
            check("1111 reuse blocked after successful patch",
                  app.find_reusable_prepatch(c, vm, 24, snaps=snaps,
                                             now=now) is None)
            c.execute("DELETE FROM patch_runs WHERE vm_id=?", (vm_id,))
            c.commit()

            # Heartbeat persists elapsed output/event.
            run_id, task_id = app._patch_start_run(c, user, vm,
                                                   "remediate")
            prog = app.PatchProgress(c, run_id, task_id, "remediate")
            prog.stage_to("snapshot", 5, "Creating snapshot",
                          cancel_safe=False)
            prog.snapshot_heartbeat(recent, 420)
            row = c.execute("SELECT * FROM patch_runs WHERE id=?",
                            (run_id,)).fetchone()
            ev = c.execute(
                "SELECT COUNT(*) FROM patch_run_events WHERE run_id=? "
                "AND message LIKE '%420s elapsed%'",
                (run_id,)).fetchone()[0]
            check("1111 heartbeat elapsed persisted",
                  "420s elapsed" in row["output"] and ev == 1)
            prog.finish("failed", "test done")

            # Remediation reuses: snapshot create must not be called.
            app.set_setting(c, "patch_remediate_enabled", "1")
            c.execute("UPDATE vms SET snapshots_json=? WHERE id=?",
                      (json.dumps([{"name": recent}]), vm_id))
            c.commit()
            vm = c.execute("SELECT * FROM vms WHERE id=?",
                           (vm_id,)).fetchone()
            def no_snapshot(*a, **k):
                raise AssertionError("snapshot create called on reuse")
            app.execute_snapshot_op = no_snapshot
            app.refresh_vm_snapshots_live = lambda c_, vm_: [
                {"name": recent}]
            def fake_linux(vm_, u, p, command, timeout=180,
                           on_line=None, cancel_check=None):
                out = ("__MOSVM_OS__\nNAME=\"Ubuntu\"\nID=ubuntu\n"
                       "VERSION_ID=\"24.04\"\n__MOSVM_PM__\napt\n"
                       "__MOSVM_REBOOT__\nno\n__MOSVM_LASTPATCH__\n"
                       "__MOSVM_END__\n")
                return 0, out, ""
            app.patch_transport_linux = fake_linux
            rem = app.execute_patch_remediation(
                c, user, vm, {"override_reason": "test",
                              "reboot_if_needed": False, "wait_s": 0},
                transport=lambda vm_, u, p, plan: "patched\n")
            check("1111 remediation reuses snapshot",
                  rem["ok"] and rem["snapshot_reused"]
                  and rem["snapshot_name"] == recent)
            msgs = [r[0] for r in c.execute(
                "SELECT message FROM patch_run_events WHERE run_id=?",
                (rem["run_id"],)).fetchall()]
            check("1111 reuse noted in progress",
                  any("Reusing recent pre-patch snapshot" in m
                      for m in msgs))
            # UI hooks.
            html = (Path(app.APP_DIR) / "index.html").read_text()
            check("1111 UI settings + reuse note",
                  "snapshot_timeout_minutes" in html
                  and "prepatch_reuse_hours" in html
                  and "will reuse pre-patch snapshot" in html
                  and "v=1.12.1" in html)
    finally:
        for k, v in orig.items():
            setattr(app, k, v)
        app.DB_PATH, app.DATA_DIR = old_db, old_data

def test_1112_sudo_stdin_and_honest_progress():
    """1.11.4: sudo -S vault password via stdin only; indeterminate
    snapshot progress with elapsed + typical duration."""
    html = (Path(app.APP_DIR) / "index.html").read_text()
    for needle in ("indeterminate", "mosvm-indeterminate",
                   "typically ~", "taskProgressHtml", "patchBarHtml",
                   "progressLabel", "v=1.12.1"):
        check(f"1112 ui {needle}", needle in html)
    check("1112 version", app.VERSION == "1.12.1")
    # Command builder: password never in command, modes correct.
    cmd_pw = app.linux_patch_command("apt", "http://cache:8092",
                                     "password")
    check("1112 sudo -S command", cmd_pw.startswith("sudo -S -p '' ")
          and "apt-get update" in cmd_pw
          and "http_proxy=http://cache:8092" in cmd_pw)
    check("1112 sudo -n command",
          app.linux_patch_command("dnf", "", "passwordless")
          .startswith("sudo -n "))
    check("1112 root command no sudo",
          "sudo" not in app.linux_patch_command("apt", "", "root"))
    check("1112 sudo auth detect",
          app.sudo_auth_failed("sudo: a password is required")
          and app.sudo_auth_failed("Sorry, try again.")
          and not app.sudo_auth_failed("Setting up curl ..."))
    check("1112 exact secret redaction",
          "hunter2" not in app.redact_secret_values(
              "echo hunter2 done", ("hunter2",)))

    old_db, old_data = app.DB_PATH, app.DATA_DIR
    tmp = Path(tempfile.mkdtemp(prefix="mosvm-sudo-"))
    app.DB_PATH = tmp / "mosvm.db"
    app.DATA_DIR = tmp
    orig = {k: getattr(app, k) for k in
            ("patch_transport_linux", "execute_snapshot_op",
             "refresh_vm_snapshots_live")}
    secret = "vault-pw-XYZZY-123"
    try:
        app.init_db()
        with app.connect() as c:
            c.execute(
                "INSERT OR REPLACE INTO hosts(id,name,address,configured) "
                "VALUES(1,'demo-host','192.0.2.10',1)")
            cur = c.execute(
                "INSERT INTO vms(vmx_path,host_id,name,guest_os,state,ip,"
                "folder,owner,tags,guest_user_enc,guest_pass_enc,"
                "snapshots_json) VALUES('/vm/demo/demo.vmx',1,'demo-vm',"
                "'ubuntu-64','running','10.0.0.5','Labs','ops','[]',?,?,"
                "'[]')",
                (app.encrypt_secret("demo"),
                 app.encrypt_secret(secret)))
            vm_id = cur.lastrowid
            c.commit()
            vm = c.execute("SELECT * FROM vms WHERE id=?",
                           (vm_id,)).fetchone()
            user = {"username": "admin", "role": "Super Admin"}

            # Typical snapshot duration from history (median).
            now = datetime.now(timezone.utc)
            for dur in (400, 420, 2000):
                start = now - timedelta(days=1, seconds=dur)
                c.execute(
                    "INSERT INTO tasks(kind,vm_id,vm_name,action,status,"
                    "progress,requested_by,created_at,started_at,"
                    "finished_at) VALUES('snapshot',?,'demo-vm','create',"
                    "'success',100,'admin',?,?,?)",
                    (vm_id, start.isoformat(), start.isoformat(),
                     (start + timedelta(seconds=dur)).isoformat()))
            c.commit()
            check("1112 typical snapshot median",
                  app.typical_snapshot_s(c, vm_id) == 420)
            check("1112 typical none unknown vm",
                  app.typical_snapshot_s(c, 99999) is None)

            # Indeterminate snapshot progress + heartbeat advancing.
            run_id, task_id = app._patch_start_run(
                c, user, vm, "remediate", snapshot_name="snap-x")
            prog = app.PatchProgress(c, run_id, task_id, "remediate",
                                     vm_id=vm_id)
            prog.stage_to("snapshot", 2, "Creating snapshot snap-x",
                          cancel_safe=False)
            prog.snapshot_heartbeat("snap-x", 210)
            row = c.execute("SELECT * FROM patch_runs WHERE id=?",
                            (run_id,)).fetchone()
            pub = app.patch_run_public(c, row)
            task = app.task_public(c.execute(
                "SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone())
            check("1112 snapshot indeterminate+typical",
                  pub["indeterminate"] and pub["typical_s"] == 420
                  and pub["eta_s"] is None
                  and "typically ~420s" in row["output"])
            check("1112 snapshot progress advances not frozen",
                  2 < pub["progress"] <= 9 and task["indeterminate"]
                  and task["typical_s"] == 420)
            prog.stage_to("download", 12, "Downloading",
                          cancel_safe=True, indeterminate=True)
            prog.line("Get:1 http://archive.ubuntu.com/ubuntu "
                      "noble/main amd64 curl amd64 8.5.0")
            row = c.execute("SELECT * FROM patch_runs WHERE id=?",
                            (run_id,)).fetchone()
            check("1112 download becomes determinate",
                  row["indeterminate"] == 0 and row["stage"] == "download")
            prog.finish("failed", "test done")
            row = c.execute("SELECT * FROM patch_runs WHERE id=?",
                            (run_id,)).fetchone()
            check("1112 finish clears indeterminate",
                  row["indeterminate"] == 0)

            # Remediation sudo modes via fake guest transport.
            app.set_setting(c, "patch_remediate_enabled", "1")
            c.commit()
            app.execute_snapshot_op = lambda *a, **k: {"ok": True}
            app.refresh_vm_snapshots_live = lambda c_, vm_: []
            check_out = ("__MOSVM_OS__\nNAME=\"Ubuntu\"\nID=ubuntu\n"
                         "VERSION_ID=\"24.04\"\n__MOSVM_PM__\napt\n"
                         "__MOSVM_REBOOT__\nno\n__MOSVM_LASTPATCH__\n"
                         "__MOSVM_END__\n")

            def make_fake(sudo_ok, patch_rc=0, patch_err=""):
                calls = []
                def fake(vm_, u, p, command, timeout=180, on_line=None,
                         cancel_check=None, stdin_data=None):
                    calls.append({"command": command,
                                  "stdin": stdin_data})
                    if command == "sudo -n true":
                        return (0 if sudo_ok else 1), "", \
                            "" if sudo_ok else "sudo: a password is required"
                    if "apt-get" in command:
                        if on_line:
                            on_line("Setting up curl (8.5.0) ...")
                        return patch_rc, "patched\n", patch_err
                    return 0, check_out, ""
                return fake, calls

            # Passwordless: no stdin password sent at all.
            fake, calls = make_fake(sudo_ok=True)
            app.patch_transport_linux = fake
            rem = app.execute_patch_remediation(
                c, user, vm, {"override_reason": "test",
                              "reboot_if_needed": False, "wait_s": 0})
            apt_calls = [x for x in calls if "apt-get" in x["command"]]
            check("1112 passwordless sudo remediation", rem["ok"]
                  and apt_calls[0]["command"].startswith("sudo -n ")
                  and apt_calls[0]["stdin"] is None
                  and secret not in apt_calls[0]["command"])

            # Password needed: sudo -S, password only on stdin.
            # (Clear reuse block: successful patch above blocks reuse,
            # snapshot create is faked.)
            fake, calls = make_fake(sudo_ok=False)
            app.patch_transport_linux = fake
            rem = app.execute_patch_remediation(
                c, user, vm, {"override_reason": "test",
                              "reboot_if_needed": False, "wait_s": 0})
            apt_calls = [x for x in calls if "apt-get" in x["command"]]
            run = c.execute("SELECT * FROM patch_runs WHERE id=?",
                            (rem["run_id"],)).fetchone()
            task = c.execute("SELECT * FROM tasks WHERE id=?",
                             (rem["task_id"],)).fetchone()
            audit_blob = " ".join(
                str(r[0]) for r in c.execute(
                    "SELECT detail FROM audit").fetchall())
            check("1112 sudo -S stdin remediation", rem["ok"]
                  and apt_calls[0]["command"].startswith("sudo -S -p '' ")
                  and apt_calls[0]["stdin"] == secret + "\n")
            check("1112 password nowhere logged",
                  secret not in apt_calls[0]["command"]
                  and secret not in (run["output"] or "")
                  and secret not in (run["detail"] or "")
                  and secret not in (task["output"] or "")
                  and secret not in (task["message"] or "")
                  and secret not in audit_blob
                  and "feeding vault password to sudo -S" in run["output"])

            # Sudo auth failure: clear error, no secret anywhere.
            fake, calls = make_fake(
                sudo_ok=False, patch_rc=1,
                patch_err="Sorry, try again.\nsudo: 1 incorrect "
                          "password attempt\n")
            app.patch_transport_linux = fake
            try:
                app.execute_patch_remediation(
                    c, user, vm, {"override_reason": "test",
                                  "reboot_if_needed": False,
                                  "wait_s": 0})
                check("1112 sudo auth failure raises", False)
            except app.ApiError as exc:
                check("1112 sudo auth failure clear",
                      "sudo authentication failed" in exc.message
                      and secret not in exc.message)

            # Transport itself: stdin written, output secret redacted.
            import types as _types
            seen = {}
            class FakeChan:
                def __init__(self):
                    self.sent = b""; self._out = [b"echo " +
                        secret.encode() + b"\n"]; self._err = []
                def sendall(self, data): seen["stdin"] = data
                def shutdown_write(self): seen["shutdown"] = True
                def settimeout(self, t): pass
                def recv_ready(self): return bool(self._out)
                def recv(self, n): return self._out.pop(0)
                def recv_stderr_ready(self): return bool(self._err)
                def recv_stderr(self, n): return self._err.pop(0)
                def exit_status_ready(self): return True
                def recv_exit_status(self): return 0
                def close(self): pass
            class FakeFile:
                def __init__(self, chan): self.channel = chan
            class FakeSSH:
                def set_missing_host_key_policy(self, p): pass
                def connect(self, *a, **k): seen["connect"] = (a, k)
                def exec_command(self, command, timeout=None):
                    seen["command"] = command
                    chan = FakeChan()
                    return FakeFile(chan), FakeFile(chan), FakeFile(chan)
                def close(self): pass
            fake_paramiko = _types.SimpleNamespace(
                SSHClient=FakeSSH, AutoAddPolicy=object)
            old_pm = sys.modules.get("paramiko")
            sys.modules["paramiko"] = fake_paramiko
            try:
                lines = []
                rc, out, err = orig["patch_transport_linux"](
                    vm, "demo", secret,
                    app.linux_patch_command("apt", "", "password"),
                    stdin_data=secret + "\n", on_line=lines.append)
            finally:
                if old_pm is None:
                    sys.modules.pop("paramiko", None)
                else:
                    sys.modules["paramiko"] = old_pm
            check("1112 transport stdin + redaction",
                  rc == 0 and seen["stdin"] == (secret + "\n").encode()
                  and seen.get("shutdown")
                  and secret not in seen["command"]
                  and secret not in out
                  and all(secret not in ln for ln in lines))
    finally:
        for k, v in orig.items():
            setattr(app, k, v)
        app.DB_PATH, app.DATA_DIR = old_db, old_data

def test_1113_patch_cache_proxy_endpoint_and_connect():
    # Proxy base must never be plain HTTP on the TLS port.
    check("1113 proxy base https host -> http port",
          app.patch_proxy_base_url("192.0.2.17:8446")
          == "http://192.0.2.17:8092")
    _old_https = app.HTTPS_PORT; app.HTTPS_PORT = 8443
    try:
        check("1113 proxy base container https -> http port",
              app.patch_proxy_base_url("192.0.2.17:8443")
              == "http://192.0.2.17:8092")
    finally:
        app.HTTPS_PORT = _old_https
    check("1113 proxy base http host kept",
          app.patch_proxy_base_url("192.0.2.17:8092")
          == "http://192.0.2.17:8092")
    check("1113 proxy base no port -> http port",
          app.patch_proxy_base_url("mosvm.example")
          == "http://mosvm.example:8092")
    check("1113 tailscale allowlisted",
          app.patch_cache_url_allowed(
              "https://pkgs.tailscale.com/stable/ubuntu/pool/x.deb",
              ["tailscale.com"]))
    check("1113 token proxy url",
          app.patch_proxy_url_with_token(
              "http://192.0.2.17:8092", "t k")
          == "http://mosvm:t%20k@192.0.2.17:8092")
    # Fake apt proxy: absolute-URI GET (http repo, cached) and
    # CONNECT tunnel (https repo) through the real Handler.
    import socket as _sock
    from http.server import ThreadingHTTPServer as _Srv
    old_db, old_data = app.DB_PATH, app.DATA_DIR
    tmp = Path(tempfile.mkdtemp(prefix="mosvm-proxy-"))
    app.DB_PATH = tmp / "mosvm.db"; app.DATA_DIR = tmp
    orig_fetch = app.patch_cache_fetch
    orig_create = app.socket.create_connection
    echo = _sock.socket(); echo.setsockopt(
        _sock.SOL_SOCKET, _sock.SO_REUSEADDR, 1)
    echo.bind(("127.0.0.1", 0)); echo.listen(5)
    echo_port = echo.getsockname()[1]
    def echo_loop():
        while True:
            try:
                conn, _ = echo.accept()
            except Exception:
                return
            def handle(c=conn):
                try:
                    while True:
                        data = c.recv(65536)
                        if not data:
                            break
                        c.sendall(b"echo:" + data)
                except Exception:
                    pass
                finally:
                    c.close()
            threading.Thread(target=handle, daemon=True).start()
    threading.Thread(target=echo_loop, daemon=True).start()
    try:
        app.init_db()
        with app.connect() as c:
            app.set_setting(c, "patch_cache_enabled", "1")
            allow = app.get_setting(c, "patch_cache_allowlist", "")
            check("1113 allowlist migration tailscale",
                  "tailscale.com" in allow)
            c.commit()
        payload = b"fake-deb"
        cache_file = tmp / "patch-cache" / "ab" / "key"
        cache_file.parent.mkdir(parents=True, exist_ok=True)
        cache_file.write_bytes(payload)
        def fake_fetch(c, url, expected_sha256="", opener=None):
            assert "gb.archive.ubuntu.com" in url, url
            return ({"filename": "x.deb", "size_bytes": len(payload),
                     "sha256": "0" * 64,
                     "content_type": "application/octet-stream",
                     "rel_path": "ab/key"}, False)
        app.patch_cache_fetch = fake_fetch
        app.socket.create_connection = (
            lambda addr, timeout=None: orig_create(
                ("127.0.0.1", echo_port), timeout=timeout))
        server = _Srv(("127.0.0.1", 0), app.Handler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever,
                         daemon=True).start()
        try:
            with orig_create(("127.0.0.1", port),
                                         timeout=10) as sk:
                sk.sendall(
                    b"GET http://gb.archive.ubuntu.com/ubuntu/pool/x.deb"
                    b" HTTP/1.1\r\nHost: gb.archive.ubuntu.com\r\n"
                    b"Connection: close\r\n\r\n")
                resp = b""
                while not resp.endswith(payload):
                    chunk = sk.recv(65536)
                    if not chunk:
                        break
                    resp += chunk
            check("1113 apt absolute-uri proxy fetch",
                  b" 200 " in resp.split(b"\r\n")[0]
                  and resp.endswith(payload))
            with orig_create(("127.0.0.1", port),
                                         timeout=10) as sk:
                sk.sendall(b"CONNECT pkgs.tailscale.com:443 HTTP/1.1\r\n"
                           b"Host: pkgs.tailscale.com:443\r\n\r\n")
                head = sk.recv(65536)
                check("1113 connect tunnel established",
                      b" 200 " in head.split(b"\r\n")[0])
                sk.sendall(b"ping")
                check("1113 connect tunnel echoes",
                      sk.recv(65536) == b"echo:ping")
            with orig_create(("127.0.0.1", port),
                                         timeout=10) as sk:
                sk.sendall(b"CONNECT evil.example.com:443 HTTP/1.1\r\n"
                           b"Host: evil.example.com:443\r\n"
                           b"Connection: close\r\n\r\n")
                resp = sk.recv(65536)
            check("1113 connect non-allowlisted refused",
                  b" 403 " in resp.split(b"\r\n")[0])
            with orig_create(("127.0.0.1", port),
                                         timeout=10) as sk:
                sk.sendall(b"CONNECT pkgs.tailscale.com:22 HTTP/1.1\r\n"
                           b"Host: pkgs.tailscale.com:22\r\n"
                           b"Connection: close\r\n\r\n")
                resp = sk.recv(65536)
            check("1113 connect non-443 refused",
                  b" 403 " in resp.split(b"\r\n")[0])
        finally:
            server.shutdown()
    finally:
        app.patch_cache_fetch = orig_fetch
        app.socket.create_connection = orig_create
        echo.close()
        app.DB_PATH, app.DATA_DIR = old_db, old_data

def test_1114_patch_cache_allowlist_defaults_and_blocked():
    # Every requested vendor host is a default and matches itself;
    # suffix semantics cover subdomains too.
    for host in ("docker.com", "download.docker.com",
                 "packages.microsoft.com", "dl.google.com",
                 "repo.mongodb.org", "packages.cloud.google.com",
                 "apt.postgresql.org", "packages.gitlab.com",
                 "repo.mysql.com", "packages.elastic.co",
                 "artifacts.elastic.co", "deb.nodesource.com",
                 "dl.yarnpkg.com", "repo.zabbix.com",
                 "packages.grafana.com", "apt.grafana.com",
                 "download.proxmox.com", "packages.sury.org",
                 "ppa.launchpadcontent.net", "launchpad.net"):
        check(f"1114 default allowlist {host}",
              host in app.PATCH_CACHE_DEFAULT_ALLOWLIST
              and app.patch_cache_url_allowed(
                  f"https://{host}/pool/x.deb",
                  list(app.PATCH_CACHE_DEFAULT_ALLOWLIST)))
    check("1114 docker deb url allowed",
          app.patch_cache_url_allowed(
              "https://download.docker.com/linux/ubuntu/dists/noble/"
              "pool/stable/amd64/docker-compose-plugin.deb",
              list(app.PATCH_CACHE_DEFAULT_ALLOWLIST)))
    msg = app.patch_cache_blocked_message("download.docker.com")
    check("1114 blocked message names host and fix",
          "download.docker.com" in msg and "Allow download.docker.com" in msg
          and "re-run" in msg)
    check("1114 normalize host from url",
          app.normalize_patch_cache_host(
              "https://Download.Docker.com:443/linux/") ==
          "download.docker.com")
    for bad in ("127.0.0.1", "localhost", "evil.local", "nodot", ""):
        try:
            app.normalize_patch_cache_host(bad)
            ok = False
        except app.ApiError:
            ok = True
        check(f"1114 normalize rejects {bad!r}", ok)
    html = (Path(app.APP_DIR) / "index.html").read_text()
    for needle in ("patch-cache-allow-host", "patchAllowlistForm",
                   "Blocked upstream host", "Allow ${esc(b.host)}",
                   "v=1.12.1"):
        check(f"1114 UI {needle}", needle in html)
    check("1114 version", app.VERSION == "1.12.1")
    # Migration + blocked-host record + add/remove, on a temp DB whose
    # allowlist starts as the old pre-1.11.4 list.
    old_db, old_data = app.DB_PATH, app.DATA_DIR
    tmp = Path(tempfile.mkdtemp(prefix="mosvm-allow-"))
    app.DB_PATH = tmp / "mosvm.db"; app.DATA_DIR = tmp
    try:
        app.init_db()
        with app.connect() as c:
            allow = app.patch_settings(c)["cache_allowlist"]
            check("1114 migration adds docker",
                  "download.docker.com" in allow
                  and "ppa.launchpadcontent.net" in allow)
            # Simulate a user-trimmed list + a blocked failure.
            app.set_setting(c, "patch_cache_allowlist", "ubuntu.com")
            c.commit()
            app.record_patch_cache_blocked(
                c, "download.docker.com", "CONNECT download.docker.com:443")
            app.record_patch_cache_blocked(
                c, "download.docker.com", "CONNECT download.docker.com:443")
            blocked = app.patch_cache_blocked_hosts(c)
            check("1114 blocked host recorded once with hits",
                  len(blocked) == 1 and blocked[0]["host"] ==
                  "download.docker.com" and blocked[0]["hits"] == 2)
            host, added, allow = app.add_patch_cache_allowlist_host(
                c, "download.docker.com")
            check("1114 add-host from failure",
                  host == "download.docker.com" and added
                  and "download.docker.com" in allow
                  and app.patch_cache_blocked_hosts(c) == [])
            host, allow = app.remove_patch_cache_allowlist_host(
                c, "download.docker.com")
            check("1114 remove host",
                  "download.docker.com" not in allow)
            # Fetch denial records + names the host.
            try:
                app.patch_cache_fetch(
                    c, "https://download.docker.com/linux/x.deb")
                ok, detail = False, ""
            except app.ApiError as exc:
                ok, detail = exc.status == 403, exc.message
            check("1114 fetch denial 403 names host",
                  ok and "download.docker.com" in detail)
            check("1114 fetch denial recorded",
                  any(b["host"] == "download.docker.com"
                      for b in app.patch_cache_blocked_hosts(c)))
    finally:
        app.DB_PATH, app.DATA_DIR = old_db, old_data



def test_1121_patch_reboot_selfblock_and_ops_banner():
    """1.12.1: patch remediation reboot must not block on its own
    running task; running operations visible on every page."""
    html = (Path(app.APP_DIR) / "index.html").read_text()
    for needle in ("opsBanner", "renderOpsBanner", "pollOps",
                   "/api/running-operations", "View patch progress",
                   "View running task", "Patch starting"):
        check(f"1121 ui {needle}", needle in html)
    check("1121 live card before summary",
          "return live+busy+summary" in html)
    check("1121 apt with-new-pkgs",
          "--with-new-pkgs" in app.linux_patch_command("apt", "", "root"))
    check("1121 kept-back parse",
          app.patch_kept_back_packages(
              "The following packages have been kept back:\n"
              "  fwupd linux-firmware\n0 upgraded\n")
          == ["fwupd", "linux-firmware"]
          and app.patch_kept_back_packages("all done") == [])

    old_db, old_data = app.DB_PATH, app.DATA_DIR
    tmp = Path(tempfile.mkdtemp(prefix="mosvm-1121-"))
    app.DB_PATH = tmp / "mosvm.db"
    app.DATA_DIR = tmp
    orig = {k: getattr(app, k) for k in
            ("patch_transport_linux", "execute_snapshot_op",
             "refresh_vm_snapshots_live", "execute_vm_action")}
    try:
        app.init_db()
        with app.connect() as c:
            c.execute(
                "INSERT OR REPLACE INTO hosts(id,name,address,configured) "
                "VALUES(1,'demo-host','192.0.2.10',1)")
            cur = c.execute(
                "INSERT INTO vms(vmx_path,host_id,name,guest_os,state,ip,"
                "folder,owner,tags,guest_user_enc,guest_pass_enc,"
                "snapshots_json) VALUES('/vm/demo/demo.vmx',1,'demo-vm',"
                "'ubuntu-64','running','10.0.0.5','Labs','ops','[]',?,?,"
                "'[]')",
                (app.encrypt_secret("demo"),
                 app.encrypt_secret("demo-pass")))
            vm_id = cur.lastrowid
            c.commit()
            vm = c.execute("SELECT * FROM vms WHERE id=?",
                           (vm_id,)).fetchone()
            user = {"username": "admin", "role": "Super Admin"}

            # Guard: own task excluded, other task still blocks and
            # the message names the task id.
            own = app.create_task(c, "patch", vm, "remediate", "admin",
                                  "Patch remediate demo-vm")
            app.ensure_no_running_task(c, vm, "power/clone operation",
                                       exclude_task_id=own)
            check("1121 guard excludes own task", True)
            try:
                app.ensure_no_running_task(c, vm, "power/clone operation")
                check("1121 guard blocks without exclusion", False)
            except app.ApiError as e:
                check("1121 guard blocks without exclusion",
                      e.status == 409 and f"Task #{own}" in e.message,
                      e.message)
            c.execute("UPDATE tasks SET status='success' WHERE id=?",
                      (own,))
            c.commit()

            # Full remediation with reboot pending: reboot step gets
            # exclude_task_id=<the run's task>, run succeeds.
            app.set_setting(c, "patch_remediate_enabled", "1")
            c.commit()
            app.execute_snapshot_op = lambda *a, **k: {"ok": True}
            app.refresh_vm_snapshots_live = lambda c_, vm_: []
            check_out = ("__MOSVM_OS__\nNAME=\"Ubuntu\"\nID=ubuntu\n"
                         "VERSION_ID=\"24.04\"\n__MOSVM_PM__\napt\n"
                         "fwupd/noble-updates 2.0 amd64 [upgradable]\n"
                         "__MOSVM_REBOOT__\nyes\n__MOSVM_LASTPATCH__\n"
                         "__MOSVM_END__\n")
            def fake(vm_, u, p, command, timeout=180, on_line=None,
                     cancel_check=None, stdin_data=None):
                if command == "sudo -n true":
                    return 0, "", ""
                if "apt-get" in command:
                    return 0, ("The following packages have been kept "
                               "back:\n  fwupd linux-firmware\n"
                               "0 upgraded\n"), ""
                return 0, check_out, ""
            app.patch_transport_linux = fake
            seen = {}
            def fake_action(c_, u_, vm_, action, ip="",
                            override_reason="",
                            bypass_maintenance=False,
                            exclude_task_id=None):
                seen.update(action=action,
                            exclude_task_id=exclude_task_id)
                # The real guard with this exclusion must pass even
                # though the patch task is running right now.
                app.ensure_no_running_task(
                    c_, vm_, "power/clone operation",
                    exclude_task_id=exclude_task_id)
                return {"ok": True, "message": "restart completed"}
            app.execute_vm_action = fake_action
            rem = app.execute_patch_remediation(
                c, user, vm, {"override_reason": "test",
                              "reboot_if_needed": True, "wait_s": 0})
            check("1121 remediation reboot not self-blocked",
                  rem["ok"] and rem["rebooted"]
                  and seen["action"] == "restart"
                  and seen["exclude_task_id"] == rem["task_id"],
                  str((rem, seen)))
            check("1121 kept-back surfaced",
                  rem["kept_back"] == ["fwupd", "linux-firmware"]
                  and "kept back" in rem["message"], rem["message"])

            # Reboot failure is a warning, not a failed patch.
            def failing_action(c_, u_, vm_, action, ip="",
                               override_reason="",
                               bypass_maintenance=False,
                               exclude_task_id=None):
                raise app.ApiError(502, "vmrun restart failed (demo)")
            app.execute_vm_action = failing_action
            rem2 = app.execute_patch_remediation(
                c, user, vm, {"override_reason": "test",
                              "reboot_if_needed": True, "wait_s": 0})
            check("1121 reboot failure non-fatal",
                  rem2["ok"] and not rem2["rebooted"]
                  and "reboot failed" in rem2["message"]
                  and "manually" in rem2["message"], rem2["message"])

            # Running-operations payload for the banner.
            run_id, task_id = app._patch_start_run(
                c, user, vm, "remediate", snapshot_name="snap-y")
            ops = app.running_operations(c, user)
            check("1121 running operations payload",
                  any(t["id"] == task_id for t in ops["tasks"])
                  and any(r["id"] == run_id for r in ops["patch_runs"]))
            viewer = {"username": "v", "role": "Viewer"}
            ops_v = app.running_operations(c, viewer)
            check("1121 running ops patch detail RBAC",
                  ops_v["patch_runs"] == []
                  or "patch.view" in app.role_permissions("Viewer"))
    finally:
        for k, v in orig.items():
            setattr(app, k, v)
        app.DB_PATH, app.DATA_DIR = old_db, old_data

def test_1120_pwa():
    check("1120 version", app.VERSION == "1.12.1")
    m = app.PWA_MANIFEST
    check("1120 manifest standalone", m["display"] == "standalone"
          and m["start_url"] == "/" and m["short_name"] == "MosVM")
    sizes = {i["sizes"] for i in m["icons"]}
    check("1120 manifest icons 192/512/maskable",
          sizes == {"192x192", "512x512"}
          and any(i["purpose"] == "maskable" for i in m["icons"]))
    for name in ("icon-192.png", "icon-512.png",
                 "icon-maskable-512.png", "apple-touch-icon.png"):
        data = (Path(app.APP_DIR) / name).read_bytes()
        check(f"1120 icon asset {name}", data[:8] == b"\x89PNG\r\n\x1a\n"
              and len(data) > 10000)
    sw = app.pwa_service_worker().decode()
    check("1120 sw versioned cache", "mosvm-shell-v1.12.1" in sw)
    check("1120 sw never caches api",
          "startsWith('/api/')" in sw and "network only" in sw)
    check("1120 sw offline navigation fallback",
          "caches.match('/')" in sw and "navigate" in sw)
    check("1120 sw push + click", "showNotification" in sw
          and "notificationclick" in sw)
    html = (Path(app.APP_DIR) / "index.html").read_text()
    for needle in ('rel="manifest"', "apple-touch-icon", "theme-color",
                   "bottomNav", "renderBottomNav", "viewHome", "viewMore",
                   "vmCardsHtml", "isMobile", "beforeinstallprompt",
                   "serviceWorker.register('/sw.js')",
                   "mosvm-offline-queue", "flushOfflineQueue",
                   "re-confirm", "mosvm-overview-cache",
                   "optional and off by default",
                   "Telegram remains the primary",
                   "trusted</b> certificate", "Add to Home Screen",
                   "pwa-push-enable", "max-width:820px", "v=1.12.1"):
        check(f"1120 UI {needle}", needle in html)
    src = (Path(app.APP_DIR) / "app.py").read_text()
    for needle in ("/manifest.webmanifest", '"/sw.js"',
                   "Service-Worker-Allowed", "/api/pwa/push/subscribe",
                   "/api/pwa/push/test", "pwa_push_subscriptions"):
        check(f"1120 backend {needle}", needle in src)
    # VAPID + push send with fake opener, temp DB. Push off by default:
    # no subscriptions -> nothing sent.
    old_db, old_data = app.DB_PATH, app.DATA_DIR
    tmp = Path(tempfile.mkdtemp(prefix="mosvm-pwa-"))
    app.DB_PATH = tmp / "mosvm.db"; app.DATA_DIR = tmp
    try:
        app.init_db()
        try:
            import cryptography  # noqa
            have_crypto = True
        except ImportError:
            have_crypto = False
        with app.connect() as c:
            if not have_crypto:
                try:
                    app.pwa_vapid_keys(c); ok = False
                except app.ApiError as exc:
                    ok = exc.status == 501
                check("1120 vapid graceful without cryptography", ok)
                return
            pub, pem = app.pwa_vapid_keys(c); c.commit()
            check("1120 vapid public key", len(pub) > 80)
            check("1120 vapid private encrypted at rest",
                  "PRIVATE KEY" not in app.get_setting(
                      c, "pwa_vapid_private_enc", ""))
            pub2, _ = app.pwa_vapid_keys(c)
            check("1120 vapid stable", pub2 == pub)
            jwt, k = app.pwa_vapid_jwt(c, "https://push.example.com/x")
            check("1120 vapid jwt shape", jwt.count(".") == 2 and k == pub)
            sent, total = app.pwa_push_user(c, 1)
            check("1120 push off by default", (sent, total) == (0, 0))
            c.execute("INSERT INTO users(id,username,password_hash,role) "
                      "VALUES(1,'u','x','Super Admin')")
            c.execute("INSERT INTO pwa_push_subscriptions"
                      "(user_id,endpoint,created_at) VALUES(1,?,?)",
                      ("https://push.example.com/sub1", app.now_iso()))
            c.commit()
            seen = {}
            class Resp:
                status = 201
                def __enter__(self): return self
                def __exit__(self, *a): return False
            def opener(req, timeout=0):
                seen["auth"] = req.headers.get("Authorization", "")
                seen["ttl"] = req.headers.get("Ttl") or req.headers.get("TTL")
                return Resp()
            sent, total = app.pwa_push_user(c, 1, opener=opener)
            check("1120 push sent via fake service", (sent, total) == (1, 1))
            check("1120 push vapid auth header",
                  seen["auth"].startswith("vapid t=") and ", k=" in seen["auth"])
            # Dead subscription (410) is disabled, not retried forever.
            import urllib.error
            def gone(req, timeout=0):
                raise urllib.error.HTTPError(
                    req.full_url, 410, "gone", {}, None)
            sent, total = app.pwa_push_user(c, 1, opener=gone)
            row = c.execute("SELECT enabled,last_status FROM "
                            "pwa_push_subscriptions").fetchone()
            check("1120 dead subscription disabled",
                  sent == 0 and row[0] == 0 and "gone" in row[1])
    finally:
        app.DB_PATH, app.DATA_DIR = old_db, old_data


if __name__ == "__main__":
    test_parse_vmx(); test_set_vmx_keys(); test_build_vmx(); test_validation()
    test_vmrun_command_quoting(); test_secrets_roundtrip(); test_password_hash()
    test_rbac(); test_api_smoke(); test_folders()
    test_refresh_enrichment_isolation(); test_console_ws_rfb()
    test_console_preflight()
    test_migration_from_102(); test_cron()
    test_scheduler_claim_no_double_run(); test_retention_safety()
    test_alert_dedupe_cooldown(); test_autostart_order_and_boot_detect()
    test_multihost_scoping(); test_api_110()
    test_thumbnails(); test_131_lock_clone_thumb(); test_132_stale_tasks(); test_133_vnc_reapply(); test_134_console_ws_http11(); test_135_insert_alignment_and_linked_clone(); test_136_inventory_registration(); test_137_sticky_header_compact_menu(); test_138_disk_label(); test_139_icon_full(); test_1310_icon_padding(); test_1311_icon_asset_complete(); test_139_folder_reconcile(); test_140_wall_multi_console(); test_141_console_sidebar_bottom(); test_142_tree_sections(); test_143_clone_display_name(); test_144_clone_custom_vmnet(); test_145_inspector_collapse(); test_146_path_browser(); test_147_filters(); test_148_telegram(); test_149_popout_console(); test_1410_state_key_collision(); test_150_syslog(); test_160_palette_shortcuts_clipboard(); test_161_ctrl_v_paste_cli(); test_170_host_actions(); test_180_enterprise_reports(); test_190_patch_compliance_cache(); test_1100_vswitch_tier1(); test_1102_manage_groups(); test_1103_api_object_body_and_vault_save(); test_1110_live_patch_progress(); test_1111_snapshot_timeout_and_prepatch_reuse(); test_1112_sudo_stdin_and_honest_progress(); test_1113_patch_cache_proxy_endpoint_and_connect(); test_1114_patch_cache_allowlist_defaults_and_blocked(); test_1121_patch_reboot_selfblock_and_ops_banner(); test_1120_pwa(); test_history_trend()
    test_template_deploy_validation(); test_iso_safety(); test_guest_ops()
    test_nic_disk_parse_edit(); test_api_120(); test_vnc_grab()
    test_enterprise_pure(); test_api_130()
    failed = [n for n, ok in PASS if not ok]
    print(f"\n{len(PASS) - len(failed)}/{len(PASS)} checks passed")
    sys.exit(1 if failed else 0)

