#!/usr/bin/env python3
"""MosVM — MosSuite web UI for VMware Workstation (agentless, over SSH).

Runs in Docker on the Docker host and drives VMware Workstation  on a
Linux Workstation host over SSH using the already-installed ``vmrun -T ws`` plus
.vmx reads/edits over SFTP. Nothing is installed on the Workstation host.

Single-file stdlib HTTP app. paramiko / argon2-cffi / cryptography exist in
the Docker image but are imported lazily so this module compiles and its
pure helpers unit-test on a bare Python 3.12:
  * argon2 missing      -> hashlib.pbkdf2_hmac password hashes
  * cryptography missing-> clearly-marked XOR+HMAC *dev* secret fallback
                           (prefix "dev1:"); production uses Fernet.
  * paramiko missing    -> SSH operations fail with an honest error.
Secrets are encrypted at rest and never logged, audited or returned.
"""
import base64, csv, hashlib, hmac, io, ipaddress, json, os, posixpath, re
import urllib.parse
import secrets, select, shlex, stat as statmod, smtplib, socket, sqlite3, ssl, struct, zlib
import threading, time, urllib.request
from email.message import EmailMessage
from datetime import datetime, timedelta, timezone
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

VERSION = "1.12.1"
APP_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("MOSVM_DATA", "/data"))
DB_PATH = DATA_DIR / "mosvm.db"
HOST = os.environ.get("MOSVM_HOST", "0.0.0.0")
PORT = int(os.environ.get("MOSVM_PORT", "8080"))
HTTPS_PORT = int(os.environ.get("MOSVM_HTTPS_PORT", "8443"))
# External (published) ports, for building guest-facing URLs when the
# admin browses MosVM over HTTPS: the patch-cache proxy is plain HTTP,
# so guests must be sent to the HTTP port, never the TLS port.
PUBLIC_HTTP_PORT = int(os.environ.get("MOSVM_PUBLIC_HTTP_PORT", "8092"))
PUBLIC_HTTPS_PORT = int(os.environ.get("MOSVM_PUBLIC_HTTPS_PORT", "8446"))
_db_lock = threading.RLock()

PERMISSIONS = [
    "dashboard.view", "vms.view", "vms.operate", "vms.provision",
    "vms.delete", "vms.manage", "snapshots.manage", "host.manage",
    "hosts.manage", "automation.manage", "alerts.view", "alerts.manage",
    "users.manage", "approvals.view", "approvals.approve",
    "reports.view", "reports.export", "audit.view", "settings.manage",
    "guest.operate", "iso.manage", "backup.manage",
    "maintenance.manage", "api.manage", "identity.manage",
    "patch.view", "patch.manage",
]
ROLES = {
    "Super Admin": list(PERMISSIONS),
    "VM Admin": [p for p in PERMISSIONS
                 if p not in ("users.manage", "settings.manage")],
    "Operator": ["dashboard.view", "vms.view", "vms.operate",
                 "snapshots.manage", "approvals.view", "reports.view",
                 "alerts.view", "guest.operate", "patch.view"],
    "Read-only": ["dashboard.view", "vms.view", "reports.view", "patch.view"],
}
REPORT_TEMPLATES = {
    "inventory": "VM inventory & status",
    "host_capacity": "Host capacity & utilisation",
    "snapshot_age": "Snapshot report",
    "user_activity": "User activity",
    "power_events": "Power events",
    "capacity_trend": "Capacity trend (disk-full forecast)",
    "chargeback": "Ownership, usage & chargeback",
    "patch_compliance": "Patch compliance & cache",
}
VM_ACTIONS = ("start", "shutdown", "restart", "suspend", "pause",
              "unpause", "hard_off", "power_cycle")
HELP = {
    "Overview": "Host connection state, VM counts, inventory, pending approvals, recent tasks and audit at a glance. Use Refresh to re-read the Workstation host over SSH (vmrun + .vmx files).",
    "VM control": "Start (headless/nogui), graceful shutdown, restart, suspend, pause/unpause and hard power-off run via vmrun over SSH. Hard power-off of a critical VM and every VM delete need approval first.",
    "Provisioning": "Blank VMs are created in the VM folder with vmware-vdiskmanager + a generated .vmx (virtualHW 19 for Workstation ); clones use vmrun clone (full or linked, optionally from a snapshot). An ISO path is a path on the Workstation host.",
    "Snapshots": "Create, revert and delete snapshots via vmrun. Deleting a snapshot on a critical VM needs approval. vmrun does not expose snapshot creation dates, so the snapshot report lists names/counts only.",
    "Console": "Per-VM VNC (RemoteDisplay.vnc.*) is bound to loopback (127.0.0.1) on the Workstation host and must never be exposed raw on the LAN. The browser console streams over an SSH tunnel with RFB authentication done server-side, so the VNC password never reaches the browser; enabling VNC on a running VM takes effect only after a full power off/on — a guest restart does not reload the .vmx, so the VNC server does not start. Use Power cycle in the Console tab. Open console in new window (Actions menu, Console tab, Screen wall tile or a Multi-console pane) pops the same console into its own standalone window at /console/<vm-id> with minimal chrome, auto-connect, fullscreen and Ctrl+Alt+Del; it needs the same operate permission, counts toward the same console session limits (4 per user, 8 total) and its connect/disconnect are audited as a pop-out.",
    "Guest IP / Tools": "Guest IP comes from vmrun getGuestIPAddress and needs VMware Tools running in the guest. 'Tools not running / no IP' is shown honestly when Tools is absent or the guest has no address yet.",
    "Host & SSH": "MosVM installs nothing on the Workstation host; it connects over SSH (password or key) and uses the already-installed vmrun. Secrets are encrypted at rest and never displayed. If the SSH host key fingerprint changes, MosVM flags it and does not silently trust the new key — re-save the host settings (or tick accept) only if you expected the change.",
    "Users & roles": "Super Admin, VM Admin, Operator and Read-only roles, plus per-VM operate/delete overrides in the VM inspector. Overrides only restrict: the role must also grant the permission. Super Admin bypasses per-VM overrides.",
    "Approvals": "Deletes, hard power-off of critical VMs and snapshot deletes on critical VMs wait for approval. With two-person mode on, the requester cannot approve their own request while another approver exists.",
    "Reports": "Enterprise report builder (1.8.0): inventory, host capacity, capacity trend, snapshots, user activity, power events and chargeback with colourful bar/donut/line/area charts in the live preview and the PDF, KPI cards and insights. Customise title/company/logo text, theme, palette/accent, page size/orientation, chart style, density and sections (cover, contents, summary, charts, operations alerts/backups, insights, data table). PDFs have a cover page, contents, headers/footers with page numbers and wrapping tables with repeating headers — long values are never truncated. Save per-user report templates (filters + builder options) on a daily/weekly schedule; scheduled runs are recorded in-app and no email is sent.",
    "Audit": "Logins, host changes, power/clone/snapshot/delete, approvals, users, reports and settings are audited with user, object, detail and IP. Secrets are never written to the audit log.",
    "Hosts (multi-host)": "MosVM can manage several VMware Workstation hosts. Each VM belongs to one host; use the host switcher in the status strip for a single host or the All hosts fleet view. Adding, editing or removing hosts is admin-only (hosts.manage). Removing a host never deletes VM files on that host — with cascade confirmed it only removes MosVM's metadata records.",
    "Autostart & schedules": "Per-VM autostart flag, boot order and delay (VM inspector), a Start autostart VMs action per host, and optional host-boot detection (uptime reset or offline-to-online) that starts autostart VMs — OFF by default per host. Schedules run power on/off/restart/hard-off or snapshot actions per VM, folder or tag on a cron expression or preset; destructive scheduled actions can be set to need approval first. Nothing is scheduled or autostarted until you create and enable it.",
    "Snapshot policies": "Daily/weekly snapshot policies per VM, folder or tag with keep-N retention. MosVM only ever prunes snapshots that the same policy created and recorded in its own database — manual snapshots are never pruned, whatever their name. Use Dry run to preview creates/prunes. No policies exist by default.",
    "Alerts": "Health alerts for host CPU/RAM/disk thresholds (disk warn 90% / crit 95% by default), host unreachable, refresh failures, missing VMs and VMs that stop unexpectedly. Alerts are deduplicated with a cooldown, can be acknowledged or snoozed, and are kept in history. Email (SMTP) and webhook delivery only happen after you configure and enable a channel in Alerts settings — nothing is sent externally by default.",
    "Screen wall & multi-console": "Screen wall shows live-ish thumbnails of running VMs (VNC framebuffer captured server-side over the SSH tunnel, cached, shared between viewers, with failure backoff; refresh 5/10/30s, paused when the tab is hidden). Click a tile to open it in Multi-console: up to 4 independent consoles in 1/2/4-pane layouts, each with its own keyboard/pointer focus, Ctrl+Alt+Del, fullscreen and disconnect. Both need operate permission; every connect/disconnect is audited. VMs without VNC listening show an honest placeholder with an enable-VNC shortcut — never a fake screen. Each tile also has a Pop out button for a standalone console window, and each Multi-console pane can pop out the same way.",
    "Resource history": "Host and per-VM CPU/RAM/disk samples are recorded on every inventory refresh and by a background sampler (configurable interval and retention in Host & SSH settings). Per-VM usage is best-effort from the host's vmware-vmx process stats; gaps are shown honestly. The capacity trend fits disk-free history and estimates 'disk full in ~X days' only when there are enough samples over enough time and free space is actually shrinking.",
    "Templates": "Mark any VM as a template (metadata or Templates page), then Deploy from template: full or linked clone with name, folder, tags, guest-customisation notes (stored and shown on the new VM) and optional start-after-deploy (off by default).",
    "ISO library": "Browse, upload (streamed over SFTP with a size guard and progress), attach/detach as a VM's CD/DVD and delete ISOs in the host ISO folder. Attach/detach edits the .vmx with a backup; on a running VM the change takes effect at next power-on. Deleting an ISO is admin-only (iso.manage), needs confirmation and is audited.",
    "Guest operations": "Run a program in the guest and copy files in/out via vmrun guest operations (needs VMware Tools). Guest credentials are entered per operation and never stored unless you tick 'remember' — then they are kept in an encrypted per-VM vault you can clear at any time. Every guest operation is audited with the command truncated and passwords never logged. Note vmrun passes the guest password on its command line on the host, briefly visible in the host process list.",
    "Network & hardware": "Per-VM NIC editor (bridged/NAT/host-only/custom VMnet, add/remove) and a vmnet overview of which VMs sit on which network. Hardware editor adds/resizes disks via vmware-vdiskmanager when present on the host (honest error when missing; resize only grows). Structural changes need the VM stopped, every .vmx edit is backed up first, and removing a NIC or disk needs approval.",
    "Backups": "Scheduled VM-folder backups to a target path on the host (local disk or a NAS mount) via rsync over SSH when rsync is present on the host, else a tar archive fallback. Keep-N retention only ever removes backup sets MosVM itself created and catalogued. Dry-run previews the file list and size without copying. Restore always goes to a new folder/name; overwriting a live VM needs explicit confirmation plus approval. No backup jobs exist by default. Backing up a running VM copies files as-is — for a crash-consistent copy, stop or suspend the VM first (MosVM warns but does not stop it for you).",
    "Maintenance & change windows": "Global, per-host and per-VM maintenance flags plus change windows (days/times). Power actions can be blocked or warned outside windows (configurable; default off, so nothing is blocked until you turn it on). An override needs a reason, is audited, and can be routed through Approvals. A banner shows active maintenance in the UI.",
    "Chargeback": "Per-VM owner plus cost rates (per vCPU, per RAM GB and per disk GB per month) produce a usage/chargeback report grouped by owner, folder or host, exportable as CSV/PDF. Powered-on hours are estimated from MosVM history samples where available and are labelled as estimates; with no samples the report says so instead of inventing hours.",
    "API & webhooks": "Scoped API tokens (read / operate / admin) are shown once, stored hashed, can expire and be revoked; the REST API is documented on the API & webhooks page. Outbound webhooks for VM power, snapshot, alert and backup events are signed (HMAC-SHA256), have a test button and delivery history, and are disabled until you configure and enable an endpoint.",
    "SSO / LDAP & TOTP": "Optional LDAP bind authentication (server, base DN, bind DN/password encrypted, user filter, group-to-role mapping, test bind, just-in-time user creation). The local admin login always remains as a fallback. Any user can enrol TOTP two-factor (otpauth URI + manual key, recovery codes shown once and stored hashed); once enrolled, login requires a code. LDAP is off by default and has not been proven against a live directory in this deployment — test the bind before relying on it.",
    "OVF/OVA & cross-host clone": "Export a VM to OVF/OVA and import OVF/OVA as a new VM using ovftool on the host when present; if ovftool is missing MosVM shows detection results and install guidance instead of failing obscurely. Clone-to-another-host copies the VM folder host-to-host through MosVM (SFTP relay) with a dry-run size estimate, name-collision guard and post-copy verification.",
    "Host actions": "Hosts page (host.manage): browser SSH terminal to the host (PTY over the saved SSH credentials, pop-out window, resize, session limits and idle timeout; session start/end audited, transcript recording OFF — metadata only), one-click diagnostics bundle (vmrun/Workstation, processes, CPU/RAM/disk, network, SSH service, journal tail, VM lock files, inventory, datastore usage) with filterable sections, run history and txt/JSON export, service actions (restart VMware services, restart SSH, clear demonstrably stale VM locks), and host reboot/shutdown with safeguards: running VMs listed, optional clean VM shutdown first, typed host-name confirmation, approval flow, maintenance flag set, audit + Telegram/syslog events. Nothing is installed on the host; everything runs over the existing SSH connection. Service/power commands use sudo -n and fail honestly when passwordless sudo is not available.",
    "Syslog streaming": "Stream MosVM audit, task, alert and host/VM events out to one or more syslog destinations (Syslog streaming page, settings.manage). Each destination has host/port, UDP, TCP or TLS transport, RFC 5424 (with structured data) or CEF format, facility, minimum severity, event sources and action/VM/owner filters. Events are queued persistently with retry/backoff and a per-destination queue cap (oldest dropped, counted, when full), so a dead collector never blocks MosVM. Nothing is streamed until an admin adds and enables a destination; use Send test to verify (UDP test success means the datagram was sent — UDP has no acknowledgement). Point it at MosLog, rsyslog, syslog-ng, Splunk, Wazuh or any syslog collector; TCP/TLS use newline framing. Secrets are redacted before formatting and never streamed.",
    "Patch compliance & cache": "Patch compliance (1.9.0) checks guests agentlessly: Linux over SSH to the guest IP (apt/dnf, read-only check), Windows via VMware Tools guest operations running a PowerShell update scan that writes JSON MosVM copies back. Guest credentials come from the encrypted per-VM vault; without them, or when the VM is off/unreachable, status is honestly Unknown. RAG status uses SLA policy (critical/security days, important days), EOL dates and waivers with expiry. The MosVM patch cache (model 2) downloads packages once and serves them to guests on the LAN: point apt/dnf at MosVM as an HTTP proxy, or use the reverse-proxy URL in guest repo config; Windows .msu/.cab files can be pre-fetched/staged with SHA-256 verification, but MosVM is not a WSUS server and does not speak the WSUS protocol. Cache is OFF by default with a conservative 1 GB cap — the MosVM VM disk is tight, so raise the cap only with headroom or mount NAS storage into the container and set that path. Remediation is OFF by default, snapshots first, respects maintenance/change windows, needs approval for critical/production-tagged VMs, reboots only if needed and requested, re-checks afterwards, and offers snapshot rollback. Dry-run never contacts the guest. Live progress (1.11.0): runs stream guest output with stage, current package, elapsed and ETA in the Patch page and linked task; cancel is offered only at safe stages, never during snapshot/install/reboot. Linux remediation uses passwordless sudo when available; otherwise the vault guest password is fed to sudo -S over SSH stdin only — never in the command, logs, audit or output. Snapshot and other no-feedback stages show an animated indeterminate bar with elapsed time and the typical snapshot duration for that VM from history, instead of a frozen percentage. The patch-cache allowlist ships with common distro/vendor repo hosts (Docker, Microsoft, Google, MongoDB, PostgreSQL, GitLab, MySQL, Elastic, NodeSource, Yarn, Zabbix, Grafana, Proxmox, Sury, Launchpad PPAs and more), is editable on the Patch page, and a blocked upstream is remembered there with an Allow button so a failed patch can be fixed in one click and re-run.",
    "Virtual switches (Tier 1)": "Networks page, read-only discovery: MosVM reads /etc/vmware/networking plus interface/sub-interface state over SSH and lists VMnets as virtual switches — type (bridged/custom-bridged/host-only/NAT), uplink interface and VLAN sub-interface, subnet/DHCP/NAT where readable, attached VMs/NICs and a host NIC to sub-interface to switch to VMs topology. Display labels/notes are stored in MosVM only. Tier 1 makes NO host changes: no writes, no sudo, no VMware service restarts. Creating new bridged VMnets would need host sub-interfaces, sudo and VLAN provisioning on your switch/router — not in this tier.",
    "Limits": "Paused VMs still appear in vmrun's running list, so pause state is tracked from MosVM actions. Encrypted VMs, VMs outside the configured VM folder, and guests without VMware Tools have reduced visibility. Hardware edits are backed up on the host as <vmx>.mosvm-backup-<timestamp> before writing.",
}

# ------------------------------------------------------------------ helpers
def now_ts():
    return int(time.time())

def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

class ApiError(Exception):
    def __init__(self, status, message, task_id=None):
        super().__init__(message)
        self.status = status
        self.message = message
        self.task_id = task_id

def role_permissions(role):
    """Pure: permission list for a built-in role name ([] if unknown)."""
    return list(ROLES.get(role or "", []))

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$")

def valid_vm_name(name):
    return bool(isinstance(name, str) and _NAME_RE.match(name)
                and name == name.strip() and not name.endswith(".")
                and ".." not in name)

def valid_snapshot_name(name):
    return valid_vm_name(name)

def _int_range(value, lo, hi, label):
    try:
        v = int(value)
    except (TypeError, ValueError):
        raise ApiError(400, f"{label} must be a whole number")
    if not lo <= v <= hi:
        raise ApiError(400, f"{label} must be between {lo} and {hi}")
    return v

def path_under(path, folder):
    """True if absolute `path` is inside absolute `folder` (posix paths)."""
    if not path or not folder:
        return False
    p = posixpath.normpath(str(path))
    f = posixpath.normpath(str(folder)).rstrip("/")
    return p.startswith(f + "/")

# ------------------------------------------------------- secrets / passwords
def master_key():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    env = os.environ.get("MOSVM_MASTER_KEY", "")
    if env:
        return hashlib.sha256(env.encode()).digest()
    p = DATA_DIR / "master.key"
    if not p.exists():
        p.write_bytes(secrets.token_bytes(32))
        try:
            p.chmod(0o600)
        except OSError:
            pass
    return p.read_bytes()[:32].ljust(32, b"\0")

def _dev_stream(key, nonce, length):
    out, counter = b"", 0
    while len(out) < length:
        out += hmac.new(key, nonce + struct.pack(">I", counter),
                        hashlib.sha256).digest()
        counter += 1
    return out[:length]

def encrypt_secret(plain):
    if plain is None or plain == "":
        return ""
    key = master_key()
    try:
        from cryptography.fernet import Fernet
        return "fernet:" + Fernet(base64.urlsafe_b64encode(key)).encrypt(
            str(plain).encode()).decode()
    except Exception:
        # Dev fallback only (cryptography absent): XOR keystream + HMAC tag.
        nonce = secrets.token_bytes(16)
        data = str(plain).encode()
        cipher = bytes(a ^ b for a, b in zip(data, _dev_stream(key, nonce, len(data))))
        tag = hmac.new(key, b"tag" + nonce + cipher, hashlib.sha256).digest()
        return "dev1:" + base64.urlsafe_b64encode(nonce + tag + cipher).decode()

def decrypt_secret(token):
    if not token:
        return ""
    key = master_key()
    if token.startswith("fernet:"):
        from cryptography.fernet import Fernet
        return Fernet(base64.urlsafe_b64encode(key)).decrypt(
            token[7:].encode()).decode()
    if token.startswith("dev1:"):
        raw = base64.urlsafe_b64decode(token[5:].encode())
        nonce, tag, cipher = raw[:16], raw[16:48], raw[48:]
        expect = hmac.new(key, b"tag" + nonce + cipher, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expect):
            raise ValueError("secret integrity check failed")
        return bytes(a ^ b for a, b in
                     zip(cipher, _dev_stream(key, nonce, len(cipher)))).decode()
    return ""

def hash_password(password):
    try:
        from argon2 import PasswordHasher
        return PasswordHasher().hash(password)
    except Exception:
        salt = secrets.token_bytes(16)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)
        return "pbkdf2$600000$" + base64.b64encode(salt).decode() + "$" + \
            base64.b64encode(dk).decode()

def check_password(password, stored):
    if not stored:
        return False
    try:
        if stored.startswith("$argon2"):
            from argon2 import PasswordHasher
            from argon2.exceptions import VerifyMismatchError
            try:
                return PasswordHasher().verify(stored, password)
            except VerifyMismatchError:
                return False
        if stored.startswith("pbkdf2$"):
            _, iters, salt_b64, dk_b64 = stored.split("$", 3)
            dk = hashlib.pbkdf2_hmac("sha256", password.encode(),
                                     base64.b64decode(salt_b64), int(iters))
            return hmac.compare_digest(dk, base64.b64decode(dk_b64))
    except Exception:
        return False
    return False

def redact_text(text):
    out = str(text or "")
    out = re.sub(r"(?i)(password|passwd|secret|token|api[_-]?key)\s*[:=]\s*\S+",
                 r"\1=***REDACTED***", out)
    out = re.sub(r"RemoteDisplay\.vnc\.password\s*=\s*\"[^\"]*\"",
                 'RemoteDisplay.vnc.password = "***REDACTED***"', out)
    return out

def redact_secret_values(text, secrets=()):
    """Redact generic secret patterns plus exact secret values.

    Used for guest output: a vault password must never survive into
    progress output, task output, audit detail or error messages,
    even if the guest echoes it back.
    """
    out = redact_text(text)
    for secret in secrets or ():
        secret = str(secret or "")
        if secret:
            out = out.replace(secret, "***REDACTED***")
    return out

# ---------------------------------------------------------------- .vmx pure
def parse_vmx(text):
    """Parse .vmx content -> dict with lower-cased keys, unquoted values."""
    out = {}
    for line in str(text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
            value = value[1:-1]
        out[key.strip().lower()] = value
    return out

def set_vmx_keys(text, updates):
    """Set/remove (value None) .vmx keys, preserving other lines/order."""
    remaining = {str(k).lower(): (k, v) for k, v in (updates or {}).items()}
    lines = []
    for line in str(text or "").splitlines():
        m = re.match(r"\s*([^=]+?)\s*=", line)
        if m and m.group(1).strip().lower() in remaining:
            key, value = remaining.pop(m.group(1).strip().lower())
            if value is not None:
                lines.append(f'{key} = "{value}"')
        else:
            lines.append(line)
    for key, value in remaining.values():
        if value is not None:
            lines.append(f'{key} = "{value}"')
    return "\n".join(lines).rstrip("\n") + "\n"

def normalise_vmnet(vmnet):
    """'2' / 'VMnet2' -> 'VMnet2'; '' stays ''. Raises ApiError if invalid."""
    if vmnet in (None, ""):
        return ""
    m = re.match(r"^(?:vmnet)?(\d{1,2})$", str(vmnet).strip(), re.I)
    if not m or not 0 <= int(m.group(1)) <= 19:
        raise ApiError(400, "vmnet must be a VMnet number between 0 and 19")
    return f"VMnet{int(m.group(1))}"

def validate_network_spec(network, vmnet=""):
    """(connectionType, vmnet, display) or None when network not given.

    Empty/None network means "keep whatever the source/.vmx has" —
    used by clone paths so an unspecified network never silently
    rewrites the NIC, while an explicit custom VMnet is honoured.
    """
    if network is None or str(network).strip() == "":
        return None
    conn = str(network).strip().lower()
    if conn not in ("bridged", "nat", "hostonly", "host-only", "custom"):
        raise ApiError(400, "network must be bridged, nat, hostonly or custom")
    conn = "hostonly" if conn == "host-only" else conn
    net = normalise_vmnet(vmnet) if conn == "custom" else ""
    if conn == "custom" and not net:
        raise ApiError(400, "vmnet is required for custom networking")
    display = f"custom ({net})" if conn == "custom" else conn
    return conn, net, display

def apply_network_to_vmx(client, vmx_path, conn, vmnet=""):
    """Rewrite ethernet0 connection in a stopped VM's .vmx (backup first).

    Returns backup path or "" if already correct. Raises SSHError and
    restores the original if validation fails.
    """
    text = sftp_read(client, vmx_path)
    kv = parse_vmx(text)
    want_vnet = normalise_vmnet(vmnet) if conn == "custom" else ""
    if (kv.get("ethernet0.connectiontype", "").lower() == conn
            and kv.get("ethernet0.vnet", "") == want_vnet):
        return ""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    backup = f"{vmx_path}.mosvm-backup-{stamp}"
    rc, _o, err = ssh_exec(client, f"cp -a {shlex.quote(vmx_path)} "
                           f"{shlex.quote(backup)}")
    if rc != 0:
        raise SSHError("Could not back up .vmx before network change: "
                       + (err or "").strip()[:200])
    updates = {"ethernet0.present": "TRUE",
               "ethernet0.connectionType": conn,
               "ethernet0.vnet": want_vnet or None}
    sftp_write(client, vmx_path, set_vmx_keys(text, updates))
    kv2 = parse_vmx(sftp_read(client, vmx_path))
    if (kv2.get("ethernet0.connectiontype", "").lower() != conn
            or kv2.get("ethernet0.vnet", "") != want_vnet):
        ssh_exec(client, f"cp -a {shlex.quote(backup)} "
                         f"{shlex.quote(vmx_path)}")
        raise SSHError("network rewrite failed validation; "
                       "original .vmx restored from backup")
    return backup

def build_vmx(name, vcpus=2, ram_mb=4096, guest_os="ubuntu-64",
              network="nat", vmnet="", iso_path="", firmware="bios",
              vnc_enabled=False, vnc_port=None, vnc_password="",
              disk_file=None):
    """Pure: .vmx text for a blank VM (conservative for Workstation )."""
    conn = {"bridged": "bridged", "nat": "nat", "hostonly": "hostonly",
            "host-only": "hostonly", "custom": "custom"}.get(str(network or "nat").lower(), "nat")
    lines = [
        '.encoding = "UTF-8"',
        'config.version = "8"',
        'virtualHW.version = "19"',
        'vmci0.present = "TRUE"',
        f'displayName = "{name}"',
        f'guestOS = "{guest_os or "ubuntu-64"}"',
        f'memsize = "{int(ram_mb)}"',
        f'numvcpus = "{int(vcpus)}"',
        f'cpuid.coresPerSocket = "{int(vcpus)}"',
        'scsi0.present = "TRUE"',
        'scsi0.virtualDev = "lsilogic"',
        'scsi0:0.present = "TRUE"',
        f'scsi0:0.fileName = "{disk_file or (str(name) + ".vmdk")}"',
        'ide1:0.present = "TRUE"',
    ]
    if iso_path:
        lines += [f'ide1:0.fileName = "{iso_path}"',
                  'ide1:0.deviceType = "cdrom-image"',
                  'ide1:0.startConnected = "TRUE"']
    else:
        lines += ['ide1:0.deviceType = "cdrom-raw"',
                  'ide1:0.autodetect = "TRUE"',
                  'ide1:0.startConnected = "FALSE"']
    lines += [
        'ethernet0.present = "TRUE"',
        f'ethernet0.connectionType = "{conn}"',
        'ethernet0.virtualDev = "e1000e"',
        'ethernet0.addressType = "generated"',
    ]
    if conn == "custom" and vmnet:
        lines.append(f'ethernet0.vnet = "{normalise_vmnet(vmnet)}"')
    if str(firmware or "bios").lower() == "efi":
        lines += ['firmware = "efi"', 'uefi.secureBoot.enabled = "FALSE"']
    lines += ['usb.present = "TRUE"', 'floppy0.present = "FALSE"',
              'tools.syncTime = "TRUE"']
    if vnc_enabled:
        lines += ['RemoteDisplay.vnc.enabled = "TRUE"',
                  f'RemoteDisplay.vnc.port = "{int(vnc_port or 5901)}"',
                  f'RemoteDisplay.vnc.password = "{vnc_password}"',
                  'RemoteDisplay.vnc.ip = "127.0.0.1"']
    return "\n".join(lines) + "\n"

def vmrun_command(action, vmx_path, vmrun="vmrun"):
    """Pure: shell-quoted `vmrun -T ws ...` command for a power action."""
    exe = vmrun or "vmrun"
    tail = {
        "start": ["start", vmx_path, "nogui"],
        "shutdown": ["stop", vmx_path, "soft"],
        "restart": ["reset", vmx_path, "soft"],
        "suspend": ["suspend", vmx_path, "soft"],
        "pause": ["pause", vmx_path],
        "unpause": ["unpause", vmx_path],
        "hard_off": ["stop", vmx_path, "hard"],
    }.get(action)
    if tail is None:
        raise ValueError(f"unknown VM action: {action}")
    return " ".join(shlex.quote(str(x)) for x in [exe, "-T", "ws"] + tail)

def parse_vmrun_list(output):
    """`vmrun list` output -> list of running .vmx paths."""
    paths = []
    for line in str(output or "").splitlines():
        line = line.strip()
        if line and not line.lower().startswith("total running vms"):
            paths.append(line)
    return paths

def parse_snapshot_list(output):
    """`vmrun listSnapshots` output -> [{'name': ...}, ...] (no dates)."""
    snaps = []
    for line in str(output or "").splitlines():
        name = line.strip()
        if name and not name.lower().startswith("total snapshots"):
            snaps.append({"name": name})
    return snaps

def parse_inventory_vmls(text):
    """~/.vmware/inventory.vmls -> {vmx_path: folder_path}.

    Entries look like vmlist<N>.config/.DisplayName/.ParentID/.ItemID;
    folders have an empty config (or a folder type marker). Root entries
    (ParentID 0, 'My Computer') are excluded from folder paths.
    """
    items = {}
    for line in str(text or "").splitlines():
        m = re.match(r'\s*vmlist(\d+)\.(\w+)\s*=\s*"(.*)"\s*$', line)
        if m:
            items.setdefault(int(m.group(1)), {})[m.group(2).lower()] = m.group(3)
    by_id = {}
    for entry in items.values():
        item_id = entry.get("itemid", "")
        if item_id:
            by_id[item_id] = entry
    def is_folder(entry):
        return (not entry.get("config")
                or entry.get("type", "").lower() == "folder"
                or entry.get("isfolder", "").lower() == "true")
    def folder_path(entry):
        parts, seen_ids, cur = [], set(), entry
        while cur is not None:
            parent_id = cur.get("parentid", "")
            if not parent_id or parent_id == "0" or parent_id in seen_ids:
                break
            seen_ids.add(parent_id)
            cur = by_id.get(parent_id)
            if cur is None:
                break
            name = (cur.get("displayname") or "").strip()
            if name and name.lower() not in ("my computer", "root"):
                parts.append(name)
        return "/".join(reversed(parts))
    result = {}
    for entry in items.values():
        config = (entry.get("config") or "").strip()
        if config and not is_folder(entry):
            result[posixpath.normpath(config)] = folder_path(entry)
    return result

def parse_inventory_entries(text):
    """inventory.vmls -> {vmlist_index: {lowercase_key: value}}."""
    items = {}
    for line in str(text or "").splitlines():
        m = re.match(r'\s*vmlist(\d+)\.(\w+)\s*=\s*"(.*)"\s*$', line)
        if m:
            items.setdefault(int(m.group(1)), {})[m.group(2).lower()] = m.group(3)
    return items

def _inventory_folder_id(entries, folder):
    """ItemID of the GUI folder matching `folder` path/name, else "0".

    MosVM folders mirror the Workstation tree (e.g. "Active",
    "Labs/K3s"); a root-name folder such as "VMWare" usually has no
    matching GUI folder, so those VMs register at the library root.
    """
    folder = (folder or "").strip().strip("/")
    if not folder:
        return "0"
    by_id = {e.get("itemid", ""): e for e in entries.values()
             if e.get("itemid")}
    def is_folder(e):
        return not (e.get("config") or "").strip()
    def path_of(entry):
        parts, seen, cur = [], set(), entry
        while cur is not None:
            name = (cur.get("displayname") or "").strip()
            if name and name.lower() not in ("my computer", "root"):
                parts.append(name)
            pid = cur.get("parentid", "")
            if not pid or pid == "0" or pid in seen:
                break
            seen.add(pid)
            cur = by_id.get(pid)
        return "/".join(reversed(parts))
    folders = [e for e in entries.values() if is_folder(e)]
    for e in folders:
        if path_of(e).lower() == folder.lower():
            return e.get("itemid") or "0"
    if "/" not in folder:
        named = [e for e in folders
                 if (e.get("displayname") or "").strip().lower()
                 == folder.lower()]
        if len(named) == 1:
            return named[0].get("itemid") or "0"
    return "0"

def add_inventory_entry(text, vmx_path, display_name, folder="",
                        uuid="", cfg_version="8", is_clone=False):
    """Pure: append a VM to inventory.vmls text.

    Returns (new_text, added). Already-registered VMs return the
    original text unchanged. Workstation only reads this file at
    GUI start and rewrites it from memory on exit/change, so callers
    must only write it while the GUI is closed.
    """
    text = str(text or "")
    entries = parse_inventory_entries(text)
    target = posixpath.normpath(vmx_path)
    for e in entries.values():
        if posixpath.normpath((e.get("config") or "").strip()) == target:
            return text, False
    index = max(entries.keys(), default=0) + 1
    def _max_int(key):
        vals = []
        for e in entries.values():
            try:
                vals.append(int(e.get(key) or 0))
            except ValueError:
                pass
        return max(vals, default=0)
    item_id = max(_max_int("itemid"), index - 1) + 1
    seq_id = _max_int("seqid") + 1
    parent_id = _inventory_folder_id(entries, folder)
    def q(v):
        return str(v).replace("\\", "\\\\").replace('"', '\\"')
    lines = []
    if not text.strip():
        lines.append('.encoding = "UTF-8"')
    fields = [("config", vmx_path), ("DisplayName", display_name),
              ("ParentID", parent_id), ("ItemID", str(item_id)),
              ("SeqID", str(seq_id)), ("IsFavorite", "FALSE"),
              ("IsClone", "TRUE" if is_clone else "FALSE"),
              ("CfgVersion", str(cfg_version or "8")),
              ("State", "normal")]
    if uuid:
        fields.append(("UUID", uuid))
    for k, v in fields:
        lines.append(f'vmlist{index}.{k} = "{q(v)}"')
    new_text = text
    if new_text and not new_text.endswith("\n"):
        new_text += "\n"
    new_text += "\n".join(lines) + "\n"
    # Validate before anyone writes this to a live host.
    if target not in parse_inventory_vmls(new_text):
        raise ValueError("inventory entry failed validation")
    return new_text, True


def update_inventory_display_name(text, vmx_path, display_name):
    """Pure: set DisplayName for vmx_path entry. (new_text, changed)."""
    target = posixpath.normpath(vmx_path)
    entries = parse_inventory_entries(text)
    idx = None
    for i, e in entries.items():
        if posixpath.normpath((e.get("config") or "").strip()) == target:
            idx = i
            break
    if idx is None:
        return text, False
    def q(v):
        return str(v).replace("\\", "\\\\").replace('"', '\\"')
    lines, changed = [], False
    pat = re.compile(r'(\s*vmlist%d\.DisplayName\s*=\s*)".*"(\s*)$' % idx)
    for line in str(text or "").splitlines():
        m = pat.match(line)
        if m:
            new = f'{m.group(1)}"{q(display_name)}"{m.group(2)}'
            changed = changed or new != line
            lines.append(new)
        else:
            lines.append(line)
    if not changed:
        # No DisplayName line yet: append one for this entry.
        if not any(pat.match(l) for l in lines):
            lines.append(f'vmlist{idx}.DisplayName = "{q(display_name)}"')
            changed = True
    return "\n".join(lines).rstrip("\n") + "\n", changed

def set_vm_display_name(client, vmx_path, name):
    """Rewrite displayName in a stopped VM's .vmx (backup first).

    vmrun clone sets displayName to "Clone of <source>", ignoring the
    destination name MosVM chose; Workstation then shows/syncs that
    name everywhere. Returns backup path or "" if already correct.
    """
    text = sftp_read(client, vmx_path)
    if parse_vmx(text).get("displayname") == name:
        return ""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    backup = f"{vmx_path}.mosvm-backup-{stamp}"
    rc, _o, err = ssh_exec(client, f"cp -a {shlex.quote(vmx_path)} "
                           f"{shlex.quote(backup)}")
    if rc != 0:
        raise SSHError("Could not back up .vmx before renaming: "
                       + (err or "").strip()[:200])
    sftp_write(client, vmx_path, set_vmx_keys(text, {"displayName": name}))
    if parse_vmx(sftp_read(client, vmx_path)).get("displayname") != name:
        ssh_exec(client, f"cp -a {shlex.quote(backup)} "
                         f"{shlex.quote(vmx_path)}")
        raise SSHError("displayName rewrite failed validation; "
                       "original .vmx restored from backup")
    return backup

def workstation_gui_running(ps_output):
    """True if the Workstation/Player GUI process is running.

    vmware-vmx (running VMs), vmware-authd and vmnet helpers do not
    count — only the GUI that owns inventory.vmls.
    """
    for line in str(ps_output or "").splitlines():
        parts = line.strip().split(None, 1)
        if not parts:
            continue
        args = parts[1] if len(parts) > 1 and parts[0].isdigit() else line.strip()
        first = args.split()[0] if args.split() else ""
        if posixpath.basename(first) in ("vmware", "vmplayer"):
            return True
    return False

def derive_vm_folder(vmx_path, vm_folder, inventory=None):
    """Folder for a VM: Workstation inventory first, then path layout.

    VMs directly under <vm_folder>/<VM>/<vm>.vmx belong to the root folder
    named after vm_folder (e.g. 'VMWare'), never 'Unfiled'. VMs nested in
    group folders (<vm_folder>/Group/<VM>/...) use the group path.
    """
    root_name = posixpath.basename((vm_folder or "").rstrip("/")) or "All VMs"
    if inventory:
        folder = inventory.get(posixpath.normpath(vmx_path))
        if folder:
            return folder
        if posixpath.normpath(vmx_path) in inventory:
            return root_name
    rel = posixpath.relpath(posixpath.dirname(vmx_path), vm_folder)
    if rel == ".." or rel.startswith("../"):
        return root_name
    parts = [p for p in rel.split("/") if p and p != "."]
    if len(parts) >= 2:
        return "/".join(parts[:-1])
    return root_name

def parse_meminfo(text):
    vals = {}
    for line in str(text or "").splitlines():
        m = re.match(r"(\w+):\s+(\d+)\s*kB", line)
        if m:
            vals[m.group(1)] = int(m.group(2))
    total_mb = vals.get("MemTotal", 0) // 1024
    avail_mb = vals.get("MemAvailable", vals.get("MemFree", 0)) // 1024
    used_mb = max(0, total_mb - avail_mb)
    return total_mb, used_mb

# ------------------------------------------------- 1.2.0 pure helpers
def capture_screen_command(vmrun, vmx_path, out_png):
    """Pure: read-only vmrun captureScreen command (quoted)."""
    return " ".join(shlex.quote(str(x)) for x in
                    [vmrun or "vmrun", "-T", "ws", "captureScreen",
                     vmx_path, out_png])

def thumb_cache_path(vm_id):
    return DATA_DIR / "thumbnails" / f"vm-{int(vm_id)}.png"

def thumbnail_fresh(captured_epoch, ttl_s, now_epoch=None):
    """True if a cached thumbnail is younger than the TTL."""
    if not captured_epoch:
        return False
    now_epoch = now_ts() if now_epoch is None else now_epoch
    return 0 <= (now_epoch - int(captured_epoch)) < max(1, int(ttl_s))

def png_encode(width, height, rgb_rows):
    """Minimal PNG encoder (8-bit RGB). rgb_rows: list of bytes rows."""
    def chunk(tag, data):
        c = struct.pack(">I", len(data)) + tag + data
        return c + struct.pack(">I", zlib.crc32(tag + data) & 0xffffffff)
    raw = b"".join(b"\x00" + row for row in rgb_rows)
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))

def placeholder_png(width=320, height=180):
    """Honest placeholder tile (dark slate, teal border) — no fake screen."""
    rows = []
    for y in range(height):
        row = bytearray()
        for x in range(width):
            border = x < 3 or y < 3 or x >= width - 3 or y >= height - 3
            row += bytes((20, 184, 166) if border else (30, 41, 59))
        rows.append(bytes(row))
    return png_encode(width, height, rows)

def disk_full_trend(samples, min_samples=3, min_span_s=3600):
    """Linear fit of disk-free over time -> forecast dict or None.

    samples: iterable of (epoch, free_gb) or dicts with ts_epoch/
    disk_free_gb. Returns None (honest 'not enough data') unless there
    are >=min_samples spanning >=min_span_s and free space is shrinking.
    """
    pts = []
    for smp in samples or []:
        if isinstance(smp, dict):
            t, free = smp.get("ts_epoch"), smp.get("disk_free_gb")
        else:
            t, free = smp[0], smp[1]
        if t is not None and free is not None:
            pts.append((float(t), float(free)))
    pts.sort()
    if len(pts) < min_samples:
        return None
    span = pts[-1][0] - pts[0][0]
    if span < min_span_s:
        return None
    n = len(pts)
    mt = sum(p[0] for p in pts) / n
    mf = sum(p[1] for p in pts) / n
    denom = sum((p[0] - mt) ** 2 for p in pts)
    if denom == 0:
        return None
    slope = sum((p[0] - mt) * (p[1] - mf) for p in pts) / denom  # GB/sec
    if slope >= 0:
        return {"days": None, "rate_gb_per_day": round(-slope * 86400, 3),
                "samples": n, "span_days": round(span / 86400, 2),
                "free_gb": pts[-1][1], "shrinking": False}
    rate = -slope * 86400
    days = pts[-1][1] / rate if rate > 0 else None
    return {"days": round(days, 1) if days is not None else None,
            "rate_gb_per_day": round(rate, 3), "samples": n,
            "span_days": round(span / 86400, 2),
            "free_gb": pts[-1][1], "shrinking": True}

def trend_text(trend):
    if not trend:
        return "insufficient history yet"
    if not trend.get("shrinking"):
        return "free space stable or growing"
    return f"disk full in ~{trend['days']} days at current rate"

def validate_template_deploy(body, source):
    """Pure validation for deploy-from-template. Returns clean dict."""
    body = body or {}
    if not source or not source.get("template"):
        raise ApiError(400, "Source VM is not marked as a template — "
                            "mark it as a template first")
    name = str(body.get("name") or "").strip()
    if not valid_vm_name(name):
        raise ApiError(400, "Invalid VM name for the deployed VM")
    mode = str(body.get("mode") or body.get("clone_mode")
               or body.get("clone_type") or "full").lower()
    if mode not in ("full", "linked"):
        raise ApiError(400, "Deploy mode must be full or linked")
    tags = body.get("tags") or []
    if isinstance(tags, str):
        tags = [t.strip() for t in tags.split(",") if t.strip()]
    notes = str(body.get("customisation_notes")
                or body.get("customization_notes")
                or body.get("deploy_notes") or "")[:2000]
    net = validate_network_spec(body.get("network"), body.get("vmnet"))
    return {"name": name, "mode": mode,
            "network": net[0] if net else None,
            "vmnet": net[1] if net else "",
            "folder": str(body.get("folder") or source.get("folder") or ""),
            "tags": [str(t)[:40] for t in tags][:20],
            "deploy_notes": notes,
            "start_after": bool(body.get("start_after"))}

_ISO_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._+()-]{0,180}\.iso$", re.I)
def valid_iso_name(name):
    return bool(isinstance(name, str) and _ISO_NAME_RE.match(name)
                and ".." not in name and "/" not in name
                and "\\" not in name)

def iso_dest_path(folder, name):
    if not folder or not posixpath.isabs(folder):
        raise ApiError(400, "ISO folder is not configured as an absolute "
                            "path on the host")
    if not valid_iso_name(name or ""):
        raise ApiError(400, "ISO file name must end in .iso and contain "
                            "only letters, digits, space, . _ + ( ) -")
    return posixpath.join(posixpath.normpath(folder), name)

def check_iso_path(path, folder):
    """An ISO path must live directly under the ISO folder (no escapes)."""
    if not path or not posixpath.isabs(path):
        raise ApiError(400, "ISO path must be absolute")
    if not str(path).lower().endswith(".iso"):
        raise ApiError(400, "Only .iso files are managed here")
    if folder and not path_under(path, folder):
        raise ApiError(400, "ISO path is outside the configured ISO folder")
    if ".." in str(path).split("/"):
        raise ApiError(400, "ISO path must not contain ..")
    return posixpath.normpath(path)

def check_iso_upload(name, size_bytes, max_bytes):
    dest_name = posixpath.basename(str(name or ""))
    if not valid_iso_name(dest_name):
        raise ApiError(400, "Upload must be a .iso file with a safe name")
    if size_bytes is not None:
        if int(size_bytes) <= 0:
            raise ApiError(400, "Upload is empty")
        if int(size_bytes) > int(max_bytes):
            raise ApiError(413, f"ISO is larger than the configured "
                                f"{int(max_bytes)//1073741824} GB upload guard")
    return dest_name

def parse_iso_listing(output):
    """find -printf '%s\\t%T@\\t%p' lines -> [{name,path,size,mtime}]."""
    isos = []
    for line in str(output or "").splitlines():
        parts = line.split("\t", 2)
        if len(parts) != 3 or not parts[2].lower().endswith(".iso"):
            continue
        try:
            mtime = int(float(parts[1]))
        except ValueError:
            mtime = 0
        isos.append({"path": parts[2],
                     "name": posixpath.basename(parts[2]),
                     "size_bytes": int(parts[0]) if parts[0].isdigit() else 0,
                     "modified_at": datetime.fromtimestamp(
                         mtime, timezone.utc).isoformat(timespec="seconds")
                     if mtime else ""})
    isos.sort(key=lambda x: x["name"].lower())
    return isos

def valid_guest_path(path):
    p = str(path or "")
    if not p or "\n" in p or "\r" in p or len(p) > 512:
        return False
    return p.startswith("/") or bool(re.match(r"^[A-Za-z]:[\\\\/]", p))

def guest_op_command(vmrun, vmx_path, username, password, op,
                     program="", args=None, host_path="", guest_path="",
                     wait=True):
    """Pure vmrun guest-operations command construction.

    The guest password is part of the vmrun command line on the host
    (briefly visible in its process list) — callers must never log or
    audit the returned string.
    """
    base = [vmrun or "vmrun", "-T", "ws", "-gu", str(username),
            "-gp", str(password)]
    if op == "run":
        if not program or "\n" in str(program):
            raise ApiError(400, "Guest program is required")
        tail = ["runProgramInGuest", vmx_path]
        if not wait:
            tail.append("-noWait")
        tail.append(str(program))
        tail += [str(a) for a in (args or [])][:32]
    elif op == "copy_in":
        tail = ["copyFileFromHostToGuest", vmx_path, host_path, guest_path]
    elif op == "copy_out":
        tail = ["copyFileFromGuestToHost", vmx_path, guest_path, host_path]
    else:
        raise ValueError(f"unknown guest op: {op}")
    return " ".join(shlex.quote(str(x)) for x in base + tail)

def guest_audit_detail(op, program="", args=None, guest_path="",
                       username=""):
    """Audit-safe detail: truncated, redacted, never any password."""
    if op == "run":
        detail = f"run {program} {' '.join(str(a) for a in (args or []))}"
    else:
        detail = f"{op} {guest_path}"
    return redact_text(detail.strip())[:300] + \
        (f" as guest user {username}" if username else "")

_NIC_TYPES = ("bridged", "nat", "hostonly", "custom")
def parse_nics(kv):
    """ethernetN.* from a parsed .vmx dict -> sorted NIC list."""
    idx = sorted({int(m.group(1)) for k in (kv or {})
                  for m in [re.match(r"ethernet(\d+)\.present$", k)]
                  if m and str(kv[k]).lower() == "true"})
    nics = []
    for i in idx:
        g = lambda key: kv.get(f"ethernet{i}.{key}", "")
        conn = (g("connectiontype") or "nat").lower()
        nics.append({"index": i, "connection_type": conn,
                     "vnet": g("vnet"), "virtual_dev": g("virtualdev"),
                     "address_type": g("addresstype"),
                     "address": g("address") or g("generatedaddress"),
                     "start_connected":
                         g("startconnected").lower() != "false",
                     "label": (f"custom ({g('vnet')})"
                               if conn == "custom" and g("vnet") else conn)})
    return nics

def nic_updates(index, spec, existing=None):
    """Pure .vmx updates to create/edit ethernet<index> from a spec."""
    spec = spec or {}
    conn = str(spec.get("connection_type") or spec.get("network")
               or "nat").lower().replace("host-only", "hostonly")
    if conn not in _NIC_TYPES:
        raise ApiError(400, "connection_type must be bridged, nat, "
                            "hostonly or custom")
    updates = {f"ethernet{index}.present": "TRUE",
               f"ethernet{index}.connectionType": conn}
    if conn == "custom":
        vmnet = normalise_vmnet(spec.get("vnet") or spec.get("vmnet"))
        if not vmnet:
            raise ApiError(400, "vnet is required for custom networking")
        updates[f"ethernet{index}.vnet"] = vmnet
    else:
        updates[f"ethernet{index}.vnet"] = None
    if not existing:
        updates[f"ethernet{index}.virtualDev"] = \
            str(spec.get("virtual_dev") or "e1000e")
        if updates[f"ethernet{index}.virtualDev"] not in \
                ("e1000e", "e1000", "vmxnet3", "vlance"):
            raise ApiError(400, "virtual_dev must be e1000e, e1000, "
                                "vmxnet3 or vlance")
        updates[f"ethernet{index}.addressType"] = "generated"
    if spec.get("start_connected") is not None:
        updates[f"ethernet{index}.startConnected"] = \
            "TRUE" if spec["start_connected"] else "FALSE"
    return updates

def remove_nic_updates(kv, index):
    return {k: None for k in (kv or {})
            if re.match(rf"ethernet{int(index)}\.", k)}

def next_nic_index(kv):
    used = {int(m.group(1)) for k in (kv or {})
            for m in [re.match(r"ethernet(\d+)\.", k)] if m}
    i = 0
    while i in used:
        i += 1
    if i > 9:
        raise ApiError(400, "VM already has the maximum of 10 NICs")
    return i

_DISK_RE = re.compile(r"^(scsi|sata|ide|nvme)(\d+):(\d+)\.filename$")
def parse_disks(kv):
    disks = []
    for k, v in sorted((kv or {}).items()):
        m = _DISK_RE.match(k)
        if not m or not str(v).lower().endswith(".vmdk"):
            continue
        dev = k[:-len(".filename")]
        if str(kv.get(dev + ".present", "true")).lower() == "false":
            continue
        disks.append({"device": dev, "controller": m.group(1),
                      "bus": int(m.group(2)), "unit": int(m.group(3)),
                      "file": v})
    return disks

def parse_cdroms(kv):
    cds = []
    for k, v in sorted((kv or {}).items()):
        m = re.match(r"^(ide|sata|scsi)(\d+):(\d+)\.devicetype$", k)
        if m and "cdrom" in str(v).lower():
            dev = k[:-len(".devicetype")]
            cds.append({"device": dev, "file": kv.get(dev + ".filename", ""),
                        "device_type": v,
                        "start_connected": kv.get(
                            dev + ".startconnected", "").lower() == "true"})
    return cds

def cdrom_updates(device, iso_path):
    """Attach (iso_path) or detach (None/'') a CD/DVD device."""
    if iso_path:
        return {f"{device}.present": "TRUE",
                f"{device}.fileName": iso_path,
                f"{device}.deviceType": "cdrom-image",
                f"{device}.startConnected": "TRUE",
                f"{device}.autodetect": None}
    return {f"{device}.fileName": None,
            f"{device}.deviceType": "cdrom-raw",
            f"{device}.autodetect": "TRUE",
            f"{device}.startConnected": "FALSE"}

def next_disk_device(kv, controller="scsi"):
    used = {(d["bus"], d["unit"]) for d in parse_disks(kv)
            if d["controller"] == controller}
    used |= {(int(m.group(1)), int(m.group(2)))
             for k in (kv or {})
             for m in [re.match(rf"{controller}(\d+):(\d+)\.", k)] if m}
    for unit in range(0, 16):
        if unit == 7 and controller == "scsi":
            continue
        if (0, unit) not in used:
            return f"{controller}0:{unit}"
    raise ApiError(400, f"No free {controller} slot for another disk")

def add_disk_updates(device, filename):
    controller = re.match(r"^([a-z]+)", device).group(1)
    updates = {f"{controller}0.present": "TRUE",
               f"{device}.present": "TRUE",
               f"{device}.fileName": filename}
    if controller == "scsi":
        updates["scsi0.virtualDev"] = "lsilogic"
    return updates

def remove_disk_updates(kv, device):
    return {k: None for k in (kv or {}) if k.startswith(device + ".")}

def vdisk_create_command(vdisk, path, size_gb):
    return " ".join(shlex.quote(str(x)) for x in
                    [vdisk, "-c", "-s", f"{int(size_gb)}GB", "-a",
                     "lsilogic", "-t", "0", path])

def vdisk_expand_command(vdisk, path, new_size_gb, current_gb=None):
    new_size_gb = int(new_size_gb)
    if current_gb is not None and new_size_gb <= float(current_gb):
        raise ApiError(400, "Disk resize only grows: new size must be "
                            f"larger than the current {current_gb} GB")
    return " ".join(shlex.quote(str(x)) for x in
                    [vdisk, "-x", f"{new_size_gb}GB", path])

def parse_ps_vmware(output, vmx_paths):
    """`ps -eo pcpu,rss,args` -> {vmx_path: {cpu_pct, mem_used_mb}}.

    Best-effort: a vmware-vmx process whose args mention the .vmx path.
    """
    out = {}
    for line in str(output or "").splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) < 3 or "vmware-vmx" not in parts[2]:
            continue
        try:
            cpu, rss_kb = float(parts[0]), int(parts[1])
        except ValueError:
            continue
        for path in vmx_paths or []:
            if path in parts[2]:
                out[path] = {"cpu_pct": round(cpu, 1),
                             "mem_used_mb": rss_kb // 1024}
    return out


# ------------------------------------------------------------------ reports
def _vm_matches(vm, filters):
    f = filters or {}
    if f.get("state") and vm.get("state") != f["state"]:
        return False
    if f.get("folder") and vm.get("folder") != f["folder"]:
        return False
    if f.get("owner") and vm.get("owner") != f["owner"]:
        return False
    if f.get("tag") and f["tag"] not in (vm.get("tags") or []):
        return False
    if f.get("host_id") and str(vm.get("host_id") or 1) != str(f["host_id"]):
        return False
    if f.get("vm") and str(f["vm"]).lower() not in str(
            vm.get("name", "")).lower():
        return False
    if f.get("q"):
        hay = " ".join(str(vm.get(k, "")) for k in
                       ("name", "guest_os", "ip", "owner", "folder", "vmx_path"))
        hay += " " + " ".join(vm.get("tags") or [])
        if str(f["q"]).lower() not in hay.lower():
            return False
    return True

def build_report(template, vms=None, host=None, audit=None, filters=None,
                 hosts=None, trends=None, alerts=None, backups=None,
                 samples=None, options=None, patch=None):
    """Pure report builder from already-loaded rows (dicts)."""
    vms = [v for v in (vms or []) if _vm_matches(v, filters)]
    host = host or {}
    audit = audit or []
    f = filters or {}
    if f.get("from"):
        audit = [a for a in audit if (a.get("ts") or "") >= f["from"]]
    if f.get("to"):
        audit = [a for a in audit if (a.get("ts") or "") <= f["to"]]
    if f.get("user"):
        audit = [a for a in audit if f["user"].lower()
                 in (a.get("username") or "").lower()]
    if f.get("action"):
        audit = [a for a in audit if f["action"].lower()
                 in (a.get("action") or "").lower()]
    if f.get("vm"):
        audit = [a for a in audit if f["vm"].lower()
                 in (a.get("obj") or "").lower()]
    title = REPORT_TEMPLATES.get(template, template)
    if template == "inventory":
        columns = ["Name", "Host", "State", "Guest OS", "IP", "vCPUs",
                   "RAM MB", "Disk GB", "Network", "Folder", "Owner", "Tags",
                   "Critical", "Template", "Snapshots", "Health", "Missing"]
        host_names = {h.get("id"): (h.get("name") or h.get("address", ""))
                      for h in (hosts or ([host] if host else []))}
        rows = [[v["name"],
                 host_names.get(v.get("host_id") or 1, v.get("host_id") or 1),
                 v["state"], v.get("guest_os", ""), v.get("ip", ""),
                 v.get("vcpus", 0), v.get("ram_mb", 0), v.get("disk_gb", 0),
                 v.get("network", ""), v.get("folder", ""), v.get("owner", ""),
                 ",".join(v.get("tags") or []),
                 "yes" if v.get("critical") else "no",
                 "yes" if v.get("template") else "no",
                 v.get("snapshot_count", 0), v.get("health", ""),
                 "yes" if v.get("missing") else "no"] for v in vms]
        summary = {"total": len(vms),
                   "running": sum(1 for v in vms if v["state"] == "running"),
                   "stopped": sum(1 for v in vms if v["state"] == "stopped"),
                   "critical": sum(1 for v in vms if v.get("critical")),
                   "templates": sum(1 for v in vms if v.get("template")),
                   "snapshots": sum(v.get("snapshot_count", 0) for v in vms)}
    elif template == "host_capacity":
        columns = ["Metric", "Value"]
        running = [v for v in vms if v["state"] == "running"]
        rows = []
        for h in (hosts or [host]):
            hvms = [v for v in vms
                    if str(v.get("host_id") or 1) == str(h.get("id") or 1)]
            rows += [
                [f"Host {h.get('name') or h.get('address','')}",
                 h.get("address", "")],
                ["  State", h.get("state", "")],
                ["  Workstation version", h.get("workstation_version", "")],
                ["  CPU %", h.get("cpu_pct", 0)],
                ["  Memory %", h.get("mem_pct", 0)],
                ["  Disk %", h.get("disk_pct", 0)],
                ["  Disk free GB", h.get("disk_free_gb", 0)],
                ["  Capacity trend",
                 trend_text((trends or {}).get(h.get("id") or 1))
                 if trends is not None else "insufficient history yet"],
                ["  Uptime seconds", h.get("uptime_s", 0)],
                ["  VMs", len(hvms)],
                ["  VMs running",
                 sum(1 for v in hvms if v["state"] == "running")],
            ]
        rows += [
            ["Host (primary)", host.get("address", "")],
            ["State", host.get("state", "")],
            ["Workstation version", host.get("workstation_version", "")],
            ["CPU %", host.get("cpu_pct", 0)],
            ["Memory total MB", host.get("mem_total_mb", 0)],
            ["Memory used MB", host.get("mem_used_mb", 0)],
            ["Memory %", host.get("mem_pct", 0)],
            ["Disk total GB", host.get("disk_total_gb", 0)],
            ["Disk free GB", host.get("disk_free_gb", 0)],
            ["Disk %", host.get("disk_pct", 0)],
            ["Uptime seconds", host.get("uptime_s", 0)],
            ["VMs total", len(vms)],
            ["VMs running", len(running)],
            ["Allocated vCPUs (all)", sum(v.get("vcpus", 0) for v in vms)],
            ["Allocated vCPUs (running)", sum(v.get("vcpus", 0) for v in running)],
            ["Allocated RAM MB (all)", sum(v.get("ram_mb", 0) for v in vms)],
            ["Allocated RAM MB (running)", sum(v.get("ram_mb", 0) for v in running)],
            ["Allocated disk GB (all)", round(sum(v.get("disk_gb", 0) for v in vms), 1)],
        ]
        summary = {"vms": len(vms), "running": len(running),
                   "mem_pct": host.get("mem_pct", 0),
                   "disk_pct": host.get("disk_pct", 0)}
    elif template == "capacity_trend":
        columns = ["Host", "Disk %", "Disk free GB", "Disk total GB",
                   "Trend", "Shrink rate GB/day", "Samples", "Span days"]
        rows = []
        for h in (hosts or [host]):
            tr = (trends or {}).get(h.get("id") or 1)
            rows.append([h.get("name") or h.get("address", ""),
                         h.get("disk_pct", 0), h.get("disk_free_gb", 0),
                         h.get("disk_total_gb", 0), trend_text(tr),
                         tr.get("rate_gb_per_day", "") if tr else "",
                         tr.get("samples", 0) if tr else 0,
                         tr.get("span_days", 0) if tr else 0])
        summary = {"hosts": len(rows),
                   "note": "Forecast needs >=3 samples over >=1 hour and "
                           "shrinking free space; otherwise it honestly "
                           "reports insufficient history."}
    elif template == "chargeback":
        columns = ["Group", "VMs", "Running", "vCPUs", "RAM GB",
                   "Disk GB", "Powered-on hours est.", "Monthly cost"]
        grouped = chargeback_rows(vms, {"vcpu": 0, "ram_gb": 0,
                                        "disk_gb": 0}, "owner")
        rows = [[g["group"], g["vms"], g["running"], g["vcpus"],
                 g["ram_gb"], g["disk_gb"], g["powered_on_hours_est"],
                 g["monthly_cost"]] for g in grouped]
        report_groups = grouped
        summary = {"groups": len(rows), "vms": len(vms),
                   "note": "Set cost rates and use the Chargeback "
                           "report for priced, grouped output."}
    elif template == "snapshot_age":
        columns = ["VM", "State", "Snapshot count", "Snapshots", "Critical"]
        with_snaps = [v for v in vms if v.get("snapshot_count")]
        rows = [[v["name"], v["state"], v.get("snapshot_count", 0),
                 ", ".join(s.get("name", "") for s in (v.get("snapshots") or [])),
                 "yes" if v.get("critical") else "no"] for v in with_snaps]
        summary = {"total_snapshots": sum(v.get("snapshot_count", 0) for v in vms),
                   "vms_with_snapshots": len(with_snaps),
                   "note": "vmrun does not expose snapshot creation dates; "
                           "names and counts only."}
    elif template == "user_activity":
        columns = ["Username", "Action", "Count", "Last seen"]
        agg = {}
        for a in audit:
            key = (a.get("username", ""), a.get("action", ""))
            agg.setdefault(key, [0, ""])
            agg[key][0] += 1
            agg[key][1] = max(agg[key][1], a.get("ts", ""))
        rows = [[u, act, n, last] for (u, act), (n, last) in sorted(agg.items())]
        summary = {"events": len(audit), "users": len({a.get("username") for a in audit})}
    elif template == "power_events":
        columns = ["Time", "User", "Action", "VM / object", "Detail"]
        events = [a for a in audit
                  if str(a.get("action", "")).startswith(("vm.", "snapshot."))]
        rows = [[a.get("ts", ""), a.get("username", ""), a.get("action", ""),
                 a.get("obj", ""), a.get("detail", "")] for a in events]
        summary = {"events": len(events)}
    elif template == "patch_compliance":
        columns = ["VM", "Folder", "Owner", "State", "OS", "Version",
                   "RAG", "Pending", "Security", "Reboot pending",
                   "Last patch", "Last checked", "EOL", "Waiver", "Detail"]
        prows = patch or []
        vm_by_id = {v.get("id"): v for v in vms}
        rows = []
        for r in prows:
            v = vm_by_id.get(r.get("vm_id"), {})
            if filters and not _vm_matches(v, filters):
                continue
            rows.append([r.get("vm_name") or v.get("name", ""),
                         v.get("folder", ""), v.get("owner", ""),
                         v.get("state", ""),
                         r.get("os_name", ""), r.get("os_version", ""),
                         r.get("rag", "unknown"), r.get("pending_count", 0),
                         r.get("security_count", 0),
                         "yes" if r.get("reboot_pending") else "no",
                         r.get("last_patch_at", ""),
                         r.get("last_checked_at", ""),
                         r.get("eol_date", "") or r.get("eol_status", ""),
                         r.get("waiver_until", ""),
                         r.get("detail", "") or r.get("error", "")])
        rag_counts = {}
        for r in prows:
            rag_counts[r.get("rag", "unknown")] = rag_counts.get(
                r.get("rag", "unknown"), 0) + 1
        total = len(rows)
        summary = {"vms": total, "rag": rag_counts,
                   "compliant_pct": round(100 * rag_counts.get("green", 0)
                                          / total) if total else 0,
                   "pending_total": sum(int(r.get("pending_count") or 0)
                                        for r in prows),
                   "security_total": sum(int(r.get("security_count") or 0)
                                         for r in prows),
                   "note": "Unknown means no vault credentials, VM off, "
                           "or guest unreachable — never assumed patched."}
        report_patch = prows
    else:
        raise ApiError(400, f"unknown report template: {template}")
    report = {"template": template, "title": title,
              "groups": locals().get("report_groups"),
              "patch": locals().get("report_patch"),
              "generated_at": now_iso(), "columns": columns, "rows": rows,
              "summary": summary}
    return enrich_report(report, vms=vms,
                         hosts=hosts or ([host] if host else []),
                         audit=audit, alerts=alerts, backups=backups,
                         samples=samples, options=options,
                         patch=patch)

# ------------------------------------------------- enterprise reports (1.8.0)
REPORT_PALETTES = {
    "vibrant": ["#14b8a6", "#38bdf8", "#a78bfa", "#f472b6", "#fbbf24",
                "#34d399", "#fb7185", "#60a5fa", "#facc15", "#2dd4bf"],
    "teal": ["#0d9488", "#14b8a6", "#2dd4bf", "#0891b2", "#22d3ee",
             "#0f766e", "#5eead4", "#0369a1", "#34d399", "#67e8f9"],
    "violet": ["#8b5cf6", "#a78bfa", "#ec4899", "#6366f1", "#d946ef",
               "#38bdf8", "#f472b6", "#818cf8", "#c084fc", "#22d3ee"],
    "corporate": ["#2563eb", "#0d9488", "#64748b", "#f59e0b", "#dc2626",
                  "#7c3aed", "#0891b2", "#16a34a", "#475569", "#ea580c"],
    "sunset": ["#f97316", "#ef4444", "#ec4899", "#f59e0b", "#8b5cf6",
               "#06b6d4", "#84cc16", "#eab308", "#fb7185", "#14b8a6"],
}
REPORT_THEMES = {
    "midnight-teal": {"bg": "#0f172a", "surface": "#1e293b",
                      "muted_surface": "#16233a", "text": "#f1f5f9",
                      "muted": "#94a3b8", "border": "#334155",
                      "accent": "#14b8a6", "on_accent": "#042f2e",
                      "dark": True},
    "daylight": {"bg": "#ffffff", "surface": "#f8fafc",
                 "muted_surface": "#eef4f7", "text": "#0f172a",
                 "muted": "#52657a", "border": "#d7e1ea",
                 "accent": "#0d9488", "on_accent": "#ffffff",
                 "dark": False},
    "graphite-violet": {"bg": "#111827", "surface": "#1f2937",
                        "muted_surface": "#182234", "text": "#f9fafb",
                        "muted": "#9ca3af", "border": "#374151",
                        "accent": "#8b5cf6", "on_accent": "#ffffff",
                        "dark": True},
    "corporate-light": {"bg": "#ffffff", "surface": "#f4f7fb",
                        "muted_surface": "#e8eef7", "text": "#14213d",
                        "muted": "#5b6b82", "border": "#ccd8e8",
                        "accent": "#2563eb", "on_accent": "#ffffff",
                        "dark": False},
}
REPORT_SECTIONS = ("cover", "toc", "summary", "charts", "operations",
                   "insights", "table")
_STATE_COLORS = {"running": "#22c55e", "stopped": "#64748b",
                 "suspended": "#f59e0b", "paused": "#38bdf8",
                 "critical": "#ef4444", "warning": "#f59e0b",
                 "info": "#38bdf8", "active": "#ef4444",
                 "acknowledged": "#f59e0b", "resolved": "#22c55e",
                 "complete": "#22c55e", "success": "#22c55e",
                 "failed": "#ef4444", "running ": "#38bdf8"}

def normalize_report_options(options=None, template="inventory"):
    """Validate/clamp report-builder options. Pure; unknown values fall
    back to enterprise defaults rather than failing an export."""
    o = options if isinstance(options, dict) else {}
    def pick(key, allowed, default):
        v = str(o.get(key) or default)
        return v if v in allowed else default
    def text(key, default="", limit=90):
        v = re.sub(r"\s+", " ", str(o.get(key) or "")).strip()
        return (v or default)[:limit]
    sections_in = o.get("sections") if isinstance(o.get("sections"), dict) else {}
    sections = {k: bool(sections_in.get(k, True)) for k in REPORT_SECTIONS}
    accent = str(o.get("accent") or "").strip()
    if not re.fullmatch(r"#[0-9a-fA-F]{6}", accent):
        accent = ""
    return {
        "title": text("title", REPORT_TEMPLATES.get(template, "MosVM report")),
        "company": text("company", "MosVM", 60),
        "logo_text": text("logo_text", "MosVM", 32),
        "show_logo": bool(o.get("show_logo", True)),
        "footer": text("footer", "MosVM enterprise report", 90),
        "theme": pick("theme", REPORT_THEMES, "midnight-teal"),
        "palette": pick("palette", REPORT_PALETTES, "vibrant"),
        "accent": accent,
        "page_size": pick("page_size", ("A4", "Letter", "A3"), "A4"),
        "orientation": pick("orientation",
                            ("auto", "portrait", "landscape"), "auto"),
        "chart_style": pick("chart_style",
                            ("auto", "bar", "donut", "line", "area"), "auto"),
        "density": pick("density", ("comfortable", "compact"), "comfortable"),
        "sections": sections,
    }

def _rep_num(v):
    try:
        return float(v or 0)
    except Exception:
        return 0.0

def _rep_fmt(v, unit=""):
    n = _rep_num(v)
    if abs(n) >= 1000:
        s = f"{n:,.0f}"
    elif float(n).is_integer():
        s = f"{n:,.0f}"
    else:
        s = f"{n:,.1f}"
    return s + (f" {unit}" if unit else "")

def _count_by(items, key, limit=10):
    counts = {}
    for it in items or []:
        k = str(key(it) or "Unassigned").strip() or "Unassigned"
        counts[k] = counts.get(k, 0) + 1
    return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0].lower()))[:limit]

def _sum_by(items, key, value, limit=10):
    totals = {}
    for it in items or []:
        k = str(key(it) or "Unassigned").strip() or "Unassigned"
        totals[k] = totals.get(k, 0) + _rep_num(value(it))
    return sorted(totals.items(), key=lambda kv: (-kv[1], kv[0].lower()))[:limit]

def _chart(cid, title, ctype, labels, series, unit="", group="charts",
           note="", colors=None):
    labels = [str(x) for x in labels]
    clean = []
    for s in series:
        vals = [round(_rep_num(v), 3) for v in (s.get("values") or [])]
        vals = (vals + [0] * len(labels))[:len(labels)]
        clean.append({"name": str(s.get("name") or title), "values": vals})
    if not labels or not clean or all(
            all(v == 0 for v in s["values"]) for s in clean):
        return None
    out = {"id": cid, "title": title, "type": ctype, "labels": labels,
           "series": clean, "unit": unit, "group": group, "note": note}
    if colors:
        out["colors"] = colors
    return out

def _pairs_chart(cid, title, pairs, ctype="bar", unit="", group="charts",
                 series_name=None, semantic=False):
    if not pairs:
        return None
    colors = None
    if semantic:
        colors = [_STATE_COLORS.get(str(k).lower()) for k, _ in pairs]
        if not any(colors):
            colors = None
    return _chart(cid, title, ctype, [k for k, _ in pairs],
                  [{"name": series_name or title,
                    "values": [v for _, v in pairs]}],
                  unit=unit, group=group, colors=colors)

def _downsample(rows, limit=42):
    rows = list(rows or [])
    if len(rows) <= limit:
        return rows
    step = (len(rows) - 1) / float(limit - 1)
    return [rows[round(i * step)] for i in range(limit)]

def _report_charts(report, vms, hosts, audit, alerts, backups, samples,
                   patch=None):
    template = report.get("template")
    charts = []
    def add(c):
        if c:
            charts.append(c)
    host_names = {h.get("id"): (h.get("name") or h.get("address") or
                                f"Host {h.get('id')}")
                  for h in hosts}
    if template in ("inventory", "host_capacity", "capacity_trend",
                    "snapshot_age", "chargeback"):
        add(_pairs_chart("vm-state", "VMs by state",
                         _count_by(vms, lambda v: v.get("state")),
                         "donut", semantic=True))
    if template == "inventory":
        add(_pairs_chart("vm-folder", "VMs by folder",
                         _count_by(vms, lambda v: v.get("folder"))))
        add(_pairs_chart("vm-host", "VMs by host",
                         _count_by(vms, lambda v: host_names.get(
                             v.get("host_id") or 1, v.get("host_id") or 1))))
        add(_pairs_chart("vm-owner", "VMs by owner",
                         _count_by(vms, lambda v: v.get("owner"))))
        add(_pairs_chart("vm-disk-folder", "Allocated disk by folder",
                         _sum_by(vms, lambda v: v.get("folder"),
                                 lambda v: v.get("disk_gb")), unit="GB"))
        add(_pairs_chart("vm-snapshots", "Snapshots by VM (top 10)",
                         _sum_by([v for v in vms if v.get("snapshot_count")],
                                 lambda v: v.get("name"),
                                 lambda v: v.get("snapshot_count"))))
    if template in ("host_capacity", "capacity_trend"):
        labels = [h.get("name") or h.get("address") or "Host" for h in hosts]
        add(_chart("host-utilisation", "Host utilisation", "bar", labels, [
            {"name": "CPU", "values": [h.get("cpu_pct") for h in hosts]},
            {"name": "Memory", "values": [h.get("mem_pct") for h in hosts]},
            {"name": "Disk", "values": [h.get("disk_pct") for h in hosts]}],
            unit="%"))
        add(_chart("host-disk", "Datastore capacity", "bar", labels, [
            {"name": "Used GB",
             "values": [max(0, _rep_num(h.get("disk_total_gb")) -
                            _rep_num(h.get("disk_free_gb"))) for h in hosts]},
            {"name": "Free GB",
             "values": [h.get("disk_free_gb") for h in hosts]}], unit="GB"))
        add(_pairs_chart("allocated-vcpu", "Allocated vCPUs by folder",
                         _sum_by(vms, lambda v: v.get("folder"),
                                 lambda v: v.get("vcpus"))))
    if samples:
        rows = _downsample(samples)
        labels = [str(r.get("ts") or "")[5:16].replace("T", " ")
                  for r in rows]
        add(_chart("capacity-history", "Disk free history", "area", labels,
                   [{"name": "Disk free",
                     "values": [r.get("disk_free_gb") for r in rows]}],
                   unit="GB", note="Recorded host samples"))
        add(_chart("utilisation-history", "CPU / memory / disk history",
                   "line", labels, [
                       {"name": "CPU %",
                        "values": [r.get("cpu_pct") for r in rows]},
                       {"name": "Memory %",
                        "values": [r.get("mem_pct") for r in rows]},
                       {"name": "Disk %",
                        "values": [r.get("disk_pct") for r in rows]}],
                   unit="%", note="Recorded host samples"))
    if template == "snapshot_age":
        add(_pairs_chart("snapshot-vm", "Snapshots by VM (top 10)",
                         _sum_by(vms, lambda v: v.get("name"),
                                 lambda v: v.get("snapshot_count"))))
        with_s = sum(1 for v in vms if v.get("snapshot_count"))
        add(_pairs_chart("snapshot-coverage", "Snapshot coverage",
                         [("With snapshots", with_s),
                          ("Without snapshots", max(0, len(vms) - with_s))],
                         "donut"))
        add(_pairs_chart("snapshot-folder", "Snapshots by folder",
                         _sum_by(vms, lambda v: v.get("folder"),
                                 lambda v: v.get("snapshot_count"))))
    if template == "user_activity":
        add(_pairs_chart("audit-user", "Events by user",
                         _count_by(audit, lambda a: a.get("username"))))
        add(_pairs_chart("audit-action", "Events by action",
                         _count_by(audit, lambda a: a.get("action")),
                         "donut"))
        add(_pairs_chart("audit-day", "Events by day",
                         sorted(_count_by(audit, lambda a: str(
                             a.get("ts") or "")[:10], limit=31)),
                         "line"))
    if template == "power_events":
        events = [a for a in audit if str(a.get("action", "")).startswith(
            ("vm.", "snapshot."))]
        add(_pairs_chart("power-action", "Power events by action",
                         _count_by(events, lambda a: a.get("action")),
                         "donut"))
        add(_pairs_chart("power-user", "Power events by user",
                         _count_by(events, lambda a: a.get("username"))))
        add(_pairs_chart("power-day", "Power events by day",
                         sorted(_count_by(events, lambda a: str(
                             a.get("ts") or "")[:10], limit=31)), "area"))
    if template == "chargeback":
        groups = report.get("groups") or []
        cur = (report.get("rates") or {}).get("currency") or ""
        add(_pairs_chart("chargeback-cost", "Monthly cost by group",
                         [(g.get("group"), g.get("monthly_cost"))
                          for g in groups], unit=cur))
        add(_pairs_chart("chargeback-share", "Cost share",
                         [(g.get("group"), g.get("monthly_cost"))
                          for g in groups], "donut", unit=cur))
        labels = [g.get("group") for g in groups]
        add(_chart("chargeback-resources", "Resources by group", "bar",
                   labels, [
                       {"name": "vCPUs",
                        "values": [g.get("vcpus") for g in groups]},
                       {"name": "RAM GB",
                        "values": [g.get("ram_gb") for g in groups]},
                       {"name": "Disk GB",
                        "values": [g.get("disk_gb") for g in groups]}]))
        add(_pairs_chart("chargeback-vms", "VMs by group",
                         [(g.get("group"), g.get("vms")) for g in groups]))
    if template == "patch_compliance":
        prows = patch or []
        add(_pairs_chart("patch-rag", "Patch RAG status",
                         _count_by(prows, lambda r: r.get("rag")),
                         "donut", semantic=True))
        add(_pairs_chart("patch-pending-vm", "Pending updates by VM",
                         _sum_by(prows, lambda r: r.get("vm_name"),
                                 lambda r: r.get("pending_count"))))
        add(_pairs_chart("patch-security-vm", "Security updates by VM",
                         _sum_by(prows, lambda r: r.get("vm_name"),
                                 lambda r: r.get("security_count"))))
        add(_pairs_chart("patch-os", "Guests by OS",
                         _count_by(prows, lambda r: r.get("os_name")),
                         "donut"))
        add(_pairs_chart("patch-eol", "End-of-life status",
                         _count_by(prows, lambda r: r.get("eol_status")),
                         "donut", semantic=True))
    # Operations charts (separately toggleable section).
    if alerts:
        add(_pairs_chart("alert-severity", "Alerts by severity",
                         _count_by(alerts, lambda a: a.get("severity")),
                         "donut", group="operations", semantic=True))
        add(_pairs_chart("alert-status", "Alerts by status",
                         _count_by(alerts, lambda a: a.get("status")),
                         group="operations", semantic=True))
        add(_pairs_chart("alert-category", "Alerts by category",
                         _count_by(alerts, lambda a: a.get("category")),
                         group="operations"))
    if backups:
        add(_pairs_chart("backup-status", "Backups by status",
                         _count_by(backups, lambda b: b.get("status")),
                         "donut", group="operations", semantic=True))
        add(_pairs_chart("backup-size", "Backup size by VM (GB)",
                         _sum_by(backups, lambda b: b.get("vm_name"),
                                 lambda b: _rep_num(b.get("size_bytes")) /
                                 1073741824.0), unit="GB",
                         group="operations"))
    return charts

def _apply_chart_style(charts, style):
    if style == "auto":
        return charts
    for c in charts:
        single = len(c.get("series") or []) == 1
        if style in ("bar", "donut") and c["type"] in ("bar", "donut") and single:
            c["type"] = style
        elif style in ("line", "area") and c["type"] in ("line", "area"):
            c["type"] = style
        elif style == "bar" and c["type"] in ("line", "area"):
            c["type"] = "bar"
    return charts

def enrich_report(report, vms=None, hosts=None, audit=None, alerts=None,
                  backups=None, samples=None, options=None, patch=None):
    """Attach KPI cards, chart specs, insights and builder options."""
    vms, hosts, audit = vms or [], hosts or [], audit or []
    alerts, backups, samples = alerts or [], backups or [], samples or []
    opts = normalize_report_options(options or report.get("options"),
                                    report.get("template", "inventory"))
    report["options"] = opts
    report["display_title"] = opts["title"]
    summary = report.get("summary") or {}
    running = sum(1 for v in vms if v.get("state") == "running")
    kpis = []
    def kpi(label, value, detail=""):
        kpis.append({"label": label, "value": str(value), "detail": detail})
    if vms:
        kpi("Virtual machines", len(vms),
            f"{running} running ({round(100 * running / len(vms))}%)")
        kpi("Allocated vCPUs", sum(int(_rep_num(v.get("vcpus"))) for v in vms))
        kpi("Allocated RAM",
            _rep_fmt(sum(_rep_num(v.get("ram_mb")) for v in vms) / 1024, "GB"))
        kpi("Allocated disk",
            _rep_fmt(sum(_rep_num(v.get("disk_gb")) for v in vms), "GB"))
        kpi("Snapshots", sum(int(_rep_num(v.get("snapshot_count")))
                             for v in vms))
        kpi("Critical VMs", sum(1 for v in vms if v.get("critical")))
    for h in hosts[:2]:
        name = h.get("name") or h.get("address") or "Host"
        kpi(f"{name} disk", f"{_rep_fmt(h.get('disk_pct'))}%",
            f"{_rep_fmt(h.get('disk_free_gb'), 'GB')} free")
        kpi(f"{name} memory", f"{_rep_fmt(h.get('mem_pct'))}%",
            f"CPU {_rep_fmt(h.get('cpu_pct'))}%")
    if alerts:
        kpi("Active alerts",
            sum(1 for a in alerts if a.get("status") == "active"),
            f"{len(alerts)} recorded")
    if backups:
        kpi("Backup sets", len(backups),
            _rep_fmt(sum(_rep_num(b.get("size_bytes")) for b in backups) /
                     1073741824.0, "GB"))
    if report.get("template") == "patch_compliance":
        prows = patch or report.get("patch") or []
        rag = summary.get("rag") or {}
        kpi("Compliant", f"{summary.get('compliant_pct', 0)}%",
            f"{rag.get('green', 0)} green of {len(prows)}")
        kpi("Red / overdue", rag.get("red", 0))
        kpi("Amber", rag.get("amber", 0))
        kpi("Unknown", rag.get("unknown", 0),
            "no credentials / off / unreachable")
        kpi("Pending updates", summary.get("pending_total", 0),
            f"{summary.get('security_total', 0)} security")
    if report.get("template") == "chargeback":
        kpi("Monthly total",
            f"{summary.get('currency', '')} "
            f"{_rep_fmt(summary.get('monthly_total'))}".strip())
    if not kpis:
        for k, v in list(summary.items())[:6]:
            if not isinstance(v, (dict, list)):
                kpis.append({"label": str(k).replace("_", " ").title(),
                             "value": str(v), "detail": ""})
    report["kpis"] = kpis[:8]
    report["charts"] = _apply_chart_style(
        _report_charts(report, vms, hosts, audit, alerts, backups, samples,
                       patch or report.get("patch")),
        opts["chart_style"])
    insights = []
    if vms:
        insights.append(
            f"{running} of {len(vms)} VMs are running "
            f"({round(100 * running / len(vms))}%); "
            f"{sum(1 for v in vms if v.get('critical'))} are marked critical "
            f"and {sum(1 for v in vms if v.get('missing'))} are missing.")
        folders = _count_by(vms, lambda v: v.get("folder"), 1)
        if folders:
            insights.append(f"Largest folder is {folders[0][0]} with "
                            f"{folders[0][1]} VM(s).")
        snap_total = sum(int(_rep_num(v.get("snapshot_count"))) for v in vms)
        if snap_total:
            top = max(vms, key=lambda v: _rep_num(v.get("snapshot_count")))
            insights.append(f"{snap_total} snapshots are recorded; the "
                            f"largest holder is {top.get('name')} "
                            f"({top.get('snapshot_count')}).")
    for h in hosts:
        if _rep_num(h.get("disk_pct")) >= 90:
            insights.append(
                f"Capacity warning: {h.get('name') or h.get('address')} "
                f"datastore is {_rep_fmt(h.get('disk_pct'))}% full with "
                f"{_rep_fmt(h.get('disk_free_gb'), 'GB')} free.")
        if _rep_num(h.get("mem_pct")) >= 85:
            insights.append(
                f"Memory pressure: {h.get('name') or h.get('address')} "
                f"is at {_rep_fmt(h.get('mem_pct'))}% memory utilisation.")
    active_alerts = [a for a in alerts if a.get("status") == "active"]
    if active_alerts:
        crit = sum(1 for a in active_alerts
                   if a.get("severity") == "critical")
        insights.append(f"{len(active_alerts)} alert(s) are active"
                        + (f", including {crit} critical." if crit else "."))
    if backups:
        failed = sum(1 for b in backups if b.get("status") == "failed")
        insights.append(f"{len(backups)} backup set(s) are catalogued"
                        + (f"; {failed} are marked failed." if failed
                           else "; none are marked failed."))
    if audit:
        top_action = _count_by(audit, lambda a: a.get("action"), 1)
        if top_action:
            insights.append(f"Most frequent audited action is "
                            f"{top_action[0][0]} ({top_action[0][1]} events).")
    if summary.get("note"):
        insights.append(str(summary["note"]))
    if summary.get("hours_note"):
        insights.append(str(summary["hours_note"]))
    report["insights"] = insights
    return report

def report_csv(report):
    buf = io.StringIO()
    w = csv.writer(buf)
    opts = normalize_report_options(report.get("options"),
                                    report.get("template", "inventory"))
    w.writerow([f"{opts['company']} — {opts['title']}"])
    w.writerow([f"Generated: {report['generated_at']}"])
    w.writerow([])
    if report.get("kpis"):
        w.writerow(["KPI", "Value", "Detail"])
        for k in report["kpis"]:
            w.writerow([k["label"], k["value"], k["detail"]])
        w.writerow([])
    w.writerow(report["columns"])
    w.writerows(report["rows"])
    return buf.getvalue()

# ------------------------------------------------------------ PDF engine
def _hex_rgb(value, fallback="#14b8a6"):
    v = str(value or fallback).lstrip("#")
    if not re.fullmatch(r"[0-9a-fA-F]{6}", v):
        v = fallback.lstrip("#")
    return tuple(int(v[i:i + 2], 16) / 255.0 for i in (0, 2, 4))

def _pdf_text(value):
    s = str(value if value is not None else "")
    s = (s.replace("—", "-").replace("–", "-").replace("•", "-")
         .replace("’", "'").replace("‘", "'").replace("“", '"')
         .replace("”", '"').replace("…", "...").replace("\t", "  "))
    return s.encode("latin-1", "replace").decode("latin-1")

def _text_width(text, size, bold=False):
    # Helvetica-ish metrics: enough for wrapping without truncation.
    total = 0.0
    for ch in _pdf_text(text):
        if ch == " ":
            w = 0.278
        elif ch in "ilj.,:;'!|":
            w = 0.28
        elif ch in "mwMW@%":
            w = 0.92
        elif ch.isupper() or ch.isdigit():
            w = 0.67
        elif ch in "-_/()[]":
            w = 0.36
        else:
            w = 0.52
        total += w * size * (1.04 if bold else 1.0)
    return total

def _wrap_text(text, width, size, bold=False):
    words, lines, cur = [], [], ""
    for raw in _pdf_text(text).split("\n"):
        for word in raw.split(" "):
            # Break over-long tokens (paths, IDs) instead of truncating.
            while _text_width(word, size, bold) > width and len(word) > 1:
                cut = max(1, int(len(word) * width /
                                 max(1.0, _text_width(word, size, bold))))
                words.append(word[:cut])
                word = word[cut:]
            words.append(word)
        for word in words:
            trial = f"{cur} {word}".strip()
            if cur and _text_width(trial, size, bold) > width:
                lines.append(cur)
                cur = word
            else:
                cur = trial
        words = []
        if cur:
            lines.append(cur)
            cur = ""
    return lines or [""]

def _png_rgb(path):
    """Decode a non-interlaced 8-bit RGB/RGBA PNG to raw RGB rows.
    Returns (width, height, zlib-compressed RGB) or None."""
    try:
        data = Path(path).read_bytes()
        if data[:8] != b"\x89PNG\r\n\x1a\n":
            return None
        pos, idat, w, h, depth, ctype, interlace = 8, b"", 0, 0, 0, 0, 0
        while pos + 8 <= len(data):
            length = struct.unpack(">I", data[pos:pos + 4])[0]
            kind = data[pos + 4:pos + 8]
            chunk = data[pos + 8:pos + 8 + length]
            if kind == b"IHDR":
                w, h, depth, ctype, _c, _f, interlace = struct.unpack(
                    ">IIBBBBB", chunk[:13])
            elif kind == b"IDAT":
                idat += chunk
            elif kind == b"IEND":
                break
            pos += 12 + length
        if depth != 8 or interlace or ctype not in (2, 6) or not w or not h:
            return None
        bpp = 3 if ctype == 2 else 4
        raw = zlib.decompress(idat)
        stride = w * bpp
        out, prev, p = bytearray(), bytearray(stride), 0
        for _y in range(h):
            filt = raw[p]; p += 1
            line = bytearray(raw[p:p + stride]); p += stride
            for i in range(stride):
                a = line[i - bpp] if i >= bpp else 0
                b = prev[i]
                c = prev[i - bpp] if i >= bpp else 0
                if filt == 1:
                    line[i] = (line[i] + a) & 255
                elif filt == 2:
                    line[i] = (line[i] + b) & 255
                elif filt == 3:
                    line[i] = (line[i] + (a + b) // 2) & 255
                elif filt == 4:
                    pa, pb, pc = abs(b - c), abs(a - c), abs(a + b - 2 * c)
                    pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                    line[i] = (line[i] + pr) & 255
            prev = line
            if bpp == 3:
                out += line
            else:  # composite RGBA over light tile (icon presentation)
                for i in range(0, stride, 4):
                    alpha = line[i + 3] / 255.0
                    for j in range(3):
                        out.append(round(line[i + j] * alpha +
                                         232 * (1 - alpha)))
        return w, h, zlib.compress(bytes(out), 6)
    except Exception:
        return None

class _ReportPdf:
    def __init__(self, report, generated_by=""):
        self.report = report
        self.generated_by = generated_by or "MosVM"
        self.opts = normalize_report_options(
            report.get("options"), report.get("template", "inventory"))
        self.theme = dict(REPORT_THEMES[self.opts["theme"]])
        if self.opts["accent"]:
            self.theme["accent"] = self.opts["accent"]
        self.palette = REPORT_PALETTES[self.opts["palette"]]
        sizes = {"A4": (595.28, 841.89), "Letter": (612, 792),
                 "A3": (841.89, 1190.55)}
        w, h = sizes[self.opts["page_size"]]
        orient = self.opts["orientation"]
        if orient == "auto":
            orient = "landscape" if len(report.get("columns") or []) > 8 \
                else "portrait"
        if orient == "landscape":
            w, h = h, w
        self.w, self.h, self.orient = w, h, orient
        self.margin = 42
        self.pages = []          # list of (ops list, is_cover)
        self.ops = None
        self.y = 0
        self.section_pages = []  # (title, content page index)

    # -- low-level drawing (PDF coords, origin bottom-left) --
    def _new_page(self, cover=False):
        self.ops = []
        self.pages.append((self.ops, cover))
        self.y = self.h - self.margin - 34
        self._rect(0, 0, self.w, self.h, self.theme["bg"])
        if not cover:
            self._header()
        return len(self.pages) - 1

    def _header(self):
        t = self.theme
        self._rect(0, self.h - 34, self.w, 34, t["surface"])
        self._rect(0, self.h - 37, self.w, 3, t["accent"])
        self._text(self.margin, self.h - 23, self.opts["logo_text"],
                   10, True, t["accent"])
        title = self.opts["title"]
        self._text(self.w - self.margin - _text_width(title, 9, True),
                   self.h - 23, title, 9, True, t["muted"])

    def _color(self, value, stroke=False):
        r, g, b = _hex_rgb(value)
        self.ops.append(f"{r:.3f} {g:.3f} {b:.3f} "
                        f"{'RG' if stroke else 'rg'}")

    def _rect(self, x, y, w, h, fill=None, stroke=None, width=0.7):
        if fill:
            self._color(fill)
        if stroke:
            self._color(stroke, True)
            self.ops.append(f"{width} w")
        op = "B" if (fill and stroke) else ("f" if fill else "S")
        self.ops.append(f"{x:.1f} {y:.1f} {w:.1f} {h:.1f} re {op}")

    def _line(self, x1, y1, x2, y2, color, width=0.8):
        self._color(color, True)
        self.ops.append(f"{width} w {x1:.1f} {y1:.1f} m "
                        f"{x2:.1f} {y2:.1f} l S")

    def _text(self, x, y, text, size=9, bold=False, color=None):
        self._color(color or self.theme["text"])
        font = "F2" if bold else "F1"
        safe = (_pdf_text(text).replace("\\", "\\\\")
                .replace("(", "\\(").replace(")", "\\)"))
        self.ops.append(f"BT /{font} {size} Tf {x:.1f} {y:.1f} Td "
                        f"({safe}) Tj ET")

    def _wrapped(self, x, y_top, text, width, size=9, bold=False,
                 color=None, leading=None):
        leading = leading or size * 1.35
        lines = _wrap_text(text, width, size, bold)
        for i, line in enumerate(lines):
            self._text(x, y_top - i * leading, line, size, bold, color)
        return len(lines) * leading

    def _ensure(self, height):
        if self.y - height < self.margin + 18:
            self._new_page()

    def _section(self, title):
        self._ensure(150)
        self.section_pages.append((title, len(self.pages) - 1))
        self._rect(self.margin, self.y - 4, 5, 20, self.theme["accent"])
        self._text(self.margin + 13, self.y, title, 15, True)
        self.y -= 30

    # -- charts --
    def _chart_color(self, chart, i):
        colors = chart.get("colors") or []
        if i < len(colors) and colors[i]:
            return colors[i]
        return self.palette[i % len(self.palette)]

    def _draw_chart(self, chart, x, y_top, w, h):
        t = self.theme
        self._rect(x, y_top - h, w, h, t["surface"], t["border"])
        self._rect(x, y_top - 4, w, 4, self._chart_color(chart, 0))
        self._wrapped(x + 12, y_top - 20, chart["title"], w - 24, 10.5,
                      True)
        labels, series = chart["labels"], chart["series"]
        unit = chart.get("unit") or ""
        if chart["type"] == "donut" and len(series) == 1:
            vals = [max(0, v) for v in series[0]["values"]]
            total = sum(vals) or 1
            cx, cy = x + min(w * 0.34, 120), y_top - h / 2 - 8
            r_out = min(h * 0.32, w * 0.24, 78)
            r_in = r_out * 0.58
            start = 90.0
            import math
            for i, v in enumerate(vals):
                sweep = 360.0 * v / total
                if sweep <= 0:
                    continue
                steps = max(2, int(sweep / 6))
                pts = []
                for s in range(steps + 1):
                    a = math.radians(start - sweep * s / steps)
                    pts.append((cx + r_out * math.cos(a),
                                cy + r_out * math.sin(a)))
                for s in range(steps, -1, -1):
                    a = math.radians(start - sweep * s / steps)
                    pts.append((cx + r_in * math.cos(a),
                                cy + r_in * math.sin(a)))
                self._color(self._chart_color(chart, i))
                path = " ".join(
                    f"{px:.1f} {py:.1f} {'m' if j == 0 else 'l'}"
                    for j, (px, py) in enumerate(pts))
                self.ops.append(path + " h f")
                start -= sweep
            self._text(cx - _text_width(_rep_fmt(total), 13, True) / 2,
                       cy + 2, _rep_fmt(total), 13, True)
            self._text(cx - _text_width("total", 7.5) / 2, cy - 11,
                       "total", 7.5, False, t["muted"])
            lx = x + min(w * 0.34, 120) + r_out + 18
            ly = y_top - 48
            for i, (lab, v) in enumerate(zip(labels, vals)):
                if ly < y_top - h + 14:
                    break
                self._rect(lx, ly - 2, 9, 9, self._chart_color(chart, i))
                pct = round(100 * v / total)
                txt = f"{lab}: {_rep_fmt(v, unit)} ({pct}%)"
                used = self._wrapped(lx + 14, ly + 5, txt,
                                     x + w - lx - 24, 8.5)
                ly -= max(15, used + 3)
            return
        # Cartesian: bar / line / area
        plot_x, plot_y = x + 44, y_top - h + 34
        plot_w, plot_h = w - 60, h - 92
        max_v = max([max(s["values"]) if s["values"] else 0
                     for s in series] + [1])
        if unit == "%":
            max_v = max(max_v, 100)
        for g in range(5):
            gy = plot_y + plot_h * g / 4
            self._line(plot_x, gy, plot_x + plot_w, gy, t["border"], 0.5)
            val = _rep_fmt(max_v * g / 4)
            self._text(plot_x - _text_width(val, 7.5) - 5, gy - 2.5,
                       val, 7.5, False, t["muted"])
        n = max(1, len(labels))
        if chart["type"] == "bar":
            group_w = plot_w / n
            bar_w = max(3, min(34, group_w * 0.72 / max(1, len(series))))
            for i in range(n):
                gx = plot_x + group_w * i + group_w / 2
                for j, s in enumerate(series):
                    v = s["values"][i]
                    bh = plot_h * max(0, v) / max_v
                    bx = gx - bar_w * len(series) / 2 + j * bar_w
                    color = (self._chart_color(chart, i)
                             if len(series) == 1 else
                             self.palette[j % len(self.palette)])
                    self._rect(bx, plot_y, max(2, bar_w - 2), bh, color)
                    if n <= 12:
                        val = _rep_fmt(v)
                        self._text(bx + bar_w / 2 -
                                   _text_width(val, 7) / 2,
                                   plot_y + bh + 3, val, 7, False,
                                   t["muted"])
        else:
            import math
            for j, s in enumerate(series):
                color = self.palette[j % len(self.palette)]
                pts = []
                for i, v in enumerate(s["values"]):
                    px = plot_x + (plot_w * i / max(1, n - 1) if n > 1
                                   else plot_w / 2)
                    py = plot_y + plot_h * max(0, v) / max_v
                    pts.append((px, py))
                if chart["type"] == "area" and pts:
                    self._color(color)
                    # translucent-looking area: draw with ExtGState alpha
                    self.ops.append("/GSa gs")
                    path = (f"{pts[0][0]:.1f} {plot_y:.1f} m " +
                            " ".join(f"{px:.1f} {py:.1f} l"
                                     for px, py in pts) +
                            f" {pts[-1][0]:.1f} {plot_y:.1f} l h f")
                    self.ops.append(path)
                    self.ops.append("/GS1 gs")
                self._color(color, True)
                self.ops.append("2 w " + " ".join(
                    f"{px:.1f} {py:.1f} {'m' if i == 0 else 'l'}"
                    for i, (px, py) in enumerate(pts)) + " S")
                for px, py in pts[::max(1, len(pts) // 14)]:
                    self._rect(px - 2.2, py - 2.2, 4.4, 4.4, color)
        # x labels (wrapped, thinned when crowded)
        step = max(1, int(n / max(4, int(plot_w / 62))) + (1 if n > 8 else 0))
        for i, lab in enumerate(labels):
            if i % step and i != n - 1:
                continue
            cx = plot_x + (plot_w * (i + 0.5) / n if chart["type"] == "bar"
                           else plot_w * i / max(1, n - 1))
            txt = str(lab)
            if _text_width(txt, 7.5) > 74:
                txt = txt[:16] + "..."
            self._text(max(plot_x - 8, cx - _text_width(txt, 7.5) / 2),
                       plot_y - 13, txt, 7.5, False, t["muted"])
        # legend
        if len(series) > 1:
            lx = x + 12
            for j, s in enumerate(series):
                self._rect(lx, y_top - 38, 9, 9,
                            self.palette[j % len(self.palette)])
                self._text(lx + 13, y_top - 37, s["name"], 8.5)
                lx += 26 + _text_width(s["name"], 8.5)
        if chart.get("note"):
            self._text(x + 12, y_top - h + 10, chart["note"], 7.5,
                       False, t["muted"])

    def _charts_block(self, charts):
        if not charts:
            self._wrapped(self.margin, self.y,
                          "No chartable data for the current filters.",
                          self.w - 2 * self.margin, 9, False,
                          self.theme["muted"])
            self.y -= 24
            return
        avail = self.w - 2 * self.margin
        two = avail >= 640
        cw = (avail - 14) / 2 if two else avail
        ch = (205 if self.orient == "landscape" else 238) \
            if self.opts["density"] == "comfortable" else 185
        i = 0
        while i < len(charts):
            row = charts[i:i + 2] if two else charts[i:i + 1]
            # Wide time-series charts get a full row.
            if row[0]["type"] in ("line", "area") and \
                    len(row[0]["labels"]) > 10:
                row = row[:1]
            self._ensure(ch + 16)
            for j, chart in enumerate(row):
                self._draw_chart(chart, self.margin + j * (cw + 14)
                                 if len(row) > 1 else self.margin,
                                 self.y, cw if len(row) > 1 else avail, ch)
            self.y -= ch + 16
            i += len(row)

    def _kpis(self, kpis):
        if not kpis:
            return
        avail = self.w - 2 * self.margin
        cols = 4 if avail >= 700 else (3 if avail >= 500 else 2)
        cw = (avail - (cols - 1) * 12) / cols
        ch = 64
        for i in range(0, len(kpis), cols):
            self._ensure(ch + 14)
            for j, k in enumerate(kpis[i:i + cols]):
                x = self.margin + j * (cw + 12)
                y = self.y - ch
                self._rect(x, y, cw, ch, self.theme["surface"],
                           self.theme["border"])
                self._rect(x, y + ch - 5, cw, 5,
                           self.palette[(i + j) % len(self.palette)])
                self._wrapped(x + 11, y + ch - 22, k["label"].upper(),
                              cw - 22, 7.5, True, self.theme["muted"])
                self._wrapped(x + 11, y + ch - 40, k["value"], cw - 22,
                              15, True)
                if k.get("detail"):
                    self._wrapped(x + 11, y + 17, k["detail"], cw - 22,
                                  8, False, self.theme["muted"])
            self.y -= ch + 14

    def _table(self, columns, rows, _split=True):
        avail = self.w - 2 * self.margin
        if not columns:
            return
        if _split and len(columns) > 9:
            # Wide tables: readable column groups with the key column
            # repeated, instead of squeezing every column to a sliver.
            groups = []
            rest = list(range(1, len(columns)))
            for i in range(0, len(rest), 7):
                groups.append([0] + rest[i:i + 7])
            for gi, idxs in enumerate(groups):
                self._ensure(90)
                self._text(self.margin, self.y,
                           f"Columns {idxs[1] + 1}-{idxs[-1] + 1} of "
                           f"{len(columns)} (key column repeated)  -  "
                           f"part {gi + 1} of {len(groups)}",
                           9, True, self.theme["accent"])
                self.y -= 18
                self._table([columns[i] for i in idxs],
                            [[r[i] if i < len(r) else "" for i in idxs]
                             for r in rows], _split=False)
            return
        # Column widths from content, bounded; text wraps, never truncates.
        weights = []
        for ci, col in enumerate(columns):
            longest = max([len(str(col))] +
                          [len(str(r[ci])) if ci < len(r) else 0
                           for r in rows[:250]])
            weights.append(min(34, max(7, longest ** 0.72)))
        total_w = sum(weights)
        widths = [max(38, avail * wt / total_w) for wt in weights]
        scale = avail / sum(widths)
        widths = [w * scale for w in widths]
        fs = 8.2 if self.opts["density"] == "comfortable" else 7.6
        leading = fs * 1.32
        pad = 5

        def header():
            cells = [_wrap_text(c, widths[i] - 2 * pad, fs, True)
                     for i, c in enumerate(columns)]
            hh = max(len(c) for c in cells) * leading + 2 * pad
            self._ensure(hh + 30)
            x = self.margin
            for i, lines in enumerate(cells):
                self._rect(x, self.y - hh, widths[i], hh,
                            self.theme["accent"])
                for li, line in enumerate(lines):
                    self._text(x + pad, self.y - pad - fs - li * leading,
                               line, fs, True, self.theme["on_accent"])
                x += widths[i]
            self.y -= hh

        if not rows:
            header()
            self._wrapped(self.margin, self.y - 16,
                          "No rows match the current filters.", avail, 9,
                          False, self.theme["muted"])
            self.y -= 36
            return
        header()
        for ri, row in enumerate(rows):
            cells = [_wrap_text("" if ci >= len(row) or row[ci] is None
                                else row[ci], widths[ci] - 2 * pad, fs)
                     for ci in range(len(columns))]
            rh = max(len(c) for c in cells) * leading + 2 * pad
            if self.y - rh < self.margin + 18:
                self._new_page()
                header()
            fill = (self.theme["surface"] if ri % 2 == 0
                    else self.theme["muted_surface"])
            x = self.margin
            for ci, lines in enumerate(cells):
                self._rect(x, self.y - rh, widths[ci], rh, fill,
                           self.theme["border"], 0.4)
                numeric = ci < len(row) and isinstance(
                    row[ci], (int, float)) and not isinstance(row[ci], bool)
                for li, line in enumerate(lines):
                    tx = (x + widths[ci] - pad - _text_width(line, fs)
                          if numeric else x + pad)
                    self._text(tx, self.y - pad - fs - li * leading,
                               line, fs)
                x += widths[ci]
            self.y -= rh
        self.y -= 14

    def build(self):
        report, opts, t = self.report, self.opts, self.theme
        sec = opts["sections"]
        # Content first (so TOC page numbers are known), cover/TOC prepended.
        content_start = 0
        self._new_page()
        if sec["summary"]:
            self._section("Executive summary")
            self._kpis(report.get("kpis") or [])
            summary = report.get("summary") or {}
            bits = [f"{str(k).replace('_', ' ')}: {v}"
                    for k, v in summary.items()
                    if not isinstance(v, (dict, list)) and
                    k not in ("note", "hours_note")]
            if bits:
                used = self._wrapped(self.margin, self.y,
                                     "  |  ".join(bits),
                                     self.w - 2 * self.margin, 9,
                                     False, t["muted"])
                self.y -= used + 14
        charts = report.get("charts") or []
        if sec["charts"]:
            self._section("Charts")
            self._charts_block([c for c in charts
                                if c.get("group") != "operations"])
        if sec["operations"]:
            ops = [c for c in charts if c.get("group") == "operations"]
            if ops:
                self._section("Operations: alerts & backups")
                self._charts_block(ops)
        if sec["insights"] and report.get("insights"):
            self._section("Insights & notes")
            for ins in report["insights"]:
                self._ensure(34)
                self._rect(self.margin, self.y - 3, 7, 7, t["accent"])
                used = self._wrapped(self.margin + 16, self.y, ins,
                                     self.w - 2 * self.margin - 16, 9.5)
                self.y -= used + 9
            self.y -= 6
        if sec["table"]:
            self._section("Data table")
            self._wrapped(self.margin, self.y,
                          f"{len(report.get('rows') or [])} row(s). "
                          "Long values wrap in full; nothing is truncated.",
                          self.w - 2 * self.margin, 8.5, False, t["muted"])
            self.y -= 20
            self._table(report.get("columns") or [],
                        report.get("rows") or [])
        content_pages = list(self.pages)
        front = []
        if sec["cover"]:
            front.append(self._cover_page())
        if sec["toc"]:
            front.append(self._toc_page(len(front)))
        self.pages = front + content_pages
        return self._assemble()

    def _cover_page(self):
        # Render into a temporary page buffer.
        saved_ops, saved_y = self.ops, self.y
        self.ops = []
        ops = self.ops
        t, opts = self.theme, self.opts
        self._rect(0, 0, self.w, self.h, t["bg"])
        # Colourful accent bands.
        for i, color in enumerate(self.palette[:5]):
            self._rect(0, self.h - 14 - i * 7, self.w, 7, color)
        self._rect(0, 0, self.w, 10, t["accent"])
        x = self.margin + 18
        top = self.h - 150
        if opts["show_logo"]:
            self._rect(x, top - 6, 92, 92, "#e8ebee", t["border"])
            self.ops.append(f"q 80 0 0 80 {x + 6:.1f} {top:.1f} cm "
                            "/Im1 Do Q")
        self._text(x + (112 if opts["show_logo"] else 0), top + 58,
                   opts["company"], 15, True, t["accent"])
        self._text(x + (112 if opts["show_logo"] else 0), top + 36,
                   opts["logo_text"], 11, False, t["muted"])
        y = top - 58
        used = self._wrapped(x, y, opts["title"],
                             self.w - 2 * self.margin - 36, 34, True,
                             leading=40)
        y -= used + 16
        self._rect(x, y, 120, 5, t["accent"])
        y -= 34
        meta = [("Generated", str(self.report.get("generated_at") or "")),
                ("Generated by", self.generated_by),
                ("Template", REPORT_TEMPLATES.get(
                    self.report.get("template"), self.report.get("template", ""))),
                ("Rows", str(len(self.report.get("rows") or []))),
                ("Page setup", f"{opts['page_size']} {self.orient}")]
        for label, value in meta:
            self._text(x, y, label.upper(), 8, True, t["muted"])
            self._wrapped(x + 130, y, value,
                          self.w - self.margin - x - 150, 10.5)
            y -= 24
        kpis = (self.report.get("kpis") or [])[:4]
        if kpis:
            y -= 26
            avail = self.w - 2 * self.margin - 36
            cw = (avail - (len(kpis) - 1) * 12) / len(kpis)
            for i, k in enumerate(kpis):
                kx = x + i * (cw + 12)
                self._rect(kx, y - 74, cw, 74, t["surface"], t["border"])
                self._rect(kx, y - 5, cw, 5,
                           self.palette[i % len(self.palette)])
                self._wrapped(kx + 10, y - 24, k["label"].upper(),
                              cw - 20, 7.5, True, t["muted"])
                self._wrapped(kx + 10, y - 47, k["value"], cw - 20,
                              15, True)
        self._text(x, self.margin + 22, opts["footer"], 9, False,
                   t["muted"])
        self.ops, self.y = saved_ops, saved_y
        return (ops, True)

    def _toc_page(self, front_before):
        saved_ops, saved_y = self.ops, self.y
        self.ops = []
        ops = self.ops
        t = self.theme
        self._rect(0, 0, self.w, self.h, t["bg"])
        self._header()
        y = self.h - self.margin - 70
        self._rect(self.margin, y - 4, 5, 20, t["accent"])
        self._text(self.margin + 13, y, "Contents", 18, True)
        y -= 48
        entries = list(self.section_pages)
        if not entries:
            entries = [("Report", 0)]
        for i, (title, content_idx) in enumerate(entries):
            page_no = front_before + 1 + content_idx + 1
            self._rect(self.margin, y - 3, 8, 8,
                       self.palette[i % len(self.palette)])
            self._text(self.margin + 16, y, title, 11.5, True)
            dots = "." * 40
            self._text(self.margin + 16 + _text_width(title, 11.5, True) + 8,
                       y, dots, 9, False, t["border"])
            self._text(self.w - self.margin -
                       _text_width(str(page_no), 11.5, True), y,
                       str(page_no), 11.5, True, t["accent"])
            y -= 30
        self._wrapped(self.margin, y - 18,
                      "Charts and tables in this report are generated from "
                      "the same filtered data as the on-screen preview.",
                      self.w - 2 * self.margin, 9, False, t["muted"])
        self.ops, self.y = saved_ops, saved_y
        return (ops, False)

    def _assemble(self):
        total = len(self.pages)
        # Footers (page numbers known now).
        for idx, (ops, cover) in enumerate(self.pages):
            if cover:
                continue
            saved = self.ops
            self.ops = ops
            t = self.theme
            self._line(self.margin, self.margin - 8,
                       self.w - self.margin, self.margin - 8,
                       t["border"], 0.6)
            self._text(self.margin, self.margin - 22,
                       self.opts["footer"], 8, False, t["muted"])
            label = f"Page {idx + 1} of {total}"
            self._text(self.w - self.margin - _text_width(label, 8, True),
                       self.margin - 22, label, 8, True, t["muted"])
            self.ops = saved
        objects = []
        def add(obj):
            objects.append(obj if isinstance(obj, bytes)
                           else obj.encode("latin-1", "replace"))
            return len(objects)
        font = add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica "
                   "/Encoding /WinAnsiEncoding >>")
        font_b = add("<< /Type /Font /Subtype /Type1 "
                     "/BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
        gsa = add("<< /Type /ExtGState /ca 0.28 /CA 0.28 >>")
        gs1 = add("<< /Type /ExtGState /ca 1 /CA 1 >>")
        image_id = None
        icon = _png_rgb(APP_DIR / "icon.png") if self.opts["show_logo"] else None
        if icon:
            iw, ih, raw = icon
            image_id = add(b"<< /Type /XObject /Subtype /Image /Width " +
                           str(iw).encode() + b" /Height " + str(ih).encode() +
                           b" /ColorSpace /DeviceRGB /BitsPerComponent 8 "
                           b"/Filter /FlateDecode /Length " +
                           str(len(raw)).encode() + b" >>\nstream\n" + raw +
                           b"\nendstream")
        content_ids = []
        for ops, _cover in self.pages:
            stream = "\n".join(ops).encode("latin-1", "replace")
            stream = zlib.compress(stream, 6)
            content_ids.append(add(
                b"<< /Length " + str(len(stream)).encode() +
                b" /Filter /FlateDecode >>\nstream\n" + stream +
                b"\nendstream"))
        pages_id = len(objects) + len(self.pages) + 1
        xobject = f" /XObject << /Im1 {image_id} 0 R >>" if image_id else ""
        page_ids = []
        for cid in content_ids:
            page_ids.append(add(
                f"<< /Type /Page /Parent {pages_id} 0 R "
                f"/MediaBox [0 0 {self.w:.2f} {self.h:.2f}] "
                f"/Contents {cid} 0 R /Resources << /Font << /F1 {font} 0 R "
                f"/F2 {font_b} 0 R >> /ExtGState << /GSa {gsa} 0 R "
                f"/GS1 {gs1} 0 R >>{xobject} >> >>"))
        real_pages = add("<< /Type /Pages /Kids [" +
                         " ".join(f"{p} 0 R" for p in page_ids) +
                         f"] /Count {len(page_ids)} >>")
        assert real_pages == pages_id
        title = _pdf_text(self.opts["title"]).replace("(", "").replace(")", "")
        info = add(f"<< /Title ({title}) /Author (MosVM) "
                   f"/Creator (MosVM {VERSION}) /Producer (MosVM) >>")
        catalog = add(f"<< /Type /Catalog /Pages {pages_id} 0 R >>")
        out = io.BytesIO()
        out.write(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = []
        for i, obj in enumerate(objects, 1):
            offsets.append(out.tell())
            out.write(f"{i} 0 obj\n".encode() + obj + b"\nendobj\n")
        xref = out.tell()
        out.write(f"xref\n0 {len(objects) + 1}\n".encode())
        out.write(b"0000000000 65535 f \n")
        for off in offsets:
            out.write(f"{off:010d} 00000 n \n".encode())
        out.write(f"trailer << /Size {len(objects) + 1} /Root {catalog} 0 R "
                   f"/Info {info} 0 R >>\nstartxref\n{xref}\n%%EOF".encode())
        return out.getvalue()

def report_pdf(report, generated_by="", options=None):
    if options:
        report = dict(report)
        report["options"] = normalize_report_options(
            options, report.get("template", "inventory"))
    if "charts" not in report or "kpis" not in report:
        report = enrich_report(dict(report), options=report.get("options"))
    return _ReportPdf(report, generated_by).build()

# ----------------------------------------------------------------------- DB
SCHEMA = """
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
  display_name TEXT NOT NULL DEFAULT '', email TEXT NOT NULL DEFAULT '',
  password_hash TEXT NOT NULL DEFAULT '', role TEXT NOT NULL DEFAULT 'Read-only',
  active INTEGER NOT NULL DEFAULT 1, failed_logins INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT '',
  last_login TEXT NOT NULL DEFAULT '', auth_source TEXT NOT NULL DEFAULT 'local',
  ldap_dn TEXT NOT NULL DEFAULT '', totp_secret_enc TEXT NOT NULL DEFAULT '',
  totp_pending_enc TEXT NOT NULL DEFAULT '', totp_enabled INTEGER NOT NULL DEFAULT 0,
  totp_recovery_json TEXT NOT NULL DEFAULT '[]');
CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL,
  expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS host_config(id INTEGER PRIMARY KEY CHECK(id=1),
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
  disk_device TEXT NOT NULL DEFAULT '', disk_mount TEXT NOT NULL DEFAULT '',
  uptime_s INTEGER NOT NULL DEFAULT 0, configured INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS vms(id INTEGER PRIMARY KEY, vmx_path TEXT NOT NULL,
  host_id INTEGER NOT NULL DEFAULT 1, autostart INTEGER NOT NULL DEFAULT 0,
  boot_order INTEGER NOT NULL DEFAULT 0, boot_delay_s INTEGER NOT NULL DEFAULT 0,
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
  missing INTEGER NOT NULL DEFAULT 0, prev_state TEXT NOT NULL DEFAULT '',
  deploy_notes TEXT NOT NULL DEFAULT '',
  guest_user_enc TEXT NOT NULL DEFAULT '',
  guest_pass_enc TEXT NOT NULL DEFAULT '',
  thumb_at INTEGER NOT NULL DEFAULT 0,
  thumb_error TEXT NOT NULL DEFAULT '',
  cpu_pct REAL, mem_pct REAL, mem_used_mb INTEGER,
  nics_json TEXT NOT NULL DEFAULT '[]',
  disks_json TEXT NOT NULL DEFAULT '[]',
  cdroms_json TEXT NOT NULL DEFAULT '[]',
  maintenance INTEGER NOT NULL DEFAULT 0,
  maintenance_reason TEXT NOT NULL DEFAULT '',
  inventory_registered INTEGER NOT NULL DEFAULT 0,
  inventory_pending INTEGER NOT NULL DEFAULT 0,
  folder_edited INTEGER NOT NULL DEFAULT 0,
  name_edited INTEGER NOT NULL DEFAULT 0);

CREATE TABLE IF NOT EXISTS vm_permissions(vm_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
  operate INTEGER NOT NULL DEFAULT 1, delete_perm INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(vm_id, user_id));
CREATE TABLE IF NOT EXISTS tasks(id INTEGER PRIMARY KEY, kind TEXT NOT NULL DEFAULT '',
  vm_id INTEGER, vm_name TEXT NOT NULL DEFAULT '', action TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'running', progress INTEGER NOT NULL DEFAULT 0,
  message TEXT NOT NULL DEFAULT '', output TEXT NOT NULL DEFAULT '',
  requested_by TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT '',
  started_at TEXT NOT NULL DEFAULT '', finished_at TEXT NOT NULL DEFAULT '',
  indeterminate INTEGER NOT NULL DEFAULT 0, typical_s INTEGER);
CREATE TABLE IF NOT EXISTS approvals(id INTEGER PRIMARY KEY, kind TEXT NOT NULL DEFAULT '',
  vm_id INTEGER, vm_name TEXT NOT NULL DEFAULT '', action TEXT NOT NULL DEFAULT '',
  payload_json TEXT NOT NULL DEFAULT '{}', status TEXT NOT NULL DEFAULT 'pending',
  requested_by TEXT NOT NULL DEFAULT '', decided_by TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT '',
  decided_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts TEXT NOT NULL DEFAULT '',
  username TEXT NOT NULL DEFAULT '', action TEXT NOT NULL DEFAULT '',
  obj TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS saved_views(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL,
  name TEXT NOT NULL DEFAULT '', filters_json TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS pwa_push_subscriptions(id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL, endpoint TEXT UNIQUE NOT NULL,
  p256dh TEXT NOT NULL DEFAULT '', auth TEXT NOT NULL DEFAULT '',
  user_agent TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL DEFAULT '', last_sent TEXT NOT NULL DEFAULT '',
  last_status TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS telegram_settings(user_id INTEGER PRIMARY KEY,
  enabled INTEGER NOT NULL DEFAULT 0, bot_token_enc TEXT NOT NULL DEFAULT '',
  chat_id TEXT NOT NULL DEFAULT '', quiet_start TEXT NOT NULL DEFAULT '',
  quiet_end TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS telegram_rules(id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL, name TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1, trigger_kind TEXT NOT NULL DEFAULT 'alert',
  severity_min TEXT NOT NULL DEFAULT 'warning',
  vm_filter TEXT NOT NULL DEFAULT '', folder TEXT NOT NULL DEFAULT '',
  host_id INTEGER, owner TEXT NOT NULL DEFAULT '',
  pattern TEXT NOT NULL DEFAULT '', cooldown_min INTEGER NOT NULL DEFAULT 30,
  template TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS telegram_history(id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL, rule_id INTEGER, event_key TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT '', sent_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS filter_views(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL,
  scope TEXT NOT NULL DEFAULT '', name TEXT NOT NULL DEFAULT '',
  filters_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS syslog_destinations(id INTEGER PRIMARY KEY,
  name TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 0,
  host TEXT NOT NULL DEFAULT '', port INTEGER NOT NULL DEFAULT 514,
  protocol TEXT NOT NULL DEFAULT 'udp', format TEXT NOT NULL DEFAULT 'rfc5424',
  facility INTEGER NOT NULL DEFAULT 16,
  severity_min TEXT NOT NULL DEFAULT 'info',
  sources TEXT NOT NULL DEFAULT 'audit,task,alert,host_vm',
  action_filter TEXT NOT NULL DEFAULT '', vm_filter TEXT NOT NULL DEFAULT '',
  owner_filter TEXT NOT NULL DEFAULT '',
  queue_max INTEGER NOT NULL DEFAULT 1000,
  tls_verify INTEGER NOT NULL DEFAULT 1,
  sent_count INTEGER NOT NULL DEFAULT 0,
  failed_count INTEGER NOT NULL DEFAULT 0,
  dropped_count INTEGER NOT NULL DEFAULT 0,
  last_sent_at TEXT NOT NULL DEFAULT '', last_error TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS syslog_queue(id INTEGER PRIMARY KEY,
  dest_id INTEGER NOT NULL, history_id INTEGER, payload TEXT NOT NULL DEFAULT '',
  event_key TEXT NOT NULL DEFAULT '', attempts INTEGER NOT NULL DEFAULT 0,
  next_try INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS syslog_queue_dest ON syslog_queue(dest_id, id);
CREATE TABLE IF NOT EXISTS syslog_history(id INTEGER PRIMARY KEY,
  dest_id INTEGER, event_key TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL DEFAULT 'info',
  title TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'queued',
  attempts INTEGER NOT NULL DEFAULT 0, detail TEXT NOT NULL DEFAULT '',
  queued_at TEXT NOT NULL DEFAULT '', sent_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS report_definitions(id INTEGER PRIMARY KEY,
  name TEXT NOT NULL DEFAULT '', template TEXT NOT NULL DEFAULT 'inventory',
  filters_json TEXT NOT NULL DEFAULT '{}', schedule TEXT NOT NULL DEFAULT 'none',
  schedule_time TEXT NOT NULL DEFAULT '09:00', created_by TEXT NOT NULL DEFAULT '',
  last_run TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT '',
  options_json TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS report_runs(id INTEGER PRIMARY KEY, definition_id INTEGER,
  template TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'success',
  rows INTEGER NOT NULL DEFAULT 0, created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS host_diagnostics(id INTEGER PRIMARY KEY,
  host_id INTEGER NOT NULL, host_name TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'success', summary TEXT NOT NULL DEFAULT '',
  sections_json TEXT NOT NULL DEFAULT '[]',
  created_by TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS host_terminal_sessions(id INTEGER PRIMARY KEY,
  host_id INTEGER NOT NULL, host_name TEXT NOT NULL DEFAULT '',
  username TEXT NOT NULL DEFAULT '', started_at TEXT NOT NULL DEFAULT '',
  ended_at TEXT NOT NULL DEFAULT '', duration_s REAL NOT NULL DEFAULT 0,
  bytes_in INTEGER NOT NULL DEFAULT 0, bytes_out INTEGER NOT NULL DEFAULT 0,
  reason TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS hosts(id INTEGER PRIMARY KEY,
  name TEXT NOT NULL DEFAULT '', address TEXT NOT NULL DEFAULT '',
  port INTEGER NOT NULL DEFAULT 22, ssh_user TEXT NOT NULL DEFAULT '',
  auth_method TEXT NOT NULL DEFAULT 'password',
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
  disk_device TEXT NOT NULL DEFAULT '', disk_mount TEXT NOT NULL DEFAULT '',
  uptime_s INTEGER NOT NULL DEFAULT 0, configured INTEGER NOT NULL DEFAULT 0,
  is_primary INTEGER NOT NULL DEFAULT 0,
  autostart_on_boot INTEGER NOT NULL DEFAULT 0,
  prev_uptime_s INTEGER NOT NULL DEFAULT 0, prev_state TEXT NOT NULL DEFAULT '',
  refresh_failures INTEGER NOT NULL DEFAULT 0,
  last_refresh_at TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT '',
  maintenance INTEGER NOT NULL DEFAULT 0,
  maintenance_reason TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS schedules(id INTEGER PRIMARY KEY,
  name TEXT NOT NULL DEFAULT '', action TEXT NOT NULL DEFAULT 'start',
  target_type TEXT NOT NULL DEFAULT 'vm', target_value TEXT NOT NULL DEFAULT '',
  vm_id INTEGER, host_id INTEGER, cron TEXT NOT NULL DEFAULT '',
  preset TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1,
  require_approval INTEGER NOT NULL DEFAULT 0,
  snapshot_prefix TEXT NOT NULL DEFAULT 'scheduled',
  created_by TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT '',
  last_run_at TEXT NOT NULL DEFAULT '', last_status TEXT NOT NULL DEFAULT '',
  last_fired_key TEXT NOT NULL DEFAULT '', next_run_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS schedule_runs(id INTEGER PRIMARY KEY,
  schedule_id INTEGER, started_at TEXT NOT NULL DEFAULT '',
  finished_at TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'running',
  detail TEXT NOT NULL DEFAULT '', trigger_kind TEXT NOT NULL DEFAULT 'scheduled',
  created_by TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS snapshot_policies(id INTEGER PRIMARY KEY,
  name TEXT NOT NULL DEFAULT '', target_type TEXT NOT NULL DEFAULT 'vm',
  target_value TEXT NOT NULL DEFAULT '', vm_id INTEGER, host_id INTEGER,
  frequency TEXT NOT NULL DEFAULT 'daily', time_hhmm TEXT NOT NULL DEFAULT '02:00',
  weekday INTEGER NOT NULL DEFAULT 0, keep_n INTEGER NOT NULL DEFAULT 7,
  name_prefix TEXT NOT NULL DEFAULT 'auto', enabled INTEGER NOT NULL DEFAULT 1,
  created_by TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT '',
  last_run_at TEXT NOT NULL DEFAULT '', last_fired_key TEXT NOT NULL DEFAULT '',
  next_run_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS policy_snapshots(id INTEGER PRIMARY KEY,
  policy_id INTEGER NOT NULL, vm_id INTEGER NOT NULL,
  snapshot_name TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT '',
  pruned_at TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'active');
CREATE TABLE IF NOT EXISTS policy_runs(id INTEGER PRIMARY KEY,
  policy_id INTEGER, started_at TEXT NOT NULL DEFAULT '',
  finished_at TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'running',
  detail TEXT NOT NULL DEFAULT '', dry_run INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY,
  alert_key TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL DEFAULT 'warning',
  category TEXT NOT NULL DEFAULT '', title TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '', host_id INTEGER, vm_id INTEGER,
  status TEXT NOT NULL DEFAULT 'active',
  first_seen TEXT NOT NULL DEFAULT '', last_seen TEXT NOT NULL DEFAULT '',
  occurrence_count INTEGER NOT NULL DEFAULT 1,
  acked_by TEXT NOT NULL DEFAULT '', acked_at TEXT NOT NULL DEFAULT '',
  snoozed_until TEXT NOT NULL DEFAULT '', resolved_at TEXT NOT NULL DEFAULT '',
  notified_at TEXT NOT NULL DEFAULT '', notify_status TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS alerts_key_status ON alerts(alert_key, status);
CREATE TABLE IF NOT EXISTS metric_samples(id INTEGER PRIMARY KEY,
  ts_epoch INTEGER NOT NULL DEFAULT 0, ts TEXT NOT NULL DEFAULT '',
  host_id INTEGER NOT NULL DEFAULT 1, vm_id INTEGER,
  cpu_pct REAL, mem_pct REAL, mem_used_mb INTEGER, mem_total_mb INTEGER,
  disk_pct REAL, disk_free_gb REAL, disk_total_gb REAL, disk_gb REAL,
  state TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS metric_host_ts ON metric_samples(host_id, ts_epoch);
CREATE INDEX IF NOT EXISTS metric_vm_ts ON metric_samples(vm_id, ts_epoch);
CREATE TABLE IF NOT EXISTS backup_jobs(id INTEGER PRIMARY KEY,
  name TEXT NOT NULL DEFAULT '', target_type TEXT NOT NULL DEFAULT 'vm',
  target_value TEXT NOT NULL DEFAULT '', vm_id INTEGER, host_id INTEGER,
  dest_host_id INTEGER, dest_path TEXT NOT NULL DEFAULT '',
  cron TEXT NOT NULL DEFAULT '', preset TEXT NOT NULL DEFAULT '',
  keep_n INTEGER NOT NULL DEFAULT 3, exclude_vmem INTEGER NOT NULL DEFAULT 1,
  enabled INTEGER NOT NULL DEFAULT 1, created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '', last_run_at TEXT NOT NULL DEFAULT '',
  last_status TEXT NOT NULL DEFAULT '', last_fired_key TEXT NOT NULL DEFAULT '',
  next_run_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS backup_runs(id INTEGER PRIMARY KEY,
  job_id INTEGER, started_at TEXT NOT NULL DEFAULT '',
  finished_at TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'running',
  detail TEXT NOT NULL DEFAULT '', dry_run INTEGER NOT NULL DEFAULT 0,
  trigger_kind TEXT NOT NULL DEFAULT 'scheduled',
  created_by TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS backups(id INTEGER PRIMARY KEY,
  job_id INTEGER, vm_id INTEGER, vm_name TEXT NOT NULL DEFAULT '',
  host_id INTEGER, dest_host_id INTEGER, dest_path TEXT NOT NULL DEFAULT '',
  method TEXT NOT NULL DEFAULT 'rsync', size_bytes INTEGER NOT NULL DEFAULT 0,
  file_count INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'complete',
  created_at TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS change_windows(id INTEGER PRIMARY KEY,
  name TEXT NOT NULL DEFAULT '', scope TEXT NOT NULL DEFAULT 'global',
  host_id INTEGER, vm_id INTEGER, days_json TEXT NOT NULL DEFAULT '[]',
  start_time TEXT NOT NULL DEFAULT '00:00', end_time TEXT NOT NULL DEFAULT '23:59',
  enabled INTEGER NOT NULL DEFAULT 1, created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS api_tokens(id INTEGER PRIMARY KEY,
  name TEXT NOT NULL DEFAULT '', token_hash TEXT NOT NULL DEFAULT '',
  prefix TEXT NOT NULL DEFAULT '', scope TEXT NOT NULL DEFAULT 'read',
  user_id INTEGER, created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '', expires_at INTEGER NOT NULL DEFAULT 0,
  last_used_at TEXT NOT NULL DEFAULT '', use_count INTEGER NOT NULL DEFAULT 0,
  revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS webhook_endpoints(id INTEGER PRIMARY KEY,
  name TEXT NOT NULL DEFAULT '', url TEXT NOT NULL DEFAULT '',
  events_json TEXT NOT NULL DEFAULT '[]', secret_enc TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 0, created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '', last_status TEXT NOT NULL DEFAULT '',
  last_delivered_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS webhook_deliveries(id INTEGER PRIMARY KEY,
  endpoint_id INTEGER, event TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT '', http_status INTEGER NOT NULL DEFAULT 0,
  detail TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS ovf_jobs(id INTEGER PRIMARY KEY,
  kind TEXT NOT NULL DEFAULT 'export', vm_id INTEGER,
  vm_name TEXT NOT NULL DEFAULT '', host_id INTEGER,
  source_path TEXT NOT NULL DEFAULT '', dest_path TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'running', detail TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT '',
  finished_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS patch_status(vm_id INTEGER PRIMARY KEY,
  os_name TEXT NOT NULL DEFAULT '', os_version TEXT NOT NULL DEFAULT '',
  family TEXT NOT NULL DEFAULT '', package_manager TEXT NOT NULL DEFAULT '',
  pending_count INTEGER NOT NULL DEFAULT 0,
  security_count INTEGER NOT NULL DEFAULT 0,
  critical_count INTEGER NOT NULL DEFAULT 0,
  reboot_pending INTEGER NOT NULL DEFAULT 0,
  last_patch_at TEXT NOT NULL DEFAULT '',
  last_checked_at TEXT NOT NULL DEFAULT '',
  pending_since TEXT NOT NULL DEFAULT '',
  critical_since TEXT NOT NULL DEFAULT '',
  rag TEXT NOT NULL DEFAULT 'unknown',
  eol_date TEXT NOT NULL DEFAULT '', eol_status TEXT NOT NULL DEFAULT 'unknown',
  detail TEXT NOT NULL DEFAULT '', error TEXT NOT NULL DEFAULT '',
  packages_json TEXT NOT NULL DEFAULT '[]',
  source TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS patch_runs(id INTEGER PRIMARY KEY,
  vm_id INTEGER, vm_name TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT 'check', status TEXT NOT NULL DEFAULT 'running',
  dry_run INTEGER NOT NULL DEFAULT 0,
  snapshot_name TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '', output TEXT NOT NULL DEFAULT '',
  requested_by TEXT NOT NULL DEFAULT '',
  started_at TEXT NOT NULL DEFAULT '', finished_at TEXT NOT NULL DEFAULT '',
  stage TEXT NOT NULL DEFAULT '', progress INTEGER NOT NULL DEFAULT 0,
  current_package TEXT NOT NULL DEFAULT '', task_id INTEGER,
  cancel_requested INTEGER NOT NULL DEFAULT 0,
  cancel_safe INTEGER NOT NULL DEFAULT 1,
  updated_at TEXT NOT NULL DEFAULT '',
  indeterminate INTEGER NOT NULL DEFAULT 0, typical_s INTEGER,
  stage_started_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS patch_run_events(id INTEGER PRIMARY KEY,
  run_id INTEGER NOT NULL, ts TEXT NOT NULL DEFAULT '',
  stage TEXT NOT NULL DEFAULT '', progress INTEGER NOT NULL DEFAULT 0,
  current_package TEXT NOT NULL DEFAULT '',
  message TEXT NOT NULL DEFAULT '', line TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS patch_waivers(id INTEGER PRIMARY KEY,
  vm_id INTEGER NOT NULL, vm_name TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '', expires_at TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  created_by TEXT NOT NULL DEFAULT '', approved_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS vswitch_labels(host_id INTEGER NOT NULL,
  vmnet INTEGER NOT NULL, label TEXT NOT NULL DEFAULT '',
  notes TEXT NOT NULL DEFAULT '', updated_by TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '', PRIMARY KEY(host_id, vmnet));
CREATE TABLE IF NOT EXISTS vswitch_discovery(host_id INTEGER PRIMARY KEY,
  data_json TEXT NOT NULL DEFAULT '{}',
  discovered_at TEXT NOT NULL DEFAULT '', error TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS patch_cache_blocked_hosts(host TEXT PRIMARY KEY,
  hits INTEGER NOT NULL DEFAULT 1, first_seen TEXT NOT NULL DEFAULT '',
  last_seen TEXT NOT NULL DEFAULT '', last_detail TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS patch_cache_items(id INTEGER PRIMARY KEY,
  cache_key TEXT UNIQUE NOT NULL, url TEXT NOT NULL DEFAULT '',
  filename TEXT NOT NULL DEFAULT '', size_bytes INTEGER NOT NULL DEFAULT 0,
  sha256 TEXT NOT NULL DEFAULT '', content_type TEXT NOT NULL DEFAULT '',
  rel_path TEXT NOT NULL DEFAULT '', hits INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT '', last_access_at TEXT NOT NULL DEFAULT '');
"""
# Common distro/vendor apt/dnf repo hosts (1.11.4). Suffix match:
# docker.com also covers download.docker.com, etc.; both are listed
# explicitly so the UI allowlist reads as users expect.
PATCH_CACHE_DEFAULT_ALLOWLIST = (
    'ubuntu.com',
    'canonical.com',
    'debian.org',
    'microsoft.com',
    'windowsupdate.com',
    'fedoraproject.org',
    'rockylinux.org',
    'almalinux.org',
    'centos.org',
    'epel.cloud',
    'tailscale.com',
    'docker.com',
    'download.docker.com',
    'packages.microsoft.com',
    'dl.google.com',
    'repo.mongodb.org',
    'packages.cloud.google.com',
    'apt.postgresql.org',
    'packages.gitlab.com',
    'repo.mysql.com',
    'packages.elastic.co',
    'artifacts.elastic.co',
    'deb.nodesource.com',
    'dl.yarnpkg.com',
    'repo.zabbix.com',
    'packages.grafana.com',
    'apt.grafana.com',
    'download.proxmox.com',
    'packages.sury.org',
    'ppa.launchpadcontent.net',
    'launchpad.net')
DEFAULT_SETTINGS = {"two_person": "1", "session_hours": "12",
    "alert_cpu_warn": "85", "alert_cpu_crit": "95",
    "alert_mem_warn": "85", "alert_mem_crit": "95",
    "alert_disk_warn": "90", "alert_disk_crit": "95",
    "alert_cooldown_min": "60",
    "smtp_enabled": "0", "smtp_host": "", "smtp_port": "587",
    "smtp_user": "", "smtp_password_enc": "", "smtp_from": "",
    "smtp_to": "", "smtp_tls": "1",
    "webhook_enabled": "0", "webhook_url": "", "webhook_auth_enc": "",
    "thumb_ttl_s": "120", "thumb_refresh_s": "60",
    "history_interval_s": "300", "history_retention_days": "30",
    "iso_max_gb": "20", "last_history_sample": "0",
    "maintenance_global": "0", "maintenance_global_reason": "",
    "maintenance_mode": "off", "maintenance_override_approval": "0",
    "cost_vcpu_month": "0", "cost_ram_gb_month": "0",
    "cost_disk_gb_month": "0", "cost_currency": "GBP",
    "ldap_enabled": "0", "ldap_server": "", "ldap_port": "389",
    "patch_enabled": "0", "patch_schedule_enabled": "0",
    "patch_remediate_enabled": "0", "patch_check_interval_hours": "24",
    "patch_sla_critical_days": "7", "patch_sla_important_days": "30",
    "patch_window_start": "02:00", "patch_window_end": "05:00",
    "patch_cache_enabled": "0", "patch_cache_cap_mb": "1024",
    "patch_cache_retention_days": "30", "patch_cache_path": "",
    "patch_cache_allowlist": ",".join(PATCH_CACHE_DEFAULT_ALLOWLIST),
    "patch_cache_token": "", "patch_last_scheduled_check": "0",
    "ldap_use_tls": "0", "ldap_base_dn": "", "ldap_bind_dn": "",
    "ldap_bind_password_enc": "", "ldap_user_filter": "(uid={username})",
    "ldap_group_map_json": "{}", "ldap_default_role": "Read-only",
    "ldap_jit": "1", "api_rate_limit_min": "120"}

class DBConnection(sqlite3.Connection):
    def __exit__(self, *args):
        result = super().__exit__(*args)
        self.close()
        return result

def connect():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB_PATH, timeout=30, factory=DBConnection)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA foreign_keys=ON")
    c.execute("PRAGMA busy_timeout=30000")
    return c

HOST_COLUMNS = ("name", "address", "port", "ssh_user", "auth_method",
    "password_enc", "key_enc", "key_pass_enc", "vm_folder", "iso_folder",
    "vmrun_path", "workstation_version", "host_key_fingerprint", "state",
    "last_seen", "last_error", "cpu_pct", "mem_pct", "mem_total_mb",
    "mem_used_mb", "disk_pct", "disk_total_gb", "disk_free_gb",
    "disk_device", "disk_mount", "uptime_s",
    "configured")
# Connection fields mirrored between legacy host_config (id=1) and hosts id=1
# so pre-1.1.0 code paths and direct host_config writes keep working.
_HOST_MIRROR = ("address", "port", "ssh_user", "auth_method", "password_enc",
    "key_enc", "key_pass_enc", "vm_folder", "iso_folder", "vmrun_path",
    "workstation_version", "host_key_fingerprint", "configured")

def _table_columns(c, table):
    return [r[1] for r in c.execute(f"PRAGMA table_info({table})").fetchall()]

def migrate_db(c):
    """1.0.x -> 1.1.0 migration. Lossless and idempotent.

    * vms gains host_id (existing VMs -> host 1), autostart/boot columns.
    * The vmx_path-only UNIQUE is replaced by UNIQUE(host_id, vmx_path)
      via a table rebuild that copies every column.
    * hosts is seeded from the existing host_config row (secrets copied
      as the same encrypted blobs — never decrypted here).
    """
    cols = _table_columns(c, "vms")
    for col, ddl in (("host_id", "INTEGER NOT NULL DEFAULT 1"),
                     ("autostart", "INTEGER NOT NULL DEFAULT 0"),
                     ("boot_order", "INTEGER NOT NULL DEFAULT 0"),
                     ("boot_delay_s", "INTEGER NOT NULL DEFAULT 0"),
                     ("prev_state", "TEXT NOT NULL DEFAULT ''")):
        if col not in cols:
            c.execute(f"ALTER TABLE vms ADD COLUMN {col} {ddl}")
    c.execute("UPDATE vms SET host_id=1 WHERE host_id IS NULL OR host_id=0")
    row = c.execute("SELECT sql FROM sqlite_master WHERE type='table' "
                    "AND name='vms'").fetchone()
    if row and "vmx_path TEXT UNIQUE" in (row[0] or ""):
        cols = _table_columns(c, "vms")
        collist = ",".join(cols)
        c.execute("ALTER TABLE vms RENAME TO vms_pre110")
        # Recreate vms with the current definition, then copy all data.
        vms_ddl = [stmt for stmt in SCHEMA.split(";")
                   if "CREATE TABLE IF NOT EXISTS vms(" in stmt][0]
        c.execute(vms_ddl.replace("CREATE TABLE IF NOT EXISTS vms",
                                  "CREATE TABLE vms", 1))
        c.execute(f"INSERT INTO vms({collist}) SELECT {collist} "
                  "FROM vms_pre110")
        c.execute("DROP TABLE vms_pre110")
    cols = _table_columns(c, "vms")
    for col, ddl in (("deploy_notes", "TEXT NOT NULL DEFAULT ''"),
                     ("guest_user_enc", "TEXT NOT NULL DEFAULT ''"),
                     ("guest_pass_enc", "TEXT NOT NULL DEFAULT ''"),
                     ("thumb_at", "INTEGER NOT NULL DEFAULT 0"),
                     ("thumb_error", "TEXT NOT NULL DEFAULT ''"),
                     ("cpu_pct", "REAL"), ("mem_pct", "REAL"),
                     ("mem_used_mb", "INTEGER"),
                     ("nics_json", "TEXT NOT NULL DEFAULT '[]'"),
                     ("disks_json", "TEXT NOT NULL DEFAULT '[]'"),
                     ("cdroms_json", "TEXT NOT NULL DEFAULT '[]'")):
        if col not in cols:
            c.execute(f"ALTER TABLE vms ADD COLUMN {col} {ddl}")
    c.execute("CREATE UNIQUE INDEX IF NOT EXISTS vms_host_path "
              "ON vms(host_id, vmx_path)")
    # Seed hosts from legacy host_config exactly once.
    if c.execute("SELECT COUNT(*) FROM hosts").fetchone()[0] == 0:
        legacy = c.execute("SELECT * FROM host_config WHERE id=1").fetchone()
        if legacy:
            d = dict(legacy)
            name = d.get("address") or "Primary host"
            c.execute(
                "INSERT INTO hosts(id,name,address,port,ssh_user,auth_method,"
                "password_enc,key_enc,key_pass_enc,vm_folder,iso_folder,"
                "vmrun_path,workstation_version,host_key_fingerprint,state,"
                "last_seen,last_error,cpu_pct,mem_pct,mem_total_mb,"
                "mem_used_mb,disk_pct,disk_total_gb,disk_free_gb,uptime_s,"
                "configured,is_primary,autostart_on_boot,prev_uptime_s,"
                "prev_state,created_at) VALUES(1,"
                + ",".join("?" * 25) + ",1,0,?,?,?)",
                (name, d["address"], d["port"], d["ssh_user"],
                 d["auth_method"], d["password_enc"], d["key_enc"],
                 d["key_pass_enc"], d["vm_folder"], d["iso_folder"],
                 d["vmrun_path"], d["workstation_version"],
                 d["host_key_fingerprint"], d["state"], d["last_seen"],
                 d["last_error"], d["cpu_pct"], d["mem_pct"],
                 d["mem_total_mb"], d["mem_used_mb"], d["disk_pct"],
                 d["disk_total_gb"], d["disk_free_gb"], d["uptime_s"],
                 d["configured"], d["uptime_s"], d["state"], now_iso()))

    # 1.3.8 disk identity columns (lossless, idempotent).
    for _t in ("hosts", "host_config"):
        _cols = _table_columns(c, _t)
        for _col in ("disk_device", "disk_mount"):
            if _col not in _cols:
                c.execute(f"ALTER TABLE {_t} ADD COLUMN {_col} TEXT NOT NULL DEFAULT ''")
    # 1.3.0 enterprise columns (lossless, idempotent).
    for table, cols in (
            ("users", (("auth_source", "TEXT NOT NULL DEFAULT 'local'"),
                       ("ldap_dn", "TEXT NOT NULL DEFAULT ''"),
                       ("totp_secret_enc", "TEXT NOT NULL DEFAULT ''"),
                       ("totp_pending_enc", "TEXT NOT NULL DEFAULT ''"),
                       ("totp_enabled", "INTEGER NOT NULL DEFAULT 0"),
                       ("totp_recovery_json", "TEXT NOT NULL DEFAULT '[]'"))),
            ("vms", (("maintenance", "INTEGER NOT NULL DEFAULT 0"),
                     ("maintenance_reason", "TEXT NOT NULL DEFAULT ''"),
                     ("inventory_registered", "INTEGER NOT NULL DEFAULT 0"),
                     ("inventory_pending", "INTEGER NOT NULL DEFAULT 0"),
                     ("folder_edited", "INTEGER NOT NULL DEFAULT 0"),
                     ("name_edited", "INTEGER NOT NULL DEFAULT 0"))),
            ("hosts", (("maintenance", "INTEGER NOT NULL DEFAULT 0"),
                       ("maintenance_reason", "TEXT NOT NULL DEFAULT ''"))),
            ("metric_samples", (("state", "TEXT NOT NULL DEFAULT ''"),))):
        existing = _table_columns(c, table)
        for col, ddl in cols:
            if existing and col not in existing:
                c.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")
    # 1.11.0 live patch progress columns (lossless, idempotent).
    _cols = _table_columns(c, "patch_runs")
    for _col, _ddl in (("stage", "TEXT NOT NULL DEFAULT ''"),
                       ("progress", "INTEGER NOT NULL DEFAULT 0"),
                       ("current_package", "TEXT NOT NULL DEFAULT ''"),
                       ("task_id", "INTEGER"),
                       ("cancel_requested", "INTEGER NOT NULL DEFAULT 0"),
                       ("cancel_safe", "INTEGER NOT NULL DEFAULT 1"),
                       ("updated_at", "TEXT NOT NULL DEFAULT ''")):
        if _cols and _col not in _cols:
            c.execute(f"ALTER TABLE patch_runs ADD COLUMN {_col} {_ddl}")
    # 1.11.2 honest indeterminate progress (lossless, idempotent).
    for _t, _cols_ddl in (
            ("tasks", (("indeterminate",
                        "INTEGER NOT NULL DEFAULT 0"),
                       ("typical_s", "INTEGER"))),
            ("patch_runs", (("indeterminate",
                             "INTEGER NOT NULL DEFAULT 0"),
                            ("typical_s", "INTEGER"),
                            ("stage_started_at",
                             "TEXT NOT NULL DEFAULT ''")))):
        _existing = _table_columns(c, _t)
        for _col, _ddl in _cols_ddl:
            if _existing and _col not in _existing:
                c.execute(f"ALTER TABLE {_t} ADD COLUMN {_col} {_ddl}")
    # 1.8.0 report-builder options on saved definitions (lossless).
    _cols = _table_columns(c, "report_definitions")
    if _cols and "options_json" not in _cols:
        c.execute("ALTER TABLE report_definitions ADD COLUMN "
                  "options_json TEXT NOT NULL DEFAULT '{}'")
    if not c.execute("SELECT id FROM hosts WHERE is_primary=1").fetchone():
        first = c.execute("SELECT id FROM hosts ORDER BY id LIMIT 1").fetchone()
        if first:
            c.execute("UPDATE hosts SET is_primary=1 WHERE id=?", (first[0],))

def init_db():
    with _db_lock, connect() as c:
        c.executescript(SCHEMA)
        for k, v in DEFAULT_SETTINGS.items():
            c.execute("INSERT OR IGNORE INTO settings(k,v) VALUES(?,?)", (k, v))
        c.execute(
            "INSERT OR IGNORE INTO host_config(id,address,port,ssh_user,"
            "auth_method,vm_folder,iso_folder,vmrun_path,workstation_version,"
            "configured) VALUES(1,'192.168.1.10',22,'youruser','password',"
            "'/home/you/VMWare',"
            "'/home/you/VMWare','','',0)")
        migrate_db(c)
        # 1.11.3: tailscale.com joins the default patch-cache
        # allowlist once (existing DBs); user edits afterwards stick.
        if get_setting(c, "patch_cache_allowlist_v1113", "") != "1":
            cur = [x.strip() for x in get_setting(
                c, "patch_cache_allowlist", "").split(",") if x.strip()]
            if "tailscale.com" not in cur:
                cur.append("tailscale.com")
                set_setting(c, "patch_cache_allowlist", ",".join(cur))
            set_setting(c, "patch_cache_allowlist_v1113", "1")
        # 1.11.4: common vendor repo hosts (Docker, Microsoft,
        # Google, MongoDB, PostgreSQL, GitLab, MySQL, Elastic,
        # NodeSource, Yarn, Zabbix, Grafana, Proxmox, Sury, Launchpad
        # PPAs) join the default allowlist once; edits afterwards stick.
        if get_setting(c, "patch_cache_allowlist_v1114", "") != "1":
            cur = [x.strip().lower() for x in get_setting(
                c, "patch_cache_allowlist", "").split(",") if x.strip()]
            for host in PATCH_CACHE_DEFAULT_ALLOWLIST:
                if host not in cur:
                    cur.append(host)
            set_setting(c, "patch_cache_allowlist", ",".join(cur))
            set_setting(c, "patch_cache_allowlist_v1114", "1")
        c.commit()

def get_setting(c, key, default=""):
    row = c.execute("SELECT v FROM settings WHERE k=?", (key,)).fetchone()
    return row[0] if row else default

def set_setting(c, key, value):
    c.execute("INSERT INTO settings(k,v) VALUES(?,?) "
              "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (key, str(value)))

def audit(c, username, action, obj="", detail="", ip=""):
    c.execute("INSERT INTO audit(ts,username,action,obj,detail,ip) "
              "VALUES(?,?,?,?,?,?)",
              (now_iso(), username or "", action, str(obj)[:300],
               redact_text(detail)[:1000], ip or ""))
    try:
        event = _telegram_event_from_audit(c, username, action, obj, detail)
        if event:
            emit_telegram(event)
    except Exception:
        pass
    try:
        sev_event = _syslog_event_from_audit(c, username, action, obj, detail)
        if sev_event:
            emit_syslog(sev_event)
    except Exception:
        pass

def setup_required(c):
    return c.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0

def _sync_legacy_host(c):
    """Mirror legacy host_config connection fields into hosts id=1.

    Keeps pre-1.1.0 behaviour (and anything writing host_config directly)
    working: host_config remains the compat record for host 1. Stats/state
    are written to both tables by the code that updates them.
    """
    try:
        legacy = c.execute("SELECT * FROM host_config WHERE id=1").fetchone()
        current = c.execute("SELECT * FROM hosts WHERE id=1").fetchone()
    except Exception:
        return
    if not legacy or not current:
        return
    diffs = {k: legacy[k] for k in _HOST_MIRROR
             if str(legacy[k]) != str(current[k])}
    if diffs:
        sets = ",".join(f"{k}=?" for k in diffs)
        c.execute(f"UPDATE hosts SET {sets} WHERE id=1",
                  tuple(diffs.values()))

def get_host(c, host_id=None):
    """Host row by id, or the primary host when host_id is None."""
    _sync_legacy_host(c)
    if host_id:
        row = c.execute("SELECT * FROM hosts WHERE id=?",
                        (int(host_id),)).fetchone()
        if row:
            return row
        raise ApiError(404, f"Host {host_id} not found")
    row = c.execute("SELECT * FROM hosts WHERE is_primary=1 "
                    "ORDER BY id LIMIT 1").fetchone()
    if row:
        return row
    return c.execute("SELECT * FROM hosts ORDER BY id LIMIT 1").fetchone()

def list_hosts(c):
    _sync_legacy_host(c)
    return c.execute("SELECT * FROM hosts ORDER BY is_primary DESC, "
                     "name COLLATE NOCASE, id").fetchall()

def update_host_fields(c, host_id, fields):
    """Update a hosts row; mirror connection/stats fields to host_config
    when it is host 1 (legacy compat)."""
    if not fields:
        return
    sets = ",".join(f"{k}=?" for k in fields)
    c.execute(f"UPDATE hosts SET {sets} WHERE id=?",
              (*fields.values(), int(host_id)))
    if int(host_id) == 1:
        mirror = {k: v for k, v in fields.items()
                  if k in _HOST_MIRROR or k in
                  ("state", "last_seen", "last_error", "cpu_pct", "mem_pct",
                   "mem_total_mb", "mem_used_mb", "disk_pct",
                   "disk_total_gb", "disk_free_gb", "disk_device",
                   "disk_mount", "uptime_s")}
        if mirror:
            sets = ",".join(f"{k}=?" for k in mirror)
            c.execute(f"UPDATE host_config SET {sets} WHERE id=1",
                      tuple(mirror.values()))

def vm_host_id(vm):
    try:
        return int(vm["host_id"] or 1)
    except Exception:
        return 1

def public_host(row, vm_count=None, running_count=None):
    if not row:
        return {"configured": False, "state": "unknown",
                "has_password": False, "has_key": False}
    d = dict(row)
    return {
        "id": d["id"], "name": d.get("name") or d["address"],
        "address": d["address"], "port": d["port"],
        "ssh_user": d["ssh_user"], "auth_method": d["auth_method"],
        "vm_folder": d["vm_folder"], "iso_folder": d["iso_folder"],
        "vmrun_path": d["vmrun_path"],
        "workstation_version": d["workstation_version"],
        "host_key_fingerprint": d["host_key_fingerprint"],
        "state": d["state"], "last_seen": d["last_seen"],
        "last_error": d["last_error"], "cpu_pct": d["cpu_pct"],
        "mem_pct": d["mem_pct"], "mem_total_mb": d["mem_total_mb"],
        "mem_used_mb": d["mem_used_mb"], "disk_pct": d["disk_pct"],
        "disk_total_gb": d["disk_total_gb"], "disk_free_gb": d["disk_free_gb"],
        "disk_device": d.get("disk_device") or "",
        "disk_mount": d.get("disk_mount") or "",
        "uptime_s": d["uptime_s"], "configured": bool(d["configured"]),
        "is_primary": bool(d.get("is_primary")),
        "autostart_on_boot": bool(d.get("autostart_on_boot")),
        "refresh_failures": d.get("refresh_failures", 0),
        "last_refresh_at": d.get("last_refresh_at", ""),
        "vm_count": vm_count, "running_count": running_count,
        "maintenance": bool(d.get("maintenance")),
        "maintenance_reason": d.get("maintenance_reason") or "",
        "inventory_registered": bool(d.get("inventory_registered")),
        "inventory_pending": bool(d.get("inventory_pending")),
        "has_password": bool(d["password_enc"]),
        "has_key": bool(d["key_enc"]),
        "has_key_passphrase": bool(d["key_pass_enc"]),
    }

def public_hosts(c):
    out = []
    for row in list_hosts(c):
        total, running = c.execute(
            "SELECT COUNT(*), COALESCE(SUM(state IN ('running','paused')),0) "
            "FROM vms WHERE host_id=?", (row["id"],)).fetchone()
        out.append(public_host(row, vm_count=total,
                               running_count=int(running or 0)))
    return out

def public_user(user):
    return {"id": user["id"], "username": user["username"],
            "display_name": user["display_name"], "email": user["email"],
            "role": user["role"], "permissions": role_permissions(user["role"]),
            "active": bool(user["active"]), "created_at": user["created_at"],
            "last_login": user["last_login"],
            "auth_source": dict(user).get("auth_source") or "local",
            "totp_enabled": bool(dict(user).get("totp_enabled"))}

def _json_list(text):
    try:
        v = json.loads(text or "[]")
        return v if isinstance(v, list) else []
    except Exception:
        return []

def vm_perms(c, user, vm_id):
    """Effective per-VM operate/delete: role grant AND override (if any)."""
    perms = role_permissions(user["role"])
    operate = "vms.operate" in perms
    delete = "vms.delete" in perms
    if user["role"] != "Super Admin":
        row = c.execute("SELECT operate,delete_perm FROM vm_permissions "
                        "WHERE vm_id=? AND user_id=?",
                        (vm_id, user["id"])).fetchone()
        if row:
            operate = operate and bool(row["operate"])
            delete = delete and bool(row["delete_perm"])
    return {"operate": operate, "delete": delete}

def _vmnet_of(d):
    nics = _json_list(d.get("nics_json"))
    for n in nics:
        if n.get("index") == 0 and n.get("vnet"):
            return n["vnet"]
    m = re.search(r"\((VMnet\d+)\)", str(d.get("network") or ""))
    return m.group(1) if m else ""

def public_vm(c, user, row):
    d = dict(row)
    return {
        "id": d["id"], "name": d["name"], "vmx_path": d["vmx_path"],
        "guest_os": d["guest_os"], "state": d["state"], "ip": d["ip"],
        "ip_state": d["ip_state"], "vcpus": d["vcpus"], "ram_mb": d["ram_mb"],
        "disk_gb": d["disk_gb"], "network": d["network"],
        "vmnet": _vmnet_of(d),
        "firmware": d["firmware"], "folder": d["folder"],
        "folder_edited": bool(d.get("folder_edited")),
        "tags": _json_list(d["tags"]), "owner": d["owner"],
        "critical": bool(d["critical"]), "template": bool(d["template"]),
        "health": d["health"], "snapshot_count": d["snapshot_count"],
        "snapshots": _json_list(d["snapshots_json"]), "notes": d["notes"],
        "vnc_enabled": bool(d["vnc_enabled"]), "vnc_port": d["vnc_port"],
        "host_id": d.get("host_id") or 1,
        "autostart": bool(d.get("autostart")),
        "boot_order": d.get("boot_order") or 0,
        "boot_delay_s": d.get("boot_delay_s") or 0,
        "last_seen": d["last_seen"], "missing": bool(d["missing"]),
        "deploy_notes": d.get("deploy_notes") or "",
        "has_guest_vault": bool(d.get("guest_pass_enc")),
        "thumb_at": d.get("thumb_at") or 0,
        "thumb_error": d.get("thumb_error") or "",
        "cpu_pct": d.get("cpu_pct"), "mem_pct": d.get("mem_pct"),
        "mem_used_mb": d.get("mem_used_mb"),
        "nics": _json_list(d.get("nics_json")),
        "disks": _json_list(d.get("disks_json")),
        "cdroms": _json_list(d.get("cdroms_json")),
        "maintenance": bool(d.get("maintenance")),
        "maintenance_reason": d.get("maintenance_reason") or "",
        "perms": vm_perms(c, user, d["id"]) if user else
                 {"operate": False, "delete": False},
    }

def _iso_elapsed_s(started_at, finished_at=""):
    started = _parse_iso(started_at)
    if not started:
        return None
    if started.tzinfo is None:
        started = started.replace(tzinfo=timezone.utc)
    finished = _parse_iso(finished_at)
    if finished and finished.tzinfo is None:
        finished = finished.replace(tzinfo=timezone.utc)
    return max(0, round(((finished or datetime.now(timezone.utc))
                         - started).total_seconds()))

def typical_snapshot_s(c, vm_id):
    """Median duration of recent successful snapshot creates for a VM.

    vmrun gives no snapshot progress, so history is the honest
    'typically ~X' signal. Returns None with no usable history.
    """
    if not vm_id or not _table_columns(c, "tasks"):
        return None
    rows = c.execute(
        "SELECT started_at,finished_at FROM tasks WHERE vm_id=? "
        "AND kind='snapshot' AND action='create' AND status='success' "
        "AND finished_at!='' ORDER BY id DESC LIMIT 10",
        (vm_id,)).fetchall()
    durations = []
    for r in rows:
        d = _iso_elapsed_s(r["started_at"], r["finished_at"])
        if d is not None and 5 <= d <= 7200:
            durations.append(d)
    if not durations:
        return None
    durations.sort()
    mid = len(durations) // 2
    if len(durations) % 2:
        return durations[mid]
    return round((durations[mid - 1] + durations[mid]) / 2)

def task_public(row):
    d = dict(row)
    out = {k: d.get(k) for k in ("id", "kind", "vm_id", "vm_name",
            "action", "status", "progress", "message", "output",
            "requested_by", "created_at", "started_at", "finished_at")}
    out["indeterminate"] = bool(d.get("indeterminate"))
    out["typical_s"] = d.get("typical_s")
    out["elapsed_s"] = _iso_elapsed_s(d.get("started_at"),
                                      d.get("finished_at"))
    return out

def audit_public(row):
    d = dict(row)
    return {k: d[k] for k in ("id", "ts", "username", "action", "obj",
                              "detail", "ip")}

def approval_public(row):
    d = dict(row)
    try:
        payload = json.loads(d["payload_json"] or "{}")
    except Exception:
        payload = {}
    return {"id": d["id"], "kind": d["kind"], "vm_id": d["vm_id"],
            "vm_name": d["vm_name"], "action": d["action"], "payload": payload,
            "status": d["status"], "requested_by": d["requested_by"],
            "decided_by": d["decided_by"], "reason": d["reason"],
            "created_at": d["created_at"], "decided_at": d["decided_at"]}

def counts(c, host_id=None):
    if host_id:
        vms = c.execute("SELECT state,critical,template,snapshot_count "
                        "FROM vms WHERE host_id=?", (int(host_id),)).fetchall()
    else:
        vms = c.execute("SELECT state,critical,template,snapshot_count FROM vms").fetchall()
    return {
        "total": len(vms),
        "running": sum(1 for v in vms if v["state"] == "running"),
        "stopped": sum(1 for v in vms if v["state"] == "stopped"),
        "suspended": sum(1 for v in vms if v["state"] == "suspended"),
        "paused": sum(1 for v in vms if v["state"] == "paused"),
        "critical": sum(1 for v in vms if v["critical"]),
        "templates": sum(1 for v in vms if v["template"]),
        "snapshots": sum(v["snapshot_count"] or 0 for v in vms),
        "pending_approvals": c.execute(
            "SELECT COUNT(*) FROM approvals WHERE status='pending'").fetchone()[0],
        "running_tasks": c.execute(
            "SELECT COUNT(*) FROM tasks WHERE status IN ('running','queued')").fetchone()[0],
        "failed_tasks": c.execute(
            "SELECT COUNT(*) FROM tasks WHERE status='failed'").fetchone()[0],
        "active_alerts": c.execute(
            "SELECT COUNT(*) FROM alerts WHERE status='active'").fetchone()[0]
            if _table_columns(c, "alerts") else 0,
        "hosts": c.execute("SELECT COUNT(*) FROM hosts").fetchone()[0]
            if _table_columns(c, "hosts") else 1,
        "backup_jobs": c.execute(
            "SELECT COUNT(*) FROM backup_jobs WHERE enabled=1"
            ).fetchone()[0] if _table_columns(c, "backup_jobs") else 0,
        "backups": c.execute(
            "SELECT COUNT(*) FROM backups WHERE status='complete'"
            ).fetchone()[0] if _table_columns(c, "backups") else 0,
    }

def create_task(c, kind, vm, action, username, message="",
                indeterminate=False, typical_s=None, progress=10):
    cur = c.execute(
        "INSERT INTO tasks(kind,vm_id,vm_name,action,status,progress,message,"
        "requested_by,created_at,started_at,indeterminate,typical_s) "
        "VALUES(?,?,?,?, 'running',?,?,?,?,?,?,?)",
        (kind, vm["id"] if vm else None, vm["name"] if vm else "",
         action, int(progress), message, username, now_iso(), now_iso(),
         1 if indeterminate else 0, typical_s))
    c.commit()
    return cur.lastrowid

def finish_task(c, task_id, ok, message, output=""):
    c.execute("UPDATE tasks SET status=?,progress=?,message=?,output=?,"
              "finished_at=?,indeterminate=0 WHERE id=?",
              ("success" if ok else "failed", 100 if ok else 0,
               str(message)[:500], redact_text(output)[:4000], now_iso(), task_id))
    c.commit()
    try:
        task = c.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
        if task:
            vm = c.execute("SELECT * FROM vms WHERE id=?",
                           (task["vm_id"],)).fetchone() if task["vm_id"] else None
            emit_telegram({
                "trigger": "task_succeeded" if ok else "task_failed",
                "title": f"Task {task['kind']} {task['action']} "
                         f"{'succeeded' if ok else 'failed'}",
                "detail": str(message)[:300], "action": task["action"],
                "username": task["requested_by"],
                "vm_id": task["vm_id"], "vm_name": task["vm_name"],
                "folder": vm["folder"] if vm else "",
                "owner": vm["owner"] if vm else "",
                "host_id": vm["host_id"] if vm else None,
                "severity": "info" if ok else "warning",
                "event_key": f"task:{task_id}"})
            emit_syslog({
                "source": "task",
                "tags": ["task"] + (["host_vm"] if task["vm_id"] else []),
                "title": f"Task {task['kind']} {task['action']} "
                         f"{'succeeded' if ok else 'failed'}",
                "detail": str(message)[:500], "action": task["action"],
                "username": task["requested_by"],
                "vm_id": task["vm_id"], "vm_name": task["vm_name"],
                "folder": vm["folder"] if vm else "",
                "owner": vm["owner"] if vm else "",
                "host_id": vm["host_id"] if vm else None,
                "severity": "info" if ok else "warning",
                "event_key": f"task:{task_id}"})
    except Exception:
        pass

# ------------------------------------------------- 1.3.2 stale task locks
# Tasks run in-process (request/scheduler threads), so a task still
# 'running' after a restart, or far beyond its sane duration, is
# orphaned and must never block the VM forever (11:23 snapshot-create
# orphaned by the 1.3.1 deploy blocked Mo's power cycle).
TASK_TIMEOUTS_S = {"power": 1800, "snapshot": 3600, "clone": 14400,
                   "delete": 1800, "hardware": 3600, "guest": 1800,
                   "backup": 14400, "restore": 14400, "ovf": 14400,
                   "provision": 3600, "iso": 14400, "patch": 14400}
TASK_TIMEOUT_DEFAULT_S = 3600

def _parse_iso(ts):
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except Exception:
        return None

def task_is_stale(row, now=None):
    if row["status"] not in ("running", "queued"):
        return False
    started = _parse_iso(row["started_at"] or row["created_at"])
    if started is None:
        return True
    if started.tzinfo is None:
        started = started.replace(tzinfo=timezone.utc)
    now = now or datetime.now(timezone.utc)
    limit = TASK_TIMEOUTS_S.get(row["kind"], TASK_TIMEOUT_DEFAULT_S)
    return (now - started).total_seconds() > limit

def clear_stale_task(c, row, actor="system", ip="", reason=""):
    msg = (f"Stale operation cleared: {row['kind']} {row['action']} on "
           f"{row['vm_name'] or '—'} was still marked running since "
           f"{row['created_at']} with no live process behind it"
           + (f" ({reason})" if reason else "")
           + ". Marked failed — safe to retry.")
    c.execute("UPDATE tasks SET status='failed',progress=0,message=?,"
              "finished_at=? WHERE id=? AND status IN ('running','queued')",
              (msg[:500], now_iso(), row["id"]))
    audit(c, actor, "task.stale_cleared", row["vm_name"] or "",
          f"task {row['id']} {row['kind']}/{row['action']} since "
          f"{row['created_at']} marked failed — orphaned", ip)
    c.commit()
    return msg

def reconcile_stale_tasks(c, actor="system", ip="", force_all=False,
                          now=None):
    """Fail orphaned running tasks. force_all (startup): tasks run
    in-process, so any 'running' row at boot belongs to a dead
    process. Otherwise only tasks past their per-kind timeout."""
    cleared = []
    rows = c.execute("SELECT * FROM tasks WHERE status IN "
                     "('running','queued')").fetchall()
    for row in rows:
        if force_all or task_is_stale(row, now=now):
            clear_stale_task(c, row, actor, ip,
                             "app restarted" if force_all else
                             "exceeded sane duration")
            cleared.append(row["id"])
    return cleared

def create_approval(c, user, kind, vm, action, payload, ip=""):
    existing = c.execute(
        "SELECT id FROM approvals WHERE kind=? AND vm_id=? AND status='pending' "
        "AND payload_json=?", (kind, vm["id"] if vm else None,
                               json.dumps(payload, sort_keys=True))).fetchone()
    if existing:
        return existing[0], False
    cur = c.execute(
        "INSERT INTO approvals(kind,vm_id,vm_name,action,payload_json,status,"
        "requested_by,created_at) VALUES(?,?,?,?,?,'pending',?,?)",
        (kind, vm["id"] if vm else None,
         vm["name"] if vm else str(payload.get("host_name") or ""), action,
         json.dumps(payload, sort_keys=True), user["username"], now_iso()))
    audit(c, user["username"], "approval.request", vm["name"] if vm else "",
          f"{kind}: {action} awaiting approval", ip)
    c.commit()
    return cur.lastrowid, True

# ---------------------------------------------------------------- SSH engine
class SSHError(Exception):
    pass

def host_cfg(row, overrides=None):
    """Connection config dict; overrides (plaintext) win over saved secrets."""
    o = overrides or {}
    def pick(key, saved):
        v = o.get(key)
        return saved if v in (None, "") else v
    cfg = {
        "address": pick("address", row["address"] if row else ""),
        "port": int(pick("port", row["port"] if row else 22) or 22),
        "ssh_user": pick("ssh_user", row["ssh_user"] if row else ""),
        "auth_method": pick("auth_method",
                            row["auth_method"] if row else "password"),
        "vm_folder": pick("vm_folder", row["vm_folder"] if row else ""),
        "iso_folder": o.get("iso_folder") if o.get("iso_folder") is not None
                      else (row["iso_folder"] if row else ""),
        "vmrun_path": o.get("vmrun_path") if o.get("vmrun_path") is not None
                      else (row["vmrun_path"] if row else ""),
        "workstation_version": pick("workstation_version",
                                    row["workstation_version"] if row else ""),
        "password": o.get("password") or
                    (decrypt_secret(row["password_enc"]) if row else ""),
        "private_key": o.get("private_key") or
                       (decrypt_secret(row["key_enc"]) if row else ""),
        "key_passphrase": o.get("key_passphrase") or
                          (decrypt_secret(row["key_pass_enc"]) if row else ""),
        "stored_fingerprint": row["host_key_fingerprint"] if row else "",
        "host_id": (dict(row).get("id") if row else None) or 1,
        "host_name": (dict(row).get("name") if row else "") or "",
    }
    return cfg

def friendly_ssh_error(exc):
    name = type(exc).__name__
    text = str(exc)
    if name == "AuthenticationException" or "authentication" in text.lower():
        return "SSH authentication failed — check the SSH user and password/key"
    if isinstance(exc, (socket.timeout, TimeoutError)) or "timed out" in text.lower():
        return "SSH connection timed out — check the host address and that SSH is reachable"
    if isinstance(exc, ConnectionRefusedError) or "refused" in text.lower():
        return "SSH connection refused — check the address/port and that sshd is running on the Workstation host"
    if name in ("NoValidConnectionsError", "SSHException") and "unable to connect" in text.lower():
        return f"Could not connect over SSH: {text}"
    if isinstance(exc, socket.gaierror):
        return "Host address could not be resolved"
    return f"SSH error: {text}" if text else f"SSH error ({name})"

def ssh_connect(cfg):
    """Return (client, host_key_fingerprint). Raises SSHError honestly."""
    try:
        import paramiko
    except ImportError:
        raise SSHError("paramiko is not available in this environment; "
                       "SSH to the Workstation host cannot run here")
    if not cfg.get("address") or not cfg.get("ssh_user"):
        raise SSHError("Host address and SSH user are required")
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    kwargs = {"hostname": cfg["address"], "port": int(cfg["port"] or 22),
              "username": cfg["ssh_user"], "timeout": 10,
              "banner_timeout": 10, "auth_timeout": 10,
              "look_for_keys": False, "allow_agent": False}
    if cfg.get("auth_method") == "key":
        if not cfg.get("private_key"):
            raise SSHError("No SSH private key saved for key authentication")
        pkey, last_exc = None, None
        for cls_name in ("Ed25519Key", "ECDSAKey", "RSAKey"):
            cls = getattr(paramiko, cls_name, None)
            if not cls:
                continue
            try:
                pkey = cls.from_private_key(
                    io.StringIO(cfg["private_key"]),
                    password=cfg.get("key_passphrase") or None)
                break
            except Exception as exc:  # wrong type / bad passphrase: try next
                last_exc = exc
        if pkey is None:
            raise SSHError("SSH private key could not be loaded "
                           f"({type(last_exc).__name__ if last_exc else 'unknown'}); "
                           "check the key and passphrase")
        kwargs["pkey"] = pkey
    else:
        if not cfg.get("password"):
            raise SSHError("No SSH password saved for password authentication")
        kwargs["password"] = cfg["password"]
    try:
        client.connect(**kwargs)
    except Exception as exc:
        try:
            client.close()
        except Exception:
            pass
        raise SSHError(friendly_ssh_error(exc))
    fingerprint = ""
    try:
        client.get_transport().set_keepalive(15)
    except Exception:
        pass
    try:
        key = client.get_transport().get_remote_server_key()
        digest = base64.b64encode(
            hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
        fingerprint = f"SHA256:{digest}"
    except Exception:
        pass
    return client, fingerprint

def ssh_exec(client, command, timeout=30):
    """Run a command; return (exit_code, stdout, stderr)."""
    try:
        _stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
        stdout.channel.settimeout(timeout)
        out = stdout.read().decode("utf-8", "replace")
        err = stderr.read().decode("utf-8", "replace")
        rc = stdout.channel.recv_exit_status()
        return rc, out, err
    except SSHError:
        raise
    except Exception as exc:
        if isinstance(exc, (socket.timeout, TimeoutError)) or \
                "timed out" in str(exc).lower():
            words = " ".join(str(command).split()[:6])
            raise SSHError(f"SSH command timed out after {timeout}s: {words}")
        raise SSHError(friendly_ssh_error(exc))

def sftp_read(client, path):
    sftp = client.open_sftp()
    try:
        with sftp.open(path, "r") as fh:
            return fh.read().decode("utf-8", "replace")
    finally:
        sftp.close()

def sftp_write(client, path, text):
    sftp = client.open_sftp()
    try:
        with sftp.open(path, "w") as fh:
            fh.write(text)
    finally:
        sftp.close()



# ------------------------------------------------- Telegram (per user, 1.4.8)
TELEGRAM_TRIGGERS = ("alert", "vm_power", "vm_down", "host", "task_failed",
                     "task_succeeded", "audit_match", "snapshot", "backup",
                     "policy")
_SEV_RANK = {"info": 0, "warning": 1, "critical": 2}

def telegram_global_enabled(c):
    return get_setting(c, "telegram_global_enabled", "1") != "0"

def in_quiet_hours(start, end, now=None):
    if not start or not end or start == end:
        return False
    now = now or datetime.now()
    cur = now.strftime("%H:%M")
    if start < end:
        return start <= cur < end
    return cur >= start or cur < end  # wraps midnight

def render_telegram_template(template, event):
    text = template or "{icon} {title}\n{detail}"
    values = {"icon": "🔔", "title": event.get("title", ""),
              "detail": event.get("detail", ""), "vm": event.get("vm_name", ""),
              "host": event.get("host_name", ""), "severity": event.get("severity", ""),
              "action": event.get("action", ""), "user": event.get("username", ""),
              "time": event.get("time", now_iso())}
    for k, v in values.items():
        text = text.replace("{" + k + "}", str(v or ""))
    return text[:4000]

def telegram_rule_matches(rule, event):
    if not rule["enabled"]:
        return False
    if rule["trigger_kind"] != event.get("trigger"):
        return False
    if _SEV_RANK.get(event.get("severity", "warning"), 1) < \
            _SEV_RANK.get(rule["severity_min"] or "warning", 1):
        return False
    if rule["vm_filter"] and rule["vm_filter"].lower() not in \
            (event.get("vm_name") or "").lower():
        return False
    if rule["folder"] and rule["folder"] != (event.get("folder") or ""):
        return False
    if rule["host_id"] and int(rule["host_id"]) != int(event.get("host_id") or 0):
        return False
    if rule["owner"] and rule["owner"].lower() not in \
            (event.get("owner") or "").lower():
        return False
    if rule["pattern"]:
        hay = " ".join(str(event.get(k, "")) for k in
                       ("title", "detail", "action", "vm_name", "username"))
        try:
            if not re.search(rule["pattern"], hay, re.I):
                return False
        except re.error:
            return False
    return True

def telegram_send(token, chat_id, text, opener=None):
    """POST to Telegram Bot API. Token only in URL path, never logged."""
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    data = json.dumps({"chat_id": chat_id, "text": text[:4000]}).encode()
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"Content-Type": "application/json"})
    open_fn = opener or urllib.request.urlopen
    try:
        with open_fn(req, timeout=15) as resp:
            body = json.loads(resp.read(4096).decode() or "{}")
    except Exception as exc:
        raise ApiError(502, "Telegram send failed: "
                       + redact_text(str(exc)).replace(token, "***")[:200])
    if not body.get("ok", True):
        raise ApiError(502, "Telegram rejected the message: "
                       + str(body.get("description", ""))[:200])
    return True

def _telegram_user_can_see(c, user, event):
    perms = role_permissions(user["role"])
    if event.get("trigger") == "alert" and "alerts.view" not in perms:
        return False
    if event.get("trigger") == "audit_match" and "audit.view" not in perms \
            and event.get("username") != user["username"]:
        return False
    vm_id = event.get("vm_id")
    if vm_id:
        if "vms.view" not in perms:
            return False
        row = c.execute("SELECT operate FROM vm_permissions "
                        "WHERE vm_id=? AND user_id=?",
                        (vm_id, user["id"])).fetchone()
        if row and not row["operate"] and user["role"] != "Super Admin":
            return False
    return True

def dispatch_telegram_event(event, opener=None):
    """Deliver one event to every user whose own rules match. Default off:
    nothing happens until a user saves+enables their own bot/chat."""
    try:
        with connect() as c:
            if not telegram_global_enabled(c):
                return 0
            settings = c.execute(
                "SELECT * FROM telegram_settings WHERE enabled=1 "
                "AND bot_token_enc<>'' AND chat_id<>''").fetchall()
            sent = 0
            for st in settings:
                if in_quiet_hours(st["quiet_start"], st["quiet_end"]):
                    continue
                user = c.execute("SELECT * FROM users WHERE id=? AND active=1",
                                 (st["user_id"],)).fetchone()
                if not user or not _telegram_user_can_see(c, user, event):
                    continue
                rules = c.execute(
                    "SELECT * FROM telegram_rules WHERE user_id=? AND enabled=1",
                    (st["user_id"],)).fetchall()
                for rule in rules:
                    if not telegram_rule_matches(rule, event):
                        continue
                    key = event.get("event_key") or event.get("title", "")
                    recent = c.execute(
                        "SELECT sent_at FROM telegram_history WHERE user_id=? "
                        "AND rule_id=? AND event_key=? AND status='sent' "
                        "ORDER BY id DESC LIMIT 1",
                        (st["user_id"], rule["id"], key)).fetchone()
                    if recent and rule["cooldown_min"]:
                        try:
                            when = datetime.fromisoformat(recent["sent_at"])
                            age = (datetime.now(timezone.utc) - when).total_seconds()
                            if age < rule["cooldown_min"] * 60:
                                continue
                        except ValueError:
                            pass
                    text = render_telegram_template(rule["template"], event)
                    status = "sent"
                    try:
                        telegram_send(decrypt_secret(st["bot_token_enc"]),
                                      st["chat_id"], text, opener=opener)
                        sent += 1
                    except Exception as exc:
                        status = "failed: " + redact_text(str(exc))[:200]
                    c.execute(
                        "INSERT INTO telegram_history(user_id,rule_id,event_key,"
                        "title,detail,status,sent_at) VALUES(?,?,?,?,?,?,?)",
                        (st["user_id"], rule["id"], key,
                         str(event.get("title", ""))[:300],
                         str(event.get("detail", ""))[:500], status, now_iso()))
            c.commit()
            return sent
    except Exception:
        return 0

def emit_telegram(event):
    threading.Thread(target=dispatch_telegram_event, args=(event,),
                     daemon=True).start()

def _telegram_event_from_audit(c, username, action, obj, detail):
    if action.startswith("telegram."):
        return None
    try:
        if not c.execute("SELECT 1 FROM telegram_settings WHERE enabled=1 "
                         "LIMIT 1").fetchone():
            return None
    except Exception:
        return None
    vm = c.execute("SELECT * FROM vms WHERE name=?", (obj,)).fetchone()
    trigger = None
    if action.startswith("vm.") and any(a in action for a in VM_ACTIONS):
        trigger = "vm_power"
    elif action.startswith("snapshot."):
        trigger = "snapshot"
    elif action.startswith("backup."):
        trigger = "backup"
    elif action.startswith("policy."):
        trigger = "policy"
    elif action.startswith("host."):
        trigger = "host"
    else:
        trigger = "audit_match"
    return {"trigger": trigger, "title": f"{action} {obj}".strip(),
            "detail": detail or "", "action": action, "username": username,
            "vm_id": vm["id"] if vm else None,
            "vm_name": vm["name"] if vm else obj,
            "folder": vm["folder"] if vm else "",
            "owner": vm["owner"] if vm else "",
            "host_id": vm["host_id"] if vm else None,
            "severity": ("critical" if action in
                         ("host.reboot", "host.shutdown") else "info"),
            "event_key": f"{action}:{obj}"}


# ------------------------------------------------- Syslog streaming (1.5.0)
# Stream audit / task / alert / host-VM events OUT to syslog
# collectors (MosLog, rsyslog, syslog-ng, Splunk, Wazuh...).
# Defaults OFF: no destinations exist until an admin (settings.manage)
# adds and enables one. Events are formatted (RFC 5424 with structured
# data, or CEF), queued persistently per destination and delivered by
# a background worker with retry/backoff; a per-destination queue cap
# drops (and counts) the oldest events under backpressure so a dead
# collector can never block or OOM MosVM. Secrets are redacted before
# formatting and never streamed.
SYSLOG_SOURCES = ("audit", "task", "alert", "host_vm")
SYSLOG_PROTOCOLS = ("udp", "tcp", "tls")
SYSLOG_FORMATS = ("rfc5424", "cef")
SYSLOG_SEVERITY = {"critical": 2, "warning": 4, "info": 6}  # syslog sev
SYSLOG_CEF_SEVERITY = {"critical": 9, "warning": 6, "info": 3}
_syslog_wake = threading.Event()

def syslog_destination_public(row, queue_depth=0):
    d = dict(row)
    d["enabled"] = bool(d["enabled"])
    d["tls_verify"] = bool(d["tls_verify"])
    d["sources"] = [x for x in str(d["sources"] or "").split(",") if x]
    d["queue_depth"] = int(queue_depth or 0)
    return d

def validate_syslog_destination(body, existing=None):
    """Normalised destination fields or ApiError. Pure-ish (no DB)."""
    base = dict(existing) if existing else {}
    def pick(key, default=""):
        v = body.get(key, base.get(key, default))
        return default if v is None else v
    name = str(pick("name")).strip()[:80]
    host = str(pick("host")).strip()
    if not name:
        raise ApiError(400, "Destination name is required")
    if not host or any(ch.isspace() for ch in host) or "/" in host:
        raise ApiError(400, "Syslog host must be a hostname or IP address")
    try:
        port = int(pick("port", 514))
    except (TypeError, ValueError):
        raise ApiError(400, "Syslog port must be a number")
    if not 1 <= port <= 65535:
        raise ApiError(400, "Syslog port must be between 1 and 65535")
    protocol = str(pick("protocol", "udp")).strip().lower()
    if protocol not in SYSLOG_PROTOCOLS:
        raise ApiError(400, "Protocol must be udp, tcp or tls")
    fmt = str(pick("format", "rfc5424")).strip().lower()
    if fmt not in SYSLOG_FORMATS:
        raise ApiError(400, "Format must be rfc5424 or cef")
    try:
        facility = int(pick("facility", 16))
    except (TypeError, ValueError):
        raise ApiError(400, "Facility must be a number 0-23")
    if not 0 <= facility <= 23:
        raise ApiError(400, "Facility must be between 0 and 23")
    severity_min = str(pick("severity_min", "info")).strip().lower()
    if severity_min not in SYSLOG_SEVERITY:
        raise ApiError(400, "Minimum severity must be info, warning or critical")
    raw_sources = body.get("sources", base.get("sources", ""))
    if isinstance(raw_sources, (list, tuple)):
        sources = [str(x).strip() for x in raw_sources if str(x).strip()]
    else:
        sources = [x.strip() for x in str(raw_sources or "").split(",")
                   if x.strip()]
    if not sources:
        sources = list(SYSLOG_SOURCES)
    bad = [x for x in sources if x not in SYSLOG_SOURCES]
    if bad:
        raise ApiError(400, "Unknown event source(s): " + ", ".join(bad))
    try:
        queue_max = int(pick("queue_max", 1000))
    except (TypeError, ValueError):
        raise ApiError(400, "Queue cap must be a number")
    queue_max = max(10, min(10000, queue_max))
    return {
        "name": name, "host": host, "port": port, "protocol": protocol,
        "format": fmt, "facility": facility, "severity_min": severity_min,
        "sources": ",".join(dict.fromkeys(sources)),
        "action_filter": str(pick("action_filter")).strip()[:200],
        "vm_filter": str(pick("vm_filter")).strip()[:200],
        "owner_filter": str(pick("owner_filter")).strip()[:200],
        "queue_max": queue_max,
        "tls_verify": 1 if pick("tls_verify", 1) in (1, True, "1", "true")
                      else 0,
        "enabled": 1 if pick("enabled", 0) in (1, True, "1", "true") else 0,
    }

def _sd_escape(value):
    return (str(value or "").replace("\\", "\\\\").replace('"', '\\"')
            .replace("]", "\\]"))

def _cef_escape(value, header=False):
    out = str(value or "").replace("\\", "\\\\")
    if header:
        out = out.replace("|", "\\|")
    else:
        out = out.replace("=", "\\=").replace("\n", " ").replace("\r", " ")
    return out

def format_syslog(dest, event, hostname=None, ts=None):
    """One syslog line (no trailing newline). Pure; secrets redacted."""
    severity_name = str(event.get("severity") or "info").lower()
    if severity_name not in SYSLOG_SEVERITY:
        severity_name = "info"
    facility = int(dest["facility"]) if not isinstance(dest, dict) \
        else int(dest.get("facility", 16))
    fmt = dest["format"] if not isinstance(dest, dict) \
        else dest.get("format", "rfc5424")
    title = redact_text(str(event.get("title") or ""))[:300]
    detail = redact_text(str(event.get("detail") or ""))[:800]
    action = str(event.get("action") or event.get("source") or "event")[:80]
    msg = (title + (": " + detail if detail else "")).replace("\n", " ")
    if fmt == "cef":
        ext = []
        pairs = [("msg", msg), ("act", action),
                 ("suser", event.get("username", "")),
                 ("dhost", event.get("host_name", "")),
                 ("cs1Label", "VM"), ("cs1", event.get("vm_name", "")),
                 ("cs2Label", "Owner"), ("cs2", event.get("owner", "")),
                 ("cs3Label", "Source"), ("cs3", event.get("source", "")),
                 ("cs4Label", "Folder"), ("cs4", event.get("folder", "")),
                 ("cs5Label", "Severity"), ("cs5", severity_name),
                 ("externalId", event.get("event_key", ""))]
        for k, v in pairs:
            if v not in (None, ""):
                ext.append(f"{k}={_cef_escape(redact_text(str(v)))}")
        return (f"CEF:0|MosVM|MosVM|{VERSION}|{_cef_escape(action, True)}|"
                f"{_cef_escape(title, True)}|"
                f"{SYSLOG_CEF_SEVERITY[severity_name]}|" + " ".join(ext))
    pri = facility * 8 + SYSLOG_SEVERITY[severity_name]
    stamp = ts or datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    host = re.sub(r"[^A-Za-z0-9._-]", "-",
                  hostname or socket.gethostname() or "mosvm")[:255]
    msgid = re.sub(r"[^A-Za-z0-9._-]", "-", action)[:32] or "event"
    sd_fields = [("source", event.get("source", "")),
                 ("action", action), ("severity", severity_name),
                 ("user", event.get("username", "")),
                 ("vm", event.get("vm_name", "")),
                 ("vmId", event.get("vm_id", "")),
                 ("host", event.get("host_name", "")),
                 ("hostId", event.get("host_id", "")),
                 ("folder", event.get("folder", "")),
                 ("owner", event.get("owner", "")),
                 ("eventKey", event.get("event_key", ""))]
    sd = " ".join(f'{k}="{_sd_escape(redact_text(str(v)))}"'
                  for k, v in sd_fields if v not in (None, ""))
    return (f"<{pri}>1 {stamp} {host} MosVM - {msgid} "
            f"[mosvm@32473 {sd}] {msg}")

def syslog_destination_matches(dest, event):
    if not dest["enabled"]:
        return False
    sources = {x for x in str(dest["sources"] or "").split(",") if x}
    tags = set(event.get("tags") or [event.get("source", "")])
    if not (sources & tags):
        return False
    if _SEV_RANK.get(str(event.get("severity") or "info"), 0) < \
            _SEV_RANK.get(dest["severity_min"] or "info", 0):
        return False
    if dest["action_filter"] and dest["action_filter"].lower() not in \
            str(event.get("action") or "").lower():
        return False
    if dest["vm_filter"] and dest["vm_filter"].lower() not in \
            str(event.get("vm_name") or "").lower():
        return False
    if dest["owner_filter"] and dest["owner_filter"].lower() not in \
            str(event.get("owner") or "").lower():
        return False
    return True

def send_syslog_payload(dest, payload, timeout=5):
    """Deliver one formatted line. Raises on failure (UDP: send only)."""
    data = (payload.rstrip("\n") + "\n").encode("utf-8", "replace")
    host, port = dest["host"], int(dest["port"])
    if dest["protocol"] == "udp":
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect((host, port))
            sock.send(data)
        return True
    with socket.create_connection((host, port), timeout=timeout) as sock:
        if dest["protocol"] == "tls":
            if dest["tls_verify"]:
                ctx = ssl.create_default_context()
            else:
                ctx = ssl._create_unverified_context()
            with ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
                tls_sock.sendall(data)
        else:
            sock.sendall(data)
    return True

def queue_syslog_event(event):
    """Persist one event into every matching enabled destination queue.
    Returns number queued. Synchronous (tests); emit_syslog threads it."""
    queued = 0
    with connect() as c:
        dests = c.execute("SELECT * FROM syslog_destinations "
                          "WHERE enabled=1").fetchall()
        for dest in dests:
            if not syslog_destination_matches(dest, event):
                continue
            payload = format_syslog(dest, event)
            cur = c.execute(
                "INSERT INTO syslog_history(dest_id,event_key,source,"
                "severity,title,status,attempts,queued_at) "
                "VALUES(?,?,?,?,?,'queued',0,?)",
                (dest["id"], str(event.get("event_key") or "")[:200],
                 str(event.get("source") or ""), 
                 str(event.get("severity") or "info"),
                 redact_text(str(event.get("title") or ""))[:300],
                 now_iso()))
            c.execute(
                "INSERT INTO syslog_queue(dest_id,history_id,payload,"
                "event_key,attempts,next_try,created_at) "
                "VALUES(?,?,?,?,0,0,?)",
                (dest["id"], cur.lastrowid, payload,
                 str(event.get("event_key") or "")[:200], now_iso()))
            queued += 1
            # Backpressure: cap the queue, drop+count the oldest.
            depth = c.execute("SELECT COUNT(*) FROM syslog_queue "
                              "WHERE dest_id=?", (dest["id"],)).fetchone()[0]
            excess = depth - int(dest["queue_max"] or 1000)
            if excess > 0:
                old = c.execute("SELECT id,history_id FROM syslog_queue "
                                "WHERE dest_id=? ORDER BY id LIMIT ?",
                                (dest["id"], excess)).fetchall()
                for row in old:
                    c.execute("DELETE FROM syslog_queue WHERE id=?",
                              (row["id"],))
                    if row["history_id"]:
                        c.execute("UPDATE syslog_history SET "
                                  "status='dropped',detail=? WHERE id=?",
                                  ("queue cap reached (backpressure)",
                                   row["history_id"]))
                c.execute("UPDATE syslog_destinations SET "
                          "dropped_count=dropped_count+? WHERE id=?",
                          (len(old), dest["id"]))
        # Keep history bounded.
        c.execute("DELETE FROM syslog_history WHERE id IN "
                  "(SELECT id FROM syslog_history ORDER BY id DESC "
                  "LIMIT -1 OFFSET 5000)")
        c.commit()
    if queued:
        _syslog_wake.set()
    return queued

def emit_syslog(event):
    threading.Thread(target=lambda: _safe_queue_syslog(event),
                     daemon=True).start()

def _safe_queue_syslog(event):
    try:
        queue_syslog_event(event)
    except Exception:
        pass  # streaming must never break the caller

def _syslog_event_from_audit(c, username, action, obj, detail):
    if action.startswith("syslog."):
        return None  # never stream our own config churn (loop guard)
    try:
        if not c.execute("SELECT 1 FROM syslog_destinations "
                         "WHERE enabled=1 LIMIT 1").fetchone():
            return None
    except Exception:
        return None
    vm = c.execute("SELECT * FROM vms WHERE name=?", (obj,)).fetchone()
    host_name = ""
    if vm:
        h = c.execute("SELECT name FROM hosts WHERE id=?",
                      (vm["host_id"],)).fetchone()
        host_name = h["name"] if h else ""
    low = (action + " " + str(detail or "")).lower()
    severity = "critical" if action in ("host.reboot", "host.shutdown") \
        else "warning" if any(x in low for x in
                              ("fail", "error", "denied", "delete")) \
        else "info"
    tags = ["audit"]
    if action.startswith(("vm.", "host.", "snapshot.", "backup.")):
        tags.append("host_vm")
    return {"source": "audit", "tags": tags,
            "title": f"{action} {obj}".strip(), "detail": detail or "",
            "action": action, "username": username,
            "vm_id": vm["id"] if vm else None,
            "vm_name": vm["name"] if vm else "",
            "folder": vm["folder"] if vm else "",
            "owner": vm["owner"] if vm else "",
            "host_id": vm["host_id"] if vm else None,
            "host_name": host_name, "severity": severity,
            "event_key": f"audit:{action}:{obj}"}

def drain_syslog_queue(limit=200):
    """One worker pass: deliver due queued events. Returns (sent, failed)."""
    sent = failed = 0
    with connect() as c:
        rows = c.execute(
            "SELECT q.*, d.name AS d_name FROM syslog_queue q "
            "JOIN syslog_destinations d ON d.id=q.dest_id "
            "WHERE d.enabled=1 AND q.next_try<=? ORDER BY q.id LIMIT ?",
            (now_ts(), limit)).fetchall()
        dests = {r["id"]: r for r in c.execute(
            "SELECT * FROM syslog_destinations").fetchall()}
    for row in rows:
        dest = dests.get(row["dest_id"])
        if not dest:
            continue
        try:
            send_syslog_payload(dest, row["payload"])
            sent += 1
            with connect() as c:
                c.execute("DELETE FROM syslog_queue WHERE id=?", (row["id"],))
                if row["history_id"]:
                    c.execute("UPDATE syslog_history SET status='sent',"
                              "attempts=?,sent_at=? WHERE id=?",
                              (row["attempts"] + 1, now_iso(),
                               row["history_id"]))
                c.execute("UPDATE syslog_destinations SET "
                          "sent_count=sent_count+1,last_sent_at=?,"
                          "last_error='' WHERE id=?",
                          (now_iso(), dest["id"]))
                c.commit()
        except Exception as exc:
            failed += 1
            attempts = row["attempts"] + 1
            delay = min(300, 5 * (2 ** min(attempts, 6)))
            err = redact_text(str(exc))[:300]
            with connect() as c:
                c.execute("UPDATE syslog_queue SET attempts=?,next_try=? "
                          "WHERE id=?",
                          (attempts, now_ts() + delay, row["id"]))
                if row["history_id"]:
                    c.execute("UPDATE syslog_history SET status='retrying',"
                              "attempts=?,detail=? WHERE id=?",
                              (attempts, err, row["history_id"]))
                c.execute("UPDATE syslog_destinations SET "
                          "failed_count=failed_count+1,last_error=? "
                          "WHERE id=?", (err, dest["id"]))
                c.commit()
    return sent, failed

def syslog_worker():
    while True:
        try:
            sent, failed = drain_syslog_queue()
            if not sent and not failed:
                _syslog_wake.wait(timeout=5)
                _syslog_wake.clear()
        except Exception:
            time.sleep(5)

# ------------------------------------------------- MosNIC-style filters
FILTER_KEYS = ("q", "from", "to", "vm", "owner", "user", "username",
               "action", "status", "severity", "host_id", "folder", "tag")

def parse_pagination(params, default=50, maximum=500):
    try:
        page = max(1, int(params.get("page") or 1))
    except (TypeError, ValueError):
        page = 1
    try:
        per = int(params.get("per_page") or params.get("limit") or default)
    except (TypeError, ValueError):
        per = default
    per = max(1, min(maximum, per))
    return page, per

def _like(v):
    return f"%{str(v).replace('%', '').replace('_', '')}%"

def build_filter_where(params, spec):
    """spec: param -> (sql_fragment_with_?, arg_transform) or
    ('IN', [cols]) for free-text. Dates compare ISO strings."""
    where, args = [], []
    for key, rule in spec.items():
        val = params.get(key)
        if val in (None, "", "all"):
            continue
        if rule[0] == "IN":
            cols = rule[1]
            where.append("(" + " OR ".join(f"{c} LIKE ?" for c in cols) + ")")
            args += [_like(val)] * len(cols)
        else:
            where.append(rule[0])
            args.append(rule[1](val) if len(rule) > 1 and rule[1] else val)
    return where, args

def paged(c, base_sql, where, args, order, page, per):
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    total = c.execute(f"SELECT COUNT(*) FROM ({base_sql}{clause})",
                      args).fetchone()[0]
    rows = c.execute(f"{base_sql}{clause} ORDER BY {order} LIMIT ? OFFSET ?",
                     (*args, per, (page - 1) * per)).fetchall()
    return rows, {"total": total, "page": page, "per_page": per,
                  "pages": max(1, (total + per - 1) // per)}

def audit_filter_spec():
    return {
        "q": ("IN", ["a.username", "a.action", "a.obj", "a.detail"]),
        "from": ("a.ts>=?", None), "to": ("a.ts<=?", None),
        "vm": ("a.obj LIKE ?", _like),
        "owner": ("v.owner LIKE ?", _like),
        "user": ("a.username LIKE ?", _like),
        "username": ("a.username LIKE ?", _like),
        "action": ("a.action LIKE ?", _like),
        "host_id": ("v.host_id=?", lambda v: int(v)),
        "folder": ("v.folder=?", None),
        "tag": ("v.tags LIKE ?", lambda v: f'%"{v}"%'),
    }

def task_filter_spec():
    return {
        "q": ("IN", ["t.vm_name", "t.action", "t.kind", "t.message",
                     "t.requested_by"]),
        "from": ("t.created_at>=?", None), "to": ("t.created_at<=?", None),
        "vm": ("t.vm_name LIKE ?", _like),
        "owner": ("v.owner LIKE ?", _like),
        "user": ("t.requested_by LIKE ?", _like),
        "status": ("t.status=?", None),
        "host_id": ("v.host_id=?", lambda v: int(v)),
        "folder": ("v.folder=?", None),
        "tag": ("v.tags LIKE ?", lambda v: f'%"{v}"%'),
    }

def alert_filter_spec():
    return {
        "q": ("IN", ["al.title", "al.detail", "al.category", "v.name"]),
        "from": ("al.first_seen>=?", None),
        "to": ("al.first_seen<=?", None),
        "vm": ("v.name LIKE ?", _like),
        "owner": ("v.owner LIKE ?", _like),
        "user": ("al.acked_by LIKE ?", _like),
        "action": ("al.category LIKE ?", _like),
        "severity": ("al.severity=?", None),
        "host_id": ("al.host_id=?", lambda v: int(v)),
        "folder": ("v.folder=?", None),
        "tag": ("v.tags LIKE ?", lambda v: f'%"{v}"%'),
    }

def run_filter_spec(ts_col="started_at", user_col="created_by",
                    q_cols=("detail",)):
    return {
        "q": ("IN", list(q_cols)),
        "from": (f"{ts_col}>=?", None), "to": (f"{ts_col}<=?", None),
        "user": (f"{user_col} LIKE ?", _like),
        "status": ("status=?", None),
    }


# ---- remote path browser (1.4.6) ----
BROWSE_KINDS = {
    "dir": None, "iso": (".iso",), "vmx": (".vmx",),
    "ova": (".ova", ".ovf"), "file": None,
}
def validate_browse_path(path):
    """Absolute, normalised host path for browsing (no NUL, no ..)."""
    p = str(path or "/").strip() or "/"
    if "\x00" in p or not posixpath.isabs(p):
        raise ApiError(400, "Browse path must be an absolute path on the host")
    return posixpath.normpath(p)
def browse_entries(path, attrs, kind="dir"):
    """Pure: SFTP attrs -> sorted picker entries for kind."""
    if kind not in BROWSE_KINDS:
        raise ApiError(400, f"Unknown browse kind {kind!r}")
    exts = BROWSE_KINDS[kind]
    out = []
    for a in attrs:
        name = a.filename
        if name in (".", ".."):
            continue
        is_dir = statmod.S_ISDIR(a.st_mode or 0)
        if not is_dir:
            if kind == "dir":
                continue
            if exts and not name.lower().endswith(exts):
                continue
        out.append({"name": name,
                    "path": posixpath.join(path, name),
                    "is_dir": is_dir,
                    "size_bytes": int(a.st_size or 0),
                    "mtime": int(a.st_mtime or 0),
                    "selectable": is_dir if kind == "dir" else not is_dir})
    out.sort(key=lambda e: (not e["is_dir"], e["name"].lower()))
    return out[:500]
def browse_host_path(c, host_id, path, kind="dir"):
    row, cfg = require_host(c, host_id)
    path = validate_browse_path(path or cfg.get("vm_folder") or "/")
    client, fp = ssh_connect(cfg)
    try:
        note_fingerprint(c, cfg, fp, row["id"])
        sftp = client.open_sftp()
        try:
            try:
                attrs = sftp.listdir_attr(path)
            except (IOError, OSError) as exc:
                raise ApiError(400, f"Cannot list {path}: {exc}")
        finally:
            sftp.close()
    finally:
        client.close()
    parent = posixpath.dirname(path) if path != "/" else None
    return {"host_id": row["id"], "path": path, "parent": parent,
            "kind": kind, "entries": browse_entries(path, attrs, kind)}
def browse_mkdir(c, user, host_id, path, name, ip=""):
    row, cfg = require_host(c, host_id)
    parent = validate_browse_path(path)
    name = str(name or "").strip()
    if not name or "/" in name or name in (".", "..") or "\x00" in name:
        raise ApiError(400, "Folder name must be a single name, no slashes")
    dest = valid_abs_path(posixpath.join(parent, name), "new folder")
    client, fp = ssh_connect(cfg)
    try:
        note_fingerprint(c, cfg, fp, row["id"])
        sftp = client.open_sftp()
        try:
            try:
                sftp.mkdir(dest)
            except (IOError, OSError) as exc:
                raise ApiError(400, f"Cannot create {dest}: {exc}")
        finally:
            sftp.close()
    finally:
        client.close()
    audit(c, user["username"], "host.browse.mkdir", dest,
          f"created folder on host {row['id']}", ip)
    c.commit()
    return {"ok": True, "path": dest,
            "message": f"Folder created: {dest}"}


def note_fingerprint(c, cfg, fingerprint, host_id=None):
    """Record fingerprint if none stored; return True if it changed."""
    stored = cfg.get("stored_fingerprint") or ""
    if fingerprint and stored and fingerprint != stored:
        return True
    if fingerprint and not stored:
        hid = host_id or cfg.get("host_id") or 1
        update_host_fields(c, hid, {"host_key_fingerprint": fingerprint})
        c.commit()
    return False

def resolve_vmrun(client, cfg):
    configured = (cfg.get("vmrun_path") or "").strip()
    if configured:
        rc, _o, _e = ssh_exec(client, f"test -x {shlex.quote(configured)}")
        if rc == 0:
            return configured
        raise SSHError(f"Configured vmrun path is not executable on the host: {configured}")
    rc, out, _e = ssh_exec(
        client, "command -v vmrun || ls /usr/bin/vmrun 2>/dev/null || true")
    path = out.strip().splitlines()[0].strip() if out.strip() else ""
    if not path:
        raise SSHError("vmrun not found on the Workstation host — is VMware "
                       "Workstation installed there?")
    return path

def require_host(c, host_id=None):
    row = get_host(c, host_id)
    if not row or not row["configured"]:
        raise ApiError(400, "Host is not configured yet — save the host & SSH "
                            "settings first")
    return row, host_cfg(row)

def check_vmx_path(cfg, vmx_path):
    if not posixpath.isabs(vmx_path or ""):
        raise ApiError(400, "VM path is not absolute")
    if cfg.get("vm_folder") and not path_under(vmx_path, cfg["vm_folder"]):
        raise ApiError(400, "VM path is outside the configured VM folder; "
                            "check the host settings and refresh")

def backup_vmx(client, vmx_path):
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    backup = f"{vmx_path}.mosvm-backup-{stamp}"
    rc, _o, err = ssh_exec(client, f"cp -a {shlex.quote(vmx_path)} "
                                   f"{shlex.quote(backup)}")
    if rc != 0:
        raise SSHError(f"Could not back up .vmx on host: {err.strip()}")
    return backup

def refresh_snapshots(c, client, vmrun, vm, timeout=10):
    rc, out, _e = ssh_exec(client, " ".join(shlex.quote(x) for x in
                           [vmrun, "-T", "ws", "listSnapshots", vm["vmx_path"]]),
                           timeout=timeout)
    if rc == 0:
        snaps = parse_snapshot_list(out)
        c.execute("UPDATE vms SET snapshot_count=?,snapshots_json=? WHERE id=?",
                  (len(snaps), json.dumps(snaps), vm["id"]))
        c.commit()
        return snaps
    return _json_list(vm["snapshots_json"])

def health_for(state, critical, missing):
    if missing:
        return "critical"
    if state == "running":
        return "ok"
    if state in ("suspended", "paused"):
        return "warning"
    return "warning" if critical else "ok"

# ------------------------------------------------------------ host refresh

def collect_host_stats(client, vm_folder):
    """One SSH round trip: loadavg/nproc, meminfo, df, uptime."""
    folder_q = shlex.quote(vm_folder or "/")
    rc, out, _e = ssh_exec(client, "; ".join([
        "cat /proc/loadavg", "nproc", "head -5 /proc/meminfo",
        f"df -kP {folder_q} | tail -1", "cat /proc/uptime"]), timeout=15)
    stats = {"cpu_pct": 0.0, "mem_pct": 0.0, "mem_total_mb": 0,
             "mem_used_mb": 0, "disk_pct": 0.0, "disk_total_gb": 0.0,
             "disk_free_gb": 0.0, "disk_device": "", "disk_mount": "",
             "uptime_s": 0}
    if rc != 0:
        return stats
    lines = [l for l in out.splitlines() if l.strip()]
    try:
        load1 = float(lines[0].split()[0])
        ncpu = max(1, int(lines[1].strip()))
        stats["cpu_pct"] = round(min(100.0, load1 / ncpu * 100), 1)
    except Exception:
        pass
    mem_total, mem_used = parse_meminfo("\n".join(lines[2:7]))
    stats["mem_total_mb"], stats["mem_used_mb"] = mem_total, mem_used
    if mem_total:
        stats["mem_pct"] = round(mem_used / mem_total * 100, 1)
    for line in lines:
        parts = line.split()
        if len(parts) >= 6 and parts[1].isdigit() and "%" in parts[4]:
            stats["disk_total_gb"] = round(int(parts[1]) / 1048576, 1)
            stats["disk_free_gb"] = round(int(parts[3]) / 1048576, 1)
            stats["disk_pct"] = float(parts[4].rstrip("%"))
            stats["disk_device"] = parts[0]
            stats["disk_mount"] = parts[5] if len(parts) > 5 else ""
        if len(parts) == 2:
            try:
                stats["uptime_s"] = int(float(parts[0]))
            except ValueError:
                pass
    return stats

def persist_host_stats(c, stats, vmrun="", host_id=1):
    fields = {"state": "connected", "last_seen": now_iso(), "last_error": "",
              "cpu_pct": stats["cpu_pct"], "mem_pct": stats["mem_pct"],
              "mem_total_mb": stats["mem_total_mb"],
              "mem_used_mb": stats["mem_used_mb"],
              "disk_pct": stats["disk_pct"],
              "disk_total_gb": stats["disk_total_gb"],
              "disk_free_gb": stats["disk_free_gb"],
              "disk_device": stats.get("disk_device", ""),
              "disk_mount": stats.get("disk_mount", ""),
              "uptime_s": stats["uptime_s"],
              "prev_uptime_s": stats["uptime_s"],
              "prev_state": "connected", "refresh_failures": 0,
              "last_refresh_at": now_iso()}
    if vmrun:
        row = get_host(c, host_id)
        if row and not row["vmrun_path"]:
            fields["vmrun_path"] = vmrun
    update_host_fields(c, host_id, fields)
    c.commit()

# --------------------------------------- Workstation library registration
# vmrun clone/create does NOT update ~/.vmware/inventory.vmls, and the
# Workstation GUI never rescans the VM folder — so MosVM-created VMs
# were invisible in the GUI library. Registration appends a vmlist
# entry, but ONLY while the GUI is closed: the GUI reads the file at
# start and rewrites it from memory on exit/change, which would drop
# external edits (same mechanism that strips RemoteDisplay keys).
# While the GUI runs, registration is queued (inventory_pending) and
# applied by refresh/scheduler once the GUI has been closed; the VM
# then appears next time Workstation starts.
def inventory_path(cfg):
    return f"/home/{cfg['ssh_user']}/.vmware/inventory.vmls"

def _gui_running(client):
    try:
        rc, out, _e = ssh_exec(
            client, "ps -eo pid,args 2>/dev/null | grep -i vmware "
                    "| grep -v grep || true", timeout=15)
        return workstation_gui_running(out) if rc == 0 else True
    except Exception:
        return True  # unknown -> treat as running, queue safely

def register_vm_in_workstation(c, user, vm, client=None, cfg=None,
                               ip="", is_clone=False):
    """Register/queue one VM in the Workstation GUI library.

    Never raises: returns {status: registered|already|queued|error,
    message}. Safe to call after clone/create/restore/import.
    """
    own_client = client is None
    try:
        if cfg is None:
            _row, cfg = require_host(c, vm_host_id(vm))
        if own_client:
            client, fingerprint = ssh_connect(cfg)
            note_fingerprint(c, cfg, fingerprint, cfg.get("host_id"))
        inv_path = inventory_path(cfg)
        try:
            text = sftp_read(client, inv_path)
        except Exception:
            text = ""
        if posixpath.normpath(vm["vmx_path"]) in parse_inventory_vmls(text):
            c.execute("UPDATE vms SET inventory_registered=1,"
                      "inventory_pending=0 WHERE id=?", (vm["id"],))
            c.commit()
            return {"status": "already",
                    "message": "Already in the Workstation library"}
        if _gui_running(client):
            c.execute("UPDATE vms SET inventory_registered=0,"
                      "inventory_pending=1 WHERE id=?", (vm["id"],))
            audit(c, user["username"], "vm.inventory.queued", vm["name"],
                  "Workstation GUI is running; registration queued — "
                  "close Workstation and MosVM will register it, then "
                  "it appears on next Workstation start", ip)
            c.commit()
            return {"status": "queued",
                    "message": ("Workstation library registration queued: "
                                "the Workstation GUI is running and would "
                                "overwrite inventory.vmls. Close "
                                "Workstation, MosVM registers it "
                                "automatically, and it appears next time "
                                "Workstation starts")}
        uuid = ""
        try:
            kv = parse_vmx(sftp_read(client, vm["vmx_path"]))
            uuid = kv.get("uuid.bios") or kv.get("uuid.location") or ""
        except Exception:
            pass
        new_text, added = add_inventory_entry(
            text, vm["vmx_path"], vm["name"], vm["folder"] or "",
            uuid=uuid, is_clone=is_clone)
        if added:
            if text:
                stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
                backup = f"{inv_path}.mosvm-backup-{stamp}"
                rc, _o, err = ssh_exec(
                    client, f"cp -a {shlex.quote(inv_path)} "
                            f"{shlex.quote(backup)}")
                if rc != 0:
                    raise SSHError("Could not back up inventory.vmls: "
                                   + (err or "").strip()[:200])
            else:
                backup = ""
                ssh_exec(client, "mkdir -p "
                         + shlex.quote(posixpath.dirname(inv_path)))
            sftp_write(client, inv_path, new_text)
            check = sftp_read(client, inv_path)
            if posixpath.normpath(vm["vmx_path"]) not in \
                    parse_inventory_vmls(check):
                if backup:
                    ssh_exec(client, f"cp -a {shlex.quote(backup)} "
                                     f"{shlex.quote(inv_path)}")
                raise SSHError("inventory.vmls validation failed after "
                               "write; original restored from backup")
        c.execute("UPDATE vms SET inventory_registered=1,"
                  "inventory_pending=0 WHERE id=?", (vm["id"],))
        audit(c, user["username"], "vm.inventory.register", vm["name"],
              f"registered in Workstation library ({inv_path})"
              + (f", backup {backup}" if added and text else ""), ip)
        c.commit()
        return {"status": "registered",
                "message": ("Registered in the Workstation library — "
                            "it will appear next time Workstation starts")}
    except Exception as exc:
        try:
            c.execute("UPDATE vms SET inventory_pending=1 WHERE id=?",
                      (vm["id"],))
            audit(c, user["username"], "vm.inventory.queued", vm["name"],
                  f"registration deferred: {exc}", ip)
            c.commit()
        except Exception:
            pass
        return {"status": "queued",
                "message": ("Workstation library registration queued "
                            f"(will retry): {exc}")}
    finally:
        if own_client and client:
            try:
                client.close()
            except Exception:
                pass

def apply_pending_inventory(c, host_id, client, cfg, username="system"):
    """Apply queued registrations for a host if the GUI is closed."""
    pending = c.execute(
        "SELECT * FROM vms WHERE host_id=? AND inventory_pending=1 "
        "AND missing=0 ORDER BY name", (host_id,)).fetchall()
    if not pending or _gui_running(client):
        return []
    done = []
    for vm in pending:
        result = register_vm_in_workstation(
            c, {"username": username}, vm, client=client, cfg=cfg)
        if result["status"] in ("registered", "already"):
            done.append(vm["name"])
    return done

def process_inventory_queue():
    """Scheduler: apply queued registrations once GUIs are closed."""
    with connect() as c:
        host_ids = [r[0] for r in c.execute(
            "SELECT DISTINCT host_id FROM vms WHERE inventory_pending=1"
        ).fetchall()]
        for host_id in host_ids:
            try:
                _row, cfg = require_host(c, host_id)
                client, _fp = ssh_connect(cfg)
                try:
                    apply_pending_inventory(c, host_id, client, cfg)
                finally:
                    client.close()
            except Exception:
                pass

def refresh_host(c, user, ip="", host_id=None):
    row, cfg = require_host(c, host_id)
    host_id = row["id"]
    prev_uptime = row["uptime_s"] or 0
    prev_state = row["state"] or ""
    if not cfg["vm_folder"] or not posixpath.isabs(cfg["vm_folder"]):
        raise ApiError(400, "VM folder must be an absolute path on the Workstation host")
    c.commit()
    client = None
    try:
        client, fingerprint = ssh_connect(cfg)
        changed = note_fingerprint(c, cfg, fingerprint, host_id)
        vmrun = resolve_vmrun(client, cfg)
        folder_q = shlex.quote(cfg["vm_folder"])
        # Host stats FIRST and persisted immediately, so the status strip
        # is populated even if a later per-VM call is slow.
        warnings = []
        try:
            stats = collect_host_stats(client, cfg["vm_folder"])
            persist_host_stats(c, stats, vmrun, host_id)
        except Exception as exc:
            stats = None
            warnings.append(f"host stats failed ({exc})")
        rc, out, err = ssh_exec(
            client, f"find {folder_q} -maxdepth 4 -type f -iname '*.vmx' -print",
            timeout=60)
        if rc != 0:
            raise SSHError(f"Could not list VMs in {cfg['vm_folder']}: "
                           f"{err.strip() or 'find failed'}")
        vmx_paths = sorted(p.strip() for p in out.splitlines() if p.strip())[:500]
        rc, out, _e = ssh_exec(client, " ".join(shlex.quote(x) for x in
                                                [vmrun, "-T", "ws", "list"]))
        running = set(parse_vmrun_list(out)) if rc == 0 else set()
        # .vmdk sizes + .vmss (suspended) markers, one find each.
        vmdk_sizes = {}
        rc, out, _e = ssh_exec(
            client, f"find {folder_q} -maxdepth 4 -type f -iname '*.vmdk' "
                    f"-printf '%s\\t%p\\n'", timeout=60)
        if rc == 0:
            for line in out.splitlines():
                size, _, path = line.partition("\t")
                if size.isdigit() and path:
                    vmdk_sizes[path.strip()] = int(size)
        suspended_dirs = set()
        rc, out, _e = ssh_exec(
            client, f"find {folder_q} -maxdepth 4 -type f -iname '*.vmss' -print",
            timeout=60)
        if rc == 0:
            suspended_dirs = {posixpath.dirname(p.strip())
                              for p in out.splitlines() if p.strip()}
        # Workstation folder tree (best-effort; missing file is fine).
        inventory = {}
        for inv_path in (".vmware/inventory.vmls",
                         f"/home/{cfg['ssh_user']}/.vmware/inventory.vmls"):
            try:
                inventory = parse_inventory_vmls(sftp_read(client, inv_path))
                break
            except Exception:
                continue
        # Also import Workstation-library VMs that live outside the
        # configured VM folder (inventory is the GUI's own list);
        # otherwise they are invisible in MosVM entirely.
        for inv_vmx in sorted(inventory):
            if inv_vmx.lower().endswith(".vmx") and \
                    inv_vmx not in vmx_paths:
                rc, _o, _e = ssh_exec(
                    client, "test -f " + shlex.quote(inv_vmx), timeout=15)
                if rc == 0:
                    vmx_paths.append(inv_vmx)
        existing = {r["vmx_path"]: r for r in
                    c.execute("SELECT * FROM vms WHERE host_id=?",
                              (host_id,)).fetchall()}
        seen = set()
        imported = []  # (id, vmx_path, name, state) for phase 2
        name_repairs = []  # (id, vmx_path, chosen_name, state)
        # Phase 1: import/update EVERY discovered VM and commit. No slow
        # per-VM vmrun calls here, so one hung guest/snapshot query can
        # never abort discovery or leave VMs missing.
        for vmx_path in vmx_paths:
            seen.add(vmx_path)
            old = existing.get(vmx_path)
            try:
                kv = parse_vmx(sftp_read(client, vmx_path))
            except Exception as exc:
                kv = {}
                warnings.append(f"{posixpath.basename(vmx_path)}: "
                                f"could not read .vmx ({exc})")
            display_name = kv.get("displayname") or ""
            base_name = posixpath.basename(vmx_path)[:-4]
            name = display_name or base_name
            # Clone naming: vmrun sets displayName="Clone of <source>"
            # regardless of the name chosen in MosVM (folder/.vmx use
            # the chosen name). Never let that stale displayName
            # clobber the MosVM name on refresh; repair it below.
            name_repair = None
            if old:
                old_keys0 = old.keys()
                chosen = None
                if "name_edited" in old_keys0 and old["name_edited"]:
                    chosen = old["name"]
                elif display_name.lower().startswith("clone of ") and \
                        base_name != display_name and \
                        old["name"] in (base_name, display_name):
                    chosen = base_name
                if chosen:
                    name = chosen
                    if display_name != chosen:
                        name_repair = chosen
            vm_dir = posixpath.dirname(vmx_path)
            if vmx_path in running:
                state = "paused" if old and old["state"] == "paused" else "running"
            elif vm_dir in suspended_dirs:
                state = "suspended"
            else:
                state = "stopped"
            # Guest IP is phase-2 enrichment; keep last known values for now.
            if state in ("running", "paused"):
                ip_addr = old["ip"] if old else ""
                ip_state = (old["ip_state"] if old and old["ip"]
                            else "Checking guest IP…")
            elif state == "suspended":
                ip_addr, ip_state = "", "Suspended"
            else:
                ip_addr, ip_state = "", "Not running"
            # Disk: referenced .vmdk descriptors + their extent files.
            disk_bytes = 0
            for k, v in kv.items():
                if k.endswith(".filename") and v.lower().endswith(".vmdk"):
                    ref = v if posixpath.isabs(v) else posixpath.join(vm_dir, v)
                    stem = ref[:-5]
                    disk_bytes += sum(sz for p, sz in vmdk_sizes.items()
                                      if p == ref or p.startswith(stem + "-"))
            network = kv.get("ethernet0.connectiontype", "")
            if network == "custom" and kv.get("ethernet0.vnet"):
                network = f"custom ({kv['ethernet0.vnet']})"
            vnc_enabled = kv.get("remotedisplay.vnc.enabled", "").lower() == "true"
            # Never silently flip VNC to disabled: Workstation GUI can
            # rewrite the .vmx and drop RemoteDisplay keys. If MosVM
            # had VNC enabled and keys vanished, keep DB state and warn.
            if old and old["vnc_enabled"] and not vnc_enabled and \
                    "remotedisplay.vnc.enabled" not in kv:
                vnc_enabled = True
                vnc_port_keep = old["vnc_port"]
                warnings.append(
                    f"{name}: VNC keys missing from .vmx (Workstation "
                    "rewrote it on shutdown) — keeping MosVM VNC state; "
                    "MosVM re-applies the keys automatically on the "
                    "next power cycle/start, then Connect")
            else:
                vnc_port_keep = None
            try:
                vnc_port = int(kv.get("remotedisplay.vnc.port") or 0) or None
            except ValueError:
                vnc_port = None
            vnc_pw = kv.get("remotedisplay.vnc.password", "")
            if vnc_port_keep:
                vnc_port = vnc_port_keep
            derived_folder = derive_vm_folder(vmx_path, cfg["vm_folder"],
                                              inventory)
            fields = {
                "name": name, "guest_os": kv.get("guestos", ""),
                "state": state, "ip": ip_addr, "ip_state": ip_state,
                "vcpus": int(kv.get("numvcpus") or 0) if str(kv.get("numvcpus", "")).isdigit() else 0,
                "ram_mb": int(kv.get("memsize") or 0) if str(kv.get("memsize", "")).isdigit() else 0,
                "disk_gb": round(disk_bytes / 1073741824, 1),
                "network": network,
                "firmware": "efi" if kv.get("firmware", "").lower() == "efi" else "bios",
                "vnc_enabled": 1 if vnc_enabled else 0, "vnc_port": vnc_port,
                "last_seen": now_iso(), "missing": 0,
                "name_edited": 1 if name_repair or (old and "name_edited"
                    in old.keys() and old["name_edited"]) else 0,
                "inventory_registered": 1 if posixpath.normpath(vmx_path)
                    in inventory else 0,
                "nics_json": json.dumps(parse_nics(kv)),
                "disks_json": json.dumps(parse_disks(kv)),
                "cdroms_json": json.dumps(parse_cdroms(kv)),
            }
            if old:
                if old["state"] != state:
                    fields["prev_state"] = old["state"]
                    if old["state"] in ("running", "paused") and \
                            state == "stopped" and not old["missing"]:
                        recent = c.execute(
                            "SELECT COUNT(*) FROM audit WHERE obj=? AND "
                            "action IN ('vm.shutdown','vm.hard_off',"
                            "'vm.suspend','vm.power_cycle') AND ts>?",
                            (old["name"],
                             (datetime.now(timezone.utc)
                              - timedelta(minutes=15)).isoformat(
                                  timespec="seconds"))).fetchone()[0]
                        if not recent:
                            raise_alert(
                                c, f"vm_down:{old['id']}", "warning",
                                "vm_down",
                                f"VM stopped unexpectedly: {old['name']}",
                                "Was running at the previous refresh and is "
                                "now stopped, with no MosVM shutdown action "
                                "recorded.", host_id=host_id,
                                vm_id=old["id"])
                if state in ("running", "paused"):
                    resolve_alert(c, f"vm_down:{old['id']}")
                # Folder reconciliation: the Workstation inventory
                # wins on refresh (Mo reorganising in the GUI must
                # show up), unless the folder was explicitly edited
                # in MosVM metadata (folder_edited). VMs absent from
                # the inventory keep their folder unless unset.
                old_keys = old.keys()
                if "folder_edited" in old_keys and old["folder_edited"]:
                    pass
                elif posixpath.normpath(vmx_path) in inventory:
                    fields["folder"] = derived_folder
                elif not (old["folder"] or "").strip() or \
                        old["folder"].strip().lower() == "unfiled":
                    fields["folder"] = derived_folder
                fields["health"] = health_for(state, old["critical"], False)
                sets = ",".join(f"{k}=?" for k in fields)
                c.execute(f"UPDATE vms SET {sets} WHERE id=?",
                          (*fields.values(), old["id"]))
                if vnc_pw:
                    c.execute("UPDATE vms SET vnc_password_enc=? WHERE id=?",
                              (encrypt_secret(vnc_pw), old["id"]))
                vm_row = c.execute("SELECT * FROM vms WHERE id=?",
                                   (old["id"],)).fetchone()
            else:
                fields["health"] = health_for(state, 0, False)
                cur = c.execute(
                    "INSERT INTO vms(host_id,vmx_path,name,guest_os,state,ip,"
                    "ip_state,vcpus,ram_mb,disk_gb,network,firmware,folder,"
                    "health,vnc_enabled,vnc_port,vnc_password_enc,last_seen,"
                    "missing,nics_json,disks_json,cdroms_json,"
                    "inventory_registered) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0,?,?,?,?)",
                    (host_id, vmx_path, fields["name"], fields["guest_os"], state,
                     ip_addr, ip_state, fields["vcpus"], fields["ram_mb"],
                     fields["disk_gb"], network, fields["firmware"],
                     derived_folder, fields["health"], fields["vnc_enabled"],
                     vnc_port, encrypt_secret(vnc_pw) if vnc_pw else "",
                     fields["last_seen"], fields["nics_json"],
                     fields["disks_json"], fields["cdroms_json"],
                     fields["inventory_registered"]))
                vm_row = c.execute("SELECT * FROM vms WHERE id=?",
                                   (cur.lastrowid,)).fetchone()
            imported.append((vm_row["id"], vmx_path, name, state))
            if name_repair:
                name_repairs.append((vm_row["id"], vmx_path, name_repair,
                                     state))
        c.commit()
        for path, old in existing.items():
            if path not in seen and not old["missing"]:
                c.execute("UPDATE vms SET missing=1,state=?,health='critical' "
                          "WHERE id=?",
                          ("stopped" if old["state"] in ("running", "paused")
                           else old["state"], old["id"]))
                raise_alert(c, f"vm_missing:{old['id']}", "critical",
                            "vm_missing",
                            f"VM .vmx missing: {old['name']}",
                            f"{path} was not found on the host at refresh.",
                            host_id=host_id, vm_id=old["id"])
            elif path in seen:
                resolve_alert(c, f"vm_missing:{old['id']}")
        c.execute("UPDATE vms SET inventory_pending=0 WHERE host_id=? "
                  "AND inventory_registered=1", (host_id,))
        c.commit()
        # Repair stale clone displayNames (stopped VMs, GUI closed
        # only: the GUI rewrites .vmx/inventory from memory).
        if name_repairs:
            if _gui_running(client):
                for _id, _p, chosen, _s in name_repairs:
                    warnings.append(
                        f"{chosen}: Workstation still shows a stale "
                        "'Clone of …' name — close Workstation and "
                        "Refresh, MosVM will repair the name safely")
            else:
                inv_path = inventory_path(cfg)
                try:
                    inv_text = sftp_read(client, inv_path)
                except Exception:
                    inv_text = ""
                inv_changed = False
                for vm_id, vmx_path, chosen, state in name_repairs:
                    if state in ("running", "paused"):
                        warnings.append(
                            f"{chosen}: name repair pending — stop the "
                            "VM and Refresh to fix its Workstation name")
                        continue
                    try:
                        backup = set_vm_display_name(client, vmx_path,
                                                     chosen)
                        new_inv, changed = update_inventory_display_name(
                            inv_text, vmx_path, chosen)
                        if changed:
                            inv_text, inv_changed = new_inv, True
                        audit(c, user["username"], "vm.rename_repair",
                              chosen,
                              "displayName repaired to chosen name"
                              + (f" (backup {backup})" if backup else ""),
                              ip)
                        warnings.append(
                            f"Repaired Workstation name to {chosen}")
                    except Exception as exc:
                        warnings.append(
                            f"{chosen}: name repair failed ({exc})")
                if inv_changed:
                    stamp = datetime.now(timezone.utc).strftime(
                        "%Y%m%d-%H%M%S")
                    ssh_exec(client, f"cp -a {shlex.quote(inv_path)} "
                             + shlex.quote(
                                 f"{inv_path}.mosvm-backup-{stamp}"))
                    sftp_write(client, inv_path, inv_text)
                c.commit()
        try:
            registered_now = apply_pending_inventory(
                c, host_id, client, cfg, user["username"])
            if registered_now:
                warnings.append(
                    "Registered in Workstation library: "
                    + ", ".join(registered_now)
                    + " (visible next Workstation start)")
        except Exception as exc:
            warnings.append(f"Workstation library registration: {exc}")
        # Phase 2: best-effort enrichment, isolated per VM. A timeout or
        # error here is a warning only — it never aborts the refresh and
        # never marks the host disconnected.
        for vm_id, vmx_path, name, state in imported:
            if state in ("running", "paused"):
                try:
                    rc2, out2, _e2 = ssh_exec(
                        client, " ".join(shlex.quote(x) for x in
                                         [vmrun, "-T", "ws",
                                          "getGuestIPAddress", vmx_path]),
                        timeout=8)
                    candidate = out2.strip().splitlines()[0].strip() \
                        if out2.strip() else ""
                    try:
                        ipaddress.ip_address(candidate)
                        c.execute("UPDATE vms SET ip=?,ip_state=? WHERE id=?",
                                  (candidate, "VMware Tools", vm_id))
                    except ValueError:
                        c.execute("UPDATE vms SET ip='',ip_state=? WHERE id=?",
                                  ("Tools not running / no IP", vm_id))
                except Exception as exc:
                    warnings.append(f"{name}: guest IP check failed ({exc})")
                    c.execute("UPDATE vms SET ip_state=? WHERE id=?",
                              ("Guest IP check timed out", vm_id))
                c.commit()
            try:
                vm_row = c.execute("SELECT * FROM vms WHERE id=?",
                                   (vm_id,)).fetchone()
                refresh_snapshots(c, client, vmrun, vm_row, timeout=10)
            except Exception as exc:
                warnings.append(f"{name}: snapshot check failed ({exc})")
        # Resource history: host sample + best-effort per-VM usage.
        try:
            usage = collect_vm_usage(
                client, [p for _i, p, _n, _s in imported])
            vm_rows = [c.execute("SELECT * FROM vms WHERE id=?", (i,))
                       .fetchone() for i, _p, _n, _s in imported]
            record_history(c, host_id, stats,
                           [r for r in vm_rows if r], usage)
        except Exception as exc:
            warnings.append(f"history sample failed ({exc})")
        if stats is not None:
            persist_host_stats(c, stats, vmrun, host_id)
        running_count = sum(1 for _i, _p, _n, s in imported
                            if s in ("running", "paused"))
        warn_text = (f" ({len(warnings)} enrichment warning(s))"
                     if warnings else "")
        audit(c, user["username"], "host.refresh", cfg["address"],
              f"{len(seen)} VM(s) found, {running_count} running{warn_text}"
              + (": " + "; ".join(warnings[:5]) if warnings else ""), ip)
        resolve_alert(c, f"host_unreachable:{host_id}")
        resolve_alert(c, f"refresh_failed:{host_id}")
        evaluate_alerts(c)
        boot = detect_host_boot(prev_uptime, prev_state,
                                stats["uptime_s"] if stats else 0)
        autostart_triggered = False
        fresh_host = get_host(c, host_id)
        if boot and fresh_host["autostart_on_boot"]:
            audit(c, "system", "host.boot_detected", cfg["address"],
                  f"uptime reset/offline-to-online detected "
                  f"(was {prev_uptime}s/{prev_state}, now "
                  f"{stats['uptime_s'] if stats else 0}s); starting "
                  "autostart VMs", ip)
            autostart_triggered = True
            threading.Thread(target=_autostart_thread,
                             args=(host_id, "host-boot"),
                             daemon=True).start()
        elif boot:
            audit(c, "system", "host.boot_detected", cfg["address"],
                  "uptime reset/offline-to-online detected; autostart "
                  "on boot is OFF for this host, nothing started", ip)
        c.commit()
        result = {"ok": True, "host_id": host_id,
                  "boot_detected": boot,
                  "autostart_triggered": autostart_triggered,
                  "message": f"Refreshed: {len(seen)} VM(s) found, "
                             f"{running_count} running{warn_text}",
                  "found": len(seen), "running": running_count,
                  "warnings": warnings,
                  "counts": counts(c, host_id), "fleet_counts": counts(c), "host_key_changed": changed}
        if changed:
            result["message"] += (" — WARNING: SSH host key fingerprint has "
                                  "changed; verify before trusting this host")
        return result
    except SSHError as exc:
        failures = (row["refresh_failures"] or 0) + 1
        update_host_fields(c, host_id,
                           {"state": "disconnected",
                            "last_error": str(exc)[:500],
                            "refresh_failures": failures,
                            "last_refresh_at": now_iso()})
        audit(c, user["username"], "host.refresh", cfg["address"],
              f"failed: {exc}", ip)
        raise_alert(c, f"host_unreachable:{host_id}", "critical",
                    "host_unreachable",
                    f"Host unreachable: {row['name'] or cfg['address']}",
                    str(exc)[:400], host_id=host_id)
        if failures >= 3:
            raise_alert(c, f"refresh_failed:{host_id}", "warning",
                        "refresh_failed",
                        f"Refresh failing repeatedly: "
                        f"{row['name'] or cfg['address']}",
                        f"{failures} consecutive refresh failures.",
                        host_id=host_id)
        c.commit()
        raise ApiError(502, str(exc))
    finally:
        if client:
            try:
                client.close()
            except Exception:
                pass


# ------------------------------------------------- 1.3.1 lock/clone/thumb
def friendly_vmrun_error(text, context=""):
    """Plain-language mapping of raw vmrun/VIX errors (never show raw)."""
    s = str(text or "")
    low = s.lower()
    if "already in use" in low or "file is locked" in low or "cannot lock" in low:
        return ("Workstation reports the VM files are in use — the VM is "
                "open in the Workstation GUI, another operation (clone/"
                "power) is still running on it, or a stale lock (.lck) "
                "was left behind. Close the VM tab in Workstation (or "
                "wait for the other operation), then retry; MosVM "
                "auto-clears stale locks when no VM process is running.")
    if "anonymous guest" in low or "loginInGuest".lower() in low:
        return ("Live screen needs VNC enabled + a power cycle (Console "
                "tab), or guest login — anonymous guest operations are "
                "not allowed on this VM.")
    if "snapshot" in low and ("not found" in low or "does not exist" in low):
        return "That snapshot does not exist on the source VM — refresh and pick an existing snapshot."
    if "no such file" in low or "cannot find" in low:
        return "Workstation could not find the VM files — refresh inventory and check the VM folder."
    if "disk" in low and ("full" in low or "space" in low):
        return "Not enough free disk space on the host for this operation."
    return (f"{context}: {s.strip()[:300]}" if context and s.strip()
            else s.strip()[:300] or "Workstation operation failed")

def running_vmx_paths(client, vmrun):
    rc, out, _e = ssh_exec(client, " ".join(
        shlex.quote(x) for x in [vmrun, "-T", "ws", "list"]))
    return set(parse_vmrun_list(out)) if rc == 0 else set()

def clear_stale_locks(client, vm):
    """Remove *.lck dirs in the VM folder. Caller must have verified
    the VM is not running. Returns list of removed names."""
    d = posixpath.dirname(vm["vmx_path"])
    rc, out, _e = ssh_exec(
        client, "find %s -maxdepth 1 -name '*.lck' -type d -print"
        % shlex.quote(d))
    locks = [ln.strip() for ln in (out or "").splitlines() if ln.strip()]
    for lock in locks:
        # Only ever remove *.lck directories inside this VM's folder.
        if posixpath.dirname(lock) == d and lock.endswith(".lck"):
            ssh_exec(client, "rm -rf -- " + shlex.quote(lock))
    return locks

def start_vm_resilient(c, client, vmrun, vm, user, ip=""):
    """Start with lock-release retries. Returns (ok, output, error)."""
    last = ""
    for attempt in range(8):
        rc, out, err = ssh_exec(
            client, vmrun_command("start", vm["vmx_path"], vmrun),
            timeout=120)
        if rc == 0:
            return True, out or "", ""
        last = (err or out or "").strip()
        if vm["vmx_path"] in running_vmx_paths(client, vmrun):
            return True, out or "", ""  # it did start
        if "already in use" not in last.lower():
            break
        # File-in-use: wait for lock release; clear stale locks only
        # when no vmx process for this VM is running (not in list).
        time.sleep(5)
        locks = clear_stale_locks(client, vm)
        if locks:
            audit(c, user["username"], "vm.stale_locks_cleared",
                  vm["name"], "removed stale lock(s): "
                  + ", ".join(posixpath.basename(x) for x in locks), ip)
            c.commit()
        time.sleep(3)
    return False, "", last

def ensure_no_running_task(c, vm, what="operation",
                           exclude_task_id=None):
    # Expire orphaned locks first so a dead task never blocks forever.
    try:
        reconcile_stale_tasks(c)
    except Exception:
        pass
    # exclude_task_id: a long operation (e.g. patch remediation) that
    # legitimately drives a sub-step (guest reboot) must not block
    # itself — its own task row is 'running' for the whole run, so
    # without the exclusion the reboot always failed with "another
    # operation is already running ... (patch remediate ...)" naming
    # itself (1.12.1).
    sql = ("SELECT id,kind,action,requested_by,created_at FROM tasks "
           "WHERE vm_id=? AND status IN ('running','queued') ")
    args = [vm["id"]]
    if exclude_task_id:
        sql += "AND id<>? "
        args.append(int(exclude_task_id))
    row = c.execute(sql + "ORDER BY id DESC LIMIT 1", args).fetchone()
    if row:
        raise ApiError(409, f"Another {what} is already running on "
                       f"{vm['name']} ({row['kind']} {row['action']} by "
                       f"{row['requested_by']} since {row['created_at']}, "
                       f"Task #{row['id']}) "
                       "— wait for it to finish, then retry. Watch it "
                       "in the running-operations banner or Tasks. If "
                       "it is stuck, an admin can clear it in Tasks → "
                       "Clear stale operation.")

# --------------------------------------------------------- VM power actions
def reapply_vnc_keys(c, client, vm, user, ip=""):
    """Re-apply RemoteDisplay.vnc.* to the .vmx when DB says VNC on.

    Workstation rewrites the .vmx on shutdown from its in-memory
    config, stripping RemoteDisplay keys that were added (via SFTP)
    while the VM was running. So enabling VNC on a running VM and
    then power-cycling used to start the VM with no VNC at all.
    Callers must invoke this while the VM is STOPPED, after shutdown
    completes and before start. Existing password is kept (DB first,
    then .vmx); a new one is generated+stored only if neither has
    one. Returns True if keys were (re)written, False if already
    correct or VNC disabled in DB. Audited; password never logged.
    """
    if not vm["vnc_enabled"]:
        return False
    port = int(vm["vnc_port"] or 0) or allocate_vnc_port(c)
    text = sftp_read(client, vm["vmx_path"])
    kv = parse_vmx(text)
    password = decrypt_secret(vm["vnc_password_enc"]) \
        if vm["vnc_password_enc"] else ""
    if not password:
        password = kv.get("remotedisplay.vnc.password", "")
    generated = False
    if not password:
        password = secrets.token_urlsafe(12)[:16]
        generated = True
    want = {"remotedisplay.vnc.enabled": "TRUE",
            "remotedisplay.vnc.port": str(port),
            "remotedisplay.vnc.password": password,
            "remotedisplay.vnc.ip": "127.0.0.1"}
    if all(kv.get(k, "").lower() == v.lower() if k.endswith("enabled")
           else kv.get(k, "") == v for k, v in want.items()):
        return False
    backup = backup_vmx(client, vm["vmx_path"])
    sftp_write(client, vm["vmx_path"], set_vmx_keys(text, {
        "RemoteDisplay.vnc.enabled": "TRUE",
        "RemoteDisplay.vnc.port": str(port),
        "RemoteDisplay.vnc.password": password,
        "RemoteDisplay.vnc.ip": "127.0.0.1"}))
    if generated or not vm["vnc_password_enc"] or not vm["vnc_port"]:
        c.execute("UPDATE vms SET vnc_port=?,vnc_password_enc=? WHERE id=?",
                  (port, encrypt_secret(password), vm["id"]))
    audit(c, user["username"], "vm.console.reapply", vm["name"],
          f"RemoteDisplay.vnc.* re-applied to .vmx before start "
          f"(loopback port {port}; Workstation had stripped the keys "
          f"on shutdown; backup {posixpath.basename(backup)})", ip)
    c.commit()
    return True

def _power_cycle(c, client, vmrun, vm, user, task_id, changed, ip=""):
    """Clean shutdown, wait for the vmx process to exit, then start.

    This is what makes .vmx changes (e.g. enabling VNC) take effect;
    a guest restart keeps the same vmx process and does not reload it.
    Never forces a hard stop: if the guest does not shut down in time
    it reports that and leaves the VM as-is.
    """
    def _list_running():
        rc, out, _e = ssh_exec(client, " ".join(shlex.quote(x) for x in
                                                [vmrun, "-T", "ws", "list"]))
        return set(parse_vmrun_list(out)) if rc == 0 else set()
    out_all = ""
    if vm["vmx_path"] in _list_running():
        rc, out, err = ssh_exec(
            client, vmrun_command("shutdown", vm["vmx_path"], vmrun),
            timeout=120)
        out_all += out or ""
        if rc != 0:
            msg = (err or out).strip() or "guest shutdown failed"
            raise SSHError(f"Power cycle stopped: {msg[:400]} — the VM "
                           "was left running; shut it down manually or "
                           "use hard power-off")
        deadline = time.time() + 90
        while time.time() < deadline:
            if vm["vmx_path"] not in _list_running():
                break
            time.sleep(3)
        else:
            raise SSHError("Power cycle timed out waiting for the guest "
                           "to shut down (90s) — the VM was left as-is; "
                           "check the guest or use hard power-off")
    # VM is stopped now. Workstation rewrote the .vmx on shutdown
    # from in-memory config, stripping RemoteDisplay keys added
    # while running — re-apply them BEFORE start (1.3.3).
    reapply_vnc_keys(c, client, vm, user, ip)
    ok, out, err = start_vm_resilient(c, client, vmrun, vm, user, ip)
    out_all += out or ""
    if not ok:
        try:
            raise_alert(c, f"vm_down:{vm['id']}", "critical", "vm_down",
                        f"VM left DOWN after power cycle: {vm['name']}",
                        friendly_vmrun_error(err, "start"),
                        host_id=vm_host_id(vm), vm_id=vm["id"])
            c.commit()
        except Exception:
            pass
        raise SSHError("Power cycle: VM shut down but start failed — "
                       "VM IS DOWN. "
                       + friendly_vmrun_error(err, "start"))
    c.execute("UPDATE vms SET state='running',health=?,last_seen=? "
              "WHERE id=?",
              (health_for("running", vm["critical"], vm["missing"]),
               now_iso(), vm["id"]))
    message = (f"{vm['name']}: power cycle completed — .vmx changes "
               "(e.g. VNC console) are now in effect")
    if changed:
        message += " (warning: SSH host key fingerprint changed)"
    finish_task(c, task_id, True, message, out_all)
    audit(c, user["username"], "vm.power_cycle", vm["name"], message, ip)
    c.commit()
    fresh = c.execute("SELECT * FROM vms WHERE id=?",
                      (vm["id"],)).fetchone()
    emit_webhook_event(c, "vm.power",
                       {"vm": vm["name"], "vm_id": vm["id"],
                        "action": "power_cycle", "state": "running",
                        "by": user["username"]})
    return {"ok": True, "message": message, "task_id": task_id,
            "vm": public_vm(c, user, fresh)}

def execute_vm_action(c, user, vm, action, ip="", override_reason="",
                      bypass_maintenance=False, exclude_task_id=None):
    """Run a power action via vmrun. Returns result dict; raises ApiError.

    exclude_task_id lets a parent operation (patch remediation
    rebooting the guest) exclude its own running task row from the
    already-running guard instead of blocking itself.
    """
    ensure_no_running_task(c, vm, "power/clone operation",
                           exclude_task_id=exclude_task_id)
    maint_warning = check_maintenance(
        c, user, vm, action, override_reason, bypass_maintenance, ip)
    row, cfg = require_host(c, vm_host_id(vm))
    check_vmx_path(cfg, vm["vmx_path"])
    task_id = create_task(c, "power", vm, action, user["username"],
                          f"{action} {vm['name']}")
    client = None
    try:
        client, fingerprint = ssh_connect(cfg)
        changed = note_fingerprint(c, cfg, fingerprint, cfg.get('host_id'))
        vmrun = resolve_vmrun(client, cfg)
        if action == "power_cycle":
            return _power_cycle(c, client, vmrun, vm, user, task_id,
                                changed, ip)
        if action == "start":
            # Re-apply VNC keys stripped by a previous shutdown
            # rewrite, while stopped, before starting (1.3.3).
            if vm["vmx_path"] not in running_vmx_paths(client, vmrun):
                reapply_vnc_keys(c, client, vm, user, ip)
            ok, out, err = start_vm_resilient(c, client, vmrun, vm, user, ip)
            if not ok:
                raise SSHError(friendly_vmrun_error(err, "start"))
        else:
            cmd = vmrun_command(action, vm["vmx_path"], vmrun)
            rc, out, err = ssh_exec(client, cmd, timeout=120)
            if rc != 0:
                msg = (err or out).strip() or f"vmrun {action} failed (exit {rc})"
                raise SSHError(friendly_vmrun_error(msg, action))
        optimistic = {"start": "running", "shutdown": "stopped",
                      "restart": "running", "suspend": "suspended",
                      "pause": "paused", "unpause": "running",
                      "hard_off": "stopped"}[action]
        state = optimistic
        rc2, out2, _e2 = ssh_exec(client, " ".join(
            shlex.quote(x) for x in [vmrun, "-T", "ws", "list"]))
        if rc2 == 0:
            running = set(parse_vmrun_list(out2))
            if vm["vmx_path"] in running and state not in ("paused",):
                state = "running"
            elif vm["vmx_path"] not in running and state == "running":
                state = "stopped"
        c.execute("UPDATE vms SET state=?,health=?,last_seen=? WHERE id=?",
                  (state, health_for(state, vm["critical"], vm["missing"]),
                   now_iso(), vm["id"]))
        message = f"{vm['name']}: {action} completed"
        if changed:
            message += " (warning: SSH host key fingerprint changed)"
        if maint_warning:
            message += f" ({maint_warning})"
        finish_task(c, task_id, True, message, out)
        audit(c, user["username"], f"vm.{action}", vm["name"],
              f"state now {state}", ip)
        c.commit()
        emit_webhook_event(c, "vm.power",
                           {"vm": vm["name"], "vm_id": vm["id"],
                            "action": action, "state": state,
                            "by": user["username"]})
        fresh = c.execute("SELECT * FROM vms WHERE id=?", (vm["id"],)).fetchone()
        return {"ok": True, "task_id": task_id, "message": message,
                "vm": public_vm(c, user, fresh)}
    except (SSHError, ApiError) as exc:
        msg = exc.message if isinstance(exc, ApiError) else str(exc)
        finish_task(c, task_id, False, msg)
        audit(c, user["username"], f"vm.{action}", vm["name"],
              f"failed: {msg}", ip)
        c.commit()
        raise ApiError(502, msg, task_id=task_id)
    finally:
        if client:
            try:
                client.close()
            except Exception:
                pass


# --------------------------------- snapshot timeout/reuse (1.11.1)
# A running VM with several GB of RAM writes a multi-GB .vmem file
# during snapshot; on a busy/nearly-full datastore that legitimately
# takes many minutes. The old hard 180s SSH timeout declared failure
# while vmrun kept going and completed on the host, leaving orphan
# snapshots and a failed patch run. Default is now 30 minutes,
# configurable in Patch compliance settings.
def snapshot_timeout_s(c):
    try:
        mins = int(get_setting(c, "snapshot_timeout_minutes", "30") or 30)
    except (TypeError, ValueError):
        mins = 30
    return max(1, min(240, mins)) * 60

def _is_timeout_error(exc):
    return "timed out" in str(exc).lower()

def _snapshot_names(snaps):
    return [x.get("name", "") if isinstance(x, dict) else str(x)
            for x in (snaps or [])]

def verify_snapshot_op(c, client, cfg, vmrun, vm, op, snap_name):
    """After an SSH timeout, ask the host what actually happened.

    Returns (verified: bool, snaps, client). Create is verified when
    the snapshot now exists; delete when it no longer does. Revert
    cannot be verified from listSnapshots, so it stays unverified.
    A fresh SSH connection is tried if the timed-out one is dead.
    """
    snaps = None
    for attempt in range(2):
        try:
            rc, out, _e = ssh_exec(
                client, " ".join(shlex.quote(x) for x in
                                 [vmrun, "-T", "ws", "listSnapshots",
                                  vm["vmx_path"]]), timeout=60)
            if rc == 0:
                snaps = parse_snapshot_list(out)
                c.execute("UPDATE vms SET snapshot_count=?,"
                          "snapshots_json=? WHERE id=?",
                          (len(snaps), json.dumps(snaps), vm["id"]))
                c.commit()
                break
            snaps = None
        except Exception:
            snaps = None
        if attempt == 0:
            try:
                client.close()
            except Exception:
                pass
            try:
                client, _fp = ssh_connect(cfg)
            except Exception:
                break
    if snaps is None:
        return False, _json_list(vm["snapshots_json"]), client
    names = _snapshot_names(snaps)
    if op == "create":
        return snap_name in names, snaps, client
    if op == "delete":
        return snap_name not in names, snaps, client
    return False, snaps, client

_PREPATCH_RE = re.compile(r"^mosvm-prepatch-(\d{8})-(\d{6})$")

def prepatch_snapshot_time(name):
    m = _PREPATCH_RE.match(str(name or ""))
    if not m:
        return None
    try:
        return datetime.strptime(m.group(1) + m.group(2),
                                 "%Y%m%d%H%M%S").replace(
                                     tzinfo=timezone.utc)
    except ValueError:
        return None

def find_reusable_prepatch(c, vm, max_age_hours=None, snaps=None,
                           now=None):
    """Newest mosvm-prepatch-* snapshot young enough to reuse.

    Pure given `snaps` (defaults to the VM's cached snapshot list).
    Not reusable if a patch remediation already succeeded after the
    snapshot was taken (rollback would undo that patch run too).
    Returns {"name","age_hours","taken_at"} or None.
    """
    if max_age_hours is None:
        max_age_hours = patch_settings(c)["prepatch_reuse_hours"]
    if not max_age_hours or int(max_age_hours) <= 0:
        return None
    if snaps is None:
        snaps = _json_list(vm["snapshots_json"])
    now = now or datetime.now(timezone.utc)
    best = None
    for name in _snapshot_names(snaps):
        taken = prepatch_snapshot_time(name)
        if not taken:
            continue
        age_h = (now - taken).total_seconds() / 3600.0
        if age_h < 0 or age_h > float(max_age_hours):
            continue
        if best is None or taken > best[0]:
            best = (taken, name, age_h)
    if not best:
        return None
    taken, name, age_h = best
    try:
        row = c.execute(
            "SELECT MAX(finished_at) FROM patch_runs WHERE vm_id=? "
            "AND kind='remediate' AND status='success' AND dry_run=0",
            (vm["id"],)).fetchone()
        last_ok = row[0] if row else None
        if last_ok:
            when = datetime.fromisoformat(last_ok)
            if when.tzinfo is None:
                when = when.replace(tzinfo=timezone.utc)
            if when > taken:
                return None
    except Exception:
        pass
    return {"name": name, "age_hours": round(age_h, 2),
            "taken_at": taken.isoformat()}

def refresh_vm_snapshots_live(c, vm):
    """Best-effort live listSnapshots refresh; cached list on failure.
    Used before patch remediation so a snapshot vmrun completed after
    an earlier MosVM timeout is seen (and reused) instead of missed.
    """
    try:
        _row, cfg = require_host(c, vm_host_id(vm))
        client, _fp = ssh_connect(cfg)
        try:
            vmrun = resolve_vmrun(client, cfg)
            rc, out, _e = ssh_exec(
                client, " ".join(shlex.quote(x) for x in
                                 [vmrun, "-T", "ws", "listSnapshots",
                                  vm["vmx_path"]]), timeout=60)
            if rc == 0:
                snaps = parse_snapshot_list(out)
                c.execute("UPDATE vms SET snapshot_count=?,"
                          "snapshots_json=? WHERE id=?",
                          (len(snaps), json.dumps(snaps), vm["id"]))
                c.commit()
                return snaps
        finally:
            client.close()
    except Exception:
        pass
    return _json_list(vm["snapshots_json"])

def execute_snapshot_op(c, user, vm, op, snap_name, ip="", progress_cb=None, timeout_s=None):
    """op: create|revert|delete. Returns result dict; raises ApiError."""
    if not valid_snapshot_name(snap_name or ""):
        raise ApiError(400, "Invalid snapshot name")
    row, cfg = require_host(c, vm_host_id(vm))
    check_vmx_path(cfg, vm["vmx_path"])
    vmrun_op = {"create": "snapshot", "revert": "revertToSnapshot",
                "delete": "deleteSnapshot"}[op]
    # vmrun reports no snapshot progress: indeterminate bar +
    # elapsed + typical duration from this VM's history, never a
    # frozen percentage.
    typical_s = typical_snapshot_s(c, vm["id"]) if op == "create" else None
    task_id = create_task(c, "snapshot", vm, op, user["username"],
                          f"{op} snapshot {snap_name} on {vm['name']}",
                          indeterminate=True, typical_s=typical_s,
                          progress=0)
    client = None
    try:
        client, fingerprint = ssh_connect(cfg)
        note_fingerprint(c, cfg, fingerprint, cfg.get('host_id'))
        vmrun = resolve_vmrun(client, cfg)
        cmd = " ".join(shlex.quote(x) for x in
                       [vmrun, "-T", "ws", vmrun_op, vm["vmx_path"], snap_name])
        timeout_s = int(timeout_s or snapshot_timeout_s(c))
        verified_note = ""
        stop_beat = threading.Event()
        started = time.monotonic()
        def _beat():
            while not stop_beat.wait(15):
                elapsed = int(time.monotonic() - started)
                typical_note = (f"; typically ~{typical_s}s for "
                                f"this VM" if typical_s else "")
                msg = (f"{op} snapshot {snap_name} on {vm['name']} "
                       f"— {elapsed}s elapsed{typical_note} "
                       f"(timeout {timeout_s // 60} min)")
                # Stage-weighted estimate advances with elapsed vs
                # typical (capped); UI still renders indeterminate.
                est = (min(95, round(95 * elapsed / typical_s))
                       if typical_s else 0)
                try:
                    with connect() as cc:
                        cc.execute(
                            "UPDATE tasks SET message=?,progress=?,"
                            "indeterminate=1,typical_s=? WHERE id=?",
                            (msg[:500], est, typical_s, task_id))
                        cc.commit()
                except Exception:
                    pass
                if progress_cb:
                    try:
                        progress_cb(elapsed)
                    except Exception:
                        pass
        beat = threading.Thread(target=_beat, daemon=True)
        beat.start()
        try:
            rc, out, err = ssh_exec(client, cmd, timeout=timeout_s)
        except SSHError as exc:
            stop_beat.set()
            if not _is_timeout_error(exc):
                raise
            # vmrun may still be working (or may have finished) on
            # the host: verify before declaring failure.
            ok, snaps, client = verify_snapshot_op(
                c, client, cfg, vmrun, vm, op, snap_name)
            if not ok:
                raise SSHError(
                    f"Snapshot {op} timed out after {timeout_s}s and "
                    f"could not be verified via listSnapshots — "
                    f"vmrun may still be running on the host; check "
                    f"the VM's snapshots before retrying")
            verified_note = (f" (SSH timed out after {timeout_s}s; "
                             f"verified via listSnapshots)")
            rc, out, err = 0, "", ""
            snaps = refresh_snapshots(c, client, vmrun, vm)
            return _finish_snapshot_op(
                c, user, vm, op, snap_name, task_id, snaps, out,
                verified_note, ip)
        finally:
            stop_beat.set()
        if rc != 0:
            raise SSHError((err or out).strip()[:500] or
                           f"vmrun {vmrun_op} failed (exit {rc})")
        snaps = refresh_snapshots(c, client, vmrun, vm)
        return _finish_snapshot_op(c, user, vm, op, snap_name, task_id,
                                   snaps, out, verified_note, ip)
    except (SSHError, ApiError) as exc:
        msg = exc.message if isinstance(exc, ApiError) else str(exc)
        finish_task(c, task_id, False, msg)
        audit(c, user["username"], f"snapshot.{op}", vm["name"],
              f"failed: {msg}", ip)
        c.commit()
        raise ApiError(502, msg, task_id=task_id)
    finally:
        if client:
            try:
                client.close()
            except Exception:
                pass

def _finish_snapshot_op(c, user, vm, op, snap_name, task_id, snaps, out,
                    verified_note, ip):
    if op == "revert":
        c.execute("UPDATE vms SET state='stopped' WHERE id=?", (vm["id"],))
        c.commit()
    message = (f"Snapshot '{snap_name}' {op} completed on "
               f"{vm['name']}{verified_note}")
    finish_task(c, task_id, True, message, out)
    audit(c, user["username"], f"snapshot.{op}", vm["name"],
          f"snapshot '{snap_name}'", ip)
    c.commit()
    emit_webhook_event(c, "vm.snapshot",
                       {"vm": vm["name"], "vm_id": vm["id"],
                        "op": op, "snapshot": snap_name,
                        "by": user["username"]})
    fresh = c.execute("SELECT * FROM vms WHERE id=?", (vm["id"],)).fetchone()
    return {"ok": True, "task_id": task_id, "message": message,
            "snapshots": snaps, "vm": public_vm(c, user, fresh)}

def execute_delete_vm(c, user, vm, ip=""):
    row, cfg = require_host(c, vm_host_id(vm))
    check_vmx_path(cfg, vm["vmx_path"])
    task_id = create_task(c, "delete", vm, "delete", user["username"],
                          f"delete {vm['name']}")
    client = None
    try:
        if vm["state"] in ("running", "paused"):
            raise SSHError(f"{vm['name']} is {vm['state']}; stop it before deleting")
        client, fingerprint = ssh_connect(cfg)
        note_fingerprint(c, cfg, fingerprint, cfg.get('host_id'))
        vmrun = resolve_vmrun(client, cfg)
        cmd = " ".join(shlex.quote(x) for x in
                       [vmrun, "-T", "ws", "deleteVM", vm["vmx_path"]])
        rc, out, err = ssh_exec(client, cmd, timeout=300)
        if rc != 0:
            rc2, _o, _e = ssh_exec(client, f"test -e {shlex.quote(vm['vmx_path'])}")
            if rc2 == 0:
                raise SSHError((err or out).strip()[:500] or
                               f"vmrun deleteVM failed (exit {rc})")
            # Files already gone: treat as deleted.
        c.execute("DELETE FROM vm_permissions WHERE vm_id=?", (vm["id"],))
        c.execute("DELETE FROM vms WHERE id=?", (vm["id"],))
        message = f"{vm['name']} deleted"
        finish_task(c, task_id, True, message, out)
        audit(c, user["username"], "vm.delete", vm["name"],
              f"deleted {vm['vmx_path']}", ip)
        c.commit()
        return {"ok": True, "task_id": task_id, "message": message}
    except (SSHError, ApiError) as exc:
        msg = exc.message if isinstance(exc, ApiError) else str(exc)
        finish_task(c, task_id, False, msg)
        audit(c, user["username"], "vm.delete", vm["name"],
              f"failed: {msg}", ip)
        c.commit()
        raise ApiError(502, msg, task_id=task_id)
    finally:
        if client:
            try:
                client.close()
            except Exception:
                pass

def allocate_vnc_port(c):
    row = c.execute("SELECT MAX(vnc_port) FROM vms").fetchone()
    return max(5901, (row[0] or 5900) + 1)

def execute_clone(c, user, source, name, mode="full", snapshot=None,
                  folder=None, tags=None, ip="", deploy_notes="",
                  network=None, vmnet=""):
    if not valid_vm_name(name or ""):
        raise ApiError(400, "Invalid VM name")
    if mode not in ("full", "linked"):
        raise ApiError(400, "Clone mode must be full or linked")
    if snapshot and not valid_snapshot_name(snapshot):
        raise ApiError(400, "Invalid snapshot name")
    net_spec = validate_network_spec(network, vmnet)
    row, cfg = require_host(c, vm_host_id(source))
    check_vmx_path(cfg, source["vmx_path"])
    dest_dir = posixpath.join(cfg["vm_folder"], name)
    dest_vmx = posixpath.join(dest_dir, name + ".vmx")
    if c.execute("SELECT id FROM vms WHERE host_id=? AND vmx_path=?",
                 (row["id"], dest_vmx)).fetchone():
        raise ApiError(409, f"A VM already exists at {dest_vmx}")
    # Linked clone from "current state" (no snapshot picked): Workstation
    # requires a snapshot, so MosVM auto-creates one first (below).
    auto_snapshot = (mode == "linked" and not snapshot)
    ensure_no_running_task(c, source, "power/clone operation")
    task_id = create_task(c, "clone", source, "clone", user["username"],
                          f"clone {source['name']} -> {name} ({mode})")
    client = None
    try:
        client, fingerprint = ssh_connect(cfg)
        note_fingerprint(c, cfg, fingerprint, cfg.get('host_id'))
        vmrun = resolve_vmrun(client, cfg)
        if source["vmx_path"] in running_vmx_paths(client, vmrun):
            raise SSHError(
                f"{source['name']} is running — Workstation cannot clone "
                "a running VM (its files are locked). Shut it down first, "
                "then clone"
                + (" (current state is fine: MosVM will snapshot first)."
                   if auto_snapshot else "."))
        rc, _o, _e = ssh_exec(client, f"test -e {shlex.quote(dest_dir)}")
        if rc == 0:
            raise SSHError(f"Destination already exists on the host: "
                           f"{dest_dir} — choose another name or remove "
                           "that folder first.")
        if auto_snapshot:
            snapshot = ("mosvm-linked-"
                        + datetime.now(timezone.utc).strftime(
                            "%Y%m%d-%H%M%S"))
            try:
                rc, out, err = ssh_exec(
                    client, " ".join(shlex.quote(x) for x in
                                     [vmrun, "-T", "ws", "snapshot",
                                      source["vmx_path"], snapshot]),
                    timeout=snapshot_timeout_s(c))
            except SSHError as exc:
                if not _is_timeout_error(exc):
                    raise
                ok, _snaps, client = verify_snapshot_op(
                    c, client, cfg, vmrun, source, "create", snapshot)
                if not ok:
                    raise SSHError(
                        "Auto-snapshot for linked clone timed out and "
                        "could not be verified via listSnapshots")
                rc, out, err = 0, "", ""
            if rc != 0:
                raise SSHError(
                    "Could not snapshot the current state for the linked "
                    "clone: " + friendly_vmrun_error(err or out,
                                                     "snapshot"))
            audit(c, user["username"], "vm.snapshot", source["name"],
                  f"auto-snapshot {snapshot} for linked clone {name}", ip)
            c.commit()
        ssh_exec(client, f"mkdir -p {shlex.quote(dest_dir)}")
        created_dest = True
        parts = [vmrun, "-T", "ws", "clone", source["vmx_path"], dest_vmx, mode]
        if snapshot:
            parts.append(f"-snapshot={snapshot}")
        rc, out, err = ssh_exec(client, " ".join(shlex.quote(x) for x in parts),
                                timeout=900)
        if rc != 0:
            # Clean only the partial destination MosVM just created.
            ssh_exec(client, "rm -rf -- " + shlex.quote(dest_dir),
                     timeout=120)
            raise SSHError("Clone failed. "
                           + friendly_vmrun_error(err or out, "clone")
                           + " The partial destination folder was removed.")
        # vmrun clone ignores the chosen name in displayName
        # ("Clone of <source>"); set it while the clone is stopped,
        # before registration/refresh can sync the stale name.
        rename_note = ""
        try:
            set_vm_display_name(client, dest_vmx, name)
        except Exception as exc:
            rename_note = (f" Warning: could not set displayName "
                           f"({exc}); Refresh will repair it.")
        net_note = ""
        clone_network = source["network"]
        if net_spec:
            try:
                apply_network_to_vmx(client, dest_vmx,
                                     net_spec[0], net_spec[1])
                clone_network = net_spec[2]
                net_note = f" Network set to {net_spec[2]}."
            except Exception as exc:
                net_note = (f" Warning: could not set network to "
                            f"{net_spec[2]} ({exc}); clone kept the "
                            f"source network — edit it in the Network tab.")
        cur = c.execute(
            "INSERT INTO vms(host_id,vmx_path,name,name_edited,guest_os,"
            "state,vcpus,ram_mb,disk_gb,network,firmware,folder,tags,"
            "owner,health,last_seen,deploy_notes,notes) "
            "VALUES(?,?,?,1,?,'stopped',?,?,?,?,?,?,?,?,?,?,?,?)",
            (row["id"], dest_vmx, name, source["guest_os"], source["vcpus"],
             source["ram_mb"], source["disk_gb"], clone_network,
             source["firmware"],
             folder if folder is not None else source["folder"],
             json.dumps(tags) if tags is not None else source["tags"],
             source["owner"], "ok", now_iso(), deploy_notes or "",
             deploy_notes or ""))
        c.commit()
        fresh = c.execute("SELECT * FROM vms WHERE id=?",
                          (cur.lastrowid,)).fetchone()
        refresh_snapshots(c, client, vmrun, fresh)
        reg = register_vm_in_workstation(c, user, fresh, client=client,
                                         cfg=cfg, ip=ip, is_clone=True)
        message = f"Cloned {source['name']} to {name} ({mode})" + (
            f" from auto-snapshot {snapshot}" if auto_snapshot else "")
        message += ". " + reg["message"] + rename_note + net_note
        finish_task(c, task_id, True, message, out)
        audit(c, user["username"], "vm.clone", name,
              f"cloned from {source['name']} ({mode})", ip)
        c.commit()
        fresh = c.execute("SELECT * FROM vms WHERE id=?",
                          (cur.lastrowid,)).fetchone()
        return {"ok": True, "task_id": task_id, "message": message,
                "vm": public_vm(c, user, fresh)}
    except (SSHError, ApiError, sqlite3.Error) as exc:
        msg = exc.message if isinstance(exc, ApiError) else str(exc)
        if isinstance(exc, sqlite3.Error):
            msg = ("Clone created on the host but MosVM could not record "
                   f"it ({exc}). Refresh to import it.")
        finish_task(c, task_id, False, msg)
        audit(c, user["username"], "vm.clone", name, f"failed: {msg}", ip)
        c.commit()
        raise ApiError(502, msg, task_id=task_id)
    finally:
        if client:
            try:
                client.close()
            except Exception:
                pass


# ------------------------------------------------- 1.2.0 execution layer
def app_settings(c):
    def _i(key, default, lo, hi):
        try:
            return max(lo, min(hi, int(get_setting(c, key, str(default)))))
        except (TypeError, ValueError):
            return default
    return {"thumb_ttl_s": _i("thumb_ttl_s", 120, 10, 3600),
            "thumb_refresh_s": _i("thumb_refresh_s", 10, 5, 3600),
            "history_interval_s": _i("history_interval_s", 300, 30, 86400),
            "history_retention_days": _i("history_retention_days", 30, 1, 365),
            "iso_max_gb": _i("iso_max_gb", 20, 1, 200)}

def record_metric_sample(c, host_id, vm_id=None, cpu_pct=None, mem_pct=None,
                         mem_used_mb=None, mem_total_mb=None, disk_pct=None,
                         disk_free_gb=None, disk_total_gb=None, disk_gb=None,
                         ts_epoch=None, state=""):
    ts_epoch = int(ts_epoch or now_ts())
    c.execute(
        "INSERT INTO metric_samples(ts_epoch,ts,host_id,vm_id,cpu_pct,"
        "mem_pct,mem_used_mb,mem_total_mb,disk_pct,disk_free_gb,"
        "disk_total_gb,disk_gb,state) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (ts_epoch, datetime.fromtimestamp(ts_epoch, timezone.utc)
         .isoformat(timespec="seconds"), int(host_id),
         int(vm_id) if vm_id else None, cpu_pct, mem_pct, mem_used_mb,
         mem_total_mb, disk_pct, disk_free_gb, disk_total_gb, disk_gb,
         state or ""))

def prune_metric_samples(c, retention_days, now_epoch=None):
    cutoff = int(now_epoch or now_ts()) - int(retention_days) * 86400
    cur = c.execute("DELETE FROM metric_samples WHERE ts_epoch<?", (cutoff,))
    return cur.rowcount

def history_series(c, host_id=None, vm_id=None, hours=24):
    since = now_ts() - int(hours) * 3600
    if vm_id:
        rows = c.execute(
            "SELECT * FROM metric_samples WHERE vm_id=? AND ts_epoch>=? "
            "ORDER BY ts_epoch", (int(vm_id), since)).fetchall()
    else:
        rows = c.execute(
            "SELECT * FROM metric_samples WHERE vm_id IS NULL AND host_id=? "
            "AND ts_epoch>=? ORDER BY ts_epoch",
            (int(host_id or 1), since)).fetchall()
    return [dict(r) for r in rows]

def host_trends(c):
    """{host_id: trend|None} from all retained host disk-free samples."""
    out = {}
    for h in list_hosts(c):
        rows = c.execute(
            "SELECT ts_epoch,disk_free_gb FROM metric_samples "
            "WHERE host_id=? AND vm_id IS NULL AND disk_free_gb IS NOT NULL "
            "ORDER BY ts_epoch", (h["id"],)).fetchall()
        out[h["id"]] = disk_full_trend([dict(r) for r in rows])
    return out

def collect_vm_usage(client, vmx_paths):
    """Best-effort per-VM CPU/RAM from vmware-vmx processes. {} on error."""
    try:
        rc, out, _e = ssh_exec(
            client, "ps -eo pcpu,rss,args 2>/dev/null | grep -i vmware-vmx "
                    "| grep -v grep || true", timeout=15)
        return parse_ps_vmware(out, vmx_paths) if rc == 0 else {}
    except Exception:
        return {}

def record_history(c, host_id, stats, vm_rows, usage):
    """Insert one host sample + per-VM samples; update latest VM usage."""
    if stats:
        record_metric_sample(
            c, host_id, cpu_pct=stats.get("cpu_pct"),
            mem_pct=stats.get("mem_pct"),
            mem_used_mb=stats.get("mem_used_mb"),
            mem_total_mb=stats.get("mem_total_mb"),
            disk_pct=stats.get("disk_pct"),
            disk_free_gb=stats.get("disk_free_gb"),
            disk_total_gb=stats.get("disk_total_gb"))
    for vm in vm_rows or []:
        u = (usage or {}).get(vm["vmx_path"]) or {}
        mem_pct = None
        if u.get("mem_used_mb") is not None and vm["ram_mb"]:
            mem_pct = round(min(100.0, u["mem_used_mb"] / vm["ram_mb"] * 100), 1)
        # ps %CPU is per-core cumulative; normalise to allocated vCPUs
        # so 100% means "all allocated CPU busy".
        cpu_pct = None
        if u.get("cpu_pct") is not None:
            cpu_pct = round(min(100.0, u["cpu_pct"]
                                / max(1, vm["vcpus"] or 1)), 1)
        if u:
            c.execute("UPDATE vms SET cpu_pct=?,mem_pct=?,mem_used_mb=? "
                      "WHERE id=?", (cpu_pct, mem_pct,
                                     u.get("mem_used_mb"), vm["id"]))
        record_metric_sample(
            c, host_id, vm_id=vm["id"], cpu_pct=cpu_pct,
            mem_pct=mem_pct, mem_used_mb=u.get("mem_used_mb"),
            mem_total_mb=vm["ram_mb"] or None, disk_gb=vm["disk_gb"],
            state=dict(vm).get("state") or "")
    prune_metric_samples(c, app_settings(c)["history_retention_days"])
    c.commit()

_history_lock = threading.Lock()
def sample_host_history(host_id):
    """Sampler pass for one host: stats + per-VM usage over SSH."""
    with connect() as c:
        row = get_host(c, host_id)
        if not row or not row["configured"]:
            return {"ok": False, "message": "host not configured"}
        cfg = host_cfg(row)
        vms = c.execute("SELECT * FROM vms WHERE host_id=?",
                        (host_id,)).fetchall()
    client = None
    try:
        client, _fp = ssh_connect(cfg)
        stats = collect_host_stats(client, cfg["vm_folder"])
        usage = collect_vm_usage(client, [v["vmx_path"] for v in vms])
    finally:
        if client:
            try:
                client.close()
            except Exception:
                pass
    with connect() as c:
        persist_host_stats(c, stats, host_id=host_id)
        record_history(c, host_id, stats, vms, usage)
    return {"ok": True, "host_id": host_id, "vms": len(vms),
            "usage_found": len(usage)}

def sample_all_hosts():
    if not _history_lock.acquire(blocking=False):
        return {"skipped": True}
    try:
        with connect() as c:
            ids = [r["id"] for r in list_hosts(c) if r["configured"]]
        results = []
        for hid in ids:
            try:
                results.append(sample_host_history(hid))
            except Exception as exc:
                results.append({"ok": False, "host_id": hid,
                                "message": str(exc)[:300]})
        return {"ok": True, "results": results}
    finally:
        _history_lock.release()

_thumb_locks = {}
_thumb_locks_guard = threading.Lock()
_thumb_semaphore = threading.BoundedSemaphore(3)
_thumb_fail_at = {}
THUMB_FAIL_BACKOFF_S = 30

def _thumb_lock(vm_id):
    with _thumb_locks_guard:
        return _thumb_locks.setdefault(int(vm_id), threading.Lock())

def capture_thumbnail(c, user, vm, force=False, allow_capture=True):
    """Capture/cache a VM screen thumbnail. Never raises for capture
    failure — returns honest placeholder info instead.

    Shared capture: concurrent viewers of the same VM share one capture
    (per-VM lock; waiters get the fresh cache), at most 3 captures run
    at once, and failures back off for THUMB_FAIL_BACKOFF_S instead of
    hammering SSH/VNC on every wall refresh."""
    settings = app_settings(c)
    cache = thumb_cache_path(vm["id"])
    info = {"vm_id": vm["id"], "state": vm["state"],
            "thumb_at": vm["thumb_at"] or 0,
            "thumb_error": vm["thumb_error"] or "",
            "cached": False, "placeholder": True,
            "ttl_s": settings["thumb_ttl_s"]}
    if vm["state"] not in ("running", "paused"):
        info["thumb_error"] = f"VM is {vm['state']} — no live screen"
        return info
    if (not force and cache.is_file()
            and thumbnail_fresh(vm["thumb_at"], settings["thumb_ttl_s"])):
        info.update(cached=True, placeholder=False, thumb_error="")
        return info
    if not allow_capture:
        info["placeholder"] = not cache.is_file()
        info["stale"] = cache.is_file()
        info["thumb_error"] = info["thumb_error"] or (
            "Live screen capture needs operate permission")
        return info
    lock = _thumb_lock(vm["id"])
    if not lock.acquire(blocking=False):
        # Another viewer is capturing this VM right now: serve cache.
        info["placeholder"] = not cache.is_file()
        info["stale"] = cache.is_file()
        info["shared"] = True
        return info
    try:
        # Re-check freshness: the capture we waited behind may be done.
        row = c.execute("SELECT thumb_at FROM vms WHERE id=?",
                        (vm["id"],)).fetchone()
        if (not force and cache.is_file() and row
                and thumbnail_fresh(row[0], settings["thumb_ttl_s"])):
            info.update(cached=True, placeholder=False, thumb_error="",
                        thumb_at=row[0], shared=True)
            return info
        if not force and time.time() - _thumb_fail_at.get(
                int(vm["id"]), 0) < THUMB_FAIL_BACKOFF_S:
            info["placeholder"] = not cache.is_file()
            info["stale"] = cache.is_file()
            info["backoff"] = True
            info["console_hint"] = True
            return info
        # VNC framebuffer first (read-only, no guest login). Never use
        # vmrun captureScreen anonymously: it fails with raw VIX
        # "Anonymous guest operations are not allowed" on most VMs.
        if vm["vnc_enabled"] and vm["vnc_port"]:
            if not _thumb_semaphore.acquire(blocking=False):
                info["placeholder"] = not cache.is_file()
                info["stale"] = cache.is_file()
                info["shared"] = True
                return info
            try:
                data = vnc_thumbnail_png(c, vm)
            except Exception:
                data = None
            finally:
                _thumb_semaphore.release()
            if data:
                cache.parent.mkdir(parents=True, exist_ok=True)
                cache.write_bytes(data)
                stamp = now_ts()
                c.execute("UPDATE vms SET thumb_at=?,thumb_error='' "
                          "WHERE id=?", (stamp, vm["id"]))
                c.commit()
                _thumb_fail_at.pop(int(vm["id"]), None)
                info.update(thumb_at=stamp, thumb_error="",
                            placeholder=False, bytes=len(data),
                            source="vnc")
                return info
        _thumb_fail_at[int(vm["id"])] = time.time()
        msg = ("No live screen — enable VNC in the Console tab and power "
               "cycle the VM, then the thumbnail and console will work. "
               "(Guest-login screen capture is not used.)")
        c.execute("UPDATE vms SET thumb_error=? WHERE id=?",
                  (msg, vm["id"]))
        c.commit()
        info["thumb_error"] = msg
        info["placeholder"] = not cache.is_file()
        info["stale"] = cache.is_file()
        info["console_hint"] = True
        return info
    finally:
        lock.release()

def _refresh_device_json(c, vm_id, kv):
    nics = parse_nics(kv)
    network = nics[0]["label"] if nics else ""
    c.execute("UPDATE vms SET nics_json=?,disks_json=?,cdroms_json=?,"
              "network=? WHERE id=?",
              (json.dumps(nics), json.dumps(parse_disks(kv)),
               json.dumps(parse_cdroms(kv)), network, vm_id))

def vmx_edit(c, user, vm, updates_fn, audit_action, detail, ip=""):
    """SSH .vmx edit with backup; updates_fn(kv)->updates dict.
    Refreshes cached NIC/disk/CD JSON. Returns (new_kv, backup)."""
    row, cfg = require_host(c, vm_host_id(vm))
    check_vmx_path(cfg, vm["vmx_path"])
    c.commit()
    client = None
    try:
        client, fingerprint = ssh_connect(cfg)
        note_fingerprint(c, cfg, fingerprint, cfg.get("host_id"))
        text = sftp_read(client, vm["vmx_path"])
        kv = parse_vmx(text)
        updates = updates_fn(kv)
        if not updates:
            raise ApiError(400, "Nothing to change")
        backup = backup_vmx(client, vm["vmx_path"])
        new_text = set_vmx_keys(text, updates)
        sftp_write(client, vm["vmx_path"], new_text)
        new_kv = parse_vmx(new_text)
        _refresh_device_json(c, vm["id"], new_kv)
        audit(c, user["username"], audit_action, vm["name"],
              f"{detail} (backup {posixpath.basename(backup)})", ip)
        c.commit()
        return new_kv, backup
    except SSHError as exc:
        raise ApiError(502, str(exc))
    finally:
        if client:
            try:
                client.close()
            except Exception:
                pass

def _require_stopped(vm, what):
    if vm["state"] in ("running", "paused"):
        raise ApiError(409, f"Stop the VM before {what} "
                            f"(it is {vm['state']}); structural hardware "
                            "changes need a powered-off VM")

def execute_remove_nic(c, user, vm, index, ip=""):
    _require_stopped(vm, "removing a NIC")
    def _upd(kv):
        if index not in [n["index"] for n in parse_nics(kv)]:
            raise ApiError(404, f"ethernet{index} not found on this VM")
        return remove_nic_updates(kv, index)
    vmx_edit(c, user, vm, _upd, "vm.nic.remove",
             f"removed ethernet{index}", ip)
    return {"ok": True, "message": f"Removed ethernet{index} from "
                                   f"{vm['name']} (.vmx backed up)"}

def execute_remove_disk(c, user, vm, device, delete_file=False, ip=""):
    _require_stopped(vm, "removing a disk")
    removed = {}
    def _upd(kv):
        disks = {d["device"]: d for d in parse_disks(kv)}
        if device not in disks:
            raise ApiError(404, f"Disk {device} not found on this VM")
        removed.update(disks[device])
        return remove_disk_updates(kv, device)
    vmx_edit(c, user, vm, _upd, "vm.disk.remove",
             f"removed disk {device} ({removed.get('file','')})"
             + (" and deleted its files" if delete_file
                else "; files kept on host"), ip)
    if delete_file and removed.get("file"):
        row, cfg = require_host(c, vm_host_id(vm))
        vm_dir = posixpath.dirname(vm["vmx_path"])
        ref = removed["file"]
        ref = ref if posixpath.isabs(ref) else posixpath.join(vm_dir, ref)
        if not path_under(ref, vm_dir):
            raise ApiError(400, "Refusing to delete a disk file outside "
                                "the VM folder")
        stem = ref[:-5] if ref.lower().endswith(".vmdk") else ref
        client = None
        try:
            client, _fp = ssh_connect(cfg)
            rc, _o, err = ssh_exec(
                client, f"rm -f {shlex.quote(ref)} "
                        f"{shlex.quote(stem)}-*.vmdk", timeout=120)
            if rc != 0:
                raise ApiError(502, f"Disk removed from .vmx but file "
                                    f"delete failed: {err.strip()[:300]}")
        finally:
            if client:
                client.close()
    return {"ok": True, "message": f"Removed disk {device} from "
            f"{vm['name']}" + (" and deleted its files" if delete_file
                                else " (files kept on host)")}

def _resolve_vdiskmanager(client):
    rc, out, _e = ssh_exec(
        client, "command -v vmware-vdiskmanager || "
                "ls /usr/bin/vmware-vdiskmanager 2>/dev/null || true")
    path = out.strip().splitlines()[0].strip() if out.strip() else ""
    if not path:
        raise ApiError(502, "vmware-vdiskmanager not found on the host — "
                            "disk create/resize cannot run there")
    return path

def execute_add_disk(c, user, vm, size_gb, ip=""):
    _require_stopped(vm, "adding a disk")
    size_gb = _int_range(size_gb, 1, 4096, "size_gb")
    row, cfg = require_host(c, vm_host_id(vm))
    check_vmx_path(cfg, vm["vmx_path"])
    task_id = create_task(c, "hardware", vm, "add_disk", user["username"],
                          f"add {size_gb} GB disk to {vm['name']}")
    client = None
    try:
        client, fingerprint = ssh_connect(cfg)
        note_fingerprint(c, cfg, fingerprint, cfg.get("host_id"))
        vdisk = _resolve_vdiskmanager(client)
        text = sftp_read(client, vm["vmx_path"])
        kv = parse_vmx(text)
        device = next_disk_device(kv)
        vm_dir = posixpath.dirname(vm["vmx_path"])
        n = len(parse_disks(kv)) + 1
        filename = f"{vm['name']}-disk{n}.vmdk"
        disk_path = posixpath.join(vm_dir, filename)
        rc, _o, _e = ssh_exec(client, f"test -e {shlex.quote(disk_path)}")
        if rc == 0:
            raise SSHError(f"Disk file already exists: {disk_path}")
        rc, out, err = ssh_exec(
            client, vdisk_create_command(vdisk, disk_path, size_gb),
            timeout=600)
        if rc != 0:
            raise SSHError("vmware-vdiskmanager failed: "
                           + ((err or out).strip()[:400] or f"exit {rc}"))
        backup = backup_vmx(client, vm["vmx_path"])
        new_text = set_vmx_keys(text, add_disk_updates(device, filename))
        sftp_write(client, vm["vmx_path"], new_text)
        _refresh_device_json(c, vm["id"], parse_vmx(new_text))
        message = (f"Added {size_gb} GB disk {device} ({filename}) to "
                   f"{vm['name']}")
        finish_task(c, task_id, True, message, out)
        audit(c, user["username"], "vm.disk.add", vm["name"],
              f"{message} (backup {posixpath.basename(backup)})", ip)
        c.commit()
        return {"ok": True, "task_id": task_id, "message": message,
                "device": device}
    except (SSHError, ApiError) as exc:
        msg = exc.message if isinstance(exc, ApiError) else str(exc)
        finish_task(c, task_id, False, msg)
        audit(c, user["username"], "vm.disk.add", vm["name"],
              f"failed: {msg}", ip)
        c.commit()
        raise ApiError(502, msg, task_id=task_id)
    finally:
        if client:
            try:
                client.close()
            except Exception:
                pass

def execute_resize_disk(c, user, vm, device, new_size_gb, ip=""):
    _require_stopped(vm, "resizing a disk")
    new_size_gb = _int_range(new_size_gb, 1, 4096, "new_size_gb")
    row, cfg = require_host(c, vm_host_id(vm))
    check_vmx_path(cfg, vm["vmx_path"])
    task_id = create_task(c, "hardware", vm, "resize_disk",
                          user["username"],
                          f"resize {device} on {vm['name']} to "
                          f"{new_size_gb} GB")
    client = None
    try:
        client, fingerprint = ssh_connect(cfg)
        note_fingerprint(c, cfg, fingerprint, cfg.get("host_id"))
        vdisk = _resolve_vdiskmanager(client)
        kv = parse_vmx(sftp_read(client, vm["vmx_path"]))
        disks = {d["device"]: d for d in parse_disks(kv)}
        if device not in disks:
            raise ApiError(404, f"Disk {device} not found on this VM")
        vm_dir = posixpath.dirname(vm["vmx_path"])
        ref = disks[device]["file"]
        ref = ref if posixpath.isabs(ref) else posixpath.join(vm_dir, ref)
        # Current size best-effort from descriptor+extent bytes.
        stem = ref[:-5] if ref.lower().endswith(".vmdk") else ref
        rc, out, _e = ssh_exec(
            client, f"du -sb {shlex.quote(ref)} {shlex.quote(stem)}-*.vmdk "
                    "2>/dev/null | awk '{s+=$1} END {print s+0}'")
        current_gb = None
        if rc == 0 and out.strip().isdigit() and int(out.strip()) > 0:
            current_gb = round(int(out.strip()) / 1073741824, 1)
        cmd = vdisk_expand_command(vdisk, ref, new_size_gb, current_gb)
        rc, out, err = ssh_exec(client, cmd, timeout=900)
        if rc != 0:
            raise SSHError("vmware-vdiskmanager expand failed: "
                           + ((err or out).strip()[:400] or f"exit {rc}")
                           + " (snapshots or a linked clone can block "
                             "expansion)")
        message = (f"Resized disk {device} on {vm['name']} to "
                   f"{new_size_gb} GB (grow the guest partition/"
                   "filesystem inside the VM to use it)")
        finish_task(c, task_id, True, message, out)
        audit(c, user["username"], "vm.disk.resize", vm["name"],
              message, ip)
        c.commit()
        return {"ok": True, "task_id": task_id, "message": message,
                "current_gb_before": current_gb}
    except (SSHError, ApiError) as exc:
        msg = exc.message if isinstance(exc, ApiError) else str(exc)
        finish_task(c, task_id, False, msg)
        audit(c, user["username"], "vm.disk.resize", vm["name"],
              f"failed: {msg}", ip)
        c.commit()
        raise ApiError(getattr(exc, "status", 502), msg, task_id=task_id)
    finally:
        if client:
            try:
                client.close()
            except Exception:
                pass

def list_isos(c, host_id):
    row = get_host(c, host_id)
    cfg = host_cfg(row)
    folder = cfg.get("iso_folder") or cfg.get("vm_folder") or ""
    if not row["configured"]:
        return {"ok": False, "isos": [], "folder": folder,
                "message": "Host not configured yet; ISO listing needs SSH"}
    client, _fp = ssh_connect(cfg)
    try:
        cmd = ("find " + shlex.quote(folder) +
               " -maxdepth 2 -type f -iname '*.iso' "
               "-printf '%s\\t%T@\\t%p\\n' 2>/dev/null | head -500")
        _rc, out, _err = ssh_exec(client, cmd, timeout=30)
    finally:
        client.close()
    return {"ok": True, "folder": folder, "host_id": row["id"],
            "isos": parse_iso_listing(out)}

def delete_iso(c, user, host_id, path, ip=""):
    row, cfg = require_host(c, host_id)
    folder = cfg.get("iso_folder") or cfg.get("vm_folder") or ""
    clean = check_iso_path(path, folder)
    client = None
    try:
        client, fingerprint = ssh_connect(cfg)
        note_fingerprint(c, cfg, fingerprint, cfg.get("host_id"))
        rc, _o, _e = ssh_exec(client, f"test -f {shlex.quote(clean)}")
        if rc != 0:
            raise ApiError(404, f"ISO not found on host: {clean}")
        rc, _o, err = ssh_exec(client, f"rm -f {shlex.quote(clean)}",
                               timeout=60)
        if rc != 0:
            raise ApiError(502, f"Could not delete ISO: {err.strip()[:300]}")
        audit(c, user["username"], "iso.delete", posixpath.basename(clean),
              f"deleted {clean} from host {row['name'] or cfg['address']}",
              ip)
        c.commit()
        return {"ok": True, "message": f"Deleted ISO "
                                       f"{posixpath.basename(clean)}"}
    finally:
        if client:
            client.close()

def attach_cd(c, user, vm, iso_path, device=None, ip=""):
    """Attach iso_path (or detach when empty) as the VM's CD/DVD."""
    row, cfg = require_host(c, vm_host_id(vm))
    if iso_path:
        folders = [f for f in (cfg.get("iso_folder"), cfg.get("vm_folder"))
                   if f]
        if not any(path_under(iso_path, f) for f in folders):
            raise ApiError(400, "ISO path is outside the ISO/VM folders")
        if not str(iso_path).lower().endswith(".iso"):
            raise ApiError(400, "Only .iso images can be attached")
        client = None
        try:
            client, _fp = ssh_connect(cfg)
            rc, _o, _e = ssh_exec(client, f"test -f {shlex.quote(iso_path)}")
            if rc != 0:
                raise ApiError(404, f"ISO not found on host: {iso_path}")
        finally:
            if client:
                client.close()
    chosen = {}
    def _upd(kv):
        cds = parse_cdroms(kv)
        dev = device or (cds[0]["device"] if cds else "ide1:0")
        if not re.match(r"^(ide|sata|scsi)\\d+:\\d+$", dev):
            raise ApiError(400, "Invalid CD device")
        chosen["device"] = dev
        return cdrom_updates(dev, iso_path or None)
    vmx_edit(c, user, vm, _upd, "vm.cdrom",
             f"{'attached ' + iso_path if iso_path else 'detached CD'} "
             f"on {chosen.get('device','')}", ip)
    guidance = ""
    if vm["state"] in ("running", "paused"):
        guidance = (" The VM is running: the .vmx change takes effect at "
                    "next power-on (full power off/on).")
    return {"ok": True, "device": chosen.get("device"),
            "message": (f"{'Attached ' + posixpath.basename(iso_path) if iso_path else 'Detached CD'} "
                        f"({chosen.get('device')}) on {vm['name']} "
                        "(.vmx backed up)." + guidance)}

def _guest_credentials(c, vm, body):
    username = str(body.get("guest_username") or body.get("username")
                   or "").strip()
    password = str(body.get("guest_password") or body.get("password") or "")
    if not username and vm["guest_user_enc"]:
        username = decrypt_secret(vm["guest_user_enc"])
    if not password and vm["guest_pass_enc"]:
        password = decrypt_secret(vm["guest_pass_enc"])
    if not username or not password:
        raise ApiError(400, "Guest username and password are required "
                            "(entered per operation, or save them in the "
                            "encrypted per-VM vault)")
    if body.get("remember"):
        c.execute("UPDATE vms SET guest_user_enc=?,guest_pass_enc=? "
                  "WHERE id=?", (encrypt_secret(username),
                                 encrypt_secret(password), vm["id"]))
        c.commit()
    return username, password

def guest_info(c, user, vm, ip=""):
    info = {"vm_id": vm["id"], "state": vm["state"], "ip": vm["ip"],
            "ip_state": vm["ip_state"], "tools_state": "unknown",
            "hostname": "", "has_vault": bool(vm["guest_pass_enc"]),
            "note": "Guest operations need VMware Tools running in the "
                    "guest."}
    if vm["state"] not in ("running", "paused"):
        info["tools_state"] = "not running (VM powered off)"
        return info
    row, cfg = require_host(c, vm_host_id(vm))
    client = None
    try:
        client, fingerprint = ssh_connect(cfg)
        note_fingerprint(c, cfg, fingerprint, cfg.get("host_id"))
        vmrun = resolve_vmrun(client, cfg)
        for label, args in (("tools", ["checkToolsState", vm["vmx_path"]]),
                            ("ip", ["getGuestIPAddress", vm["vmx_path"]]),
                            ("hostname", ["readVariable", vm["vmx_path"],
                                          "guestVar", "hostname"])):
            try:
                rc, out, _e = ssh_exec(
                    client, " ".join(shlex.quote(x) for x in
                                     [vmrun, "-T", "ws"] + args), timeout=10)
                val = out.strip().splitlines()[0].strip() if out.strip() else ""
                if rc == 0 and val:
                    if label == "tools":
                        info["tools_state"] = val
                    elif label == "ip":
                        try:
                            ipaddress.ip_address(val)
                            info["ip"] = val
                            info["ip_state"] = "VMware Tools"
                        except ValueError:
                            pass
                    else:
                        info["hostname"] = val[:120]
            except Exception:
                pass
        return info
    except SSHError as exc:
        info["note"] = str(exc)
        return info
    finally:
        if client:
            client.close()

_GUEST_FILE_MAX = 10 * 1024 * 1024
def execute_guest_op(c, user, vm, op, body, ip=""):
    if vm["state"] not in ("running", "paused"):
        raise ApiError(409, "Guest operations need the VM running with "
                            "VMware Tools")
    username, password = _guest_credentials(c, vm, body)
    program = str(body.get("program") or "")
    args = body.get("args") or []
    if isinstance(args, str):
        args = shlex.split(args)
    guest_path = str(body.get("guest_path") or "")
    if op in ("copy_in", "copy_out") and not valid_guest_path(guest_path):
        raise ApiError(400, "guest_path must be an absolute guest path "
                            "(/... or C:\\...)")
    row, cfg = require_host(c, vm_host_id(vm))
    check_vmx_path(cfg, vm["vmx_path"])
    detail = guest_audit_detail(op, program, args, guest_path, username)
    task_id = create_task(c, "guest", vm, op, user["username"],
                          f"guest {op} on {vm['name']}")
    staging = f"/tmp/mosvm-guest-{secrets.token_hex(6)}"
    client = None
    try:
        client, fingerprint = ssh_connect(cfg)
        note_fingerprint(c, cfg, fingerprint, cfg.get("host_id"))
        vmrun = resolve_vmrun(client, cfg)
        result = {}
        if op == "copy_in":
            try:
                data = base64.b64decode(body.get("content_b64") or "",
                                        validate=True)
            except Exception:
                raise ApiError(400, "content_b64 is not valid base64")
            if not data or len(data) > _GUEST_FILE_MAX:
                raise ApiError(413, "File must be 1 byte to 10 MB for "
                                    "guest copy-in")
            sftp = client.open_sftp()
            try:
                with sftp.open(staging, "wb") as fh:
                    fh.write(data)
            finally:
                sftp.close()
            result["bytes"] = len(data)
        cmd = guest_op_command(
            vmrun, vm["vmx_path"], username, password, op,
            program=program, args=args,
            host_path=staging, guest_path=guest_path,
            wait=body.get("wait", True) is not False)
        timeout = _int_range(body.get("timeout_s", 120), 5, 900,
                             "timeout_s")
        rc, out, err = ssh_exec(client, cmd, timeout=timeout)
        if rc != 0:
            raise SSHError((err or out).strip()[:500]
                           or f"vmrun guest {op} failed (exit {rc}) — "
                              "check Tools is running and the guest "
                              "credentials are right")
        if op == "copy_out":
            rc2, out2, _e = ssh_exec(
                client, f"stat -c %s {shlex.quote(staging)}")
            size = int(out2.strip()) if rc2 == 0 and \
                out2.strip().isdigit() else 0
            if size > _GUEST_FILE_MAX:
                raise ApiError(413, "Guest file is larger than the 10 MB "
                                    "copy-out guard")
            sftp = client.open_sftp()
            try:
                with sftp.open(staging, "rb") as fh:
                    data = fh.read(_GUEST_FILE_MAX + 1)
            finally:
                sftp.close()
            result["content_b64"] = base64.b64encode(data).decode()
            result["bytes"] = len(data)
            result["filename"] = posixpath.basename(
                guest_path.replace("\\\\", "/")) or "guest-file"
        message = f"Guest {op} completed on {vm['name']}"
        finish_task(c, task_id, True, message, out if op == "run" else "")
        audit(c, user["username"], f"guest.{op}", vm["name"], detail, ip)
        c.commit()
        return {"ok": True, "task_id": task_id, "message": message,
                "output": redact_text(out)[:8000] if op == "run" else "",
                **result}
    except (SSHError, ApiError) as exc:
        msg = exc.message if isinstance(exc, ApiError) else str(exc)
        finish_task(c, task_id, False, msg)
        audit(c, user["username"], f"guest.{op}", vm["name"],
              f"failed: {detail} — {msg[:200]}", ip)
        c.commit()
        raise ApiError(getattr(exc, "status", 502), msg, task_id=task_id)
    finally:
        if client:
            try:
                ssh_exec(client, f"rm -f {shlex.quote(staging)}", timeout=10)
            except Exception:
                pass
            try:
                client.close()
            except Exception:
                pass



# ------------------------------------------------- host actions (1.7.0)
# Browser SSH terminal, diagnostics bundle, service actions and
# safeguarded host reboot/shutdown. Everything runs over the existing
# SSH connection with the saved credentials server-side; nothing is
# installed on the host. Terminal transcript recording is OFF: only
# session metadata (who/host/when/duration/bytes) is audited/stored.
HOST_TERMINAL_MAX_PER_USER = 2
HOST_TERMINAL_MAX_TOTAL = 4
HOST_TERMINAL_IDLE_S = 900          # 15 min idle timeout
HOST_TERMINAL_MAX_S = 4 * 3600      # 4 h hard cap
_host_term_tokens = {}
_host_term_tokens_lock = threading.Lock()
_host_term_sessions = {}
_host_term_sessions_lock = threading.Lock()

def issue_host_terminal_token(user_id, host_id):
    token = secrets.token_urlsafe(32)
    with _host_term_tokens_lock:
        now = time.time()
        for k in [k for k, v in _host_term_tokens.items() if v[2] < now]:
            del _host_term_tokens[k]
        _host_term_tokens[token] = (user_id, host_id, now + 60)
    return token

def consume_host_terminal_token(token, user_id, host_id):
    with _host_term_tokens_lock:
        entry = _host_term_tokens.pop(token or "", None)
    return bool(entry and entry[0] == user_id and entry[1] == host_id
                and entry[2] >= time.time())

def host_terminal_acquire(user_id, host_id):
    with _host_term_sessions_lock:
        mine = sum(1 for (u, _h) in _host_term_sessions.values()
                   if u == user_id)
        if mine >= HOST_TERMINAL_MAX_PER_USER or \
                len(_host_term_sessions) >= HOST_TERMINAL_MAX_TOTAL:
            return None
        sid = secrets.token_hex(8)
        _host_term_sessions[sid] = (user_id, host_id)
        return sid

def host_terminal_release(sid):
    if sid:
        with _host_term_sessions_lock:
            _host_term_sessions.pop(sid, None)

def host_display_name(row):
    return (row["name"] or row["address"] or f"host {row['id']}") if row else ""

def host_diagnostic_commands(cfg):
    """(id, title, command, timeout) sections; read-only commands."""
    vm_folder = cfg.get("vm_folder") or "/"
    vmrun = cfg.get("vmrun_path") or "vmrun"
    q_folder, q_vmrun = shlex.quote(vm_folder), shlex.quote(vmrun)
    return [
        ("identity", "Host identity & uptime",
         "hostname; uname -a; uptime; who; date -Is", 15),
        ("vmrun", "VMware Workstation / vmrun",
         f"command -v {q_vmrun} || true; {q_vmrun} -T ws list 2>&1; "
         "vmware --version 2>&1 || true", 30),
        ("processes", "Workstation processes",
         "ps -eo pid,etime,%cpu,%mem,comm,args --sort=-%cpu | "
         "grep -iE 'vmware|vmrun|vmx' | grep -v grep | head -40", 15),
        ("resources", "CPU / memory",
         "cat /proc/loadavg; nproc; free -h; "
         "ps -eo pid,%cpu,%mem,comm --sort=-%cpu | head -12", 15),
        ("disks", "Disks & datastore usage",
         f"df -h; echo ---; du -sh {q_folder} 2>/dev/null; "
         f"du -sh {q_folder}/*/ 2>/dev/null | sort -rh | head -20", 60),
        ("network", "Network interfaces & routes",
         "ip -brief addr; echo ---; ip route; echo ---; "
         "ss -tlnp 2>/dev/null | head -40 || ss -tln | head -40", 15),
        ("ssh", "SSH service",
         "systemctl status ssh sshd --no-pager -l 2>&1 | head -30; "
         "ss -tln | grep -E ':22\\s' || true", 15),
        ("services", "VMware services",
         "systemctl status vmware vmware-USBArbitrator --no-pager -l "
         "2>&1 | head -40; lsmod | grep -i vmmon || true", 15),
        ("journal", "Recent host log (journal tail)",
         "journalctl -n 100 --no-pager 2>&1 | tail -100", 20),
        ("locks", "VM lock files (.lck)",
         f"find {q_folder} -maxdepth 3 -name '*.lck' -print 2>/dev/null "
         "| head -60; echo \"(end of lock list)\"", 30),
        ("inventory", "Workstation inventory",
         "ls -l ~/.vmware/inventory.vmls 2>&1; "
         "grep -c 'vmlist[0-9]*\\.config' ~/.vmware/inventory.vmls "
         "2>/dev/null || true; "
         "grep -E 'displayName|\\.config =' ~/.vmware/inventory.vmls "
         "2>/dev/null | head -60", 15),
    ]

def run_host_diagnostics(c, user, host_id, ip="", client_factory=None):
    row, cfg = require_host(c, host_id)
    factory = client_factory or ssh_connect
    sections, client = [], None
    try:
        client, fingerprint = factory(cfg)
        note_fingerprint(c, cfg, fingerprint, cfg.get("host_id"))
        for sid, title, command, timeout in host_diagnostic_commands(cfg):
            try:
                rc, out, err = ssh_exec(client, command, timeout=timeout)
                output = redact_text((out or "") +
                                     (("\n[stderr] " + err) if err.strip()
                                      else ""))[:12000]
                status = "ok" if rc == 0 else "warning"
            except Exception as exc:
                rc, output, status = -1, redact_text(str(exc))[:2000], "error"
            sections.append({"id": sid, "title": title, "command": command,
                             "status": status, "exit_code": rc,
                             "output": output})
    except Exception as exc:
        msg = exc.message if isinstance(exc, ApiError) else str(exc)
        sections.append({"id": "ssh", "title": "SSH connection",
                         "command": "", "status": "error", "exit_code": -1,
                         "output": redact_text(msg)[:2000]})
    finally:
        if client:
            try: client.close()
            except Exception: pass
    bad = [x for x in sections if x["status"] != "ok"]
    status = "success" if not bad else "warning"
    summary = (f"{len(sections)} section(s), {len(bad)} with warnings"
               if bad else f"{len(sections)} section(s), all OK")
    cur = c.execute(
        "INSERT INTO host_diagnostics(host_id,host_name,status,summary,"
        "sections_json,created_by,created_at) VALUES(?,?,?,?,?,?,?)",
        (host_id, host_display_name(row), status, summary,
         json.dumps(sections), user["username"], now_iso()))
    audit(c, user["username"], "host.diagnostics", host_display_name(row),
          summary, ip)
    c.commit()
    return {"ok": True, "run": host_diagnostic_public(
        c.execute("SELECT * FROM host_diagnostics WHERE id=?",
                  (cur.lastrowid,)).fetchone(), full=True),
        "message": f"Diagnostics complete: {summary}"}

def host_diagnostic_public(row, full=False):
    d = dict(row)
    out = {k: d[k] for k in ("id", "host_id", "host_name", "status",
                             "summary", "created_by", "created_at")}
    if full:
        out["sections"] = _json_list(d.get("sections_json"))
    return out

def diagnostics_export_text(run):
    lines = [f"MosVM host diagnostics — {run['host_name']}",
             f"Run {run['id']} · {run['created_at']} · by "
             f"{run['created_by']} · {run['status']}: {run['summary']}", ""]
    for sec in run.get("sections") or []:
        lines += [f"===== {sec['title']} [{sec['status']}] =====",
                  f"$ {sec.get('command','')}", sec.get("output", ""), ""]
    return "\n".join(lines)

HOST_SERVICE_ACTIONS = ("restart_vmware", "restart_ssh", "clear_stale_locks")

def execute_host_service_action(c, user, host_id, action, ip="",
                                client_factory=None):
    if action not in HOST_SERVICE_ACTIONS:
        raise ApiError(400, "action must be one of "
                            + ", ".join(HOST_SERVICE_ACTIONS))
    row, cfg = require_host(c, host_id)
    name = host_display_name(row)
    factory = client_factory or ssh_connect
    client = None
    task_id = create_task(c, "host", None, action, user["username"],
                          f"{action} on {name}")
    # create_task stores vm_name=''; label it with the host for the UI.
    c.execute("UPDATE tasks SET vm_name=? WHERE id=?", (name, task_id))
    c.commit()
    try:
        client, fingerprint = factory(cfg)
        note_fingerprint(c, cfg, fingerprint, cfg.get("host_id"))
        if action == "restart_vmware":
            cmd = ("sudo -n systemctl restart vmware "
                   "vmware-USBArbitrator 2>&1; echo exit:$?")
            rc, out, err = ssh_exec(client, cmd, timeout=90)
            if "exit:0" not in out:
                raise SSHError("Restarting VMware services failed "
                               "(passwordless sudo may be required): "
                               + redact_text((out + err).strip())[:400])
            message = f"VMware services restarted on {name}"
            detail = out.strip()[:400]
        elif action == "restart_ssh":
            # Delayed + detached so this SSH session can finish first.
            cmd = ("nohup sh -c 'sleep 2; sudo -n systemctl restart ssh "
                   "2>/dev/null || sudo -n systemctl restart sshd' "
                   ">/dev/null 2>&1 & echo scheduled")
            rc, out, err = ssh_exec(client, cmd, timeout=20)
            if rc != 0 or "scheduled" not in out:
                raise SSHError("Could not schedule SSH restart: "
                               + redact_text((out + err).strip())[:400])
            message = (f"SSH restart scheduled on {name} (in ~2s; "
                       "passwordless sudo required on the host)")
            detail = "delayed detached systemctl restart ssh/sshd"
        else:  # clear_stale_locks
            vmrun = resolve_vmrun(client, cfg)
            running = set(running_vmx_paths(client, vmrun))
            folder = cfg.get("vm_folder") or "/"
            rc, out, _e = ssh_exec(
                client,
                f"find {shlex.quote(folder)} -maxdepth 3 -name '*.lck' "
                "-print 2>/dev/null | head -100", timeout=30)
            locks = [x.strip() for x in out.splitlines() if x.strip()]
            removed, kept = [], []
            for lock in locks:
                vm_dir = posixpath.dirname(lock)
                # Demonstrably stale only when no running VM lives in
                # the same folder as the lock.
                if any(posixpath.dirname(v) == vm_dir for v in running):
                    kept.append(lock)
                    continue
                rc2, _o, err2 = ssh_exec(
                    client, f"rm -rf {shlex.quote(lock)}", timeout=20)
                (removed if rc2 == 0 else kept).append(lock)
            message = (f"Cleared {len(removed)} stale lock(s) on {name}; "
                       f"{len(kept)} kept (VM running or removal failed)")
            detail = ("removed: " + (", ".join(removed) or "none")
                      + "; kept: " + (", ".join(kept) or "none"))
        finish_task(c, task_id, True, message, detail)
        audit(c, user["username"], f"host.service.{action}", name,
              message + " — " + detail[:400], ip)
        c.commit()
        return {"ok": True, "task_id": task_id, "message": message}
    except (SSHError, ApiError) as exc:
        msg = exc.message if isinstance(exc, ApiError) else str(exc)
        finish_task(c, task_id, False, msg)
        audit(c, user["username"], f"host.service.{action}", name,
              f"failed: {msg}", ip)
        c.commit()
        raise ApiError(502, msg, task_id=task_id)
    finally:
        if client:
            try: client.close()
            except Exception: pass

def host_running_vms(c, host_id):
    return [dict(r) for r in c.execute(
        "SELECT * FROM vms WHERE host_id=? AND state IN "
        "('running','paused') ORDER BY name COLLATE NOCASE",
        (host_id,)).fetchall()]

def validate_host_power(c, host_id, body):
    """Typed-confirmation validation; returns (row, action, clean, reason)."""
    action = str(body.get("action") or "")
    if action not in ("reboot", "shutdown"):
        raise ApiError(400, "action must be reboot or shutdown")
    row = get_host(c, host_id)
    if not row or not row["configured"]:
        raise ApiError(400, "Host is not configured yet")
    typed = str(body.get("confirm_name") or "").strip()
    accepted = {str(row["name"] or "").strip(), str(row["address"] or "").strip()}
    if not typed or typed not in accepted:
        raise ApiError(400, "Type the host name exactly to confirm "
                            f"({host_display_name(row)})")
    return row, action, bool(body.get("clean_shutdown_vms")), \
        str(body.get("reason") or "").strip()[:300]

def execute_host_power(c, user, host_id, action, clean_shutdown_vms=False,
                       reason="", ip="", dry_run=False,
                       client_factory=None, wait_s=120):
    """Reboot/shutdown a host. NEVER called by tests against a real
    host: dry_run validates + reports and executes nothing."""
    row, cfg = require_host(c, host_id)
    name = host_display_name(row)
    running = host_running_vms(c, host_id)
    if dry_run:
        return {"ok": True, "dry_run": True,
                "message": (f"Dry run only — {action} of {name} NOT "
                            f"executed. {len(running)} running VM(s) "
                            "would be affected"
                            + ("; they would be cleanly shut down first."
                               if clean_shutdown_vms else ".")),
                "running_vms": [v["name"] for v in running]}
    # Maintenance flag first, so automations/alerts know this is planned.
    c.execute("UPDATE hosts SET maintenance=1,maintenance_reason=? "
              "WHERE id=?",
              (reason or f"host {action} via MosVM", host_id))
    audit(c, user["username"], f"host.{action}.requested", name,
          f"{action} starting; {len(running)} running VM(s)"
          + ("; clean VM shutdown first" if clean_shutdown_vms else "")
          + (f"; reason: {reason}" if reason else ""), ip)
    c.commit()
    factory = client_factory or ssh_connect
    client = None
    task_id = create_task(c, "host", None, action, user["username"],
                          f"{action} {name}")
    c.execute("UPDATE tasks SET vm_name=? WHERE id=?", (name, task_id))
    c.commit()
    try:
        client, fingerprint = factory(cfg)
        note_fingerprint(c, cfg, fingerprint, cfg.get("host_id"))
        stopped = []
        if clean_shutdown_vms and running:
            vmrun = resolve_vmrun(client, cfg)
            for vm in running:
                cmd = " ".join(shlex.quote(x) for x in
                               [vmrun, "-T", "ws", "stop",
                                vm["vmx_path"], "soft"])
                rc, out, err = ssh_exec(client, cmd, timeout=120)
                if rc == 0:
                    stopped.append(vm["name"])
            deadline = time.time() + wait_s
            while time.time() < deadline:
                if not running_vmx_paths(client, vmrun):
                    break
                time.sleep(3)
            still = running_vmx_paths(client, vmrun)
            if still:
                raise SSHError(
                    f"{len(still)} VM(s) still running after clean "
                    f"shutdown wait — host {action} NOT executed")
        verb = "reboot" if action == "reboot" else "poweroff"
        # Delayed + detached: response/audit complete before it fires.
        cmd = (f"nohup sh -c 'sleep 3; sudo -n systemctl {verb} "
               f"2>/dev/null || sudo -n {verb}' >/dev/null 2>&1 & "
               "echo scheduled")
        rc, out, err = ssh_exec(client, cmd, timeout=20)
        if rc != 0 or "scheduled" not in out:
            raise SSHError(f"Could not schedule host {action}: "
                           + redact_text((out + err).strip())[:400])
        message = (f"Host {action} scheduled on {name} (in ~3s; "
                   "passwordless sudo required on the host)"
                   + (f"; cleanly stopped: {', '.join(stopped)}"
                      if stopped else ""))
        finish_task(c, task_id, True, message)
        audit(c, user["username"], f"host.{action}", name,
              message + (f"; reason: {reason}" if reason else ""), ip)
        c.commit()
        emit_webhook_event(c, f"host.{action}",
                           {"host": name, "host_id": host_id,
                            "action": action, "by": user["username"]})
        return {"ok": True, "task_id": task_id, "message": message,
                "running_vms": [v["name"] for v in running]}
    except (SSHError, ApiError) as exc:
        msg = exc.message if isinstance(exc, ApiError) else str(exc)
        finish_task(c, task_id, False, msg)
        audit(c, user["username"], f"host.{action}", name,
              f"failed: {msg}", ip)
        c.commit()
        raise ApiError(502, msg, task_id=task_id)
    finally:
        if client:
            try: client.close()
            except Exception: pass

# ------------------------------------------------------- console (VNC/WS)
# Browser console: MosVM session + one-time token -> WebSocket -> paramiko
# direct-tcpip tunnel to 127.0.0.1:<vnc_port> on the Workstation host. RFB
# security handshake (incl. VNC password auth) is done server-side, so the
# VNC password never reaches the browser; after a {"type":"ready"} text
# frame the socket carries raw RFB from ClientInit/ServerInit onwards.
_console_tokens = {}
_console_tokens_lock = threading.Lock()

CONSOLE_MODES = ("single", "pane", "popout")

def issue_console_token(user_id, vm_id, mode="single"):
    token = secrets.token_urlsafe(32)
    if mode not in CONSOLE_MODES:
        mode = "single"
    with _console_tokens_lock:
        now = time.time()
        for k in [k for k, v in _console_tokens.items() if v[2] < now]:
            del _console_tokens[k]
        _console_tokens[token] = (user_id, vm_id, now + 60, mode)
    return token

CONSOLE_MAX_PER_USER = 4
CONSOLE_MAX_TOTAL = 8
_console_sessions = {}
_console_sessions_lock = threading.Lock()

def console_session_acquire(user_id, vm_id):
    """Register a live console session; False when a limit is hit.
    Multi-console panes, the single console and pop-out windows all
    count the same way: up to 4 per user, 8 total."""
    with _console_sessions_lock:
        mine = sum(1 for (u, _v) in _console_sessions.values()
                   if u == user_id)
        if mine >= CONSOLE_MAX_PER_USER or \
                len(_console_sessions) >= CONSOLE_MAX_TOTAL:
            return None
        sid = secrets.token_hex(8)
        _console_sessions[sid] = (user_id, vm_id)
        return sid

def console_session_release(sid):
    if sid:
        with _console_sessions_lock:
            _console_sessions.pop(sid, None)

def console_session_counts():
    with _console_sessions_lock:
        return len(_console_sessions)

def consume_console_token_mode(token, user_id, vm_id):
    """Consume a one-time console token; return its mode or None."""
    with _console_tokens_lock:
        entry = _console_tokens.pop(token or "", None)
    if entry and entry[0] == user_id and entry[1] == vm_id \
            and entry[2] >= time.time():
        return entry[3] if len(entry) > 3 else "single"
    return None

def consume_console_token(token, user_id, vm_id):
    return consume_console_token_mode(token, user_id, vm_id) is not None

def console_not_listening_message(port):
    return (f"VNC is not listening on the host loopback port {port} — "
            "the VM needs a full power off/on after enabling VNC "
            "(a guest restart is not enough, it does not reload the "
            ".vmx). Use 'Power cycle now' in the Console tab, then "
            "connect again.")

def console_preflight(c, vm):
    """Check VNC answers through the SSH tunnel. Returns (ok, detail).

    Opens a direct-tcpip channel to 127.0.0.1:<port> on the Workstation host
    and reads the RFB banner, then closes. Never raises for a refused
    VNC connection — that is the expected 'needs power cycle' state.
    """
    port = int(vm["vnc_port"] or 0)
    if not vm["vnc_enabled"] or not port:
        return False, "VNC console is not enabled for this VM"
    if vm["state"] not in ("running", "paused"):
        return False, ("VM is not running — start it first; VNC takes "
                       "effect at power-on")
    _hid = vm.get("host_id") if isinstance(vm, dict) else vm_host_id(vm)
    _row, cfg = require_host(c, _hid) if _hid else require_host(c)
    client = channel = None
    try:
        client, _fp = ssh_connect(cfg)
        channel = client.get_transport().open_channel(
            "direct-tcpip", ("127.0.0.1", port), ("127.0.0.1", 0),
            timeout=8)
        channel.settimeout(8)
        banner = b""
        while len(banner) < 12:
            chunk = channel.recv(12 - len(banner))
            if not chunk:
                break
            banner += chunk
        if banner.startswith(b"RFB "):
            return True, banner.decode("utf-8", "replace").strip()
        return False, (f"Something answered on host loopback port {port} "
                       "but it is not a VNC server")
    except Exception as exc:
        text = str(exc).lower()
        if "refused" in text or "connect failed" in text or \
                "channel" in type(exc).__name__.lower():
            return False, console_not_listening_message(port)
        return False, f"Console preflight failed: {exc}"
    finally:
        for obj in (channel, client):
            try:
                if obj: obj.close()
            except Exception:
                pass

def ws_accept_key(key):
    digest = hashlib.sha1(
        (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
    return base64.b64encode(digest).decode()

def ws_encode_frame(payload, opcode=2):
    if isinstance(payload, str):
        payload = payload.encode()
    header = bytearray([0x80 | opcode])
    n = len(payload)
    if n < 126:
        header.append(n)
    elif n < 65536:
        header.append(126); header += struct.pack(">H", n)
    else:
        header.append(127); header += struct.pack(">Q", n)
    return bytes(header) + payload

class WSFrameDecoder:
    """Incremental RFC6455 decoder for masked client frames."""
    def __init__(self):
        self.buf = bytearray()
        self.fragments = bytearray()
        self.fragment_opcode = None
    def feed(self, data):
        """Return [(opcode, payload)] complete messages/control frames."""
        self.buf += data
        out = []
        while True:
            if len(self.buf) < 2:
                break
            b0, b1 = self.buf[0], self.buf[1]
            fin, opcode = bool(b0 & 0x80), b0 & 0x0F
            masked, length = bool(b1 & 0x80), b1 & 0x7F
            offset = 2
            if length == 126:
                if len(self.buf) < offset + 2: break
                length = struct.unpack(">H", self.buf[offset:offset+2])[0]
                offset += 2
            elif length == 127:
                if len(self.buf) < offset + 8: break
                length = struct.unpack(">Q", self.buf[offset:offset+8])[0]
                offset += 8
            if length > 4 * 1024 * 1024:
                raise SSHError("WebSocket frame too large")
            mask = b""
            if masked:
                if len(self.buf) < offset + 4: break
                mask = bytes(self.buf[offset:offset+4]); offset += 4
            if len(self.buf) < offset + length:
                break
            payload = bytes(self.buf[offset:offset+length])
            del self.buf[:offset+length]
            if masked:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            if opcode == 0:  # continuation
                self.fragments += payload
                if fin:
                    out.append((self.fragment_opcode or 2,
                                bytes(self.fragments)))
                    self.fragments = bytearray(); self.fragment_opcode = None
            elif opcode in (1, 2) and not fin:
                self.fragment_opcode = opcode
                self.fragments = bytearray(payload)
            else:
                out.append((opcode, payload))
        return out

def _recv_exact(sock, n):
    data = bytearray()
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise SSHError("VNC server closed the connection during handshake")
        data += chunk
    return bytes(data)

def vnc_auth_response(password, challenge):
    """RFB VNC-auth: DES encrypt challenge, bit-reversed password key."""
    key = bytearray(8)
    for i, ch in enumerate((password or "").encode()[:8]):
        key[i] = int("{:08b}".format(ch)[::-1], 2)
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, modes
        try:
            from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
        except ImportError:
            from cryptography.hazmat.primitives.ciphers.algorithms import TripleDES
        enc = Cipher(TripleDES(bytes(key)), modes.ECB()).encryptor()
        return enc.update(challenge) + enc.finalize()
    except ImportError:
        return b"".join(_des_encrypt_block(bytes(key), challenge[i:i+8])
                        for i in (0, 8))

_DES_IP = (58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,62,54,46,38,30,22,
           14,6,64,56,48,40,32,24,16,8,57,49,41,33,25,17,9,1,59,51,43,35,27,
           19,11,3,61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7)
_DES_FP = (40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,38,6,46,14,54,22,
           62,30,37,5,45,13,53,21,61,29,36,4,44,12,52,20,60,28,35,3,43,11,
           51,19,59,27,34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25)
_DES_E = (32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,12,13,14,15,16,17,16,
          17,18,19,20,21,20,21,22,23,24,25,24,25,26,27,28,29,28,29,30,31,
          32,1)
_DES_P = (16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,2,8,24,14,32,27,3,
          9,19,13,30,6,22,11,4,25)
_DES_PC1 = (57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,
            11,3,60,52,44,36,63,55,47,39,31,23,15,7,62,54,46,38,30,22,14,6,
            61,53,45,37,29,21,13,5,28,20,12,4)
_DES_PC2 = (14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,
            2,41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,
            50,36,29,32)
_DES_SHIFTS = (1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1)
_DES_SBOX = (
    (14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7,0,15,7,4,14,2,13,1,10,6,12,11,
     9,5,3,8,4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0,15,12,8,2,4,9,1,7,5,11,
     3,14,10,0,6,13),
    (15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10,3,13,4,7,15,2,8,14,12,0,1,10,
     6,9,11,5,0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15,13,8,10,1,3,15,4,2,11,
     6,7,12,0,5,14,9),
    (10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8,13,7,0,9,3,4,6,10,2,8,5,14,12,
     11,15,1,13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7,1,10,13,0,6,9,8,7,4,15,
     14,3,11,5,2,12),
    (7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15,13,8,11,5,6,15,0,3,4,7,2,12,1,
     10,14,9,10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4,3,15,0,6,10,1,13,8,9,4,
     5,11,12,7,2,14),
    (2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9,14,11,2,12,4,7,13,1,5,0,15,10,
     3,9,8,6,4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14,11,8,12,7,1,14,2,13,6,
     15,0,9,10,4,5,3),
    (12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11,10,15,4,2,7,12,9,5,6,1,13,14,
     0,11,3,8,9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6,4,3,2,12,9,5,15,10,11,
     14,1,7,6,0,8,13),
    (4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1,13,0,11,7,4,9,1,10,14,3,5,12,
     2,15,8,6,1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2,6,11,13,8,1,4,10,7,9,
     5,0,15,14,2,3,12),
    (13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7,1,15,13,8,10,3,7,4,12,5,6,11,
     0,14,9,2,7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8,2,1,14,7,4,10,8,13,15,
     12,9,0,3,5,6,11),
)

def _des_permute(value, table, in_bits):
    out = 0
    for pos in table:
        out = (out << 1) | ((value >> (in_bits - pos)) & 1)
    return out

def _des_encrypt_block(key, block):
    """Single DES block encryption (fallback when cryptography absent)."""
    k = _des_permute(int.from_bytes(key, "big"), _DES_PC1, 64)
    c, d = k >> 28, k & 0x0FFFFFFF
    subkeys = []
    for shift in _DES_SHIFTS:
        c = ((c << shift) | (c >> (28 - shift))) & 0x0FFFFFFF
        d = ((d << shift) | (d >> (28 - shift))) & 0x0FFFFFFF
        subkeys.append(_des_permute((c << 28) | d, _DES_PC2, 56))
    data = _des_permute(int.from_bytes(block, "big"), _DES_IP, 64)
    left, right = data >> 32, data & 0xFFFFFFFF
    for subkey in subkeys:
        expanded = _des_permute(right, _DES_E, 32) ^ subkey
        s_out = 0
        for i in range(8):
            chunk = (expanded >> (42 - 6 * i)) & 0x3F
            row = ((chunk & 0x20) >> 4) | (chunk & 1)
            col = (chunk >> 1) & 0x0F
            s_out = (s_out << 4) | _DES_SBOX[i][row * 16 + col]
        left, right = right, left ^ _des_permute(s_out, _DES_P, 32)
    return _des_permute((right << 32) | left, _DES_FP, 64).to_bytes(8, "big")

def rfb_server_handshake(sock, password):
    """Do RFB version+security handshake server-side. Returns banner."""
    banner = _recv_exact(sock, 12)
    if not banner.startswith(b"RFB "):
        raise SSHError("Console endpoint did not speak RFB — is VNC enabled "
                       "and the VM powered on?")
    sock.sendall(b"RFB 003.008\n")
    count = _recv_exact(sock, 1)[0]
    if count == 0:
        reason_len = struct.unpack(">I", _recv_exact(sock, 4))[0]
        reason = _recv_exact(sock, min(reason_len, 512)).decode("utf-8", "replace")
        raise SSHError(f"VNC server refused connection: {reason}")
    types = _recv_exact(sock, count)
    if 2 in types:  # VNC authentication
        if not password:
            raise SSHError("VM console needs a VNC password — set one in "
                           "console settings and restart the VM")
        sock.sendall(bytes([2]))
        challenge = _recv_exact(sock, 16)
        sock.sendall(vnc_auth_response(password, challenge))
        security = "vnc-auth"
    elif 1 in types:  # None
        sock.sendall(bytes([1]))
        security = "none"
    else:
        raise SSHError(f"Unsupported VNC security types: {list(types)}")
    result = struct.unpack(">I", _recv_exact(sock, 4))[0]
    if result != 0:
        # RFB 3.8 sends a reason string on failure.
        try:
            reason_len = struct.unpack(">I", _recv_exact(sock, 4))[0]
            reason = _recv_exact(sock, min(reason_len, 512)).decode(
                "utf-8", "replace")
        except Exception:
            reason = "authentication failed"
        raise SSHError(f"VNC authentication failed: {reason}")
    return banner.decode("ascii", "replace").strip(), security


def vnc_grab_png(channel, password, max_width=640):
    """One raw framebuffer grab over an RFB channel -> PNG bytes.

    Read-only: shared ClientInit, raw encoding only, single
    non-incremental update request, then disconnect.
    """
    rfb_server_handshake(channel, password)
    channel.sendall(bytes([1]))  # ClientInit: shared
    init = _recv_exact(channel, 24)
    width, height = struct.unpack(">HH", init[:4])
    name_len = struct.unpack(">I", init[20:24])[0]
    if name_len:
        _recv_exact(channel, name_len)
    if not (0 < width <= 8192 and 0 < height <= 8192):
        raise SSHError(f"VNC framebuffer size looks wrong: {width}x{height}")
    # SetPixelFormat: 32bpp, depth 24, little-endian, true-colour,
    # shifts R16 G8 B0 (wire bytes B,G,R,x) — same as the web console.
    channel.sendall(bytes([0, 0, 0, 0, 32, 24, 0, 1,
                           0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0]))
    # SetEncodings: raw only.
    channel.sendall(bytes([2, 0]) + struct.pack(">H", 1)
                    + struct.pack(">i", 0))
    # FramebufferUpdateRequest: non-incremental, full screen.
    channel.sendall(bytes([3, 0]) + struct.pack(">HHHH", 0, 0, width, height))
    frame = bytearray(width * height * 3)
    got = False
    for _ in range(20):
        msg_type = _recv_exact(channel, 1)[0]
        if msg_type == 0:  # FramebufferUpdate
            _recv_exact(channel, 1)
            rects = struct.unpack(">H", _recv_exact(channel, 2))[0]
            for _r in range(rects):
                x, y, w, h, enc = struct.unpack(
                    ">HHHHi", _recv_exact(channel, 12))
                if enc != 0:
                    raise SSHError(f"VNC server sent encoding {enc}, "
                                   "expected raw")
                data = _recv_exact(channel, w * h * 4)
                for row in range(h):
                    src = row * w * 4
                    dst = ((y + row) * width + x) * 3
                    for col in range(w):
                        b, g, r = data[src + col * 4:src + col * 4 + 3]
                        frame[dst + col * 3:dst + col * 3 + 3] = \
                            bytes((r, g, b))
            got = True
            break
        elif msg_type == 1:  # SetColourMapEntries
            _recv_exact(channel, 1)
            first, count = struct.unpack(">HH", _recv_exact(channel, 4))
            _recv_exact(channel, count * 6)
        elif msg_type == 2:  # Bell
            continue
        elif msg_type == 3:  # ServerCutText
            _recv_exact(channel, 3)
            length = struct.unpack(">I", _recv_exact(channel, 4))[0]
            _recv_exact(channel, length)
        else:
            raise SSHError(f"Unknown RFB message type {msg_type}")
    if not got:
        raise SSHError("VNC server sent no framebuffer update")
    # Downscale to max_width by nearest-neighbour sampling.
    step = max(1, (width + max_width - 1) // max_width)
    out_w, out_h = (width + step - 1) // step, (height + step - 1) // step
    rows = []
    for oy in range(out_h):
        row = bytearray()
        base = (oy * step) * width * 3
        for ox in range(out_w):
            i = base + (ox * step) * 3
            row += frame[i:i + 3]
        rows.append(bytes(row))
    return png_encode(out_w, out_h, rows)

def vnc_thumbnail_png(c, vm):
    """Thumbnail via SSH-tunnelled loopback VNC (never raw on LAN)."""
    port = int(vm["vnc_port"] or 0)
    _row, cfg = require_host(c, vm_host_id(vm))
    password = decrypt_secret(vm["vnc_password_enc"]) \
        if vm["vnc_password_enc"] else ""
    client = channel = None
    try:
        client, _fp = ssh_connect(cfg)
        channel = client.get_transport().open_channel(
            "direct-tcpip", ("127.0.0.1", port), ("127.0.0.1", 0),
            timeout=8)
        channel.settimeout(15)
        return vnc_grab_png(channel, password)
    finally:
        for obj in (channel, client):
            try:
                if obj:
                    obj.close()
            except Exception:
                pass

# ------------------------------------------------- automation (1.1.0)
# Multi-host helpers, autostart, cron schedules, snapshot policies and
# health alerts. Safety defaults: nothing here runs until Mo creates and
# enables it; host-boot autostart is OFF per host; alert email/webhook
# delivery only happens for channels Mo configured and enabled.

SCHEDULE_ACTIONS = ("start", "shutdown", "restart", "hard_off", "snapshot")
DESTRUCTIVE_SCHEDULE_ACTIONS = ("shutdown", "restart", "hard_off")

# ------------------------------------------------------------------ cron
def _cron_field(spec, lo, hi, label):
    values = set()
    for part in str(spec).split(","):
        part = part.strip()
        if not part:
            raise ApiError(400, f"Invalid cron {label} field: {spec!r}")
        step = 1
        if "/" in part:
            part, step_s = part.split("/", 1)
            if not step_s.isdigit() or int(step_s) < 1:
                raise ApiError(400, f"Invalid cron step in {label}: {spec!r}")
            step = int(step_s)
        if part == "*":
            start, end = lo, hi
        elif "-" in part:
            a, b = part.split("-", 1)
            if not (a.isdigit() and b.isdigit()):
                raise ApiError(400, f"Invalid cron {label} range: {spec!r}")
            start, end = int(a), int(b)
        elif part.isdigit():
            start = end = int(part)
        else:
            raise ApiError(400, f"Invalid cron {label} field: {spec!r}")
        if start < lo or end > hi or start > end:
            raise ApiError(400, f"Cron {label} out of range ({lo}-{hi}): "
                                f"{spec!r}")
        values.update(range(start, end + 1, step))
    return values

def parse_cron(expr):
    """Parse a 5-field cron expression -> (minutes,hours,dom,months,dows).

    Supports *, */n, a, a-b, a-b/n and comma lists. Day-of-week 0-7
    (0 and 7 are Sunday). Raises ApiError on anything else.
    """
    parts = str(expr or "").split()
    if len(parts) != 5:
        raise ApiError(400, "Cron must have 5 fields: minute hour "
                            "day-of-month month day-of-week")
    minutes = _cron_field(parts[0], 0, 59, "minute")
    hours = _cron_field(parts[1], 0, 23, "hour")
    dom = _cron_field(parts[2], 1, 31, "day-of-month")
    months = _cron_field(parts[3], 1, 12, "month")
    dows = {0 if d == 7 else d for d in _cron_field(parts[4], 0, 7,
                                                    "day-of-week")}
    return minutes, hours, dom, months, dows

def cron_matches(expr, dt):
    """True if naive local datetime `dt` matches cron `expr` (minute)."""
    minutes, hours, dom, months, dows = parse_cron(expr)
    if dt.minute not in minutes or dt.hour not in hours \
            or dt.month not in months:
        return False
    # Standard cron: when both dom and dow are restricted, either matches.
    dom_restricted = len(dom) < 31
    dow_restricted = len(dows) < 7
    cron_dow = (dt.weekday() + 1) % 7  # Mon=1 .. Sun=0
    if dom_restricted and dow_restricted:
        return dt.day in dom or cron_dow in dows
    return dt.day in dom and cron_dow in dows

def cron_next_run(expr, after=None):
    """Next naive local datetime matching `expr` strictly after `after`."""
    parse_cron(expr)  # validate
    dt = (after or datetime.now()).replace(second=0, microsecond=0) \
        + timedelta(minutes=1)
    for _ in range(366 * 24 * 60):
        if cron_matches(expr, dt):
            return dt
        dt += timedelta(minutes=1)
    raise ApiError(400, "Cron expression has no run time in the next year")

def cron_from_preset(preset, time_hhmm="02:00", weekday=0):
    """Preset name -> cron expression. Weekday: 0=Mon .. 6=Sun."""
    preset = str(preset or "").strip().lower()
    if preset in ("", "custom"):
        return ""
    if preset == "hourly":
        return "0 * * * *"
    if preset == "every_15m":
        return "*/15 * * * *"
    if preset == "every_30m":
        return "*/30 * * * *"
    if not re.match(r"^([01]\d|2[0-3]):[0-5]\d$", str(time_hhmm or "")):
        raise ApiError(400, "time must be HH:MM")
    hh, mm = int(time_hhmm[:2]), int(time_hhmm[3:5])
    if preset == "daily":
        return f"{mm} {hh} * * *"
    if preset == "weekdays":
        return f"{mm} {hh} * * 1-5"
    if preset == "weekly":
        wd = _int_range(weekday, 0, 6, "weekday")
        return f"{mm} {hh} * * {(wd + 1) % 7}"
    raise ApiError(400, "preset must be hourly, every_15m, every_30m, "
                        "daily, weekdays, weekly or custom")

# ---------------------------------------------------------------- alerts
def alert_settings(c):
    def num(key, default):
        try:
            return float(get_setting(c, key, str(default)))
        except ValueError:
            return float(default)
    return {
        "cpu_warn": num("alert_cpu_warn", 85),
        "cpu_crit": num("alert_cpu_crit", 95),
        "mem_warn": num("alert_mem_warn", 85),
        "mem_crit": num("alert_mem_crit", 95),
        "disk_warn": num("alert_disk_warn", 90),
        "disk_crit": num("alert_disk_crit", 95),
        "cooldown_min": num("alert_cooldown_min", 60),
        "smtp_enabled": get_setting(c, "smtp_enabled", "0") == "1",
        "smtp_host": get_setting(c, "smtp_host", ""),
        "smtp_port": int(num("smtp_port", 587)),
        "smtp_user": get_setting(c, "smtp_user", ""),
        "has_smtp_password": bool(get_setting(c, "smtp_password_enc", "")),
        "smtp_from": get_setting(c, "smtp_from", ""),
        "smtp_to": get_setting(c, "smtp_to", ""),
        "smtp_tls": get_setting(c, "smtp_tls", "1") == "1",
        "webhook_enabled": get_setting(c, "webhook_enabled", "0") == "1",
        "webhook_url": get_setting(c, "webhook_url", ""),
        "has_webhook_auth": bool(get_setting(c, "webhook_auth_enc", "")),
    }

def send_alert_email(c, alert):
    """Send one alert email via configured SMTP. Raises on failure."""
    cfg = alert_settings(c)
    msg = EmailMessage()
    msg["Subject"] = (f"[MosVM {alert['severity'].upper()}] "
                      f"{alert['title']}")
    msg["From"] = cfg["smtp_from"] or cfg["smtp_user"]
    msg["To"] = cfg["smtp_to"]
    msg.set_content(f"{alert['title']}\n\n{alert['detail']}\n\n"
                    f"Severity: {alert['severity']}\n"
                    f"First seen: {alert['first_seen']}\n"
                    f"Last seen: {alert['last_seen']}\n")
    with smtplib.SMTP(cfg["smtp_host"], cfg["smtp_port"], timeout=15) as srv:
        if cfg["smtp_tls"]:
            srv.starttls()
        if cfg["smtp_user"]:
            srv.login(cfg["smtp_user"],
                      decrypt_secret(get_setting(c, "smtp_password_enc", "")))
        srv.send_message(msg)

def send_alert_webhook(c, alert):
    """POST one alert as JSON to the configured webhook. Raises on failure."""
    cfg = alert_settings(c)
    body = json.dumps({"source": "MosVM", "version": VERSION,
                       "alert": {k: alert.get(k) for k in
                                 ("id", "alert_key", "severity", "category",
                                  "title", "detail", "host_id", "vm_id",
                                  "status", "first_seen", "last_seen",
                                  "occurrence_count")}}).encode()
    req = urllib.request.Request(
        cfg["webhook_url"], data=body, method="POST",
        headers={"Content-Type": "application/json",
                 "User-Agent": f"MosVM/{VERSION}"})
    auth = decrypt_secret(get_setting(c, "webhook_auth_enc", ""))
    if auth:
        req.add_header("Authorization", auth)
    with urllib.request.urlopen(req, timeout=15) as resp:
        resp.read(4096)

def dispatch_alert_notification(alert_id):
    """Deliver an alert on configured channels (own DB connection).

    No-op unless Mo configured AND enabled SMTP and/or webhook.
    """
    try:
        with connect() as c:
            row = c.execute("SELECT * FROM alerts WHERE id=?",
                            (alert_id,)).fetchone()
            if not row:
                return
            alert = dict(row)
            cfg = alert_settings(c)
            sent, errors = [], []
            if cfg["smtp_enabled"] and cfg["smtp_host"] and cfg["smtp_to"]:
                try:
                    send_alert_email(c, alert)
                    sent.append("email")
                except Exception as exc:
                    errors.append(f"email: {exc}")
            if cfg["webhook_enabled"] and cfg["webhook_url"]:
                try:
                    send_alert_webhook(c, alert)
                    sent.append("webhook")
                except Exception as exc:
                    errors.append(f"webhook: {exc}")
            if sent or errors:
                c.execute(
                    "UPDATE alerts SET notified_at=?,notify_status=? "
                    "WHERE id=?",
                    (now_iso(), ("sent via " + ",".join(sent) if sent else "")
                     + (("; " if sent and errors else "")
                        + "; ".join(errors))[:400], alert_id))
                audit(c, "system", "alert.notify", alert["title"],
                      f"sent={','.join(sent) or 'none'} "
                      f"errors={'; '.join(errors) or 'none'}")
                c.commit()
    except Exception:
        pass  # notification failure must never break the caller

_SEVERITY_RANK = {"info": 0, "warning": 1, "critical": 2}

def raise_alert(c, key, severity, category, title, detail,
                host_id=None, vm_id=None, notify=True):
    """Create/update an alert with dedupe + cooldown. Returns alert id.

    One open (active/acked/snoozed) alert per key. Re-raising updates
    last_seen/occurrence_count; notification only on first raise,
    severity escalation, or after the cooldown since last notification
    (and never while acked or snoozed).
    """
    now = now_iso()
    existing = c.execute(
        "SELECT * FROM alerts WHERE alert_key=? AND status IN "
        "('active','acked','snoozed') ORDER BY id DESC LIMIT 1",
        (key,)).fetchone()
    if existing:
        escalated = (_SEVERITY_RANK.get(severity, 1)
                     > _SEVERITY_RANK.get(existing["severity"], 1))
        status = existing["status"]
        if status == "snoozed" and existing["snoozed_until"] \
                and existing["snoozed_until"] <= now:
            status = "active"
        # Occurrence count tracks distinct episodes, not every 20s
        # scheduler evaluation of a still-true condition.
        try:
            last = datetime.fromisoformat(existing["last_seen"])
            stale = (datetime.now(timezone.utc) - last).total_seconds() > 600
        except ValueError:
            stale = True
        c.execute(
            "UPDATE alerts SET severity=?,title=?,detail=?,last_seen=?,"
            "occurrence_count=occurrence_count+?,status=? WHERE id=?",
            (severity if escalated else existing["severity"], title,
             detail, now, 1 if (stale or escalated) else 0, status,
             existing["id"]))
        c.commit()
        cfg = alert_settings(c)
        channel = (cfg["smtp_enabled"] and cfg["smtp_host"]
                   and cfg["smtp_to"]) or \
                  (cfg["webhook_enabled"] and cfg["webhook_url"])
        should_notify = notify and channel and status == "active" and (
            escalated or _cooldown_passed(c, existing))
        if should_notify:
            threading.Thread(target=dispatch_alert_notification,
                             args=(existing["id"],), daemon=True).start()
        return existing["id"]
    cur = c.execute(
        "INSERT INTO alerts(alert_key,severity,category,title,detail,"
        "host_id,vm_id,status,first_seen,last_seen) "
        "VALUES(?,?,?,?,?,?,?,'active',?,?)",
        (key, severity, category, title, detail, host_id, vm_id, now, now))
    audit(c, "system", "alert.raise", title, f"{severity}: {detail}"[:400])
    c.commit()
    _tg = {
        "trigger": "host" if category in ("host", "disk", "cpu", "memory")
                   else ("vm_down" if "stopped" in title.lower()
                         or "down" in title.lower() else "alert"),
        "title": title, "detail": detail, "action": category,
        "username": "system", "vm_id": vm_id,
        "vm_name": (c.execute("SELECT name FROM vms WHERE id=?", (vm_id,))
                    .fetchone() or [""])[0] if vm_id else "",
        "host_id": host_id, "severity": severity,
        "event_key": f"alert:{key}"}
    emit_telegram(_tg)
    if _tg["trigger"] != "alert":
        emit_telegram({**_tg, "trigger": "alert"})
    try:
        _vmrow = (c.execute("SELECT name,folder,owner FROM vms WHERE id=?",
                            (vm_id,)).fetchone() if vm_id else None)
        emit_syslog({
            "source": "alert",
            "tags": ["alert"] + (["host_vm"] if (host_id or vm_id) else []),
            "title": title, "detail": detail, "action": category,
            "username": "system", "vm_id": vm_id,
            "vm_name": _vmrow["name"] if _vmrow else "",
            "folder": _vmrow["folder"] if _vmrow else "",
            "owner": _vmrow["owner"] if _vmrow else "",
            "host_id": host_id, "severity": severity,
            "event_key": f"alert:{key}"})
    except Exception:
        pass
    emit_webhook_event(c, "alert.raised",
                       {"alert_id": cur.lastrowid, "key": key,
                        "severity": severity, "category": category,
                        "title": title, "detail": detail,
                        "host_id": host_id, "vm_id": vm_id})
    # Cooldown across resolved instances of the same key: if we notified
    # recently for this key, stay quiet this time.
    last = c.execute(
        "SELECT notified_at FROM alerts WHERE alert_key=? AND id<>? AND "
        "notified_at<>'' ORDER BY id DESC LIMIT 1",
        (key, cur.lastrowid)).fetchone()
    cfg = alert_settings(c)
    channel = (cfg["smtp_enabled"] and cfg["smtp_host"] and cfg["smtp_to"]) \
        or (cfg["webhook_enabled"] and cfg["webhook_url"])
    if notify and channel and not (last and not _cooldown_passed(
            c, {"notified_at": last[0]})):
        threading.Thread(target=dispatch_alert_notification,
                         args=(cur.lastrowid,), daemon=True).start()
    return cur.lastrowid

def _cooldown_passed(c, alert_row):
    notified = alert_row["notified_at"] if not isinstance(alert_row, dict) \
        else alert_row.get("notified_at", "")
    if not notified:
        return True
    try:
        when = datetime.fromisoformat(notified)
    except ValueError:
        return True
    cooldown = alert_settings(c)["cooldown_min"] * 60
    return (datetime.now(timezone.utc) - when).total_seconds() >= cooldown

def resolve_alert(c, key):
    cur = c.execute(
        "UPDATE alerts SET status='resolved',resolved_at=? WHERE "
        "alert_key=? AND status IN ('active','acked','snoozed')",
        (now_iso(), key))
    if cur.rowcount:
        audit(c, "system", "alert.resolve", key, "condition cleared")
    return cur.rowcount

def evaluate_alerts(c):
    """Threshold checks from persisted host stats + VM state. Idempotent."""
    cfg = alert_settings(c)
    for host in list_hosts(c):
        if not host["configured"]:
            continue
        if not host["last_seen"] and not (host["disk_pct"]
                                          or host["mem_pct"]
                                          or host["cpu_pct"]):
            continue  # never contacted and no persisted stats yet
        name = host["name"] or host["address"]
        for metric, warn, crit, label in (
                ("cpu_pct", cfg["cpu_warn"], cfg["cpu_crit"], "CPU"),
                ("mem_pct", cfg["mem_warn"], cfg["mem_crit"], "memory"),
                ("disk_pct", cfg["disk_warn"], cfg["disk_crit"], "disk")):
            value = host[metric] or 0
            key = f"host_{metric}:{host['id']}"
            if value >= crit:
                raise_alert(c, key, "critical", "host_threshold",
                            f"Host {label} critical: {name}",
                            f"{label} at {value:.0f}% "
                            f"(critical threshold {crit:.0f}%).",
                            host_id=host["id"])
            elif value >= warn:
                raise_alert(c, key, "warning", "host_threshold",
                            f"Host {label} high: {name}",
                            f"{label} at {value:.0f}% "
                            f"(warning threshold {warn:.0f}%).",
                            host_id=host["id"])
            else:
                resolve_alert(c, key)
        if host["state"] == "disconnected":
            raise_alert(c, f"host_unreachable:{host['id']}", "critical",
                        "host_unreachable", f"Host unreachable: {name}",
                        host["last_error"] or "SSH connection failed.",
                        host_id=host["id"])
    for vm in c.execute("SELECT * FROM vms WHERE missing=1").fetchall():
        raise_alert(c, f"vm_missing:{vm['id']}", "critical", "vm_missing",
                    f"VM .vmx missing: {vm['name']}",
                    f"{vm['vmx_path']} was not found on the host.",
                    host_id=vm["host_id"], vm_id=vm["id"])
    c.commit()

def alert_public(row):
    d = dict(row)
    return {k: d.get(k) for k in
            ("id", "alert_key", "severity", "category", "title", "detail",
             "host_id", "vm_id", "status", "first_seen", "last_seen",
             "occurrence_count", "acked_by", "acked_at", "snoozed_until",
             "resolved_at", "notified_at", "notify_status")}

# -------------------------------------------------------------- autostart
def detect_host_boot(prev_uptime, prev_state, new_uptime):
    """Host rebooted if uptime went backwards, or it came back online
    with a small uptime after being disconnected."""
    if not new_uptime:
        return False
    if prev_uptime and new_uptime < prev_uptime - 60:
        return True
    if prev_state == "disconnected" and new_uptime < 900 \
            and prev_uptime > new_uptime:
        return True
    return False

def autostart_vms(c, host_id):
    return c.execute(
        "SELECT * FROM vms WHERE host_id=? AND autostart=1 AND missing=0 "
        "AND template=0 ORDER BY boot_order, name COLLATE NOCASE",
        (int(host_id),)).fetchall()

def start_autostart_vms(c, user, host_id, ip="", sleep_fn=time.sleep):
    """Start autostart VMs for a host in boot order with delays."""
    results = []
    for vm in autostart_vms(c, host_id):
        if vm["state"] in ("running", "paused"):
            results.append({"id": vm["id"], "name": vm["name"], "ok": True,
                            "message": "already running"})
            continue
        delay = max(0, min(300, vm["boot_delay_s"] or 0))
        if delay:
            sleep_fn(delay)
        try:
            res = execute_vm_action(c, user, vm, "start", ip)
            results.append({"id": vm["id"], "name": vm["name"], "ok": True,
                            "message": res["message"]})
        except ApiError as exc:
            results.append({"id": vm["id"], "name": vm["name"], "ok": False,
                            "message": exc.message})
    audit(c, user["username"], "host.autostart", str(host_id),
          f"{sum(1 for r in results if r['ok'])}/{len(results)} autostart "
          "VM(s) started", ip)
    c.commit()
    return {"ok": all(r["ok"] for r in results), "host_id": int(host_id),
            "results": results,
            "message": f"Autostart: {sum(1 for r in results if r['ok'])}"
                       f"/{len(results)} VM(s) started"}

def _autostart_thread(host_id, reason):
    try:
        with connect() as c:
            start_autostart_vms(
                c, {"username": "system", "role": "Super Admin"}, host_id)
    except Exception:
        pass

# ------------------------------------------------------ target resolution
def resolve_targets(c, target_type, target_value, vm_id, host_id):
    """VM rows for a schedule/policy target (vm | folder | tag)."""
    if target_type == "vm":
        rows = c.execute("SELECT * FROM vms WHERE id=?",
                         (vm_id,)).fetchall() if vm_id else []
    elif target_type == "folder":
        rows = c.execute("SELECT * FROM vms WHERE folder=?",
                         (target_value,)).fetchall()
    elif target_type == "tag":
        rows = [r for r in c.execute("SELECT * FROM vms").fetchall()
                if str(target_value).upper() in
                [str(t).upper() for t in _json_list(r["tags"])]]
    else:
        raise ApiError(400, "target_type must be vm, folder or tag")
    rows = [r for r in rows if not r["missing"] and not r["template"]]
    if host_id:
        rows = [r for r in rows if r["host_id"] == int(host_id)]
    return sorted(rows, key=lambda r: (r["host_id"],
                                       r["name"].lower()))

def schedule_public(row):
    d = dict(row)
    return {k: d.get(k) for k in
            ("id", "name", "action", "target_type", "target_value", "vm_id",
             "host_id", "cron", "preset", "enabled", "require_approval",
             "snapshot_prefix", "created_by", "created_at", "last_run_at",
             "last_status", "next_run_at")}

def run_schedule(c, schedule, user, trigger="scheduled", ip=""):
    """Execute one schedule now. Records a schedule_runs row."""
    cur = c.execute(
        "INSERT INTO schedule_runs(schedule_id,started_at,status,"
        "trigger_kind,created_by) VALUES(?,?,'running',?,?)",
        (schedule["id"], now_iso(), trigger, user["username"]))
    run_id = cur.lastrowid
    c.commit()
    details, ok = [], True
    try:
        targets = resolve_targets(c, schedule["target_type"],
                                  schedule["target_value"],
                                  schedule["vm_id"], schedule["host_id"])
        if not targets:
            details.append("no matching VMs")
        for vm in targets:
            action = schedule["action"]
            if schedule["require_approval"] and \
                    action in DESTRUCTIVE_SCHEDULE_ACTIONS:
                approval_id, _new = create_approval(
                    c, user, "schedule_action", vm, action,
                    {"schedule_id": schedule["id"], "vm_id": vm["id"],
                     "action": action}, ip)
                details.append(f"{vm['name']}: approval #{approval_id} "
                               "requested")
                continue
            try:
                if action == "snapshot":
                    stamp = datetime.now().strftime("%Y%m%d-%H%M")
                    name = f"{schedule['snapshot_prefix']}-{stamp}"
                    if not valid_snapshot_name(name):
                        name = f"scheduled-{stamp}"
                    execute_snapshot_op(c, user, vm, "create", name, ip)
                    details.append(f"{vm['name']}: snapshot {name}")
                else:
                    execute_vm_action(c, user, vm, action, ip)
                    details.append(f"{vm['name']}: {action} done")
            except ApiError as exc:
                ok = False
                details.append(f"{vm['name']}: FAILED {exc.message}")
    except ApiError as exc:
        ok = False
        details.append(exc.message)
    status = "success" if ok else "failed"
    c.execute("UPDATE schedule_runs SET finished_at=?,status=?,detail=? "
              "WHERE id=?", (now_iso(), status, "; ".join(details)[:2000],
                             run_id))
    c.execute("UPDATE schedules SET last_run_at=?,last_status=?,"
              "next_run_at=? WHERE id=?",
              (now_iso(), status,
               cron_next_run(schedule["cron"]).isoformat(timespec="seconds")
               if schedule["enabled"] else "", schedule["id"]))
    audit(c, user["username"], "schedule.run", schedule["name"],
          f"{trigger}: {status} — " + "; ".join(details)[:500], ip)
    c.commit()
    return {"ok": ok, "run_id": run_id, "status": status,
            "detail": "; ".join(details)}

def claim_schedule(c, schedule_id, fired_key):
    """Atomically claim a schedule firing; False if already claimed."""
    cur = c.execute(
        "UPDATE schedules SET last_fired_key=? WHERE id=? AND "
        "last_fired_key<>?", (fired_key, schedule_id, fired_key))
    c.commit()
    return cur.rowcount == 1

def claim_policy(c, policy_id, fired_key):
    cur = c.execute(
        "UPDATE snapshot_policies SET last_fired_key=? WHERE id=? AND "
        "last_fired_key<>?", (fired_key, policy_id, fired_key))
    c.commit()
    return cur.rowcount == 1

# ------------------------------------------------------- snapshot policies
def policy_public(row):
    d = dict(row)
    return {k: d.get(k) for k in
            ("id", "name", "target_type", "target_value", "vm_id", "host_id",
             "frequency", "time_hhmm", "weekday", "keep_n", "name_prefix",
             "enabled", "created_by", "created_at", "last_run_at",
             "next_run_at")}

def policy_next_run(policy, after=None):
    """Next run datetime for a daily/weekly policy (local time)."""
    hh, mm = int(policy["time_hhmm"][:2]), int(policy["time_hhmm"][3:5])
    now = after or datetime.now()
    candidate = now.replace(hour=hh, minute=mm, second=0, microsecond=0)
    if policy["frequency"] == "weekly":
        days = (int(policy["weekday"]) - now.weekday()) % 7
        candidate += timedelta(days=days)
        if candidate <= now:
            candidate += timedelta(days=7)
    elif candidate <= now:
        candidate += timedelta(days=1)
    return candidate

def prune_candidates(tracked_oldest_first, keep_n, creating=1):
    """Names to prune so at most keep_n tracked snapshots remain.

    `tracked_oldest_first` must ONLY contain policy-created snapshot
    names (from policy_snapshots) — manual snapshots are never in it.
    """
    excess = len(tracked_oldest_first) + creating - max(1, int(keep_n))
    if excess <= 0:
        return []
    return list(tracked_oldest_first[:excess])

def run_snapshot_policy(c, policy, user, dry_run=False, ip=""):
    """Create policy snapshots and prune old policy-created ones.

    Pruning safety: only names recorded in policy_snapshots for this
    policy+VM are ever deleted. A snapshot a human created manually —
    even with the same prefix — is never touched.
    """
    targets = resolve_targets(c, policy["target_type"],
                              policy["target_value"], policy["vm_id"],
                              policy["host_id"])
    stamp = datetime.now().strftime("%Y%m%d-%H%M")
    snap_name = f"{policy['name_prefix']}-{stamp}"
    if not valid_snapshot_name(snap_name):
        raise ApiError(400, "Policy name prefix produces an invalid "
                            "snapshot name")
    plan = []
    for vm in targets:
        tracked = [r["snapshot_name"] for r in c.execute(
            "SELECT snapshot_name FROM policy_snapshots WHERE policy_id=? "
            "AND vm_id=? AND status='active' ORDER BY created_at, id",
            (policy["id"], vm["id"])).fetchall()]
        plan.append({"vm_id": vm["id"], "vm_name": vm["name"],
                     "host_id": vm["host_id"], "create": snap_name,
                     "prune": prune_candidates(tracked, policy["keep_n"])})
    if dry_run:
        return {"ok": True, "dry_run": True, "policy_id": policy["id"],
                "plan": plan,
                "message": f"Dry run: would create {len(plan)} snapshot(s) "
                           f"named {snap_name}, prune "
                           f"{sum(len(p['prune']) for p in plan)} "
                           "policy-created snapshot(s). Manual snapshots "
                           "are never pruned."}
    cur = c.execute(
        "INSERT INTO policy_runs(policy_id,started_at,status,dry_run,"
        "created_by) VALUES(?,?,'running',0,?)",
        (policy["id"], now_iso(), user["username"]))
    run_id = cur.lastrowid
    c.commit()
    details, ok = [], True
    for item in plan:
        vm = c.execute("SELECT * FROM vms WHERE id=?",
                       (item["vm_id"],)).fetchone()
        try:
            execute_snapshot_op(c, user, vm, "create", snap_name, ip)
        except ApiError as exc:
            ok = False
            details.append(f"{vm['name']}: create FAILED {exc.message} "
                           "(nothing pruned)")
            continue
        c.execute(
            "INSERT INTO policy_snapshots(policy_id,vm_id,snapshot_name,"
            "created_at,status) VALUES(?,?,?,?,'active')",
            (policy["id"], vm["id"], snap_name, now_iso()))
        c.commit()
        details.append(f"{vm['name']}: created {snap_name}")
        for old_name in item["prune"]:
            # Re-verify this exact name is policy-tracked before deleting.
            tracked_row = c.execute(
                "SELECT id FROM policy_snapshots WHERE policy_id=? AND "
                "vm_id=? AND snapshot_name=? AND status='active'",
                (policy["id"], vm["id"], old_name)).fetchone()
            if not tracked_row:
                details.append(f"{vm['name']}: skipped prune of "
                               f"{old_name} (not policy-tracked)")
                continue
            try:
                fresh = c.execute("SELECT * FROM vms WHERE id=?",
                                  (vm["id"],)).fetchone()
                execute_snapshot_op(c, user, fresh, "delete", old_name, ip)
                c.execute("UPDATE policy_snapshots SET status='pruned',"
                          "pruned_at=? WHERE id=?",
                          (now_iso(), tracked_row["id"]))
                c.commit()
                details.append(f"{vm['name']}: pruned {old_name}")
            except ApiError as exc:
                ok = False
                details.append(f"{vm['name']}: prune {old_name} FAILED "
                               f"{exc.message}")
    status = "success" if ok else "failed"
    c.execute("UPDATE policy_runs SET finished_at=?,status=?,detail=? "
              "WHERE id=?", (now_iso(), status, "; ".join(details)[:2000],
                             run_id))
    c.execute("UPDATE snapshot_policies SET last_run_at=?,next_run_at=? "
              "WHERE id=?",
              (now_iso(),
               policy_next_run(policy).isoformat(timespec="seconds")
               if policy["enabled"] else "", policy["id"]))
    audit(c, user["username"], "policy.run", policy["name"],
          f"{status} — " + "; ".join(details)[:500], ip)
    c.commit()
    return {"ok": ok, "dry_run": False, "run_id": run_id, "plan": plan,
            "status": status, "detail": "; ".join(details),
            "message": f"Snapshot policy {policy['name']}: {status}"}

# ------------------------------------------------------------- scheduler
_scheduler_lock = threading.Lock()

def automation_tick(now_local=None):
    """One scheduler pass: due schedules, due policies, alert evaluation.

    Firing is claimed in the DB (last_fired_key) so overlapping ticks or
    restarts cannot double-run the same minute.
    """
    if not _scheduler_lock.acquire(blocking=False):
        return {"skipped": True}
    try:
        now_local = now_local or datetime.now()
        minute_key = now_local.strftime("%Y-%m-%dT%H:%M")
        system = {"username": "system", "role": "Super Admin"}
        with connect() as c:
            schedules = c.execute(
                "SELECT * FROM schedules WHERE enabled=1").fetchall()
            for sched in schedules:
                try:
                    due = cron_matches(sched["cron"], now_local)
                except ApiError:
                    due = False
                if due and claim_schedule(c, sched["id"], minute_key):
                    fresh = c.execute("SELECT * FROM schedules WHERE id=?",
                                      (sched["id"],)).fetchone()
                    run_schedule(c, fresh, system, trigger="scheduled")
            policies = c.execute(
                "SELECT * FROM snapshot_policies WHERE enabled=1").fetchall()
            for policy in policies:
                hh, mm = (int(policy["time_hhmm"][:2]),
                          int(policy["time_hhmm"][3:5]))
                due = (now_local.hour == hh and now_local.minute == mm
                       and (policy["frequency"] == "daily"
                            or now_local.weekday() == int(policy["weekday"])))
                if due and claim_policy(c, policy["id"], minute_key):
                    fresh = c.execute(
                        "SELECT * FROM snapshot_policies WHERE id=?",
                        (policy["id"],)).fetchone()
                    run_snapshot_policy(c, fresh, system)
            for job in c.execute(
                    "SELECT * FROM backup_jobs WHERE enabled=1 AND "
                    "cron<>''").fetchall():
                try:
                    due = cron_matches(job["cron"], now_local)
                except ApiError:
                    due = False
                if due and claim_backup_job(c, job["id"], minute_key):
                    fresh = c.execute(
                        "SELECT * FROM backup_jobs WHERE id=?",
                        (job["id"],)).fetchone()
                    run_backup_job(c, fresh, system, trigger="scheduled")
            evaluate_alerts(c)
            try:
                patch_scheduler_tick(c, now_local)
            except Exception:
                pass
            try:
                last_q = int(get_setting(
                    c, "last_inventory_queue", "0") or 0)
                if now_ts() - last_q >= 120 and c.execute(
                        "SELECT COUNT(*) FROM vms "
                        "WHERE inventory_pending=1").fetchone()[0]:
                    set_setting(c, "last_inventory_queue", str(now_ts()))
                    c.commit()
                    threading.Thread(target=process_inventory_queue,
                                     daemon=True).start()
            except Exception:
                pass
            # Resource-history sampler (configurable interval).
            try:
                interval = app_settings(c)["history_interval_s"]
                last = int(get_setting(c, "last_history_sample", "0") or 0)
                if now_ts() - last >= interval:
                    set_setting(c, "last_history_sample", str(now_ts()))
                    c.commit()
                    threading.Thread(target=sample_all_hosts,
                                     daemon=True).start()
            except Exception:
                pass
        return {"ok": True}
    finally:
        _scheduler_lock.release()

def automation_scheduler():
    while True:
        try:
            time.sleep(20)
            automation_tick()
        except Exception:
            pass  # scheduler must never take the app down


# ------------------------------------------------- 1.3.0 enterprise (pure)
# Backup jobs, maintenance/change windows, chargeback, API tokens,
# webhooks, LDAP/TOTP, OVF/OVA and cross-host clone. Safety defaults:
# no backup jobs, maintenance blocking OFF, no API tokens, LDAP off,
# webhooks disabled until Mo configures them. Nothing here touches a
# live VM; execution layers below are guarded and audited.

BACKUP_EXCLUDES_ALWAYS = ("*.lck", "*.vmem.lck", "*.vmsn.lck")
BACKUP_EXCLUDES_VMEM = ("*.vmem",)
WEBHOOK_EVENTS = ("vm.power", "vm.snapshot", "alert.raised",
                  "backup.completed", "backup.failed", "test")
API_SCOPES = ("read", "operate", "admin")
OVF_INSTALL_GUIDANCE = (
    "ovftool was not found on the host. Install VMware OVF Tool on the "
    "Workstation host (download 'OVF Tool' from VMware/Broadcom, then e.g. "
    "chmod +x VMware-ovftool-*.bundle && sudo ./VMware-ovftool-*.bundle), "
    "or place the ovftool binary on PATH / at /usr/bin/ovftool. MosVM "
    "installs nothing on the host itself; re-run Detect tools after "
    "installing.")

def safe_component(name):
    """Filesystem-safe single path component from a VM/job name."""
    out = re.sub(r"[^A-Za-z0-9._-]+", "-", str(name or "").strip())
    out = out.strip("-.") or "vm"
    return out[:80]

def valid_abs_path(path, label="path"):
    p = str(path or "").strip()
    if not p or not posixpath.isabs(p) or "\x00" in p:
        raise ApiError(400, f"{label} must be an absolute path on the host")
    if posixpath.normpath(p) in ("/", "/etc", "/usr", "/var", "/home",
                                 "/root", "/bin", "/sbin", "/boot"):
        raise ApiError(400, f"{label} must not be a system directory")
    return posixpath.normpath(p)

def backup_excludes(exclude_vmem=True):
    return list(BACKUP_EXCLUDES_ALWAYS) + \
        (list(BACKUP_EXCLUDES_VMEM) if exclude_vmem else [])

def backup_dest_for(dest_path, vm_name, stamp):
    """Versioned backup set directory: <dest>/<vm>/<stamp>/."""
    return posixpath.join(valid_abs_path(dest_path, "backup target"),
                          safe_component(vm_name), safe_component(stamp))

def rsync_backup_command(src_dir, dest_dir, exclude_vmem=True,
                         dry_run=False):
    """Pure: host-side rsync of a VM folder into a versioned set dir."""
    parts = ["rsync", "-a", "--human-readable"]
    if dry_run:
        parts += ["--dry-run", "--itemize-changes"]
    for pat in backup_excludes(exclude_vmem):
        parts.append(f"--exclude={pat}")
    parts += [posixpath.normpath(src_dir) + "/",
              posixpath.normpath(dest_dir) + "/"]
    return " ".join(shlex.quote(str(x)) for x in parts)

def tar_backup_command(src_dir, archive_path, exclude_vmem=True):
    """Pure: tar fallback when rsync is absent on the host."""
    src = posixpath.normpath(src_dir)
    parts = ["tar", "-czf", archive_path]
    for pat in backup_excludes(exclude_vmem):
        parts.append(f"--exclude={pat}")
    parts += ["-C", posixpath.dirname(src), posixpath.basename(src)]
    return " ".join(shlex.quote(str(x)) for x in parts)

def parse_du_bytes(output):
    """`du -sb <path>` / `du -s --block-size=1` output -> bytes or None."""
    for line in str(output or "").splitlines():
        m = re.match(r"\s*(\d+)\s+", line)
        if m:
            return int(m.group(1))
    return None

def parse_find_listing(output):
    """find -printf '%s\\t%p' output -> [{path,size_bytes}], total."""
    files, total = [], 0
    for line in str(output or "").splitlines():
        parts = line.split("\t", 1)
        if len(parts) == 2 and parts[0].strip().isdigit():
            size = int(parts[0].strip())
            files.append({"path": parts[1].strip(), "size_bytes": size})
            total += size
    return files, total

def backup_retention_candidates(backups_oldest_first, keep_n, creating=1):
    """Catalogued backup rows to prune so <= keep_n sets remain.

    Only rows MosVM catalogued (id + dest_path set, status complete)
    are ever candidates — anything else on disk is never touched.
    """
    rows = [b for b in (backups_oldest_first or [])
            if b.get("id") and b.get("dest_path")
            and b.get("status", "complete") == "complete"]
    excess = len(rows) + int(creating) - max(1, int(keep_n))
    if excess <= 0:
        return []
    return rows[:excess]

def validate_backup_job(body, existing=None):
    """Pure validation/normalisation for a backup job payload."""
    b = dict(existing or {})
    b.update({k: v for k, v in (body or {}).items() if v is not None})
    name = str(b.get("name") or "").strip()
    if not name:
        raise ApiError(400, "Backup job name is required")
    target_type = str(b.get("target_type") or "vm")
    if target_type not in ("vm", "folder", "tag"):
        raise ApiError(400, "target_type must be vm, folder or tag")
    dest = valid_abs_path(b.get("dest_path"), "backup target path")
    cron = str(b.get("cron") or "").strip()
    preset = str(b.get("preset") or "").strip()
    if preset and preset != "custom":
        cron = cron_from_preset(preset, str(b.get("time") or "02:00"),
                                b.get("weekday", 0))
    if cron:
        parse_cron(cron)
    return {"name": name[:80], "target_type": target_type,
            "target_value": str(b.get("target_value") or ""),
            "vm_id": int(b["vm_id"]) if b.get("vm_id") else None,
            "host_id": int(b["host_id"]) if b.get("host_id") else None,
            "dest_host_id": int(b["dest_host_id"])
                            if b.get("dest_host_id") else None,
            "dest_path": dest, "cron": cron, "preset": preset,
            "keep_n": _int_range(b.get("keep_n", 3), 1, 100, "keep_n"),
            "exclude_vmem": 1 if b.get("exclude_vmem", True) else 0,
            "enabled": 1 if b.get("enabled", True) else 0}

def restore_plan(backup, new_name, dest_folder, existing_paths=(),
                 overwrite_live=False, confirm=False):
    """Pure restore validation. Default: new folder/name, no overwrite."""
    if not valid_vm_name(new_name or ""):
        raise ApiError(400, "Restore name must be a valid VM name")
    folder = valid_abs_path(dest_folder, "restore folder")
    dest_dir = posixpath.join(folder, new_name)
    dest_vmx = posixpath.join(dest_dir, new_name + ".vmx")
    existing = {posixpath.normpath(p) for p in (existing_paths or [])}
    if dest_dir in existing or dest_vmx in existing:
        if not overwrite_live:
            raise ApiError(409, f"Restore destination already exists: "
                                f"{dest_dir} — choose a new name/folder, "
                                "or explicitly request overwrite of the "
                                "live VM (confirmation + approval)")
        if not confirm:
            raise ApiError(400, "Overwriting a live VM needs explicit "
                                "confirm=true and approval")
    return {"dest_dir": dest_dir, "dest_vmx": dest_vmx,
            "source_path": (backup or {}).get("dest_path", ""),
            "overwrite_live": bool(overwrite_live)}

# ------------------------------------------------ maintenance / windows
def parse_hhmm(value, label="time"):
    m = re.match(r"^([01]\d|2[0-3]):([0-5]\d)$", str(value or ""))
    if not m:
        raise ApiError(400, f"{label} must be HH:MM")
    return int(m.group(1)) * 60 + int(m.group(2))

def validate_change_window(body, existing=None):
    b = dict(existing or {})
    b.update({k: v for k, v in (body or {}).items() if v is not None})
    name = str(b.get("name") or "").strip()
    if not name:
        raise ApiError(400, "Change window name is required")
    scope = str(b.get("scope") or "global")
    if scope not in ("global", "host", "vm"):
        raise ApiError(400, "scope must be global, host or vm")
    days = b.get("days", b.get("days_json", []))
    if isinstance(days, str):
        try:
            days = json.loads(days)
        except ValueError:
            days = [d.strip() for d in days.split(",") if d.strip()]
    days = sorted({_int_range(d, 0, 6, "day (0=Mon..6=Sun)")
                   for d in (days or [])})
    if not days:
        raise ApiError(400, "Select at least one day (0=Mon .. 6=Sun)")
    start = str(b.get("start_time") or "00:00")
    end = str(b.get("end_time") or "23:59")
    parse_hhmm(start, "start_time"); parse_hhmm(end, "end_time")
    if start == end:
        raise ApiError(400, "start_time and end_time must differ")
    return {"name": name[:80], "scope": scope,
            "host_id": int(b["host_id"]) if b.get("host_id") else None,
            "vm_id": int(b["vm_id"]) if b.get("vm_id") else None,
            "days": days, "start_time": start, "end_time": end,
            "enabled": 1 if b.get("enabled", True) else 0}

def in_change_window(window, dt):
    """True if naive local `dt` is inside the window (overnight aware)."""
    days = window.get("days")
    if days is None:
        try:
            days = json.loads(window.get("days_json") or "[]")
        except ValueError:
            days = []
    start = parse_hhmm(window.get("start_time") or "00:00")
    end = parse_hhmm(window.get("end_time") or "23:59")
    minute = dt.hour * 60 + dt.minute
    if start < end:
        return dt.weekday() in days and start <= minute < end
    # Overnight: evening part belongs to the start day, early-morning
    # part to the previous day's window.
    if minute >= start:
        return dt.weekday() in days
    if minute < end:
        return (dt.weekday() - 1) % 7 in days
    return False

def maintenance_decision(mode, in_maintenance=False, has_windows=False,
                         in_window=True, override_reason=""):
    """Pure gate for power actions. mode: off|warn|block (default off)."""
    mode = str(mode or "off").lower()
    if mode not in ("off", "warn", "block"):
        raise ApiError(400, "maintenance_mode must be off, warn or block")
    reasons = []
    if in_maintenance:
        reasons.append("maintenance mode is active")
    if has_windows and not in_window:
        reasons.append("outside the configured change window")
    if mode == "off" or not reasons:
        return {"allowed": True, "warn": False, "blocked": False,
                "reasons": reasons, "mode": mode}
    if mode == "warn":
        return {"allowed": True, "warn": True, "blocked": False,
                "reasons": reasons, "mode": mode}
    if str(override_reason or "").strip():
        return {"allowed": True, "warn": True, "blocked": False,
                "override": True, "reasons": reasons, "mode": mode}
    return {"allowed": False, "warn": False, "blocked": True,
            "reasons": reasons, "mode": mode}

# ------------------------------------------------------- chargeback
def vm_monthly_cost(vm, rates):
    """Pure monthly cost from allocated vCPU / RAM GB / disk GB."""
    return round(float(vm.get("vcpus") or 0) * float(rates.get("vcpu", 0))
                 + (float(vm.get("ram_mb") or 0) / 1024.0)
                 * float(rates.get("ram_gb", 0))
                 + float(vm.get("disk_gb") or 0)
                 * float(rates.get("disk_gb", 0)), 2)

def powered_on_hours(samples, max_gap_s=1800):
    """Estimate powered-on hours from (ts_epoch, state) samples.

    Each gap counts only when the earlier sample says running, and is
    capped at max_gap_s so sampler outages cannot inflate the total.
    Returns (hours, sample_count) — an estimate, labelled as such.
    """
    rows = sorted((int(ts), str(st)) for ts, st in (samples or [])
                  if ts is not None)
    seconds = 0
    for (ts, state), (next_ts, _s) in zip(rows, rows[1:]):
        if state == "running":
            seconds += max(0, min(next_ts - ts, int(max_gap_s)))
    return round(seconds / 3600.0, 2), len(rows)

def chargeback_rows(vms, rates, group_by="owner", hours_by_vm=None,
                    host_names=None):
    """Pure grouped chargeback rows (owner|folder|host)."""
    if group_by not in ("owner", "folder", "host"):
        raise ApiError(400, "group_by must be owner, folder or host")
    hours_by_vm = hours_by_vm or {}
    groups = {}
    for vm in vms or []:
        if group_by == "owner":
            key = vm.get("owner") or "(unassigned)"
        elif group_by == "folder":
            key = vm.get("folder") or "(unfiled)"
        else:
            hid = vm.get("host_id") or 1
            key = (host_names or {}).get(hid, f"Host {hid}")
        g = groups.setdefault(key, {"group": key, "vms": 0, "running": 0,
            "vcpus": 0, "ram_gb": 0.0, "disk_gb": 0.0,
            "powered_on_hours_est": 0.0, "monthly_cost": 0.0})
        g["vms"] += 1
        g["running"] += 1 if vm.get("state") == "running" else 0
        g["vcpus"] += int(vm.get("vcpus") or 0)
        g["ram_gb"] = round(g["ram_gb"]
                            + float(vm.get("ram_mb") or 0) / 1024.0, 2)
        g["disk_gb"] = round(g["disk_gb"]
                             + float(vm.get("disk_gb") or 0), 2)
        g["powered_on_hours_est"] = round(
            g["powered_on_hours_est"]
            + float(hours_by_vm.get(vm.get("id"), 0) or 0), 2)
        g["monthly_cost"] = round(g["monthly_cost"]
                                  + vm_monthly_cost(vm, rates), 2)
    return [groups[k] for k in sorted(groups)]

# ------------------------------------------------------- API tokens
def hash_api_token(plain):
    return hashlib.sha256(str(plain).encode()).hexdigest()

def generate_api_token():
    plain = "mosvm_" + secrets.token_urlsafe(32)
    return plain, plain[:12], hash_api_token(plain)

def token_scope_allows(scope, required):
    try:
        return API_SCOPES.index(scope) >= API_SCOPES.index(required)
    except ValueError:
        return False

def validate_token_record(row, plain, now_epoch=None):
    """(ok, reason) for a stored token row against a presented token."""
    if not row:
        return False, "unknown token"
    if row.get("revoked"):
        return False, "token revoked"
    expires = int(row.get("expires_at") or 0)
    if expires and expires <= int(now_epoch or now_ts()):
        return False, "token expired"
    if not hmac.compare_digest(str(row.get("token_hash") or ""),
                               hash_api_token(plain or "")):
        return False, "token mismatch"
    if row.get("scope") not in API_SCOPES:
        return False, "token scope invalid"
    return True, ""

class TokenRateLimiter:
    """Basic per-token fixed-window limiter (requests per minute)."""
    def __init__(self, limit_per_min=120):
        self.limit = max(1, int(limit_per_min))
        self._hits = {}
        self._lock = threading.Lock()
    def allow(self, key, now_epoch=None):
        now = int(now_epoch or now_ts())
        window = now // 60
        with self._lock:
            hits = [h for h in self._hits.get(key, [])
                    if h // 60 == window]
            if len(hits) >= self.limit:
                self._hits[key] = hits
                return False
            hits.append(now)
            self._hits[key] = hits
            return True

# ---------------------------------------------------------- webhooks
def webhook_signature(secret, body_bytes):
    return "sha256=" + hmac.new(str(secret or "").encode(), body_bytes,
                                hashlib.sha256).hexdigest()

def verify_webhook_signature(secret, body_bytes, signature):
    return hmac.compare_digest(webhook_signature(secret, body_bytes),
                               str(signature or ""))

def webhook_event_matches(events, event):
    return "*" in (events or []) or event in (events or [])

def validate_webhook(body, existing=None):
    b = dict(existing or {})
    b.update({k: v for k, v in (body or {}).items() if v is not None})
    name = str(b.get("name") or "").strip()
    url = str(b.get("url") or "").strip()
    if not name:
        raise ApiError(400, "Webhook name is required")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ApiError(400, "Webhook URL must be http(s)://…")
    events = b.get("events", b.get("events_json", []))
    if isinstance(events, str):
        try:
            events = json.loads(events)
        except ValueError:
            events = [e.strip() for e in events.split(",") if e.strip()]
    events = [e for e in (events or []) if e in WEBHOOK_EVENTS or e == "*"]
    if not events:
        raise ApiError(400, "Select at least one webhook event")
    return {"name": name[:80], "url": url, "events": events,
            "enabled": 1 if b.get("enabled") else 0}

# -------------------------------------------------------------- TOTP
def generate_totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")

def _totp_key(secret_b32):
    s = re.sub(r"[\s-]", "", str(secret_b32 or "")).upper()
    s += "=" * ((8 - len(s) % 8) % 8)
    return base64.b32decode(s)

def totp_code(secret_b32, at_epoch=None, digits=6, period=30):
    counter = int(at_epoch if at_epoch is not None else now_ts()) // int(period)
    digest = hmac.new(_totp_key(secret_b32), struct.pack(">Q", counter),
                      hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10 ** int(digits))).zfill(int(digits))

def verify_totp(secret_b32, code, at_epoch=None, window=1):
    code = re.sub(r"\s", "", str(code or ""))
    if not code.isdigit() or len(code) not in (6, 8):
        return False
    at = int(at_epoch if at_epoch is not None else now_ts())
    for step in range(-int(window), int(window) + 1):
        expect = totp_code(secret_b32, at + step * 30, digits=len(code))
        if hmac.compare_digest(expect, code):
            return True
    return False

def otpauth_uri(username, secret_b32, issuer="MosVM"):
    label = urllib.parse.quote(f"{issuer}:{username}")
    query = urllib.parse.urlencode(
        {"secret": secret_b32, "issuer": issuer, "algorithm": "SHA1",
         "digits": 6, "period": 30})
    return f"otpauth://totp/{label}?{query}"

def generate_recovery_codes(count=8):
    return ["-".join(secrets.token_hex(2).upper() for _ in range(2))
            for _ in range(int(count))]

def hash_recovery_code(code):
    norm = re.sub(r"[^A-Za-z0-9]", "", str(code or "")).upper()
    return hashlib.sha256(norm.encode()).hexdigest()

def check_recovery_code(code, hashed_codes):
    """(ok, remaining_hashes) — a used code is consumed."""
    digest = hash_recovery_code(code)
    remaining = [h for h in (hashed_codes or [])
                 if not hmac.compare_digest(str(h), digest)]
    return len(remaining) != len(hashed_codes or []), remaining

# -------------------------------------------------------------- LDAP
def ldap_escape_filter(value):
    return "".join({"*": r"\2a", "(": r"\28", ")": r"\29",
                    "\\": r"\5c", "\x00": r"\00"}.get(ch, ch)
                   for ch in str(value))

def ldap_user_filter(template, username):
    template = str(template or "(uid={username})")
    if "{username}" not in template:
        raise ApiError(400, "LDAP user filter must contain {username}")
    return template.replace("{username}", ldap_escape_filter(username))

def parse_ldap_group_map(value):
    if isinstance(value, dict):
        raw = value
    else:
        try:
            raw = json.loads(value or "{}")
        except (ValueError, TypeError):
            raise ApiError(400, "LDAP group mapping must be JSON "
                                '{"group DN or name": "Role"}')
    if not isinstance(raw, dict):
        raise ApiError(400, "LDAP group mapping must be a JSON object")
    out = {}
    for group, role in raw.items():
        if role not in ROLES:
            raise ApiError(400, f"LDAP group mapping role must be one of "
                                f"{', '.join(ROLES)} (got {role!r})")
        out[str(group)] = role
    return out

def role_for_groups(groups, group_map, default_role="Read-only"):
    """Highest-privilege mapped role wins (by permission count)."""
    best = default_role if default_role in ROLES else "Read-only"
    for group in groups or []:
        role = (group_map or {}).get(group)
        if role is None:  # match on CN=… component too
            cn = re.match(r"(?i)cn=([^,]+)", str(group))
            if cn:
                role = (group_map or {}).get(cn.group(1))
        if role and len(role_permissions(role)) > \
                len(role_permissions(best)):
            best = role
    return best

def validate_ldap_config(body, existing=None):
    b = dict(existing or {})
    b.update({k: v for k, v in (body or {}).items() if v is not None})
    cfg = {
        "enabled": 1 if b.get("enabled") else 0,
        "server": str(b.get("server") or "").strip(),
        "port": _int_range(b.get("port", 389), 1, 65535, "LDAP port"),
        "use_tls": 1 if b.get("use_tls") else 0,
        "base_dn": str(b.get("base_dn") or "").strip(),
        "bind_dn": str(b.get("bind_dn") or "").strip(),
        "user_filter": str(b.get("user_filter") or "(uid={username})"),
        "group_map": parse_ldap_group_map(
            b.get("group_map", b.get("group_map_json", {}))),
        "default_role": str(b.get("default_role") or "Read-only"),
        "jit": 1 if b.get("jit", True) else 0,
    }
    if cfg["default_role"] not in ROLES:
        raise ApiError(400, "LDAP default role is not a MosVM role")
    ldap_user_filter(cfg["user_filter"], "probe")  # validates template
    if cfg["enabled"]:
        if not cfg["server"]:
            raise ApiError(400, "LDAP server is required when LDAP is on")
        if not cfg["base_dn"] or "=" not in cfg["base_dn"]:
            raise ApiError(400, "LDAP base DN must look like dc=example,dc=com")
        if cfg["bind_dn"] and "=" not in cfg["bind_dn"]:
            raise ApiError(400, "LDAP bind DN must be a DN (cn=…,dc=…)")
    return cfg

# Minimal LDAPv3 BER codec (simple bind + subtree search). Enough for
# bind/search against a directory without a third-party LDAP library;
# unit-tested with fake messages, NOT proven against a live directory.
def _ber_len(n):
    if n < 128:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw

def _ber(tag, content):
    return bytes([tag]) + _ber_len(len(content)) + content

def _ber_int(value, tag=0x02):
    raw = int(value).to_bytes(max(1, (int(value).bit_length() + 8) // 8),
                              "big", signed=False)
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _ber(tag, raw)

def _ber_str(value, tag=0x04):
    return _ber(tag, str(value).encode())

def ldap_bind_request(msg_id, dn, password):
    body = _ber_int(3) + _ber_str(dn) + _ber(0x80, str(password).encode())
    return _ber(0x30, _ber_int(msg_id) + _ber(0x60, body))

def ldap_filter_ber(filter_text):
    """Encode (attr=value) or (&(a=b)(c=d)) equality filters only."""
    text = str(filter_text).strip()
    if text.startswith("(&") and text.endswith(")"):
        inner, parts, depth, start = text[2:-1], [], 0, None
        for i, ch in enumerate(inner):
            if ch == "(":
                if depth == 0:
                    start = i
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and start is not None:
                    parts.append(inner[start:i + 1]); start = None
        if not parts:
            raise ApiError(400, "Unsupported LDAP filter")
        return _ber(0xA0, b"".join(ldap_filter_ber(p) for p in parts))
    m = re.match(r"^\(([A-Za-z][A-Za-z0-9-]*)=([^()]*)\)$", text)
    if not m:
        raise ApiError(400, "LDAP filter must be (attr={username}) or an "
                            "(&…) of equality terms")
    value = m.group(2).replace(r"\2a", "*").replace(r"\28", "(") \
        .replace(r"\29", ")").replace(r"\5c", "\\")
    return _ber(0xA3, _ber_str(m.group(1)) + _ber_str(value))

def ldap_search_request(msg_id, base_dn, filter_text, attributes):
    body = (_ber_str(base_dn) + _ber_int(2, 0x0A)  # subtree
            + _ber_int(0, 0x0A) + _ber_int(5) + _ber_int(10)
            + _ber(0x01, b"\x00") + ldap_filter_ber(filter_text)
            + _ber(0x30, b"".join(_ber_str(a) for a in attributes)))
    return _ber(0x30, _ber_int(msg_id) + _ber(0x63, body))

def _ber_read(data, offset):
    if offset + 2 > len(data):
        raise ValueError("truncated LDAP message")
    tag = data[offset]; offset += 1
    first = data[offset]; offset += 1
    if first & 0x80:
        count = first & 0x7F
        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count
    else:
        length = first
    content = data[offset:offset + length]
    if len(content) != length:
        raise ValueError("truncated LDAP message")
    return tag, content, offset + length

def _ber_children(content):
    out, offset = [], 0
    while offset < len(content):
        tag, child, offset = _ber_read(content, offset)
        out.append((tag, child))
    return out

def parse_ldap_message(data):
    """Parse one LDAPMessage -> dict(msg_id, op, result, entries…)."""
    tag, content, _end = _ber_read(data, 0)
    if tag != 0x30:
        raise ValueError("not an LDAP message")
    parts = _ber_children(content)
    msg_id = int.from_bytes(parts[0][1], "big") if parts else 0
    op_tag, op = parts[1] if len(parts) > 1 else (0, b"")
    result = {"msg_id": msg_id, "op": op_tag, "result_code": None,
              "diagnostic": "", "entries": []}
    if op_tag == 0x64:  # searchResultEntry
        children = _ber_children(op)
        entry = {"dn": children[0][1].decode("utf-8", "replace")
                 if children else "", "attributes": {}}
        if len(children) > 1:
            for _t, attr in _ber_children(children[1][1]):
                fields = _ber_children(attr)
                if len(fields) >= 2:
                    name = fields[0][1].decode("utf-8", "replace")
                    values = [v.decode("utf-8", "replace")
                              for _vt, v in _ber_children(fields[1][1])]
                    entry["attributes"][name] = values
        result["entries"].append(entry)
    else:
        fields = _ber_children(op)
        if fields:
            result["result_code"] = int.from_bytes(fields[0][1], "big") \
                if fields[0][1] else 0
        if len(fields) > 2:
            result["diagnostic"] = fields[2][1].decode("utf-8", "replace")
    return result

# ------------------------------------------------------------ OVF/clone
def validate_ovf_path(path, label="OVF/OVA path"):
    p = valid_abs_path(path, label)
    if not p.lower().endswith((".ovf", ".ova")):
        raise ApiError(400, f"{label} must end in .ovf or .ova")
    return p

def ovftool_export_command(ovftool, vmx_path, dest_path):
    dest = validate_ovf_path(dest_path, "export destination")
    return " ".join(shlex.quote(str(x)) for x in
                    [ovftool or "ovftool", "--overwrite", vmx_path, dest])

def ovftool_import_command(ovftool, source_path, dest_dir, name):
    src = validate_ovf_path(source_path, "import source")
    if not valid_vm_name(name or ""):
        raise ApiError(400, "Import name must be a valid VM name")
    dest = posixpath.join(valid_abs_path(dest_dir, "import folder"), name)
    return " ".join(shlex.quote(str(x)) for x in
                    [ovftool or "ovftool", f"--name={name}", src, dest])

def parse_ovftool_version(output):
    m = re.search(r"VMware ovftool\s+([0-9][0-9.]*)", str(output or ""))
    return m.group(1) if m else ""

def clone_plan(source_vm, dest_host_id, new_name, existing_names=(),
               existing_paths=(), size_bytes=None):
    """Pure cross-host clone validation (collision + same-host guard)."""
    if not valid_vm_name(new_name or ""):
        raise ApiError(400, "Clone name must be a valid VM name")
    src_host = int((source_vm or {}).get("host_id") or 1)
    if int(dest_host_id or 0) == src_host:
        raise ApiError(400, "Destination host is the source host — use "
                            "the normal Clone action for same-host copies")
    if new_name.lower() in {str(n).lower() for n in existing_names or []}:
        raise ApiError(409, f"A VM named {new_name} already exists on "
                            "the destination host")
    return {"source_host_id": src_host,
            "dest_host_id": int(dest_host_id), "name": new_name,
            "size_bytes": size_bytes,
            "exclude": backup_excludes(True)}

def clone_file_included(filename):
    name = posixpath.basename(str(filename or ""))
    if name.endswith(".lck") or ".lck" in name:
        return False
    if name.lower().endswith(".vmem"):
        return False
    return bool(name)


# ------------------------------------------------- 1.3.0 execution layer
def maintenance_settings(c):
    mode = get_setting(c, "maintenance_mode", "off")
    return {"mode": mode if mode in ("off", "warn", "block") else "off",
            "global": get_setting(c, "maintenance_global", "0") == "1",
            "global_reason": get_setting(c, "maintenance_global_reason", ""),
            "override_approval":
                get_setting(c, "maintenance_override_approval", "0") == "1"}

def cost_settings(c):
    def num(key):
        try:
            return max(0.0, float(get_setting(c, key, "0") or 0))
        except ValueError:
            return 0.0
    return {"vcpu": num("cost_vcpu_month"),
            "ram_gb": num("cost_ram_gb_month"),
            "disk_gb": num("cost_disk_gb_month"),
            "currency": get_setting(c, "cost_currency", "GBP") or "GBP"}

def ldap_settings(c, include_secret=False):
    cfg = {"enabled": get_setting(c, "ldap_enabled", "0") == "1",
           "server": get_setting(c, "ldap_server", ""),
           "port": int(get_setting(c, "ldap_port", "389") or 389),
           "use_tls": get_setting(c, "ldap_use_tls", "0") == "1",
           "base_dn": get_setting(c, "ldap_base_dn", ""),
           "bind_dn": get_setting(c, "ldap_bind_dn", ""),
           "has_bind_password":
               bool(get_setting(c, "ldap_bind_password_enc", "")),
           "user_filter": get_setting(c, "ldap_user_filter",
                                      "(uid={username})"),
           "group_map": parse_ldap_group_map(
               get_setting(c, "ldap_group_map_json", "{}")),
           "default_role": get_setting(c, "ldap_default_role", "Read-only"),
           "jit": get_setting(c, "ldap_jit", "1") == "1"}
    if include_secret:
        cfg["bind_password"] = decrypt_secret(
            get_setting(c, "ldap_bind_password_enc", ""))
    return cfg

def applicable_windows(c, vm=None, host_id=None):
    rows = c.execute("SELECT * FROM change_windows WHERE enabled=1"
                     ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        if d["scope"] == "global":
            out.append(d)
        elif d["scope"] == "host" and host_id and \
                int(d["host_id"] or 0) == int(host_id):
            out.append(d)
        elif d["scope"] == "vm" and vm and \
                int(d["vm_id"] or 0) == int(vm["id"]):
            out.append(d)
    return out

def maintenance_status(c, vm=None, host_id=None, dt=None):
    """Current maintenance picture for a VM/host (banner + gating)."""
    cfg = maintenance_settings(c)
    dt = dt or datetime.now()
    reasons = []
    if cfg["global"]:
        reasons.append("Global maintenance"
                       + (f": {cfg['global_reason']}"
                          if cfg["global_reason"] else ""))
    hid = host_id or (vm_host_id(vm) if vm else None)
    if hid:
        host = get_host(c, hid)
        if host and dict(host).get("maintenance"):
            reasons.append(f"Host maintenance: "
                           f"{host['name'] or host['address']}"
                           + (f" — {host['maintenance_reason']}"
                              if dict(host).get("maintenance_reason")
                              else ""))
    if vm is not None and dict(vm).get("maintenance"):
        reasons.append(f"VM maintenance: {vm['name']}"
                       + (f" — {vm['maintenance_reason']}"
                          if dict(vm).get("maintenance_reason") else ""))
    windows = applicable_windows(c, vm, hid)
    in_window = any(in_change_window(w, dt) for w in windows) \
        if windows else True
    decision = maintenance_decision(cfg["mode"], bool(reasons),
                                    bool(windows), in_window)
    return {**cfg, "active": bool(reasons), "reasons": reasons,
            "windows": [{**w, "days": json.loads(w["days_json"] or "[]"),
                         "in_window_now": in_change_window(w, dt)}
                        for w in windows],
            "has_windows": bool(windows), "in_window": in_window,
            "decision": decision}

def check_maintenance(c, user, vm, action, override_reason="",
                      bypass=False, ip=""):
    """Gate a power action. Returns warning text or raises ApiError."""
    if bypass:
        return ""
    status = maintenance_status(c, vm=vm)
    decision = maintenance_decision(
        status["mode"], status["active"], status["has_windows"],
        status["in_window"], override_reason)
    if decision["blocked"]:
        raise ApiError(409, "Power action blocked: "
                       + "; ".join(decision["reasons"])
                       + ". Supply an override reason"
                       + (" (approval required)"
                          if status["override_approval"] else "")
                       + " or wait for the change window.")
    if decision.get("override"):
        audit(c, user["username"], "maintenance.override", vm["name"],
              f"{action} override: {override_reason} "
              f"({'; '.join(decision['reasons'])})", ip)
        c.commit()
        return f"maintenance override used ({override_reason})"
    if decision["warn"]:
        audit(c, user["username"], "maintenance.warn", vm["name"],
              f"{action} proceeded with warning: "
              + "; ".join(decision["reasons"]), ip)
        c.commit()
        return "warning: " + "; ".join(decision["reasons"])
    return ""

# ------------------------------------------------------------ webhooks
def webhook_endpoint_public(row):
    d = dict(row)
    return {"id": d["id"], "name": d["name"], "url": d["url"],
            "events": _json_list(d["events_json"]),
            "enabled": bool(d["enabled"]),
            "has_secret": bool(d["secret_enc"]),
            "created_by": d["created_by"], "created_at": d["created_at"],
            "last_status": d["last_status"],
            "last_delivered_at": d["last_delivered_at"]}

def send_webhook(endpoint, event, payload, timeout=10):
    """POST one signed event. Returns (ok, http_status, detail)."""
    body = json.dumps({"source": "MosVM", "version": VERSION,
                       "event": event, "ts": now_iso(),
                       "data": payload}, sort_keys=True).encode()
    secret = decrypt_secret(endpoint.get("secret_enc") or "")
    req = urllib.request.Request(
        endpoint["url"], data=body, method="POST",
        headers={"Content-Type": "application/json",
                 "User-Agent": f"MosVM/{VERSION}",
                 "X-MosVM-Event": event,
                 "X-MosVM-Signature": webhook_signature(secret, body)})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            resp.read(2048)
            return 200 <= resp.status < 300, resp.status, "delivered"
    except urllib.error.HTTPError as exc:
        return False, exc.code, f"HTTP {exc.code}"
    except Exception as exc:
        return False, 0, str(exc)[:300]

def _deliver_webhooks(endpoints, event, payload):
    for endpoint in endpoints:
        ok, status, detail = send_webhook(endpoint, event, payload)
        try:
            with connect() as c:
                c.execute(
                    "INSERT INTO webhook_deliveries(endpoint_id,event,"
                    "status,http_status,detail,created_at) "
                    "VALUES(?,?,?,?,?,?)",
                    (endpoint["id"], event, "success" if ok else "failed",
                     status, detail, now_iso()))
                c.execute(
                    "UPDATE webhook_endpoints SET last_status=?,"
                    "last_delivered_at=? WHERE id=?",
                    (f"{'success' if ok else 'failed'}: {detail}",
                     now_iso(), endpoint["id"]))
                c.commit()
        except Exception:
            pass

def emit_webhook_event(c, event, payload):
    """Queue signed deliveries to enabled matching endpoints (async)."""
    try:
        rows = [dict(r) for r in c.execute(
            "SELECT * FROM webhook_endpoints WHERE enabled=1").fetchall()
            if webhook_event_matches(_json_list(r["events_json"]), event)]
    except Exception:
        return 0
    if rows:
        threading.Thread(target=_deliver_webhooks,
                         args=(rows, event, payload), daemon=True).start()
    return len(rows)

# ------------------------------------------------------------- backups
def backup_job_public(row):
    d = dict(row)
    out = {k: d.get(k) for k in
           ("id", "name", "target_type", "target_value", "vm_id",
            "host_id", "dest_host_id", "dest_path", "cron", "preset",
            "keep_n", "created_by", "created_at", "last_run_at",
            "last_status", "next_run_at")}
    out["exclude_vmem"] = bool(d.get("exclude_vmem"))
    out["enabled"] = bool(d.get("enabled"))
    return out

def backup_public(row):
    d = dict(row)
    return {k: d.get(k) for k in
            ("id", "job_id", "vm_id", "vm_name", "host_id",
             "dest_host_id", "dest_path", "method", "size_bytes",
             "file_count", "status", "created_at", "created_by")}

def detect_host_tools(client):
    """Read-only tool detection on a host (rsync/ovftool/vdiskmanager)."""
    cmd = ("for t in rsync ovftool vmware-vdiskmanager tar; do "
           "p=$(command -v $t 2>/dev/null || true); "
           "if [ -z \"$p\" ]; then for d in /usr/bin /usr/local/bin "
           "/usr/lib/vmware-ovftool; do [ -x \"$d/$t\" ] && p=\"$d/$t\" "
           "&& break; done; fi; echo \"$t=$p\"; done")
    _rc, out, _e = ssh_exec(client, cmd, timeout=20)
    tools = {}
    for line in out.splitlines():
        if "=" in line:
            name, path = line.split("=", 1)
            tools[name.strip()] = path.strip()
    result = {"rsync": tools.get("rsync", ""),
              "ovftool": tools.get("ovftool", ""),
              "vmware_vdiskmanager": tools.get("vmware-vdiskmanager", ""),
              "tar": tools.get("tar", "")}
    if result["ovftool"]:
        _rc, out, _e = ssh_exec(
            client, f"{shlex.quote(result['ovftool'])} --version "
                    "2>&1 | head -2", timeout=20)
        result["ovftool_version"] = parse_ovftool_version(out)
    else:
        result["ovftool_version"] = ""
        result["ovf_install_guidance"] = OVF_INSTALL_GUIDANCE
    return result

def _vm_folder_listing(client, vm_dir, exclude_vmem=True):
    """Read-only file list + total size of a VM folder on the host."""
    excludes = " ".join(
        f"! -name {shlex.quote(pat)}"
        for pat in backup_excludes(exclude_vmem))
    cmd = (f"find {shlex.quote(vm_dir)} -type f {excludes} "
           f"-printf '%s\\t%p\\n' 2>/dev/null | head -5000")
    _rc, out, _e = ssh_exec(client, cmd, timeout=120)
    return parse_find_listing(out)

def backup_dry_run(c, user, job, ip=""):
    """Preview a job: targets, file counts, sizes, method. No copying."""
    targets = resolve_targets(c, job["target_type"], job["target_value"],
                              job["vm_id"], job["host_id"])
    plan = []
    for vm in targets:
        row, cfg = require_host(c, vm_host_id(vm))
        dest_host_id = job["dest_host_id"] or row["id"]
        entry = {"vm_id": vm["id"], "vm_name": vm["name"],
                 "host_id": row["id"], "dest_host_id": dest_host_id,
                 "source_dir": posixpath.dirname(vm["vmx_path"]),
                 "dest_path": backup_dest_for(
                     job["dest_path"], vm["name"], "<timestamp>"),
                 "state": vm["state"],
                 "warning": ("VM is running — backup copies files as-is "
                             "(crash-consistent at best); stop/suspend "
                             "for a clean copy"
                             if vm["state"] in ("running", "paused")
                             else "")}
        client = None
        try:
            client, _fp = ssh_connect(cfg)
            tools = detect_host_tools(client)
            entry["method"] = "rsync" if tools["rsync"] else \
                ("tar" if tools["tar"] else "none")
            files, total = _vm_folder_listing(
                client, entry["source_dir"], bool(job["exclude_vmem"]))
            entry["file_count"] = len(files)
            entry["size_bytes"] = total
            entry["files"] = files[:200]
            if tools["rsync"] and dest_host_id == row["id"]:
                # True rsync dry-run against a /tmp preview target:
                # --dry-run copies nothing.
                preview = "/tmp/mosvm-backup-preview-" + \
                    safe_component(vm["name"])
                rc, out, err = ssh_exec(client, rsync_backup_command(
                    entry["source_dir"], preview,
                    bool(job["exclude_vmem"]), dry_run=True), timeout=300)
                entry["rsync_dry_run_ok"] = rc == 0
                entry["rsync_dry_run_lines"] = len(
                    [l for l in out.splitlines() if l.strip()])
                if rc != 0:
                    entry["rsync_dry_run_error"] = (err or out).strip()[:300]
        except (SSHError, ApiError) as exc:
            entry["error"] = exc.message if isinstance(exc, ApiError) \
                else str(exc)
        finally:
            if client:
                try:
                    client.close()
                except Exception:
                    pass
        plan.append(entry)
    audit(c, user["username"], "backup.dry_run", job["name"],
          f"{len(plan)} target(s), "
          f"{sum(p.get('size_bytes', 0) for p in plan)} bytes", ip)
    c.commit()
    return {"ok": True, "dry_run": True, "job": backup_job_public(job),
            "plan": plan,
            "total_bytes": sum(p.get("size_bytes", 0) for p in plan)}

def _prune_backups(c, user, job, vm, client, ip=""):
    """Remove oldest catalogued sets beyond keep-N (same dest host)."""
    rows = [dict(r) for r in c.execute(
        "SELECT * FROM backups WHERE job_id=? AND vm_id=? AND "
        "status='complete' ORDER BY created_at, id",
        (job["id"], vm["id"])).fetchall()]
    pruned = []
    for old in backup_retention_candidates(rows, job["keep_n"], creating=0):
        dest = posixpath.normpath(old["dest_path"])
        # Safety: only inside this job's target tree, never a VM folder.
        if not path_under(dest, job["dest_path"]):
            continue
        target = dest + ".tar.gz" if old["method"] == "tar" else dest
        rc, _o, err = ssh_exec(client, f"rm -rf -- {shlex.quote(target)}",
                               timeout=300)
        if rc == 0:
            c.execute("UPDATE backups SET status='pruned' WHERE id=?",
                      (old["id"],))
            pruned.append(dest)
            audit(c, user["username"], "backup.prune", vm["name"],
                  f"retention keep-{job['keep_n']}: removed {dest}", ip)
        else:
            audit(c, user["username"], "backup.prune", vm["name"],
                  f"prune failed for {dest}: {err.strip()[:200]}", ip)
    c.commit()
    return pruned

def run_backup_job(c, job, user, trigger="scheduled", dry_run=False,
                   ip=""):
    """Execute (or dry-run) one backup job. Records run + catalogue."""
    if dry_run:
        return backup_dry_run(c, user, job, ip)
    cur = c.execute(
        "INSERT INTO backup_runs(job_id,started_at,status,trigger_kind,"
        "created_by) VALUES(?,?,'running',?,?)",
        (job["id"], now_iso(), trigger, user["username"]))
    run_id = cur.lastrowid
    c.commit()
    details, ok = [], True
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    try:
        targets = resolve_targets(c, job["target_type"],
                                  job["target_value"], job["vm_id"],
                                  job["host_id"])
        if not targets:
            details.append("no matching VMs")
        for vm in targets:
            try:
                details.append(_backup_one_vm(c, user, job, vm, stamp, ip))
            except ApiError as exc:
                ok = False
                details.append(f"{vm['name']}: FAILED {exc.message}")
                emit_webhook_event(c, "backup.failed",
                                   {"job": job["name"], "vm": vm["name"],
                                    "error": exc.message})
    except ApiError as exc:
        ok = False
        details.append(exc.message)
    status = "success" if ok else "failed"
    c.execute("UPDATE backup_runs SET finished_at=?,status=?,detail=? "
              "WHERE id=?", (now_iso(), status,
                             "; ".join(details)[:2000], run_id))
    c.execute("UPDATE backup_jobs SET last_run_at=?,last_status=?,"
              "next_run_at=? WHERE id=?",
              (now_iso(), status,
               cron_next_run(job["cron"]).isoformat(timespec="seconds")
               if job["enabled"] and job["cron"] else "", job["id"]))
    audit(c, user["username"], "backup.run", job["name"],
          f"{trigger}: {status} — " + "; ".join(details)[:500], ip)
    c.commit()
    if ok:
        emit_webhook_event(c, "backup.completed",
                           {"job": job["name"], "detail":
                            "; ".join(details)[:500]})
    return {"ok": ok, "run_id": run_id, "status": status,
            "detail": "; ".join(details)}

def _backup_one_vm(c, user, job, vm, stamp, ip=""):
    row, cfg = require_host(c, vm_host_id(vm))
    check_vmx_path(cfg, vm["vmx_path"])
    src_dir = posixpath.dirname(vm["vmx_path"])
    dest_host_id = job["dest_host_id"] or row["id"]
    dest_dir = backup_dest_for(job["dest_path"], vm["name"], stamp)
    if path_under(dest_dir, src_dir) or path_under(src_dir, dest_dir):
        raise ApiError(400, "Backup target must not be inside (or "
                            "contain) the VM folder itself")
    task_id = create_task(c, "backup", vm, "backup", user["username"],
                          f"backup {vm['name']} -> {dest_dir}")
    client = dest_client = None
    try:
        client, fingerprint = ssh_connect(cfg)
        note_fingerprint(c, cfg, fingerprint, cfg.get("host_id"))
        tools = detect_host_tools(client)
        files, total = _vm_folder_listing(
            client, src_dir, bool(job["exclude_vmem"]))
        if dest_host_id == row["id"]:
            if tools["rsync"]:
                method = "rsync"
                ssh_exec(client, f"mkdir -p {shlex.quote(dest_dir)}")
                rc, out, err = ssh_exec(client, rsync_backup_command(
                    src_dir, dest_dir, bool(job["exclude_vmem"])),
                    timeout=3600)
                if rc != 0:
                    raise SSHError((err or out).strip()[:500]
                                   or f"rsync failed (exit {rc})")
            elif tools["tar"]:
                method = "tar"
                ssh_exec(client,
                         f"mkdir -p {shlex.quote(posixpath.dirname(dest_dir))}")
                rc, out, err = ssh_exec(client, tar_backup_command(
                    src_dir, dest_dir + ".tar.gz",
                    bool(job["exclude_vmem"])), timeout=3600)
                if rc != 0:
                    raise SSHError((err or out).strip()[:500]
                                   or f"tar failed (exit {rc})")
            else:
                raise SSHError("Neither rsync nor tar found on the host; "
                               "install rsync on the Workstation host")
            prune_client = client
        else:
            # Second-host target: relay file-by-file through MosVM SFTP.
            method = "sftp-relay"
            _drow, dcfg = require_host(c, dest_host_id)
            dest_client, dfp = ssh_connect(dcfg)
            note_fingerprint(c, dcfg, dfp, dcfg.get("host_id"))
            _relay_copy(client, dest_client, src_dir, dest_dir, files)
            prune_client = dest_client
        cur = c.execute(
            "INSERT INTO backups(job_id,vm_id,vm_name,host_id,"
            "dest_host_id,dest_path,method,size_bytes,file_count,status,"
            "created_at,created_by) VALUES(?,?,?,?,?,?,?,?,?,'complete',?,?)",
            (job["id"], vm["id"], vm["name"], row["id"], dest_host_id,
             dest_dir, method, total, len(files), now_iso(),
             user["username"]))
        c.commit()
        pruned = _prune_backups(c, user, job, vm, prune_client, ip)
        message = (f"{vm['name']}: backed up {len(files)} file(s), "
                   f"{total} bytes via {method} to {dest_dir}"
                   + (f"; pruned {len(pruned)} old set(s)" if pruned
                      else "")
                   + (" (VM was running — crash-consistent copy)"
                      if vm["state"] in ("running", "paused") else ""))
        finish_task(c, task_id, True, message)
        audit(c, user["username"], "backup.create", vm["name"], message, ip)
        c.commit()
        return message
    except (SSHError, ApiError) as exc:
        msg = exc.message if isinstance(exc, ApiError) else str(exc)
        finish_task(c, task_id, False, msg)
        audit(c, user["username"], "backup.create", vm["name"],
              f"failed: {msg}", ip)
        c.commit()
        raise ApiError(502, msg, task_id=task_id)
    finally:
        for cl in (client, dest_client):
            if cl:
                try:
                    cl.close()
                except Exception:
                    pass

def _sftp_makedirs(sftp, path):
    parts = [p for p in posixpath.normpath(path).split("/") if p]
    cur = ""
    for part in parts:
        cur += "/" + part
        try:
            sftp.stat(cur)
        except IOError:
            sftp.mkdir(cur)

def _relay_copy(src_client, dst_client, src_dir, dest_dir, files,
                progress=None):
    """Stream files host->host through MosVM (never buffered whole)."""
    src_sftp, dst_sftp = src_client.open_sftp(), dst_client.open_sftp()
    copied = 0
    try:
        _sftp_makedirs(dst_sftp, dest_dir)
        total = sum(f["size_bytes"] for f in files) or 1
        for entry in files:
            rel = posixpath.relpath(entry["path"], src_dir)
            if rel.startswith(".."):
                continue
            dest = posixpath.join(dest_dir, rel)
            _sftp_makedirs(dst_sftp, posixpath.dirname(dest))
            with src_sftp.open(entry["path"], "rb") as fin, \
                    dst_sftp.open(dest, "wb") as fout:
                while True:
                    chunk = fin.read(262144)
                    if not chunk:
                        break
                    fout.write(chunk)
                    copied += len(chunk)
                    if progress:
                        progress(min(99, int(copied * 100 / total)),
                                 copied, total)
    finally:
        src_sftp.close(); dst_sftp.close()
    return copied

def execute_restore(c, user, backup, new_name, dest_folder,
                    overwrite_live=False, confirm=False, ip=""):
    """Restore a catalogued backup to a new folder/name on its host."""
    dest_host_id = backup["dest_host_id"] or backup["host_id"] or 1
    row, cfg = require_host(c, dest_host_id)
    existing = [r["vmx_path"] for r in c.execute(
        "SELECT vmx_path FROM vms WHERE host_id=?",
        (dest_host_id,)).fetchall()]
    existing += [posixpath.dirname(p) for p in existing]
    plan = restore_plan(dict(backup), new_name, dest_folder, existing,
                        overwrite_live, confirm)
    task_id = create_task(c, "restore", None, "restore",
                          user["username"],
                          f"restore {backup['vm_name']} -> {new_name}")
    c.execute("UPDATE tasks SET vm_name=? WHERE id=?",
              (new_name, task_id)); c.commit()
    client = None
    try:
        client, fingerprint = ssh_connect(cfg)
        note_fingerprint(c, cfg, fingerprint, cfg.get("host_id"))
        src = backup["dest_path"]
        if backup["method"] == "tar":
            archive = src + ".tar.gz"
            rc, _o, err = ssh_exec(client, " && ".join([
                f"mkdir -p {shlex.quote(plan['dest_dir'])}",
                f"tar -xzf {shlex.quote(archive)} -C "
                f"{shlex.quote(plan['dest_dir'])} --strip-components=1"]),
                timeout=3600)
        else:
            tools = detect_host_tools(client)
            if tools["rsync"]:
                rc, _o, err = ssh_exec(client, " && ".join([
                    f"mkdir -p {shlex.quote(plan['dest_dir'])}",
                    rsync_backup_command(src, plan["dest_dir"], False)]),
                    timeout=3600)
            else:
                rc, _o, err = ssh_exec(client, " && ".join([
                    f"mkdir -p {shlex.quote(plan['dest_dir'])}",
                    f"cp -a {shlex.quote(src)}/. "
                    f"{shlex.quote(plan['dest_dir'])}/"]), timeout=3600)
        if rc != 0:
            raise SSHError((err or "").strip()[:500]
                           or f"restore copy failed (exit {rc})")
        # Rename the .vmx to the new name and fix displayName.
        rc, out, _e = ssh_exec(
            client, f"ls {shlex.quote(plan['dest_dir'])}/*.vmx "
                    "2>/dev/null | head -1")
        found_vmx = out.strip().splitlines()[0] if out.strip() else ""
        if not found_vmx:
            raise SSHError("Restored folder contains no .vmx file")
        if found_vmx != plan["dest_vmx"]:
            ssh_exec(client, f"mv {shlex.quote(found_vmx)} "
                             f"{shlex.quote(plan['dest_vmx'])}")
        try:
            text = sftp_read(client, plan["dest_vmx"])
            sftp_write(client, plan["dest_vmx"],
                       set_vmx_keys(text, {"displayName": new_name}))
            kv = parse_vmx(sftp_read(client, plan["dest_vmx"]))
        except Exception:
            kv = {}
        cur = c.execute(
            "INSERT INTO vms(host_id,vmx_path,name,guest_os,state,vcpus,"
            "ram_mb,disk_gb,network,firmware,folder,tags,owner,health,"
            "last_seen,notes) VALUES(?,?,?,?,'stopped',?,?,?,?,?,?,"
            "'[]','','ok',?,?) ON CONFLICT(host_id,vmx_path) DO UPDATE "
            "SET name=excluded.name,last_seen=excluded.last_seen",
            (dest_host_id, plan["dest_vmx"], new_name,
             kv.get("guestOS".lower(), ""), int(kv.get("numvcpus") or 0),
             int(kv.get("memsize") or 0), 0,
             kv.get("ethernet0.connectiontype", ""),
             kv.get("firmware", "bios"),
             posixpath.basename(cfg["vm_folder"].rstrip("/"))
             or "Restored", now_iso(),
             f"Restored from backup #{backup['id']} "
             f"({backup['created_at']})"))
        c.commit()
        fresh0 = c.execute("SELECT * FROM vms WHERE host_id=? AND "
                           "vmx_path=?", (dest_host_id,
                                           plan["dest_vmx"])).fetchone()
        reg = register_vm_in_workstation(c, user, fresh0, client=client,
                                         cfg=cfg, ip=ip) if fresh0 else \
            {"message": ""}
        message = (f"Restored {backup['vm_name']} backup "
                   f"#{backup['id']} as {new_name} at {plan['dest_dir']}"
                   + (" (overwrote live VM folder)"
                      if overwrite_live else "")
                   + (". " + reg["message"] if reg["message"] else ""))
        finish_task(c, task_id, True, message)
        audit(c, user["username"], "backup.restore", new_name, message, ip)
        c.commit()
        fresh = c.execute("SELECT * FROM vms WHERE host_id=? AND "
                          "vmx_path=?", (dest_host_id, plan["dest_vmx"])
                          ).fetchone()
        return {"ok": True, "task_id": task_id, "message": message,
                "vm": public_vm(c, user, fresh) if fresh else None}
    except (SSHError, ApiError) as exc:
        msg = exc.message if isinstance(exc, ApiError) else str(exc)
        finish_task(c, task_id, False, msg)
        audit(c, user["username"], "backup.restore", new_name,
              f"failed: {msg}", ip)
        c.commit()
        raise ApiError(502, msg, task_id=task_id)
    finally:
        if client:
            try:
                client.close()
            except Exception:
                pass

# -------------------------------------------------------- chargeback DB
def powered_hours_by_vm(c, days=30):
    since = now_ts() - int(days) * 86400
    out = {}
    for vm in c.execute("SELECT id FROM vms").fetchall():
        rows = c.execute(
            "SELECT ts_epoch,state FROM metric_samples WHERE vm_id=? "
            "AND ts_epoch>=? AND state<>'' ORDER BY ts_epoch",
            (vm["id"], since)).fetchall()
        hours, count = powered_on_hours(
            [(r["ts_epoch"], r["state"]) for r in rows])
        out[vm["id"]] = {"hours": hours, "samples": count}
    return out

def chargeback_report(c, user, group_by="owner", days=30, options=None,
                      context=None):
    rates = cost_settings(c)
    vms = [public_vm(c, user, r) for r in c.execute(
        "SELECT * FROM vms ORDER BY name COLLATE NOCASE").fetchall()]
    hours = powered_hours_by_vm(c, days)
    host_names = {h["id"]: (h["name"] or h["address"])
                  for h in public_hosts(c)}
    rows = chargeback_rows(vms, rates, group_by,
                           {k: v["hours"] for k, v in hours.items()},
                           host_names)
    sampled = sum(1 for v in hours.values() if v["samples"])
    columns = ["Group", "VMs", "Running", "vCPUs", "RAM GB", "Disk GB",
               f"Powered-on hours est. ({days}d)",
               f"Monthly cost ({rates['currency']})"]
    table = [[r["group"], r["vms"], r["running"], r["vcpus"], r["ram_gb"],
              r["disk_gb"], r["powered_on_hours_est"], r["monthly_cost"]]
             for r in rows]
    report = {"template": "chargeback",
            "title": REPORT_TEMPLATES["chargeback"],
            "generated_at": now_iso(), "columns": columns, "rows": table,
            "groups": rows, "rates": rates, "group_by": group_by,
            "days": days,
            "summary": {"groups": len(rows), "vms": len(vms),
                        "monthly_total": round(sum(
                            r["monthly_cost"] for r in rows), 2),
                        "currency": rates["currency"],
                        "hours_note": (
                            f"Powered-on hours are estimates from "
                            f"history samples ({sampled} of {len(vms)} "
                            f"VMs have state samples in the last "
                            f"{days} days; gaps capped at 30 min). "
                            "VMs without samples show 0 — not a "
                            "measurement.")}}
    ctx = context or {}
    return enrich_report(report, vms=vms, hosts=public_hosts(c),
                         audit=ctx.get("audit"), alerts=ctx.get("alerts"),
                         backups=ctx.get("backups"),
                         samples=ctx.get("samples"), options=options)

# --------------------------------------------------------------- LDAP
class LDAPError(Exception):
    pass

def _ldap_recv(sock):
    header = b""
    while len(header) < 2:
        chunk = sock.recv(2 - len(header))
        if not chunk:
            raise LDAPError("LDAP server closed the connection")
        header += chunk
    if header[0] != 0x30:
        raise LDAPError("Unexpected LDAP response")
    if header[1] & 0x80:
        count = header[1] & 0x7F
        raw = b""
        while len(raw) < count:
            raw += sock.recv(count - len(raw))
        length = int.from_bytes(raw, "big")
        header += raw
    else:
        length = header[1]
    body = b""
    while len(body) < length:
        chunk = sock.recv(min(65536, length - len(body)))
        if not chunk:
            raise LDAPError("LDAP response truncated")
        body += chunk
    return parse_ldap_message(header + body)

def _ldap_connect(cfg):
    sock = socket.create_connection(
        (cfg["server"], int(cfg["port"])), timeout=10)
    if cfg.get("use_tls"):
        context = ssl.create_default_context()
        sock = context.wrap_socket(sock, server_hostname=cfg["server"])
    sock.settimeout(10)
    return sock

def _ldap_bind(sock, msg_id, dn, password):
    sock.sendall(ldap_bind_request(msg_id, dn, password))
    resp = _ldap_recv(sock)
    if resp["result_code"] not in (0, None):
        raise LDAPError(f"LDAP bind failed for {dn or '(anonymous)'}: "
                        f"result {resp['result_code']} "
                        f"{resp['diagnostic']}".strip())
    return resp

def ldap_test_bind(cfg):
    """Bind with the service account + confirm the base DN searches."""
    sock = _ldap_connect(cfg)
    try:
        _ldap_bind(sock, 1, cfg.get("bind_dn", ""),
                   cfg.get("bind_password", ""))
        sock.sendall(ldap_search_request(
            2, cfg["base_dn"], "(objectClass=*)", ["dn"]))
        entries = 0
        while True:
            resp = _ldap_recv(sock)
            entries += len(resp["entries"])
            if resp["op"] == 0x65:  # searchResultDone
                if resp["result_code"] not in (0, None):
                    raise LDAPError(
                        f"LDAP base search failed: result "
                        f"{resp['result_code']} {resp['diagnostic']}")
                break
        return {"ok": True, "entries": entries,
                "message": f"Bind OK as {cfg.get('bind_dn') or 'anonymous'}; "
                           f"base {cfg['base_dn']} searchable"}
    finally:
        try:
            sock.close()
        except Exception:
            pass

def ldap_authenticate(cfg, username, password):
    """Verify a user via LDAP. Returns {dn, groups, role, display_name}.

    Service bind -> search user -> bind as user. Raises LDAPError.
    Not proven against a live directory in this deployment.
    """
    if not password:
        raise LDAPError("empty password")
    sock = _ldap_connect(cfg)
    try:
        _ldap_bind(sock, 1, cfg.get("bind_dn", ""),
                   cfg.get("bind_password", ""))
        filt = ldap_user_filter(cfg["user_filter"], username)
        sock.sendall(ldap_search_request(
            2, cfg["base_dn"], filt,
            ["dn", "cn", "displayName", "mail", "memberOf"]))
        entry = None
        while True:
            resp = _ldap_recv(sock)
            if resp["entries"] and entry is None:
                entry = resp["entries"][0]
            if resp["op"] == 0x65:
                if resp["result_code"] not in (0, None):
                    raise LDAPError(f"LDAP search failed: result "
                                    f"{resp['result_code']}")
                break
        if not entry:
            raise LDAPError("user not found in directory")
    finally:
        try:
            sock.close()
        except Exception:
            pass
    # Bind as the user on a fresh connection to verify the password.
    sock = _ldap_connect(cfg)
    try:
        _ldap_bind(sock, 1, entry["dn"], password)
    finally:
        try:
            sock.close()
        except Exception:
            pass
    attrs = entry.get("attributes") or {}
    groups = attrs.get("memberOf") or attrs.get("memberof") or []
    return {"dn": entry["dn"], "groups": groups,
            "role": role_for_groups(groups, cfg.get("group_map") or {},
                                    cfg.get("default_role", "Read-only")),
            "display_name": (attrs.get("displayName")
                             or attrs.get("cn") or [username])[0],
            "email": (attrs.get("mail") or [""])[0]}

# --------------------------------------------------------- OVF / clone
def execute_ovf_export(c, user, vm, dest_path, ip=""):
    row, cfg = require_host(c, vm_host_id(vm))
    check_vmx_path(cfg, vm["vmx_path"])
    dest = validate_ovf_path(dest_path, "export destination")
    task_id = create_task(c, "ovf", vm, "export", user["username"],
                          f"export {vm['name']} -> {dest}")
    cur = c.execute(
        "INSERT INTO ovf_jobs(kind,vm_id,vm_name,host_id,source_path,"
        "dest_path,status,created_by,created_at) VALUES('export',?,?,?,?,?,"
        "'running',?,?)", (vm["id"], vm["name"], row["id"],
                           vm["vmx_path"], dest, user["username"],
                           now_iso()))
    job_id = cur.lastrowid
    c.commit()
    client = None
    try:
        client, fingerprint = ssh_connect(cfg)
        note_fingerprint(c, cfg, fingerprint, cfg.get("host_id"))
        tools = detect_host_tools(client)
        if not tools["ovftool"]:
            raise SSHError("ovftool not found on the host. "
                           + OVF_INSTALL_GUIDANCE)
        ssh_exec(client, f"mkdir -p {shlex.quote(posixpath.dirname(dest))}")
        rc, out, err = ssh_exec(client, ovftool_export_command(
            tools["ovftool"], vm["vmx_path"], dest), timeout=3600)
        if rc != 0:
            raise SSHError((err or out).strip()[:600]
                           or f"ovftool export failed (exit {rc})")
        message = f"Exported {vm['name']} to {dest} via ovftool"
        c.execute("UPDATE ovf_jobs SET status='success',detail=?,"
                  "finished_at=? WHERE id=?", (message, now_iso(), job_id))
        finish_task(c, task_id, True, message, out)
        audit(c, user["username"], "ovf.export", vm["name"], message, ip)
        c.commit()
        return {"ok": True, "task_id": task_id, "job_id": job_id,
                "message": message, "dest_path": dest}
    except (SSHError, ApiError) as exc:
        msg = exc.message if isinstance(exc, ApiError) else str(exc)
        c.execute("UPDATE ovf_jobs SET status='failed',detail=?,"
                  "finished_at=? WHERE id=?", (msg[:500], now_iso(), job_id))
        finish_task(c, task_id, False, msg)
        audit(c, user["username"], "ovf.export", vm["name"],
              f"failed: {msg}", ip)
        c.commit()
        raise ApiError(502, msg, task_id=task_id)
    finally:
        if client:
            try:
                client.close()
            except Exception:
                pass

def execute_ovf_import(c, user, host_id, source_path, name, ip=""):
    row, cfg = require_host(c, host_id)
    src = validate_ovf_path(source_path, "import source")
    if not valid_vm_name(name or ""):
        raise ApiError(400, "Import name must be a valid VM name")
    dest_dir = posixpath.join(cfg["vm_folder"], name)
    if c.execute("SELECT id FROM vms WHERE host_id=? AND name=?",
                 (row["id"], name)).fetchone():
        raise ApiError(409, f"A VM named {name} already exists on "
                            "this host")
    task_id = create_task(c, "ovf", None, "import", user["username"],
                          f"import {src} as {name}")
    c.execute("UPDATE tasks SET vm_name=? WHERE id=?", (name, task_id))
    cur = c.execute(
        "INSERT INTO ovf_jobs(kind,vm_name,host_id,source_path,dest_path,"
        "status,created_by,created_at) VALUES('import',?,?,?,?,"
        "'running',?,?)", (name, row["id"], src, dest_dir,
                           user["username"], now_iso()))
    job_id = cur.lastrowid
    c.commit()
    client = None
    try:
        client, fingerprint = ssh_connect(cfg)
        note_fingerprint(c, cfg, fingerprint, cfg.get("host_id"))
        tools = detect_host_tools(client)
        if not tools["ovftool"]:
            raise SSHError("ovftool not found on the host. "
                           + OVF_INSTALL_GUIDANCE)
        rc, _o, _e = ssh_exec(client, f"test -e {shlex.quote(dest_dir)}")
        if rc == 0:
            raise SSHError(f"Destination already exists: {dest_dir}")
        rc, out, err = ssh_exec(client, ovftool_import_command(
            tools["ovftool"], src, cfg["vm_folder"], name), timeout=3600)
        if rc != 0:
            raise SSHError((err or out).strip()[:600]
                           or f"ovftool import failed (exit {rc})")
        rc, out, _e = ssh_exec(
            client, f"find {shlex.quote(dest_dir)} -maxdepth 2 -iname "
                    "'*.vmx' | head -1")
        vmx = out.strip().splitlines()[0] if out.strip() else \
            posixpath.join(dest_dir, name + ".vmx")
        kv = {}
        try:
            kv = parse_vmx(sftp_read(client, vmx))
            set_vm_display_name(client, vmx, name)
        except Exception:
            pass
        c.execute(
            "INSERT INTO vms(host_id,vmx_path,name,name_edited,guest_os,"
            "state,vcpus,ram_mb,network,firmware,folder,tags,health,"
            "last_seen,notes) "
            "VALUES(?,?,?,1,?,'stopped',?,?,?,?,?,'[]','ok',?,?)",
            (row["id"], vmx, name, kv.get("guestos", ""),
             int(kv.get("numvcpus") or 0), int(kv.get("memsize") or 0),
             kv.get("ethernet0.connectiontype", ""),
             kv.get("firmware", "bios"),
             posixpath.basename(cfg["vm_folder"].rstrip("/")) or "Imported",
             now_iso(), f"Imported from {src} via ovftool"))
        c.commit()
        fresh0 = c.execute("SELECT * FROM vms WHERE host_id=? AND "
                           "vmx_path=?", (row["id"], vmx)).fetchone()
        reg = register_vm_in_workstation(c, user, fresh0, client=client,
                                         cfg=cfg, ip=ip) if fresh0 else \
            {"message": ""}
        message = f"Imported {src} as {name} ({vmx})"
        if reg["message"]:
            message += ". " + reg["message"]
        c.execute("UPDATE ovf_jobs SET status='success',detail=?,"
                  "finished_at=? WHERE id=?", (message, now_iso(), job_id))
        finish_task(c, task_id, True, message, out)
        audit(c, user["username"], "ovf.import", name, message, ip)
        c.commit()
        fresh = c.execute("SELECT * FROM vms WHERE host_id=? AND "
                          "vmx_path=?", (row["id"], vmx)).fetchone()
        return {"ok": True, "task_id": task_id, "job_id": job_id,
                "message": message,
                "vm": public_vm(c, user, fresh) if fresh else None}
    except (SSHError, ApiError) as exc:
        msg = exc.message if isinstance(exc, ApiError) else str(exc)
        c.execute("UPDATE ovf_jobs SET status='failed',detail=?,"
                  "finished_at=? WHERE id=?", (msg[:500], now_iso(), job_id))
        finish_task(c, task_id, False, msg)
        audit(c, user["username"], "ovf.import", name,
              f"failed: {msg}", ip)
        c.commit()
        raise ApiError(502, msg, task_id=task_id)
    finally:
        if client:
            try:
                client.close()
            except Exception:
                pass

def clone_cross_host_plan(c, vm, dest_host_id, new_name):
    """Dry-run estimate for clone-to-another-host (read-only listing)."""
    names = [r["name"] for r in c.execute(
        "SELECT name FROM vms WHERE host_id=?",
        (int(dest_host_id),)).fetchall()]
    plan = clone_plan(dict(vm), dest_host_id, new_name, names)
    row, cfg = require_host(c, vm_host_id(vm))
    src_dir = posixpath.dirname(vm["vmx_path"])
    client = None
    try:
        client, _fp = ssh_connect(cfg)
        files, total = _vm_folder_listing(client, src_dir, True)
        plan.update({"source_dir": src_dir, "file_count": len(files),
                     "size_bytes": total, "files": files[:200],
                     "dry_run": True})
    finally:
        if client:
            try:
                client.close()
            except Exception:
                pass
    return plan

def execute_clone_cross_host(c, user, vm, dest_host_id, new_name, ip=""):
    """Copy a VM folder to another host through the MosVM SFTP relay."""
    names = [r["name"] for r in c.execute(
        "SELECT name FROM vms WHERE host_id=?",
        (int(dest_host_id),)).fetchall()]
    clone_plan(dict(vm), dest_host_id, new_name, names)
    if vm["state"] in ("running", "paused"):
        raise ApiError(409, "Stop or suspend the VM before cross-host "
                            "clone so the copy is consistent")
    srow, scfg = require_host(c, vm_host_id(vm))
    drow, dcfg = require_host(c, int(dest_host_id))
    src_dir = posixpath.dirname(vm["vmx_path"])
    dest_dir = posixpath.join(dcfg["vm_folder"], new_name)
    dest_vmx = posixpath.join(dest_dir, new_name + ".vmx")
    task_id = create_task(c, "clone", vm, "clone_cross_host",
                          user["username"],
                          f"clone {vm['name']} -> {new_name} on "
                          f"{drow['name'] or drow['address']}")
    src_client = dst_client = None
    try:
        src_client, sfp = ssh_connect(scfg)
        note_fingerprint(c, scfg, sfp, scfg.get("host_id"))
        dst_client, dfp = ssh_connect(dcfg)
        note_fingerprint(c, dcfg, dfp, dcfg.get("host_id"))
        rc, _o, _e = ssh_exec(dst_client,
                              f"test -e {shlex.quote(dest_dir)}")
        if rc == 0:
            raise SSHError(f"Destination already exists on target host: "
                           f"{dest_dir}")
        files, total = _vm_folder_listing(src_client, src_dir, True)
        def _progress(pct, copied, tot):
            try:
                with connect() as c2:
                    c2.execute("UPDATE tasks SET progress=?,message=? "
                               "WHERE id=?",
                               (pct, f"copying {vm['name']}: {copied} of "
                                     f"{tot} bytes", task_id))
                    c2.commit()
            except Exception:
                pass
        copied = _relay_copy(src_client, dst_client, src_dir, dest_dir,
                             files, progress=_progress)
        # Rename .vmx + displayName on the destination.
        rc, out, _e = ssh_exec(
            dst_client, f"ls {shlex.quote(dest_dir)}/*.vmx 2>/dev/null "
                        "| head -1")
        found = out.strip().splitlines()[0] if out.strip() else ""
        if not found:
            raise SSHError("Copied folder contains no .vmx — clone "
                           "verification failed")
        if found != dest_vmx:
            ssh_exec(dst_client, f"mv {shlex.quote(found)} "
                                 f"{shlex.quote(dest_vmx)}")
        kv = parse_vmx(sftp_read(dst_client, dest_vmx))
        sftp_write(dst_client, dest_vmx,
                   set_vmx_keys(sftp_read(dst_client, dest_vmx),
                                {"displayName": new_name}))
        # Verification: file list + sizes on destination vs source plan.
        dst_files, dst_total = _vm_folder_listing(dst_client, dest_dir,
                                                  True)
        verified = len(dst_files) == len(files)
        c.execute(
            "INSERT INTO vms(host_id,vmx_path,name,guest_os,state,vcpus,"
            "ram_mb,disk_gb,network,firmware,folder,tags,owner,health,"
            "last_seen,notes) VALUES(?,?,?,?,'stopped',?,?,?,?,?,?,?,?,"
            "'ok',?,?)",
            (drow["id"], dest_vmx, new_name, vm["guest_os"], vm["vcpus"],
             vm["ram_mb"], vm["disk_gb"], vm["network"], vm["firmware"],
             vm["folder"], vm["tags"], vm["owner"], now_iso(),
             f"Cross-host clone of {vm['name']} from "
             f"{srow['name'] or srow['address']}"))
        c.commit()
        fresh0 = c.execute("SELECT * FROM vms WHERE host_id=? AND "
                           "vmx_path=?", (drow["id"], dest_vmx)).fetchone()
        reg = register_vm_in_workstation(c, user, fresh0,
                                         client=dst_client, cfg=dcfg,
                                         ip=ip, is_clone=True) \
            if fresh0 else {"message": ""}
        message = (f"Cloned {vm['name']} to {new_name} on "
                   f"{drow['name'] or drow['address']}: {len(files)} "
                   f"file(s), {copied} bytes relayed; verification "
                   + ("passed (file count matches, .vmx parses)"
                      if verified else
                      f"WARNING file count differs "
                      f"({len(dst_files)} vs {len(files)})")
                   + (". " + reg["message"] if reg["message"] else ""))
        finish_task(c, task_id, True, message)
        audit(c, user["username"], "vm.clone_cross_host", new_name,
              message, ip)
        c.commit()
        fresh = c.execute("SELECT * FROM vms WHERE host_id=? AND "
                          "vmx_path=?", (drow["id"], dest_vmx)).fetchone()
        return {"ok": True, "task_id": task_id, "message": message,
                "verified": verified,
                "vm": public_vm(c, user, fresh) if fresh else None}
    except (SSHError, ApiError) as exc:
        msg = exc.message if isinstance(exc, ApiError) else str(exc)
        finish_task(c, task_id, False, msg)
        audit(c, user["username"], "vm.clone_cross_host", new_name,
              f"failed: {msg}", ip)
        c.commit()
        raise ApiError(502, msg, task_id=task_id)
    finally:
        for cl in (src_client, dst_client):
            if cl:
                try:
                    cl.close()
                except Exception:
                    pass

def claim_backup_job(c, job_id, fired_key):
    cur = c.execute("UPDATE backup_jobs SET last_fired_key=? WHERE id=? "
                    "AND last_fired_key<>?", (fired_key, job_id, fired_key))
    c.commit()
    return cur.rowcount == 1

_api_rate_limiter = TokenRateLimiter(120)

# -------------------------------------------------------------------- HTTP

# ------------------------------------------------------------- PWA (1.12.0)
# Same codebase/container: manifest + service worker + installable
# mobile layout. Push is OPTIONAL and OFF by default (no subscription
# exists until a user opts in on their device); Telegram remains the
# primary alert channel. Payload-less Web Push: the service worker
# shows a generic MosVM notification and fetches detail same-origin,
# so no payload encryption keys are needed for content.
PWA_MANIFEST = {
    "name": "MosVM — Enterprise Ops",
    "short_name": "MosVM",
    "description": "Enterprise Ops for VMware Workstation, agentless over SSH/vmrun.",
    "id": "/",
    "start_url": "/",
    "scope": "/",
    "display": "standalone",
    "orientation": "any",
    "background_color": "#0f172a",
    "theme_color": "#0f172a",
    "icons": [
        {"src": "/icon-192.png", "sizes": "192x192", "type": "image/png",
         "purpose": "any"},
        {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png",
         "purpose": "any"},
        {"src": "/icon-maskable-512.png", "sizes": "512x512",
         "type": "image/png", "purpose": "maskable"},
    ],
    "shortcuts": [
        {"name": "Virtual Machines", "url": "/?page=vms"},
        {"name": "Screen wall", "url": "/?page=wall"},
        {"name": "Alerts", "url": "/?page=alerts"},
        {"name": "Patch compliance", "url": "/?page=patch"},
    ],
}

def pwa_service_worker():
    return ("""'use strict';
/* MosVM service worker (1.12.0) — cached shell, honest offline.
   API responses are NEVER cached here (the app keeps a clearly
   labelled last-known overview snapshot itself); only the static
   shell/icons are precached so the app opens offline. */
const CACHE='mosvm-shell-v""" + VERSION + """';
const SHELL=['/','/index.html','/manifest.webmanifest','/icon.png',
 '/icon-192.png','/icon-512.png','/icon-maskable-512.png',
 '/apple-touch-icon.png','/favicon.png'];
self.addEventListener('install',e=>{e.waitUntil(
 caches.open(CACHE).then(c=>c.addAll(SHELL)).then(()=>self.skipWaiting()));});
self.addEventListener('activate',e=>{e.waitUntil(
 caches.keys().then(ks=>Promise.all(ks.filter(k=>k!==CACHE)
  .map(k=>caches.delete(k)))).then(()=>self.clients.claim()));});
self.addEventListener('fetch',e=>{
 const u=new URL(e.request.url);
 if(e.request.method!=='GET'||u.origin!==location.origin)return;
 if(u.pathname.startsWith('/api/')||u.pathname.startsWith('/patch-cache/'))
  return; /* live data: network only, never cached */
 if(e.request.mode==='navigate'){
  e.respondWith(fetch(e.request).then(r=>{
    const copy=r.clone();
    caches.open(CACHE).then(c=>c.put('/',copy));return r;
   }).catch(()=>caches.match('/').then(r=>r||caches.match('/index.html'))));
  return;}
 e.respondWith(caches.match(e.request).then(hit=>hit||
  fetch(e.request).then(r=>{
   if(r.ok&&(u.pathname.endsWith('.png')||
       u.pathname==='/manifest.webmanifest')){
    const copy=r.clone();
    caches.open(CACHE).then(c=>c.put(e.request,copy));}
   return r;})));});
self.addEventListener('push',e=>{
 let title='MosVM',body='New MosVM update — open the app for detail.';
 try{const d=e.data?e.data.json():null;
  if(d){title=d.title||title;body=d.body||body;}}catch(_){}
 e.waitUntil(self.registration.showNotification(title,{
  body,icon:'/icon-192.png',badge:'/icon-192.png',
  tag:'mosvm-update',data:{url:'/?page=alerts'}}));});
self.addEventListener('notificationclick',e=>{
 e.notification.close();
 const url=(e.notification.data&&e.notification.data.url)||'/';
 e.waitUntil(clients.matchAll({type:'window',includeUncontrolled:true})
  .then(ws=>{for(const w of ws){if('focus' in w){
    if('navigate' in w)w.navigate(url);return w.focus();}}
   return clients.openWindow(url);}));});
""").encode()

def _b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

def pwa_vapid_keys(c):
    """(public_b64url, private_pem) — generated once, private encrypted."""
    pub = get_setting(c, "pwa_vapid_public", "")
    enc = get_setting(c, "pwa_vapid_private_enc", "")
    if pub and enc:
        try:
            return pub, decrypt_secret(enc)
        except Exception:
            pass
    try:
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import serialization
    except ImportError:
        raise ApiError(501, "Push needs the cryptography package "
                            "(present in the MosVM Docker image)")
    key = ec.generate_private_key(ec.SECP256R1())
    point = key.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint)
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()).decode()
    pub = _b64url(point)
    set_setting(c, "pwa_vapid_public", pub)
    set_setting(c, "pwa_vapid_private_enc", encrypt_secret(pem))
    return pub, pem

def pwa_vapid_jwt(c, endpoint):
    pub, pem = pwa_vapid_keys(c)
    origin = "{0.scheme}://{0.netloc}".format(urlparse(endpoint))
    header = _b64url(json.dumps(
        {"typ": "JWT", "alg": "ES256"}).encode())
    claims = _b64url(json.dumps({
        "aud": origin, "exp": int(time.time()) + 12 * 3600,
        "sub": "mailto:admin@mosvm.local"}).encode())
    signing = f"{header}.{claims}".encode()
    from cryptography.hazmat.primitives.asymmetric import ec, utils
    from cryptography.hazmat.primitives import hashes, serialization
    key = serialization.load_pem_private_key(pem.encode(), None)
    der = key.sign(signing, ec.ECDSA(hashes.SHA256()))
    r, s_ = utils.decode_dss_signature(der)
    sig = _b64url(r.to_bytes(32, "big") + s_.to_bytes(32, "big"))
    return f"{header}.{claims}.{sig}", pub

def pwa_send_push(c, sub, opener=None):
    """Payload-less Web Push to one subscription. Returns (ok, detail).
    404/410 from the push service means the subscription is dead."""
    endpoint = sub["endpoint"]
    if not endpoint.startswith("https://"):
        return False, "endpoint is not https"
    jwt, pub = pwa_vapid_jwt(c, endpoint)
    req = urllib.request.Request(endpoint, data=b"", method="POST",
        headers={"TTL": "3600", "Urgency": "normal",
                 "Authorization": f"vapid t={jwt}, k={pub}",
                 "Content-Length": "0"})
    open_fn = opener or urllib.request.urlopen
    try:
        with open_fn(req, timeout=15) as resp:
            code = getattr(resp, "status", 201)
        return True, f"push service {code}"
    except urllib.error.HTTPError as exc:
        if exc.code in (404, 410):
            c.execute("UPDATE pwa_push_subscriptions SET enabled=0,"
                      "last_status=? WHERE id=?",
                      (f"gone ({exc.code})", sub["id"]))
            return False, f"subscription gone ({exc.code}), disabled"
        return False, f"push service HTTP {exc.code}"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"

def pwa_push_user(c, user_id, opener=None):
    """Send to all enabled subscriptions of one user (opt-in only)."""
    rows = c.execute(
        "SELECT * FROM pwa_push_subscriptions "
        "WHERE user_id=? AND enabled=1", (user_id,)).fetchall()
    sent = 0
    for sub in rows:
        ok, detail = pwa_send_push(c, sub, opener=opener)
        c.execute("UPDATE pwa_push_subscriptions SET last_sent=?,"
                  "last_status=? WHERE id=?",
                  (now_iso(), detail[:200], sub["id"]))
        sent += 1 if ok else 0
    return sent, len(rows)

def static_file(name):
    for base in (APP_DIR, Path("/app")):
        p = base / name
        if p.is_file():
            return p.read_bytes()
    return None

# ------------------------------------------------- patch compliance (1.9.0)
# Agentless guest patch checks + MosVM patch cache (model 2: MosVM
# downloads packages once, guests fetch from MosVM on the LAN).
# Safety defaults: everything OFF. Checks are read-only. Remediation
# snapshots first, respects windows, approvals for critical/production.
# Windows staging is cache/proxy + SHA-256 pre-fetch only: MosVM is
# NOT a WSUS server and does not speak the WSUS protocol.
PATCH_EOL = {
    ("ubuntu", "20.04"): "2025-04-30", ("ubuntu", "22.04"): "2027-04-30",
    ("ubuntu", "24.04"): "2029-04-30", ("ubuntu", "18.04"): "2023-04-30",
    ("debian", "11"): "2026-08-31", ("debian", "12"): "2028-06-30",
    ("debian", "10"): "2024-06-30",
    ("windows", "10"): "2025-10-14", ("windows", "2016"): "2027-01-12",
    ("windows", "2019"): "2029-01-09", ("windows", "2022"): "2031-10-14",
    ("centos", "7"): "2024-06-30", ("rhel", "8"): "2029-05-31",
    ("rhel", "9"): "2032-05-31", ("rocky", "8"): "2029-05-31",
    ("rocky", "9"): "2032-05-31",
}
PATCH_CACHE_MAX_ITEM = 2 * 1024 * 1024 * 1024

def parse_os_release(text):
    out = {}
    for line in str(text or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip('"').strip("'")
    return out

def patch_eol(os_name, os_version):
    """(eol_date, status) from the built-in table; honest unknown."""
    name = str(os_name or "").lower()
    ver = str(os_version or "").lower()
    for (fam, v), date in PATCH_EOL.items():
        if fam in name and (ver.startswith(v) or v in ver or v in name):
            today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
            soon = (datetime.now(timezone.utc)
                    + timedelta(days=180)).strftime("%Y-%m-%d")
            if date < today:
                return date, "eol"
            if date < soon:
                return date, "eol-soon"
            return date, "supported"
    return "", "unknown"

def parse_apt_upgradable(text):
    """`apt list --upgradable` -> package dicts (security flagged)."""
    pkgs = []
    for line in str(text or "").splitlines():
        line = line.strip()
        if not line or line.startswith(("Listing", "WARNING")):
            continue
        m = re.match(r"^([^/\s]+)/(\S+)\s+(\S+)\s+(\S+)(?:\s+\[upgradable from: ([^\]]+)\])?",
                     line)
        if not m:
            continue
        suite = m.group(2)
        pkgs.append({"name": m.group(1), "suite": suite,
                     "candidate": m.group(3), "arch": m.group(4),
                     "current": m.group(5) or "",
                     "security": "security" in suite.lower()})
    return pkgs

def parse_dnf_check_update(text):
    pkgs = []
    for line in str(text or "").splitlines():
        parts = line.split()
        if len(parts) >= 3 and "." in parts[0] and \
                re.match(r"^[\w.+-]+$", parts[0]) and \
                not line.startswith(("Last metadata", "Obsoleting",
                                     "Security:")):
            pkgs.append({"name": parts[0], "candidate": parts[1],
                         "suite": parts[2], "security": False})
    return pkgs

def patch_rag(status, settings, waiver_until="", now=None):
    """Pure RAG: green/amber/red/unknown/waived from status + SLA."""
    now = now or datetime.now(timezone.utc)
    if waiver_until and waiver_until >= now.strftime("%Y-%m-%d"):
        return "waived"
    if not status or not status.get("last_checked_at") or \
            status.get("error") and not status.get("os_name"):
        return "unknown"
    if status.get("eol_status") == "eol":
        return "red"
    pending = int(status.get("pending_count") or 0)
    security = int(status.get("security_count") or 0)
    if pending == 0 and not status.get("reboot_pending"):
        return "green"
    def age_days(ts):
        try:
            when = datetime.fromisoformat(ts)
            if when.tzinfo is None:
                when = when.replace(tzinfo=timezone.utc)
            return (now - when).days
        except Exception:
            return 0
    crit_sla = int(settings.get("sla_critical_days", 7))
    imp_sla = int(settings.get("sla_important_days", 30))
    if security and age_days(status.get("critical_since")
                             or status.get("pending_since")
                             or status.get("last_checked_at")) >= crit_sla:
        return "red"
    if pending and age_days(status.get("pending_since")
                            or status.get("last_checked_at")) >= imp_sla:
        return "red"
    if status.get("eol_status") == "eol-soon":
        return "amber"
    return "amber"

def patch_settings(c):
    def gi(k, d):
        try:
            return int(get_setting(c, k, str(d)) or d)
        except ValueError:
            return d
    return {
        "enabled": get_setting(c, "patch_enabled", "0") == "1",
        "schedule_enabled":
            get_setting(c, "patch_schedule_enabled", "0") == "1",
        "remediate_enabled":
            get_setting(c, "patch_remediate_enabled", "0") == "1",
        "check_interval_hours": max(1, min(720, gi(
            "patch_check_interval_hours", 24))),
        "sla_critical_days": max(0, min(365, gi(
            "patch_sla_critical_days", 7))),
        "sla_important_days": max(0, min(365, gi(
            "patch_sla_important_days", 30))),
        "window_start": get_setting(c, "patch_window_start", "02:00"),
        "window_end": get_setting(c, "patch_window_end", "05:00"),
        "cache_enabled": get_setting(c, "patch_cache_enabled", "0") == "1",
        "cache_cap_mb": max(64, min(102400, gi("patch_cache_cap_mb", 1024))),
        "cache_retention_days": max(1, min(365, gi(
            "patch_cache_retention_days", 30))),
        "cache_path": get_setting(c, "patch_cache_path", ""),
        "cache_allowlist": [x.strip().lower() for x in get_setting(
            c, "patch_cache_allowlist", "").split(",") if x.strip()],
        "cache_token_set": bool(get_setting(c, "patch_cache_token", "")),
        "snapshot_timeout_minutes": max(1, min(240, gi(
            "snapshot_timeout_minutes", 30))),
        "prepatch_reuse_hours": max(0, min(720, gi(
            "prepatch_reuse_hours", 24))),
    }

def validate_patch_settings(body, existing):
    b = dict(existing or {})
    b.update({k: v for k, v in (body or {}).items() if v is not None})
    out = {}
    for k in ("enabled", "schedule_enabled", "remediate_enabled",
              "cache_enabled"):
        out[k] = bool(b.get(k))
    out["check_interval_hours"] = _int_range(
        b.get("check_interval_hours", 24), 1, 720, "check_interval_hours")
    out["sla_critical_days"] = _int_range(
        b.get("sla_critical_days", 7), 0, 365, "sla_critical_days")
    out["sla_important_days"] = _int_range(
        b.get("sla_important_days", 30), 0, 365, "sla_important_days")
    for k in ("window_start", "window_end"):
        v = str(b.get(k) or "02:00")
        parse_hhmm(v, k)
        out[k] = v
    out["cache_cap_mb"] = _int_range(b.get("cache_cap_mb", 1024),
                                     64, 102400, "cache_cap_mb")
    out["cache_retention_days"] = _int_range(
        b.get("cache_retention_days", 30), 1, 365, "cache_retention_days")
    path = str(b.get("cache_path") or "").strip()
    if path and not path.startswith("/"):
        raise ApiError(400, "cache_path must be an absolute path inside "
                            "the MosVM container (mount NAS storage "
                            "there first), or blank for /data/patch-cache")
    out["cache_path"] = path[:300]
    allow = b.get("cache_allowlist")
    if isinstance(allow, list):
        allow = ",".join(str(x) for x in allow)
    allow = str(allow or "")
    for host in [x.strip() for x in allow.split(",") if x.strip()]:
        if not re.match(r"^[a-z0-9.-]+$", host.lower()):
            raise ApiError(400, f"Invalid allowlist host suffix: {host}")
    out["cache_allowlist"] = allow.lower()[:4000]
    out["snapshot_timeout_minutes"] = _int_range(
        b.get("snapshot_timeout_minutes", 30), 1, 240,
        "snapshot_timeout_minutes")
    out["prepatch_reuse_hours"] = _int_range(
        b.get("prepatch_reuse_hours", 24), 0, 720,
        "prepatch_reuse_hours")
    return out

def save_patch_settings(c, f):
    mapping = {
        "enabled": "patch_enabled",
        "schedule_enabled": "patch_schedule_enabled",
        "remediate_enabled": "patch_remediate_enabled",
        "check_interval_hours": "patch_check_interval_hours",
        "sla_critical_days": "patch_sla_critical_days",
        "sla_important_days": "patch_sla_important_days",
        "window_start": "patch_window_start",
        "window_end": "patch_window_end",
        "cache_enabled": "patch_cache_enabled",
        "cache_cap_mb": "patch_cache_cap_mb",
        "cache_retention_days": "patch_cache_retention_days",
        "cache_path": "patch_cache_path",
        "cache_allowlist": "patch_cache_allowlist",
        "snapshot_timeout_minutes": "snapshot_timeout_minutes",
        "prepatch_reuse_hours": "prepatch_reuse_hours",
    }
    for k, sk in mapping.items():
        v = f[k]
        set_setting(c, sk, "1" if v is True else "0" if v is False else v)

def patch_cache_dir(c):
    cfg = patch_settings(c)
    base = Path(cfg["cache_path"]) if cfg["cache_path"] \
        else DATA_DIR / "patch-cache"
    return base

def patch_cache_url_allowed(url, allowlist):
    """Pure SSRF guard: http(s), allowlisted suffix, no IP literals."""
    try:
        u = urlparse(str(url or ""))
    except Exception:
        return False
    if u.scheme not in ("http", "https") or not u.hostname:
        return False
    host = u.hostname.lower()
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        pass
    if host in ("localhost",) or host.endswith(".local"):
        return False
    return any(host == suf or host.endswith("." + suf)
               for suf in (allowlist or []))

def patch_cache_blocked_message(host):
    host = str(host or "unknown host")
    return (f"MosVM patch cache blocked {host}: {host} is not on "
            "the patch-cache allowlist. Allow it in MosVM > Patch "
            "compliance > MosVM patch cache (click 'Allow "
            f"{host}'), then re-run the patch.")

def normalize_patch_cache_host(value):
    """Accept a host, host:port or URL; return a bare suffix or raise."""
    raw = str(value or "").strip().lower()
    if "://" in raw:
        raw = urlparse(raw).hostname or ""
    raw = raw.split("/")[0].split("@")[-1]
    if raw.startswith("["):
        raise ApiError(400, "Allowlist entries must be hostnames, "
                            "not IP addresses")
    raw = raw.split(":")[0].strip(".")
    if (not raw or len(raw) > 253 or "." not in raw
            or not re.match(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?"
                            r"(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$", raw)):
        raise ApiError(400, f"Invalid allowlist host: {value!r} "
                            "(use a hostname such as "
                            "download.docker.com)")
    try:
        ipaddress.ip_address(raw)
        raise ApiError(400, "Allowlist entries must be hostnames, "
                            "not IP addresses")
    except ValueError:
        pass
    if raw == "localhost" or raw.endswith(".local"):
        raise ApiError(400, "Localhost/.local hosts cannot be "
                            "allowlisted for the patch cache")
    return raw

def record_patch_cache_blocked(c, host, detail=""):
    """Remember a denied upstream so the UI can offer Allow <host>."""
    try:
        host = normalize_patch_cache_host(host)
    except ApiError:
        return None
    now = now_iso()
    c.execute(
        "INSERT INTO patch_cache_blocked_hosts(host,hits,first_seen,"
        "last_seen,last_detail) VALUES(?,1,?,?,?) "
        "ON CONFLICT(host) DO UPDATE SET hits=hits+1,"
        "last_seen=excluded.last_seen,last_detail=excluded.last_detail",
        (host, now, now, str(detail or "")[:300]))
    c.commit()
    return host

def patch_cache_blocked_hosts(c, allowlist=None):
    if allowlist is None:
        allowlist = patch_settings(c)["cache_allowlist"]
    try:
        rows = [dict(r) for r in c.execute(
            "SELECT host,hits,first_seen,last_seen,last_detail "
            "FROM patch_cache_blocked_hosts ORDER BY last_seen DESC "
            "LIMIT 50").fetchall()]
    except Exception:
        return []
    return [r for r in rows if not patch_cache_url_allowed(
        f"https://{r['host']}/", allowlist)]

def add_patch_cache_allowlist_host(c, value):
    host = normalize_patch_cache_host(value)
    cfg = patch_settings(c)
    allow = list(cfg["cache_allowlist"])
    added = host not in allow and not patch_cache_url_allowed(
        f"https://{host}/", allow)
    if host not in allow:
        allow.append(host)
        set_setting(c, "patch_cache_allowlist", ",".join(allow)[:4000])
    c.execute("DELETE FROM patch_cache_blocked_hosts WHERE host=?",
              (host,))
    c.commit()
    return host, added, allow

def remove_patch_cache_allowlist_host(c, value):
    host = normalize_patch_cache_host(value)
    allow = [x for x in patch_settings(c)["cache_allowlist"]
             if x != host]
    set_setting(c, "patch_cache_allowlist", ",".join(allow)[:4000])
    c.commit()
    return host, allow

def patch_cache_key(url):
    return hashlib.sha256(str(url).encode()).hexdigest()

def patch_proxy_base_url(host_header):
    """Guest-facing patch-cache proxy base: ALWAYS plain HTTP.

    apt/dnf speak plain HTTP to a proxy (absolute-URI for http repos,
    CONNECT for https repos). Building the proxy URL from the admin's
    Host header verbatim sent guests to http://<host>:8446 — plain
    HTTP into the TLS listener — which resets the connection. Map
    the HTTPS ports (published or container) to the published HTTP
    port; keep any other explicit port as-is.
    """
    host = str(host_header or "").strip() or "mosvm"
    hostname, port = host, None
    if host.startswith("[") and "]" in host:
        hostname, _, rest = host.partition("]")
        hostname += "]"
        if rest.startswith(":") and rest[1:].isdigit():
            port = int(rest[1:])
    elif ":" in host:
        hostname, _, p = host.rpartition(":")
        if p.isdigit():
            port = int(p)
        else:
            hostname = host
    if port is None or port in (PUBLIC_HTTPS_PORT, HTTPS_PORT):
        port = PUBLIC_HTTP_PORT
    return f"http://{hostname}:{port}"

def patch_proxy_url_with_token(base_url, token):
    """Embed cache token as proxy basic-auth (apt sends it as
    Proxy-Authorization); no token -> plain base URL."""
    if not token:
        return base_url
    u = urlparse(base_url)
    return (f"{u.scheme}://mosvm:"
            f"{urllib.parse.quote(str(token), safe='')}@{u.netloc}")

def patch_apt_config(base_url):
    return (f"# MosVM patch cache — apt proxy (guest /etc/apt/apt.conf.d/99mosvm-cache)\n"
            f"Acquire::http::Proxy \"{base_url}\";\n"
            f"Acquire::https::Proxy \"{base_url}\";\n"
            f"# Plain-HTTP proxy endpoint even for https repos: apt "
            f"sends CONNECT, MosVM tunnels (TLS stays end-to-end, "
            f"https packages are not cached). http repos are cached.\n"
            f"# Or rewrite sources to the reverse proxy, e.g.:\n"
            f"# deb {base_url}/patch-cache/proxy/archive.ubuntu.com/ubuntu noble main restricted universe multiverse\n")

def patch_dnf_config(base_url):
    return (f"# MosVM patch cache — dnf proxy (/etc/dnf/dnf.conf)\n"
            f"proxy={base_url}\n")

def patch_windows_guidance(base_url):
    return ("Windows: MosVM stages .msu/.cab packages in the cache with "
            "SHA-256 verification (pre-fetch by URL below) and guests "
            f"can fetch them from {base_url}/patch-cache/proxy/<host>/<path>. "
            "MosVM is not a WSUS server and does not speak the WSUS "
            "protocol; for WSUS-managed fleets keep WSUS and use MosVM "
            "for compliance checking/remediation triggering.")

def _patch_waiver(c, vm_id):
    row = c.execute(
        "SELECT * FROM patch_waivers WHERE vm_id=? AND status='active' "
        "AND expires_at>=? ORDER BY expires_at DESC LIMIT 1",
        (vm_id, datetime.now(timezone.utc).strftime("%Y-%m-%d"))).fetchone()
    return dict(row) if row else None

def patch_rows(c, filters=None):
    cfg = patch_settings(c)
    rows = c.execute(
        "SELECT v.id AS vm_id, v.name AS vm_name, v.folder, v.owner, "
        "v.state, v.ip, v.guest_os, v.host_id, v.critical, v.tags, "
        "v.snapshots_json, "
        "v.guest_pass_enc, h.name AS host_name, p.* "
        "FROM vms v LEFT JOIN hosts h ON h.id=v.host_id "
        "LEFT JOIN patch_status p ON p.vm_id=v.id "
        "ORDER BY v.name COLLATE NOCASE").fetchall()
    out = []
    for r in rows:
        d = dict(r)
        status = {k: d.get(k) for k in (
            "os_name", "os_version", "family", "package_manager",
            "pending_count", "security_count", "critical_count",
            "reboot_pending", "last_patch_at", "last_checked_at",
            "pending_since", "critical_since", "eol_date", "eol_status",
            "detail", "error", "source")}
        for k in ("pending_count", "security_count", "critical_count"):
            status[k] = int(status.get(k) or 0)
        status["reboot_pending"] = bool(status.get("reboot_pending"))
        waiver = _patch_waiver(c, d["vm_id"])
        rag = patch_rag(status if status.get("last_checked_at") else None,
                        cfg, waiver["expires_at"] if waiver else "")
        try:
            packages = json.loads(d.get("packages_json") or "[]")
        except Exception:
            packages = []
        row = {
            "vm_id": d["vm_id"], "vm_name": d["vm_name"],
            "folder": d["folder"], "owner": d["owner"],
            "state": d["state"], "ip": d["ip"],
            "guest_os": d["guest_os"], "host_id": d["host_id"],
            "host_name": d.get("host_name") or "",
            "critical": bool(d["critical"]),
            "tags": _json_list(d["tags"]),
            "has_vault": bool(d["guest_pass_enc"]),
            "rag": rag, "waiver_until": waiver["expires_at"] if waiver else "",
            "waiver_reason": waiver["reason"] if waiver else "",
            "packages": packages[:100], **status,
            "reusable_prepatch": find_reusable_prepatch(
                c, {"id": d["vm_id"],
                    "snapshots_json": d.get("snapshots_json") or "[]"},
                cfg["prepatch_reuse_hours"]),
        }
        if not row["detail"] and rag == "unknown":
            row["detail"] = ("No guest credentials in vault"
                             if not row["has_vault"] else
                             "Not checked yet" if not row["last_checked_at"]
                             else row["error"] or "Guest unreachable")
        out.append(row)
    f = filters or {}
    def keep(r):
        if f.get("status") and r["rag"] != f["status"]:
            return False
        if f.get("folder") and r["folder"] != f["folder"]:
            return False
        if f.get("owner") and r["owner"] != f["owner"]:
            return False
        if f.get("host_id") and str(r["host_id"]) != str(f["host_id"]):
            return False
        if f.get("os") and f["os"].lower() not in \
                (r["os_name"] or r["guest_os"] or "").lower():
            return False
        if f.get("q"):
            hay = " ".join(str(r.get(k) or "") for k in
                           ("vm_name", "os_name", "folder", "owner",
                            "detail"))
            if f["q"].lower() not in hay.lower():
                return False
        return True
    return [r for r in out if keep(r)]

def patch_summary(rows):
    rag = {}
    for r in rows:
        rag[r["rag"]] = rag.get(r["rag"], 0) + 1
    total = len(rows)
    return {"total": total, "rag": rag,
            "compliant_pct": round(100 * rag.get("green", 0) / total)
            if total else 0,
            "pending_total": sum(r["pending_count"] for r in rows),
            "security_total": sum(r["security_count"] for r in rows),
            "reboot_pending": sum(1 for r in rows if r["reboot_pending"]),
            "eol": sum(1 for r in rows if r["eol_status"] == "eol")}

def patch_cache_stats(c):
    cfg = patch_settings(c)
    row = c.execute(
        "SELECT COUNT(*) n, COALESCE(SUM(size_bytes),0) bytes, "
        "COALESCE(SUM(hits),0) hits FROM patch_cache_items").fetchone()
    items = [dict(r) for r in c.execute(
        "SELECT id,url,filename,size_bytes,sha256,content_type,hits,"
        "created_at,last_access_at FROM patch_cache_items "
        "ORDER BY last_access_at DESC LIMIT 100").fetchall()]
    try:
        usage = _disk_usage(patch_cache_dir(c))
    except Exception:
        usage = {}
    return {"enabled": cfg["cache_enabled"],
            "cap_mb": cfg["cache_cap_mb"],
            "retention_days": cfg["cache_retention_days"],
            "path": str(patch_cache_dir(c)),
            "items": items, "item_count": row["n"],
            "size_bytes": row["bytes"], "hits": row["hits"],
            "cap_bytes": cfg["cache_cap_mb"] * 1024 * 1024,
            "disk": usage,
            "note": "Default cap is a conservative 1 GB: the MosVM VM "
                    "disk is tight. Raise it only with headroom, or "
                    "mount NAS storage into the container and set "
                    "cache_path to that mount."}

def _disk_usage(path):
    try:
        import shutil
        total, used, free = shutil.disk_usage(str(path) if Path(path).exists()
                                              else str(DATA_DIR))
        return {"total_bytes": total, "used_bytes": used,
                "free_bytes": free}
    except Exception:
        return {}

def patch_cache_prune(c, force_all=False):
    """Enforce cap (LRU) + retention. Returns (removed, bytes_freed)."""
    cfg = patch_settings(c)
    base = patch_cache_dir(c)
    removed = freed = 0
    cutoff = (datetime.now(timezone.utc)
              - timedelta(days=cfg["cache_retention_days"])
              ).isoformat(timespec="seconds")
    rows = [dict(r) for r in c.execute(
        "SELECT * FROM patch_cache_items ORDER BY last_access_at ASC"
    ).fetchall()]
    total = sum(r["size_bytes"] for r in rows)
    cap = cfg["cache_cap_mb"] * 1024 * 1024
    for r in rows:
        expired = (r["last_access_at"] or r["created_at"]) < cutoff
        if force_all or expired or total > cap:
            try:
                (base / r["rel_path"]).unlink(missing_ok=True)
            except Exception:
                pass
            c.execute("DELETE FROM patch_cache_items WHERE id=?", (r["id"],))
            total -= r["size_bytes"]
            removed += 1
            freed += r["size_bytes"]
    c.commit()
    return removed, freed

def patch_cache_fetch(c, url, expected_sha256="", opener=None):
    """Download url into cache (allowlist + cap + SHA-256). Returns row."""
    cfg = patch_settings(c)
    if not patch_cache_url_allowed(url, cfg["cache_allowlist"]):
        host = str(urlparse(str(url)).hostname or url)
        record_patch_cache_blocked(c, host, f"fetch {url}")
        raise ApiError(403, patch_cache_blocked_message(host))
    key = patch_cache_key(url)
    existing = c.execute("SELECT * FROM patch_cache_items "
                         "WHERE cache_key=?", (key,)).fetchone()
    base = patch_cache_dir(c)
    if existing and (base / existing["rel_path"]).exists():
        if expected_sha256 and existing["sha256"] != expected_sha256.lower():
            raise ApiError(409, "Cached file SHA-256 does not match "
                                "expected; purge it and re-fetch")
        c.execute("UPDATE patch_cache_items SET hits=hits+1,"
                  "last_access_at=? WHERE id=?",
                  (now_iso(), existing["id"]))
        c.commit()
        return dict(c.execute("SELECT * FROM patch_cache_items WHERE id=?",
                              (existing["id"],)).fetchone()), True
    patch_cache_prune(c)
    cap = cfg["cache_cap_mb"] * 1024 * 1024
    used = c.execute("SELECT COALESCE(SUM(size_bytes),0) "
                     "FROM patch_cache_items").fetchone()[0]
    req = urllib.request.Request(url, headers={
        "User-Agent": f"MosVM/{VERSION} patch-cache"})
    open_fn = opener or (lambda r: urllib.request.urlopen(r, timeout=120))
    rel = f"{key[:2]}/{key}"
    dest = base / rel
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(".part")
    sha = hashlib.sha256()
    size = 0
    ctype = "application/octet-stream"
    try:
        with open_fn(req) as resp, open(tmp, "wb") as fh:
            ctype = resp.headers.get("Content-Type", ctype) \
                if getattr(resp, "headers", None) else ctype
            while True:
                chunk = resp.read(262144)
                if not chunk:
                    break
                size += len(chunk)
                if size > PATCH_CACHE_MAX_ITEM or used + size > cap:
                    raise ApiError(413, "Patch cache cap would be "
                                        "exceeded; raise the cap, purge, "
                                        "or mount NAS storage")
                sha.update(chunk)
                fh.write(chunk)
    except ApiError:
        tmp.unlink(missing_ok=True)
        raise
    except Exception as exc:
        tmp.unlink(missing_ok=True)
        raise ApiError(502, f"Upstream fetch failed: {exc}")
    digest = sha.hexdigest()
    if expected_sha256 and digest != expected_sha256.lower():
        tmp.unlink(missing_ok=True)
        raise ApiError(409, f"SHA-256 mismatch: got {digest}, "
                            f"expected {expected_sha256.lower()}")
    tmp.replace(dest)
    filename = posixpath.basename(urlparse(url).path) or key
    c.execute(
        "INSERT INTO patch_cache_items(cache_key,url,filename,size_bytes,"
        "sha256,content_type,rel_path,hits,created_at,last_access_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(cache_key) DO UPDATE SET "
        "size_bytes=excluded.size_bytes,sha256=excluded.sha256,"
        "content_type=excluded.content_type,last_access_at=excluded.last_access_at",
        (key, url, filename[:200], size, digest, ctype[:120], rel, 0,
         now_iso(), now_iso()))
    c.commit()
    return dict(c.execute("SELECT * FROM patch_cache_items "
                          "WHERE cache_key=?", (key,)).fetchone()), False

LINUX_PATCH_CHECK = r"""
echo __MOSVM_OS__; cat /etc/os-release 2>/dev/null; uname -r
echo __MOSVM_PM__
if command -v apt >/dev/null 2>&1; then echo apt;
  apt list --upgradable 2>/dev/null | tail -n +2
elif command -v dnf >/dev/null 2>&1; then echo dnf;
  dnf -q check-update 2>/dev/null; echo __MOSVM_SEC__
  dnf -q --security check-update 2>/dev/null
elif command -v yum >/dev/null 2>&1; then echo yum;
  yum -q check-update 2>/dev/null
else echo none; fi
echo __MOSVM_REBOOT__
if [ -f /var/run/reboot-required ]; then echo yes; else echo no; fi
needs-restarting -r >/dev/null 2>&1; [ $? -eq 1 ] && echo yes
echo __MOSVM_LASTPATCH__
ls -lt --time-style=+%Y-%m-%dT%H:%M:%S /var/log/dpkg.log /var/log/dnf.log /var/log/yum.log 2>/dev/null | head -1
rpm -qa --last 2>/dev/null | head -1
echo __MOSVM_END__
"""

def parse_linux_patch_output(text):
    sections, cur = {}, None
    for line in str(text or "").splitlines():
        if line.startswith("__MOSVM_"):
            cur = line.strip("_").replace("MOSVM_", "").lower()
            sections[cur] = []
        elif cur:
            sections[cur].append(line)
    osr = parse_os_release("\n".join(sections.get("os", [])))
    pm_lines = sections.get("pm", [])
    pm = pm_lines[0].strip() if pm_lines else "none"
    body = "\n".join(pm_lines[1:])
    if pm == "apt":
        packages = parse_apt_upgradable(body)
    elif pm in ("dnf", "yum"):
        packages = parse_dnf_check_update(body)
        sec_names = {p["name"] for p in parse_dnf_check_update(
            "\n".join(sections.get("sec", [])))}
        for p in packages:
            p["security"] = p["name"] in sec_names
    else:
        packages = []
    reboot = any(l.strip() == "yes"
                 for l in sections.get("reboot", []))
    last_patch = ""
    for line in sections.get("lastpatch", []):
        m = re.search(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})", line)
        if m:
            last_patch = m.group(1)
            break
    os_name = osr.get("NAME") or osr.get("ID") or "Linux"
    os_version = osr.get("VERSION_ID") or osr.get("VERSION") or ""
    eol_date, eol_status = patch_eol(osr.get("ID") or os_name, os_version)
    return {"os_name": os_name, "os_version": os_version,
            "family": "linux", "package_manager": pm,
            "packages": packages, "pending_count": len(packages),
            "security_count": sum(1 for p in packages if p["security"]),
            "critical_count": sum(1 for p in packages if p["security"]),
            "reboot_pending": reboot, "last_patch_at": last_patch,
            "eol_date": eol_date, "eol_status": eol_status,
            "source": "ssh"}

WINDOWS_PATCH_PS = r"""
$ErrorActionPreference='SilentlyContinue'
$os=Get-CimInstance Win32_OperatingSystem
$session=New-Object -ComObject Microsoft.Update.Session
$searcher=$session.CreateUpdateSearcher()
$result=$searcher.Search("IsInstalled=0 and IsHidden=0")
$updates=@(); $sec=0; $crit=0
foreach($u in $result.Updates){
  $isSec=$false; foreach($cat in $u.Categories){ if($cat.Name -match 'Security|Critical'){ $isSec=$true } }
  if($isSec){$sec++}; if($u.MsrcSeverity -eq 'Critical'){$crit++}
  $updates+=@{name=$u.Title; kb=($u.KBArticleIDs -join ','); security=$isSec; severity=$u.MsrcSeverity}
}
$reboot=(Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
$last=Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1
@{os_name=$os.Caption; os_version=$os.Version; pending_count=$updates.Count;
  security_count=$sec; critical_count=$crit; reboot_pending=[bool]$reboot;
  last_patch_at=$(if($last){$last.InstalledOn.ToString('yyyy-MM-ddTHH:mm:ss')}else{''});
  packages=$updates} | ConvertTo-Json -Depth 4 | Out-File -Encoding utf8 C:\Windows\Temp\mosvm-patch.json
"""

def parse_windows_patch_json(text):
    d = json.loads(text)
    packages = [{"name": p.get("name", ""), "kb": p.get("kb", ""),
                 "security": bool(p.get("security")),
                 "severity": p.get("severity", "")}
                for p in (d.get("packages") or [])]
    if isinstance(d.get("packages"), dict):
        packages = [{"name": d["packages"].get("name", ""),
                     "security": bool(d["packages"].get("security"))}]
    eol_date, eol_status = patch_eol(d.get("os_name", ""),
                                     d.get("os_version", ""))
    return {"os_name": d.get("os_name", "Windows"),
            "os_version": str(d.get("os_version", "")),
            "family": "windows", "package_manager": "windows-update",
            "packages": packages,
            "pending_count": int(d.get("pending_count", len(packages))),
            "security_count": int(d.get("security_count", 0)),
            "critical_count": int(d.get("critical_count", 0)),
            "reboot_pending": bool(d.get("reboot_pending")),
            "last_patch_at": d.get("last_patch_at", ""),
            "eol_date": eol_date, "eol_status": eol_status,
            "source": "guest-ops"}

def _guest_vault_creds(vm):
    if not vm["guest_pass_enc"]:
        return "", ""
    return (decrypt_secret(vm["guest_user_enc"]),
            decrypt_secret(vm["guest_pass_enc"]))

def _is_windows_guest(vm, status=None):
    text = " ".join(str(x or "") for x in (
        vm["guest_os"], (status or {}).get("os_name"))).lower()
    return "windows" in text or "win" in text.split()

def linux_patch_command(package_manager="apt", proxy_url="",
                        sudo_mode="password"):
    """Pure: guest patch shell command. NEVER contains the password.

    sudo_mode: "password" -> sudo -S -p '' (password fed on stdin by
    the transport, not in argv), "passwordless" -> sudo -n,
    "root" -> no sudo. One sudo invocation wraps the whole upgrade
    so the password is read once. Proxy env is passed through sudo
    via `env` (sudo's env_reset would otherwise strip it).
    """
    pm = "dnf" if str(package_manager or "").lower() in (
        "dnf", "yum") else "apt"
    inner = ("dnf -y upgrade" if pm == "dnf" else
             "apt-get update && DEBIAN_FRONTEND=noninteractive "
             "apt-get -y upgrade --with-new-pkgs")
    env_parts = []
    if proxy_url:
        env_parts += [f"http_proxy={shlex.quote(proxy_url)}",
                      f"https_proxy={shlex.quote(proxy_url)}"]
    if pm == "apt":
        env_parts.append("DEBIAN_FRONTEND=noninteractive")
    env_cmd = ("env " + " ".join(env_parts) + " ") if env_parts else ""
    shell = f"{env_cmd}sh -c {shlex.quote(inner)}"
    if sudo_mode == "root":
        return shell
    if sudo_mode == "passwordless":
        return f"sudo -n {shell}"
    return f"sudo -S -p '' {shell}"

_SUDO_AUTH_PATTERNS = (
    "sorry, try again", "incorrect password",
    "a password is required", "no password was provided",
    "not in the sudoers", "not allowed to execute",
    "user is not allowed", "sudo: a terminal is required",
    "sudo: no tty present")

def patch_kept_back_packages(output):
    """Pure: package names apt reported as kept back, if any."""
    m = re.search(r"kept back:\s*\n\s*([^\n]+)", str(output or ""))
    if not m:
        return []
    return [x for x in m.group(1).split() if x]

def sudo_auth_failed(output):
    """Pure: guest output looks like a sudo auth/permission failure."""
    low = str(output or "").lower()
    return any(pat in low for pat in _SUDO_AUTH_PATTERNS)

def patch_transport_linux(vm, username, password, command, timeout=180,
                          on_line=None, cancel_check=None,
                          stdin_data=None):
    """SSH to guest IP, streaming output lines to on_line as they arrive.

    Separate seam for fake-guest tests. cancel_check() returning True
    interrupts the guest command (Ctrl-C then channel close) and
    raises PatchCancelled.

    stdin_data (e.g. the vault password for sudo -S) is written to
    the SSH channel stdin only: never part of the command string,
    never logged, and exact occurrences are redacted from all
    output before on_line / return / errors.
    """
    if not vm["ip"]:
        raise ApiError(409, "Guest has no IP address yet (VMware Tools "
                            "not reporting one)")
    try:
        import paramiko
    except Exception:
        raise ApiError(502, "paramiko unavailable in MosVM image")
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(vm["ip"], port=22, username=username,
                       password=password, timeout=20,
                       banner_timeout=15, auth_timeout=15,
                       look_for_keys=False, allow_agent=False)
        _in, out, err = client.exec_command(command, timeout=timeout)
        chan = out.channel
        if stdin_data:
            chan.sendall(str(stdin_data).encode())
            try:
                chan.shutdown_write()
            except Exception:
                pass
        chan.settimeout(1.0)
        bufs = {"out": b"", "err": b""}
        texts = {"out": "", "err": ""}
        deadline = time.monotonic() + max(10, int(timeout))
        def feed(key, chunk):
            bufs[key] += chunk
            while b"\n" in bufs[key] or b"\r" in bufs[key]:
                parts = re.split(rb"[\r\n]+", bufs[key], maxsplit=1)
                if len(parts) < 2:
                    break
                line, bufs[key] = parts
                text = redact_secret_values(
                    line.decode(errors="replace"), (password,))
                texts[key] += text + "\n"
                if on_line:
                    on_line(text)
        while True:
            if cancel_check and cancel_check():
                try:
                    chan.send(b"\x03")
                except Exception:
                    pass
                chan.close()
                raise PatchCancelled("Cancelled by user")
            if time.monotonic() > deadline:
                chan.close()
                raise ApiError(502, f"Guest SSH command timed out "
                                    f"after {timeout}s")
            progressed = False
            if chan.recv_ready():
                feed("out", chan.recv(65536)); progressed = True
            if chan.recv_stderr_ready():
                feed("err", chan.recv_stderr(65536)); progressed = True
            if chan.exit_status_ready() and not chan.recv_ready() \
                    and not chan.recv_stderr_ready():
                break
            if not progressed:
                time.sleep(0.1)
        for key in ("out", "err"):
            if bufs[key]:
                text = redact_secret_values(
                    bufs[key].decode(errors="replace"), (password,))
                texts[key] += text
                if on_line and text.strip():
                    on_line(text)
        return chan.recv_exit_status(), texts["out"], texts["err"]
    except (ApiError, PatchCancelled):
        raise
    except Exception as exc:
        raise ApiError(502, "Guest SSH failed: " + redact_secret_values(
            str(exc), (password,)))
    finally:
        try:
            client.close()
        except Exception:
            pass

def patch_transport_windows(c, user, vm, username, password, ip="",
                            progress=None):
    body = {"guest_username": username, "guest_password": password}
    if progress:
        progress.stage_to("scan", 30, "Copying update scan to guest")
    execute_guest_op(c, user, vm, "copy_in", {
        **body, "guest_path": r"C:\Windows\Temp\mosvm-patch.ps1",
        "content_b64": base64.b64encode(
            WINDOWS_PATCH_PS.encode()).decode()}, ip)
    if progress:
        progress.stage_to("scan", 45,
                          "Scanning Windows Update in guest "
                          "(stage-based progress; guest scan is not "
                          "streamed)")
    execute_guest_op(c, user, vm, "run", {
        **body, "program": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "args": ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                 r"C:\Windows\Temp\mosvm-patch.ps1"],
        "timeout_s": 600}, ip)
    if progress:
        progress.stage_to("analyse", 85, "Reading scan results")
    out = execute_guest_op(c, user, vm, "copy_out", {
        **body, "guest_path": r"C:\Windows\Temp\mosvm-patch.json"}, ip)
    return base64.b64decode(out["content_b64"]).decode(errors="replace")

def _patch_store(c, vm, result, error=""):
    now = now_iso()
    old = c.execute("SELECT * FROM patch_status WHERE vm_id=?",
                    (vm["id"],)).fetchone()
    old = dict(old) if old else {}
    pending_since = old.get("pending_since", "")
    critical_since = old.get("critical_since", "")
    if result:
        pending_since = pending_since if result["pending_count"] else ""
        if result["pending_count"] and not pending_since:
            pending_since = now
        critical_since = critical_since if result["security_count"] else ""
        if result["security_count"] and not critical_since:
            critical_since = now
        c.execute(
            "INSERT INTO patch_status(vm_id,os_name,os_version,family,"
            "package_manager,pending_count,security_count,critical_count,"
            "reboot_pending,last_patch_at,last_checked_at,pending_since,"
            "critical_since,eol_date,eol_status,detail,error,packages_json,"
            "source,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(vm_id) DO UPDATE SET os_name=excluded.os_name,"
            "os_version=excluded.os_version,family=excluded.family,"
            "package_manager=excluded.package_manager,"
            "pending_count=excluded.pending_count,"
            "security_count=excluded.security_count,"
            "critical_count=excluded.critical_count,"
            "reboot_pending=excluded.reboot_pending,"
            "last_patch_at=excluded.last_patch_at,"
            "last_checked_at=excluded.last_checked_at,"
            "pending_since=excluded.pending_since,"
            "critical_since=excluded.critical_since,"
            "eol_date=excluded.eol_date,eol_status=excluded.eol_status,"
            "detail=excluded.detail,error='',"
            "packages_json=excluded.packages_json,source=excluded.source,"
            "updated_at=excluded.updated_at",
            (vm["id"], result["os_name"], result["os_version"],
             result["family"], result["package_manager"],
             result["pending_count"], result["security_count"],
             result["critical_count"], 1 if result["reboot_pending"] else 0,
             result["last_patch_at"], now, pending_since, critical_since,
             result["eol_date"], result["eol_status"],
             f"{result['pending_count']} pending "
             f"({result['security_count']} security)"
             + ("; reboot pending" if result["reboot_pending"] else ""),
             "", json.dumps(result["packages"][:200]),
             result["source"], now))
    else:
        c.execute(
            "INSERT INTO patch_status(vm_id,last_checked_at,error,detail,"
            "updated_at) VALUES(?,?,?,?,?) ON CONFLICT(vm_id) DO UPDATE "
            "SET last_checked_at=excluded.last_checked_at,"
            "error=excluded.error,detail=excluded.detail,"
            "updated_at=excluded.updated_at",
            (vm["id"], now, error[:500], error[:500], now))
    c.commit()

def patch_evaluate_alerts(c):
    cfg = patch_settings(c)
    for r in patch_rows(c):
        key = f"patch:{r['vm_id']}"
        if r["rag"] == "red":
            raise_alert(c, key, "critical", "patch",
                        f"Patch overdue: {r['vm_name']}",
                        f"{r['pending_count']} pending "
                        f"({r['security_count']} security), "
                        f"EOL {r['eol_status']}; SLA critical "
                        f"{cfg['sla_critical_days']}d / important "
                        f"{cfg['sla_important_days']}d",
                        host_id=r["host_id"], vm_id=r["vm_id"])
        elif r["rag"] == "amber" and r["security_count"]:
            raise_alert(c, key, "warning", "patch",
                        f"Security patches pending: {r['vm_name']}",
                        f"{r['security_count']} security update(s) "
                        f"pending", host_id=r["host_id"],
                        vm_id=r["vm_id"])
        else:
            resolve_alert(c, key)
    c.commit()

# ------------------------------------------------- live patch progress (1.11.0)
class PatchCancelled(Exception):
    pass

PATCH_STAGES = ("queued", "starting", "snapshot", "connecting", "scan",
                "download", "install", "reboot", "recheck", "analyse",
                "complete", "failed", "cancelled")
# Stages with no real percentage feedback from vmrun/guest: UI shows
# an animated indeterminate bar + elapsed (+ typical duration for
# snapshots) instead of a frozen stage-marker percentage. The stored
# progress still advances stage-weighted (elapsed vs typical for
# snapshots) so history/ETA logic keeps moving.
PATCH_INDETERMINATE_STAGES = frozenset(
    ("starting", "snapshot", "connecting", "scan", "reboot",
     "analyse", "recheck"))

def parse_patch_progress(line):
    """Pure: one guest output line -> stage/progress/package facts.

    Covers apt/dpkg, dnf/yum and Windows Update wording. Progress is
    the raw percent reported by the guest tool where present; the
    reporter maps it into the overall run range for that stage.
    """
    text = str(line or "").strip()
    if not text:
        return None
    low = text.lower()
    pct = None
    m = re.search(r"(?:progress[:\s\[]*)?(\d{1,3})\s*%", low)
    if m:
        pct = max(0, min(100, int(m.group(1))))
    # dnf/yum transaction counters: (3/12): package
    m = re.search(r"\((\d+)\s*/\s*(\d+)\)\s*:\s*(\S+)", text)
    if m and int(m.group(2)):
        stage = "install" if any(w in low for w in
                                 ("install", "upgrad", "cleanup",
                                  "removing", "erasing")) else "download"
        return {"stage": stage,
                "percent": round(100 * int(m.group(1)) / int(m.group(2))),
                "package": m.group(3)}
    patterns = (
        ("download", r"^Get:\d+\s+\S+\s+\S+\s+\S+\s+(\S+)", 1),
        ("download", r"^(?:Downloading|Retrieving)\s+(?:package\s+)?(\S+)", 1),
        ("install", r"^(?:Unpacking|Setting up|Preparing to unpack|"
                    r"Selecting previously unselected package)\s+([^\s(]+)", 1),
        ("install", r"^(?:Installing|Upgrading|Updating|Cleanup|Removing|"
                    r"Erasing)\s*:\s*(\S+)", 1),
        ("install", r"^(?:Installing update|Installing)\s+(KB\d+|\S+)", 1),
        ("download", r"^(?:Downloading update)\s+(KB\d+|\S+)", 1),
    )
    for stage, pat, grp in patterns:
        m = re.search(pat, text, re.I)
        if m:
            pkg = m.group(grp).strip(" :")
            return {"stage": stage, "percent": pct, "package": pkg}
    if any(w in low for w in ("downloading packages", "download complete",
                              "fetching", "get:")):
        return {"stage": "download", "percent": pct, "package": ""}
    if any(w in low for w in ("running transaction", "processing triggers",
                              "installing updates", "applying update")):
        return {"stage": "install", "percent": pct, "package": ""}
    if pct is not None:
        return {"stage": "", "percent": pct, "package": ""}
    return None

def _patch_overall_progress(kind, stage, percent, current):
    if percent is None:
        return current
    percent = max(0, min(100, int(percent)))
    if kind == "remediate":
        ranges = {"snapshot": (2, 10), "download": (12, 42),
                  "install": (42, 82), "reboot": (82, 90),
                  "recheck": (90, 99), "scan": (90, 99)}
    else:
        ranges = {"connecting": (5, 25), "scan": (25, 85),
                  "download": (25, 60), "install": (60, 85),
                  "analyse": (85, 99)}
    lo, hi = ranges.get(stage, (current, max(current, 95)))
    return max(current, min(99, round(lo + (hi - lo) * percent / 100)))

def patch_run_public(c, row, with_events=False):
    d = dict(row)
    started = _parse_iso(d.get("started_at"))
    finished = _parse_iso(d.get("finished_at"))
    now = datetime.now(timezone.utc)
    if started and started.tzinfo is None:
        started = started.replace(tzinfo=timezone.utc)
    if finished and finished.tzinfo is None:
        finished = finished.replace(tzinfo=timezone.utc)
    elapsed = None
    if started:
        elapsed = max(0, round(((finished or now) - started)
                               .total_seconds()))
    progress = int(d.get("progress") or 0)
    indeterminate = bool(d.get("indeterminate")) and \
        d.get("status") == "running"
    typical_s = d.get("typical_s")
    if typical_s is None and d.get("stage") == "snapshot" \
            and d.get("status") == "running":
        try:
            typical_s = typical_snapshot_s(c, d.get("vm_id"))
        except Exception:
            typical_s = None
    stage_elapsed = _iso_elapsed_s(d.get("stage_started_at"),
                                   d.get("finished_at"))
    eta = None
    # Honest ETA only once there is enough signal; never for dry
    # runs or indeterminate (no-feedback) stages.
    if (d.get("status") == "running" and not d.get("dry_run")
            and not indeterminate
            and elapsed and elapsed >= 5 and 10 <= progress < 100):
        eta = max(1, round(elapsed * (100 - progress) / progress))
    out = {k: d.get(k) for k in (
        "id", "vm_id", "vm_name", "kind", "status", "dry_run",
        "snapshot_name", "detail", "requested_by", "started_at",
        "finished_at", "stage", "current_package", "task_id",
        "updated_at")}
    out.update({
        "progress": progress,
        "output": (d.get("output") or "")[-20000:],
        "cancel_requested": bool(d.get("cancel_requested")),
        "cancel_safe": bool(d.get("cancel_safe", 1)),
        "can_cancel": bool(d.get("status") == "running"
                           and d.get("cancel_safe", 1)
                           and not d.get("cancel_requested")),
        "elapsed_s": elapsed, "eta_s": eta,
        "indeterminate": indeterminate, "typical_s": typical_s,
        "stage_elapsed_s": stage_elapsed})
    if with_events:
        out["events"] = [dict(r) for r in c.execute(
            "SELECT * FROM patch_run_events WHERE run_id=? "
            "ORDER BY id DESC LIMIT 300", (d["id"],)).fetchall()][::-1]
    return out

class PatchProgress:
    """Persist stage/progress/output for one patch run + linked task.

    Output lines are buffered and flushed at most every 0.4s (first
    line immediately) so a chatty apt run does not hammer SQLite,
    while stage/package/percent changes flush straight away.
    """
    def __init__(self, c, run_id, task_id, kind, vm_id=None):
        self.c, self.run_id, self.task_id, self.kind = c, run_id, task_id, kind
        self.vm_id = vm_id
        self.stage, self.progress, self.package = "starting", 2, ""
        self.indeterminate = True
        self.typical_s = None
        self.stage_started_at = now_iso()
        self._buf, self._last_flush = [], 0.0
        self._output = ""
        self.flush(force=True, message="Starting")

    def _cancel_flag(self):
        row = self.c.execute(
            "SELECT cancel_requested FROM patch_runs WHERE id=?",
            (self.run_id,)).fetchone()
        return bool(row and row[0])

    def check_cancel(self):
        if self._cancel_flag():
            raise PatchCancelled("Cancelled by user")

    def flush(self, force=False, message=""):
        now = time.monotonic()
        if not force and now - self._last_flush < 0.4:
            return
        self._last_flush = now
        lines = self._buf
        self._buf = []
        if lines:
            self._output = (self._output + "\n".join(lines) + "\n")[-30000:]
        self.c.execute(
            "UPDATE patch_runs SET stage=?,progress=?,current_package=?,"
            "output=?,updated_at=?,indeterminate=?,typical_s=?,"
            "stage_started_at=? WHERE id=?",
            (self.stage, self.progress, self.package,
             redact_text(self._output)[-30000:], now_iso(),
             1 if self.indeterminate else 0, self.typical_s,
             self.stage_started_at, self.run_id))
        if self.task_id:
            self.c.execute(
                "UPDATE tasks SET progress=?,message=?,output=?,"
                "indeterminate=?,typical_s=? WHERE id=?",
                (self.progress,
                 (message or f"{self.stage}"
                  + (f": {self.package}" if self.package else ""))[:500],
                 redact_text(self._output)[-8000:],
                 1 if self.indeterminate else 0, self.typical_s,
                 self.task_id))
        if message or lines:
            self.c.execute(
                "INSERT INTO patch_run_events(run_id,ts,stage,progress,"
                "current_package,message,line) VALUES(?,?,?,?,?,?,?)",
                (self.run_id, now_iso(), self.stage, self.progress,
                 self.package, redact_text(message)[:500],
                 redact_text("\n".join(lines))[:4000]))
            # Keep the event log bounded per run.
            self.c.execute(
                "DELETE FROM patch_run_events WHERE run_id=? AND id NOT IN "
                "(SELECT id FROM patch_run_events WHERE run_id=? "
                "ORDER BY id DESC LIMIT 600)", (self.run_id, self.run_id))
        self.c.commit()

    def stage_to(self, stage, progress=None, message="", cancel_safe=None,
                 indeterminate=None, typical_s=None):
        self.check_cancel()
        if stage != self.stage:
            self.stage_started_at = now_iso()
        self.stage = stage
        self.indeterminate = (stage in PATCH_INDETERMINATE_STAGES
                              if indeterminate is None
                              else bool(indeterminate))
        if typical_s is not None:
            self.typical_s = typical_s
        elif stage == "snapshot" and self.vm_id:
            try:
                self.typical_s = typical_snapshot_s(self.c, self.vm_id)
            except Exception:
                self.typical_s = None
        elif stage != "snapshot":
            self.typical_s = None
        if progress is not None:
            self.progress = max(self.progress,
                                max(0, min(99, int(progress))))
        if cancel_safe is not None:
            self.c.execute(
                "UPDATE patch_runs SET cancel_safe=? WHERE id=?",
                (1 if cancel_safe else 0, self.run_id))
            self.c.commit()
        self.flush(force=True, message=message or stage)

    def line(self, text):
        clean = redact_text(str(text or "").rstrip("\r\n"))
        if clean.strip():
            self._buf.append(clean[:1000])
        parsed = parse_patch_progress(clean)
        important = False
        if parsed:
            if parsed.get("stage"):
                if parsed["stage"] != self.stage:
                    self.stage_started_at = now_iso()
                self.stage = parsed["stage"]
                # Real guest feedback (download/install lines):
                # determinate bar from here.
                if self.stage in ("download", "install"):
                    self.indeterminate = False
                    self.typical_s = None
            if parsed.get("package"):
                self.package = parsed["package"][:200]
                important = True
            if parsed.get("percent") is not None:
                new = _patch_overall_progress(
                    self.kind, self.stage, parsed["percent"], self.progress)
                if new != self.progress:
                    self.progress = new
                    important = True
            # Once installation has begun, interrupting apt/dpkg/dnf
            # can leave the guest half-configured: no longer safe.
            if self.kind == "remediate" and self.stage == "install":
                self.c.execute(
                    "UPDATE patch_runs SET cancel_safe=0 WHERE id=?",
                    (self.run_id,))
                self.c.commit()
        self.flush(force=important)
        if self._cancel_flag():
            # Only honour cancel at a safe point.
            row = self.c.execute(
                "SELECT cancel_safe FROM patch_runs WHERE id=?",
                (self.run_id,)).fetchone()
            if row and row[0]:
                raise PatchCancelled("Cancelled by user")

    def snapshot_heartbeat(self, snap, elapsed):
        """Elapsed note during a long snapshot, from the heartbeat
        thread: persist via a fresh DB connection (sqlite objects
        are thread-bound) and keep the in-memory output in sync."""
        typical = self.typical_s
        if typical is None and self.vm_id:
            try:
                with connect() as cc:
                    typical = typical_snapshot_s(cc, self.vm_id)
            except Exception:
                typical = None
            self.typical_s = typical
        # Stage-weighted estimate: snapshot is 2-10% of the run;
        # advance with elapsed vs typical, capped below download.
        if typical:
            self.progress = max(
                self.progress,
                min(9, round(2 + 7 * min(1.0, elapsed / typical))))
        self.indeterminate = True
        line = (f"Snapshot {snap} still creating — {elapsed}s elapsed"
                + (f" (typically ~{typical}s for this VM)"
                   if typical else ""))
        self._output = (self._output + line + "\n")[-30000:]
        try:
            with connect() as cc:
                cc.execute(
                    "UPDATE patch_runs SET output=?,updated_at=?,"
                    "progress=?,indeterminate=1,typical_s=? WHERE id=?",
                    (redact_text(self._output)[-30000:], now_iso(),
                     self.progress, typical, self.run_id))
                cc.execute(
                    "INSERT INTO patch_run_events(run_id,ts,stage,"
                    "progress,current_package,message,line) "
                    "VALUES(?,?,?,?,?,?,?)",
                    (self.run_id, now_iso(), self.stage, self.progress,
                     self.package, line[:500], line[:4000]))
                if self.task_id:
                    cc.execute(
                        "UPDATE tasks SET message=?,progress=?,"
                        "indeterminate=1,typical_s=? WHERE id=?",
                        (line[:500], self.progress, typical,
                         self.task_id))
                cc.commit()
        except Exception:
            pass

    def finish(self, status, detail, output=""):
        if output:
            for ln in str(output).splitlines()[-200:]:
                if ln.strip() and ln not in self._output:
                    self._buf.append(redact_text(ln)[:1000])
        self.stage = {"success": "complete", "failed": "failed",
                      "cancelled": "cancelled"}.get(status, status)
        self.indeterminate = False
        self.typical_s = None
        self.stage_started_at = now_iso()
        if status == "success":
            self.progress = 100
        self.flush(force=True, message=detail)
        self.c.execute(
            "UPDATE patch_runs SET status=?,detail=?,stage=?,progress=?,"
            "finished_at=?,updated_at=?,indeterminate=0,typical_s=NULL,"
            "stage_started_at=? WHERE id=?",
            (status, detail[:1000], self.stage, self.progress,
             now_iso(), now_iso(), self.stage_started_at, self.run_id))
        self.c.commit()
        if self.task_id:
            finish_task(self.c, self.task_id, status == "success",
                        detail, self._output)

def _patch_start_run(c, user, vm, kind, dry_run=False, snapshot_name=""):
    task_id = create_task(c, "patch", vm, kind, user["username"],
                          f"Patch {kind} {vm['name']}",
                          indeterminate=True, progress=2)
    cur = c.execute(
        "INSERT INTO patch_runs(vm_id,vm_name,kind,status,dry_run,"
        "snapshot_name,requested_by,started_at,stage,progress,task_id,"
        "cancel_safe,updated_at,indeterminate,stage_started_at) "
        "VALUES(?,?,?,'running',?,?,?,?,?,2,?,1,?,1,?)",
        (vm["id"], vm["name"], kind, 1 if dry_run else 0, snapshot_name,
         user["username"], now_iso(), "starting", task_id, now_iso(),
         now_iso()))
    c.commit()
    return cur.lastrowid, task_id


def execute_patch_check(c, user, vm, dry_run=False, ip="",
                        transport=None):
    """Read-only guest check with live progress. dry_run never
    contacts the guest."""
    run_id, task_id = _patch_start_run(c, user, vm, "check", dry_run)
    prog = PatchProgress(c, run_id, task_id, "check", vm_id=vm["id"])
    def finish(ok, detail, output="", cancelled=False):
        prog.finish("cancelled" if cancelled else
                    ("success" if ok else "failed"), detail, output)
        audit(c, user["username"], "patch.check", vm["name"],
              ("dry-run: " if dry_run else "") + detail, ip)
        c.commit()
    if dry_run:
        detail = ("would check via "
                  + ("Windows guest operations (PowerShell update scan)"
                     if _is_windows_guest(vm) else
                     f"SSH to guest {vm['ip'] or '(no IP)'} (apt/dnf "
                     "read-only)"))
        prog.stage_to("scan", 50, "Dry run — guest not contacted")
        finish(True, detail)
        return {"ok": True, "dry_run": True, "run_id": run_id,
                "task_id": task_id,
                "message": f"Dry run for {vm['name']}: {detail}. "
                           "Guest not contacted."}
    username, password = _guest_vault_creds(vm)
    if not username or not password:
        detail = "Unknown: no guest credentials in encrypted vault"
        _patch_store(c, vm, None, detail)
        finish(False, detail)
        return {"ok": False, "run_id": run_id, "task_id": task_id,
                "message": detail, "rag": "unknown"}
    if vm["state"] not in ("running", "paused"):
        detail = f"Unknown: VM is {vm['state']}"
        _patch_store(c, vm, None, detail)
        finish(False, detail)
        return {"ok": False, "run_id": run_id, "task_id": task_id,
                "message": detail, "rag": "unknown"}
    try:
        prog.stage_to("connecting", 15, "Connecting to guest")
        if transport is not None:
            prog.stage_to("scan", 40, "Scanning guest for updates")
            result = transport(vm, username, password)
        elif _is_windows_guest(vm):
            result = parse_windows_patch_json(
                patch_transport_windows(c, user, vm, username, password,
                                        ip, progress=prog))
        else:
            prog.stage_to("scan", 30,
                          "Scanning guest for updates (apt/dnf)")
            rc, out, err = patch_transport_linux(
                vm, username, password, LINUX_PATCH_CHECK, timeout=240,
                on_line=prog.line,
                cancel_check=prog._cancel_flag)
            if "__MOSVM_OS__" not in out:
                raise ApiError(502, "Guest check produced no output: "
                                    + (err or out)[:300])
            prog.stage_to("analyse", 90, "Analysing scan results")
            result = parse_linux_patch_output(out)
        prog.check_cancel()
        _patch_store(c, vm, result)
        detail = (f"{result['os_name']} {result['os_version']}: "
                  f"{result['pending_count']} pending "
                  f"({result['security_count']} security)"
                  + ("; reboot pending" if result["reboot_pending"]
                     else ""))
        finish(True, detail)
        patch_evaluate_alerts(c)
        row = [r for r in patch_rows(c) if r["vm_id"] == vm["id"]][0]
        return {"ok": True, "run_id": run_id, "task_id": task_id,
                "message": detail, "patch": row}
    except PatchCancelled:
        detail = "Patch check cancelled by user"
        finish(False, detail, cancelled=True)
        return {"ok": False, "cancelled": True, "run_id": run_id,
                "task_id": task_id, "message": detail, "rag": "unknown"}
    except (ApiError, ValueError, json.JSONDecodeError) as exc:
        detail = exc.message if isinstance(exc, ApiError) else str(exc)
        _patch_store(c, vm, None, detail)
        finish(False, detail)
        return {"ok": False, "run_id": run_id, "task_id": task_id,
                "message": detail, "rag": "unknown"}
def patch_remediation_plan(vm, status, cfg, base_url=""):
    windows = _is_windows_guest(vm, status)
    if windows:
        steps = ["snapshot first",
                 "Windows Update install via guest operations "
                 "(PSWindowsUpdate if present, else COM installer)",
                 "reboot if required and requested", "re-check"]
        command = "PowerShell Windows Update install (guest operations)"
    else:
        pm = (status or {}).get("package_manager") or "apt"
        cache = ""
        if cfg.get("cache_enabled") and base_url:
            cache = f" via MosVM patch cache proxy {base_url}"
        steps = ["snapshot first",
                 f"{pm} upgrade over guest SSH{cache} (sudo: "
                 "passwordless if available, else vault password "
                 "fed to sudo -S via stdin, never logged)",
                 "reboot if required and requested", "re-check"]
        # Display/dry-run command: sudo -S form, no password in it.
        command = linux_patch_command(
            pm, base_url if cfg.get("cache_enabled") else "",
            sudo_mode="password")
    return {"steps": steps, "command": command,
            "snapshot_first": True,
            "approval_required": bool(vm["critical"]) or any(
                t.lower() in ("production", "prod")
                for t in _json_list(vm["tags"]))}

def _patch_in_window(c, vm, cfg):
    windows = c.execute(
        "SELECT * FROM change_windows WHERE enabled=1 AND "
        "(scope='global' OR (scope='vm' AND vm_id=?) OR "
        "(scope='host' AND host_id=?))",
        (vm["id"], vm["host_id"] or 1)).fetchall()
    if not windows:
        now = datetime.now()
        cur = now.hour * 60 + now.minute
        start = parse_hhmm(cfg["window_start"])
        end = parse_hhmm(cfg["window_end"])
        inside = start <= cur <= end if start <= end else \
            cur >= start or cur <= end
        return inside, f"patch window {cfg['window_start']}-" \
                       f"{cfg['window_end']}"
    now = datetime.now()
    return any(in_change_window(dict(w), now) for w in windows), \
        "configured change window"

def execute_patch_remediation(c, user, vm, body=None, ip="",
                              bypass_approval=False, transport=None,
                              base_url=""):
    body = body or {}
    cfg = patch_settings(c)
    dry = bool(body.get("dry_run"))
    status_row = c.execute("SELECT * FROM patch_status WHERE vm_id=?",
                           (vm["id"],)).fetchone()
    status = dict(status_row) if status_row else {}
    plan = patch_remediation_plan(vm, status, cfg, base_url)
    if dry:
        run_id, task_id = _patch_start_run(c, user, vm, "remediate",
                                           dry_run=True)
        prog = PatchProgress(c, run_id, task_id, "remediate", vm_id=vm["id"])
        prog.stage_to("snapshot", 20, "Dry run — guest not contacted")
        reuse = find_reusable_prepatch(c, vm, cfg["prepatch_reuse_hours"])
        if reuse:
            plan = dict(plan)
            plan["steps"] = [f"reuse recent pre-patch snapshot "
                             f"{reuse['name']} ({reuse['age_hours']}h "
                             f"old)"] + plan["steps"][1:]
            plan["reusable_prepatch"] = reuse
        detail = "dry-run plan: " + "; ".join(plan["steps"])
        prog.finish("success", detail)
        audit(c, user["username"], "patch.remediate", vm["name"],
              "dry-run: " + "; ".join(plan["steps"]), ip)
        c.commit()
        return {"ok": True, "dry_run": True, "run_id": run_id,
                "task_id": task_id, "plan": plan,
                "message": f"Dry run for {vm['name']}: "
                           + "; ".join(plan["steps"])
                           + ". Guest not contacted, no snapshot taken."}
    if not cfg["remediate_enabled"] and not bypass_approval:
        raise ApiError(403, "Patch remediation is disabled in Patch "
                            "compliance settings (dry-run is available)")
    if plan["approval_required"] and not bypass_approval:
        approval_id, created = create_approval(
            c, user, "patch_remediate", vm, "remediate",
            {"reboot_if_needed": bool(body.get("reboot_if_needed", True)),
             "override_reason": str(body.get("override_reason") or "")}, ip)
        return {"ok": True, "approval_required": True,
                "approval_id": approval_id,
                "message": f"Approval requested for patching "
                           f"{vm['name']} (critical/production)"}
    inside, window_label = _patch_in_window(c, vm, cfg)
    if not inside and not body.get("override_reason") \
            and not bypass_approval:
        raise ApiError(409, f"Outside {window_label}; provide an "
                            "override_reason to patch now (audited)")
    username, password = _guest_vault_creds(vm)
    if not username or not password:
        raise ApiError(409, "No guest credentials in encrypted vault")
    if vm["state"] not in ("running", "paused"):
        raise ApiError(409, f"VM is {vm['state']}; start it before "
                            "patching")
    # Reuse a recent pre-patch snapshot (e.g. one vmrun completed
    # after an earlier MosVM timeout) instead of creating another
    # multi-GB memory snapshot. Live-refresh the list first so a
    # snapshot MosVM never recorded is still seen.
    reusable = None
    if not body.get("force_new_snapshot"):
        snaps_live = refresh_vm_snapshots_live(c, vm)
        reusable = find_reusable_prepatch(
            c, vm, cfg["prepatch_reuse_hours"], snaps=snaps_live)
    snap_reused = bool(reusable)
    snap = reusable["name"] if reusable else (
        "mosvm-prepatch-" + datetime.now(timezone.utc).strftime(
            "%Y%m%d-%H%M%S"))
    run_id, task_id = _patch_start_run(c, user, vm, "remediate",
                                       snapshot_name=snap)
    prog = PatchProgress(c, run_id, task_id, "remediate", vm_id=vm["id"])
    try:
        if snap_reused:
            prog.stage_to(
                "snapshot", 10,
                f"Reusing recent pre-patch snapshot {snap} "
                f"({reusable['age_hours']}h old, reuse window "
                f"{cfg['prepatch_reuse_hours']}h) — no new snapshot",
                cancel_safe=False, indeterminate=False)
            audit(c, user["username"], "patch.snapshot_reuse",
                  vm["name"], f"reused {snap} "
                  f"({reusable['age_hours']}h old)", ip)
            c.commit()
        else:
            prog.stage_to("snapshot", 2, f"Creating snapshot {snap} "
                          f"(timeout {cfg['snapshot_timeout_minutes']} "
                          f"min; large running VMs can take several "
                          f"minutes)", cancel_safe=False)
            execute_snapshot_op(
                c, user, vm, "create", snap, ip,
                progress_cb=lambda elapsed:
                    prog.snapshot_heartbeat(snap, elapsed))
        prog.stage_to("download", 12, "Snapshot ready; preparing "
                      "guest patch", cancel_safe=True,
                      indeterminate=True)
        if transport is not None:
            output = transport(vm, username, password, plan)
            for ln in str(output).splitlines():
                prog.line(ln)
        elif _is_windows_guest(vm, status):
            ps = (r"$s=New-Object -ComObject Microsoft.Update.Session;"
                  r"$r=$s.CreateUpdateSearcher().Search('IsInstalled=0');"
                  r"$d=$s.CreateUpdateDownloader();$d.Updates=$r.Updates;"
                  r"$d.Download();$i=$s.CreateUpdateInstaller();"
                  r"$i.Updates=$r.Updates;$i.Install()")
            prog.stage_to("install", 45,
                          "Downloading and installing Windows updates "
                          "in guest (stage-based progress; guest "
                          "install is not streamed; cancel unavailable "
                          "during install)", cancel_safe=False,
                          indeterminate=True)
            out = execute_guest_op(c, user, vm, "run", {
                "guest_username": username, "guest_password": password,
                "program": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "args": ["-NoProfile", "-ExecutionPolicy", "Bypass",
                         "-Command", ps], "timeout_s": 3600}, ip)
            output = out.get("output", "")
            for ln in str(output).splitlines():
                prog.line(ln)
        else:
            pm = (status or {}).get("package_manager") or "apt"
            proxy = (patch_proxy_url_with_token(
                base_url, get_setting(c, "patch_cache_token", ""))
                if cfg["cache_enabled"] and base_url else "")
            # Probe passwordless sudo first: only send the vault
            # password (stdin) when sudo actually needs it.
            if username == "root":
                sudo_mode = "root"
                prog.line("Guest user is root; no sudo needed")
            else:
                prc, _pout, _perr = patch_transport_linux(
                    vm, username, password, "sudo -n true",
                    timeout=60, cancel_check=prog._cancel_flag)
                if prc == 0:
                    sudo_mode = "passwordless"
                    prog.line("Guest sudo: passwordless (sudo -n)")
                else:
                    sudo_mode = "password"
                    prog.line("Guest sudo: feeding vault password to "
                              "sudo -S via stdin (not logged)")
            command = linux_patch_command(pm, proxy, sudo_mode)
            kwargs = {}
            if sudo_mode == "password":
                kwargs["stdin_data"] = password + "\n"
            rc, out, err = patch_transport_linux(
                vm, username, password, command,
                timeout=3600, on_line=prog.line,
                cancel_check=prog._cancel_flag, **kwargs)
            output = redact_secret_values(
                out + err,
                (password, get_setting(c, "patch_cache_token", "")))
            if rc != 0 and sudo_auth_failed(output):
                raise ApiError(
                    502, "Guest sudo authentication failed: the "
                    "vault password was rejected or the guest user "
                    "is not allowed to use sudo. Check the guest "
                    "credentials in the vault and the guest sudoers "
                    f"config. Guest said: {output.strip()[-300:]}")
            if rc != 0:
                hint = ""
                if cfg.get("cache_enabled"):
                    blocked = []
                    for host in re.findall(
                            r"https?://([a-z0-9.-]+)", output.lower()):
                        if (host not in blocked and not
                                patch_cache_url_allowed(
                                    f"https://{host}/",
                                    cfg["cache_allowlist"])):
                            blocked.append(host)
                    if blocked and ("403" in output
                                    or "proxy" in output.lower()):
                        hint = (" — patch cache blocked "
                                + ", ".join(blocked[:3])
                                + ": allow the host in Patch "
                                "compliance > MosVM patch cache "
                                "(Allow button), then re-run; the "
                                "pre-patch snapshot will be reused")
                raise ApiError(502, f"Guest patch command failed "
                                    f"(exit {rc}): {output[-500:]}"
                                    f"{hint}")
        prog.stage_to("recheck", 88, "Patch command complete; "
                      "re-checking guest", cancel_safe=True)
        check = execute_patch_check(c, user, vm, ip=ip)
        rebooted = False
        reboot_note = ""
        row = [r for r in patch_rows(c) if r["vm_id"] == vm["id"]][0]
        if row["reboot_pending"] and body.get("reboot_if_needed", True):
            prog.stage_to("reboot", 92, "Rebooting guest",
                          cancel_safe=False)
            try:
                # Exclude this run's own task row: it is 'running'
                # for the whole remediation and must not block the
                # reboot it is driving (1.12.1 self-block fix).
                execute_vm_action(c, user, vm, "restart", ip,
                                  bypass_maintenance=True,
                                  exclude_task_id=task_id)
                rebooted = True
            except Exception as exc:
                # The patch itself already succeeded; a failed reboot
                # is a warning to reboot manually, not a failed patch.
                msg = exc.message if isinstance(exc, ApiError) \
                    else str(exc)
                reboot_note = (f"reboot failed ({msg[:200]}); "
                               "reboot the guest manually; ")
                prog.line("Guest reboot failed: " + msg[:300])
            if rebooted:
                wait_s = max(0, min(300, int(body.get("wait_s", 60))))
                if wait_s:
                    prog.line(f"Waiting {wait_s}s for guest to return")
                    time.sleep(wait_s)
                prog.stage_to("recheck", 96,
                              "Re-checking after reboot",
                              cancel_safe=True)
                check = execute_patch_check(c, user, vm, ip=ip)
                row = [r for r in patch_rows(c)
                       if r["vm_id"] == vm["id"]][0]
        kept = patch_kept_back_packages(output)
        kept_note = (f"kept back by apt: {', '.join(kept[:6])} "
                     "(needs full-upgrade/manual review); "
                     if kept else "")
        detail = (f"patched; snapshot {snap}"
                  f"{' (reused)' if snap_reused else ''}; "
                  f"{'rebooted; ' if rebooted else ''}"
                  f"{reboot_note}{kept_note}"
                  f"re-check: {check.get('message', '')}")
        prog.finish("success", detail, str(output))
        audit(c, user["username"], "patch.remediate", vm["name"],
              detail, ip)
        c.commit()
        return {"ok": True, "run_id": run_id, "task_id": task_id,
                "snapshot_name": snap, "snapshot_reused": snap_reused,
                "rebooted": rebooted, "reboot_note": reboot_note,
                "kept_back": kept, "patch": row,
                "rollback": {"snapshot_name": snap,
                             "endpoint": f"/api/patch/vms/{vm['id']}/rollback"},
                "message": detail}
    except PatchCancelled:
        detail = (f"Patch cancelled by user at a safe point; "
                  f"snapshot {snap} retained")
        prog.finish("cancelled", detail)
        audit(c, user["username"], "patch.remediate", vm["name"],
              detail, ip)
        c.commit()
        return {"ok": False, "cancelled": True, "run_id": run_id,
                "task_id": task_id, "snapshot_name": snap,
                "message": detail}
    except Exception as exc:
        detail = exc.message if isinstance(exc, ApiError) else str(exc)
        prog.finish("failed", detail)
        audit(c, user["username"], "patch.remediate", vm["name"],
              f"failed: {detail}; rollback snapshot {snap}", ip)
        c.commit()
        raise ApiError(getattr(exc, "status", 502),
                       detail + f" — rollback snapshot: {snap}")

def running_operations(c, user):
    """Running/queued tasks + running patch runs for the global
    running-operations banner (1.12.1). Patch detail only for
    patch.view holders; task rows are already shown to all signed-in
    users in the overview/bottom pane."""
    try:
        reconcile_stale_tasks(c)
    except Exception:
        pass
    tasks = [task_public(r) for r in c.execute(
        "SELECT * FROM tasks WHERE status IN ('running','queued') "
        "ORDER BY id DESC LIMIT 20").fetchall()]
    runs = []
    if "patch.view" in role_permissions(user["role"]):
        runs = [patch_run_public(c, r) for r in c.execute(
            "SELECT * FROM patch_runs WHERE status='running' "
            "ORDER BY id DESC LIMIT 20").fetchall()]
    return {"tasks": tasks, "patch_runs": runs}

def patch_scheduler_tick(c, now_local=None):
    cfg = patch_settings(c)
    if not cfg["enabled"] or not cfg["schedule_enabled"]:
        return
    last = int(get_setting(c, "patch_last_scheduled_check", "0") or 0)
    if now_ts() - last < cfg["check_interval_hours"] * 3600:
        return
    set_setting(c, "patch_last_scheduled_check", str(now_ts()))
    c.commit()
    def _run():
        system = {"username": "system", "role": "Super Admin"}
        with connect() as cc:
            for vm in cc.execute(
                    "SELECT * FROM vms WHERE state='running' "
                    "AND guest_pass_enc<>''").fetchall():
                try:
                    execute_patch_check(cc, system, vm)
                except Exception:
                    pass
            if cfg["remediate_enabled"]:
                for r in patch_rows(cc):
                    if r["rag"] != "red" or r["critical"]:
                        continue
                    vm = cc.execute("SELECT * FROM vms WHERE id=?",
                                    (r["vm_id"],)).fetchone()
                    try:
                        execute_patch_remediation(
                            cc, system, vm, {"reboot_if_needed": True})
                    except Exception:
                        pass
    threading.Thread(target=_run, daemon=True).start()


# ------------------------------------------- vSwitch Tier 1 (1.10.0)
# READ-ONLY discovery only, as approved: parse /etc/vmware/networking
# + ip link/addr over SSH, map VMnets to host interfaces/sub-
# interfaces, show attached VMs and topology. Display labels live in
# MosVM's DB only. NO host writes, NO sudo, NO service restarts.
VSWITCH_DISCOVERY_COMMAND = (
    "cat /etc/vmware/networking 2>/dev/null; "
    "echo __MOSVM_NETMAP__; cat /etc/vmware/netmap.conf 2>/dev/null; "
    "echo __MOSVM_VMNETPS__; ps -eo args 2>/dev/null | "
    "grep -E 'vmnet-(bridge|natd|dhcpd)' | grep -v grep; "
    "echo __MOSVM_IPLINK__; ip -d -o link show 2>/dev/null; "
    "echo __MOSVM_IPADDR__; ip -o addr show 2>/dev/null; "
    "echo __MOSVM_END__")

def parse_vmnet_processes(text):
    """Pure: vmnet-bridge/natd/dhcpd process args -> switch facts.

    On Linux Workstation, custom bridged VMnets are often absent
    from /etc/vmware/networking; the running vmnet-bridge process
    (-n <vmnet> -i<interface>) is the authoritative uplink mapping.
    """
    out = {}
    for line in str(text or "").splitlines():
        mb = re.search(r"vmnet-bridge\b.*?-n\s*(\d+)\s+-i(\S+)", line)
        if mb:
            num = int(mb.group(1))
            out.setdefault(num, {})["uplink_interface"] = mb.group(2)
            out[num]["bridge_running"] = True
            continue
        mn = re.search(r"vmnet-natd\b.*?(?:-c\s+\S*vmnet(\d+)|"
                       r"vmnet(\d+))", line)
        if mn:
            num = int(mn.group(1) or mn.group(2))
            out.setdefault(num, {})["nat"] = True
            continue
        md = re.search(r"vmnet-dhcpd\b.*?(?:vmnet(\d+))", line)
        if md:
            out.setdefault(int(md.group(1)), {})["dhcp"] = True
    return out

def parse_netmap(text):
    """Pure: /etc/vmware/netmap.conf -> {vmnet: device}."""
    out = {}
    for line in str(text or "").splitlines():
        m = re.match(r'network(\d+)\.device\s*=\s*"?(\S+?)"?$',
                     line.strip())
        if m:
            out[int(m.group(1))] = m.group(2)
    return out

def parse_vmware_networking(text):
    """Pure: /etc/vmware/networking -> {vmnet_number: switch dict}."""
    raw = {}
    for line in str(text or "").splitlines():
        line = line.strip()
        m = re.match(r"^(?:answer\s+)?VNET_(\d+)_([A-Z_]+)\s+(.+)$", line)
        if m:
            raw.setdefault(int(m.group(1)), {})[m.group(2)] = \
                m.group(3).strip().strip('"')
    switches = {}
    for num, kv in raw.items():
        iface = kv.get("INTERFACE", "")
        subnet = kv.get("HOSTONLY_SUBNET", "")
        netmask = kv.get("HOSTONLY_NETMASK", "")
        dhcp = kv.get("DHCP", "").lower() in ("yes", "true", "1")
        nat = kv.get("NAT", "").lower() in ("yes", "true", "1")
        if iface:
            stype = "bridged" if num == 0 else "custom-bridged"
        elif nat:
            stype = "nat"
        elif subnet:
            stype = "host-only"
        elif num == 0:
            stype = "bridged"
        elif num == 1:
            stype = "host-only"
        elif num == 8:
            stype = "nat"
        else:
            stype = "custom"
        switches[num] = {
            "vmnet": num, "name": f"VMnet{num}", "type": stype,
            "uplink_interface": iface, "subnet": subnet,
            "netmask": netmask, "dhcp": dhcp, "nat": nat,
            "virtual_adapter": kv.get(
                "VIRTUAL_ADAPTER", "").lower() in ("yes", "true", "1"),
            "raw": kv}
    return switches

def parse_ip_link(text):
    """Pure: `ip -d -o link show` -> interface dicts."""
    ifaces = []
    for line in str(text or "").splitlines():
        m = re.match(r"^\d+:\s+([^:@\s]+)(?:@([^:\s]+))?:\s+<([^>]*)>"
                     r".*?\bmtu\s+(\d+).*?\bstate\s+(\S+)", line)
        if not m:
            continue
        mac = ""
        mm = re.search(r"link/ether\s+([0-9a-f:]{17})", line, re.I)
        if mm:
            mac = mm.group(1)
        vlan = ""
        vm = re.search(r"vlan\s+protocol\s+\S+\s+id\s+(\d+)", line)
        if vm:
            vlan = vm.group(1)
        elif "." in m.group(1) and m.group(1).rsplit(".", 1)[1].isdigit():
            vlan = m.group(1).rsplit(".", 1)[1]
        master = ""
        bm = re.search(r"\bmaster\s+(\S+)", line)
        if bm:
            master = bm.group(1)
        ifaces.append({"name": m.group(1), "parent": m.group(2) or "",
                       "flags": m.group(3), "mtu": int(m.group(4)),
                       "state": m.group(5), "mac": mac, "vlan_id": vlan,
                       "master": master,
                       "is_subinterface": bool(m.group(2) or vlan)})
    return ifaces

def parse_ip_addr(text):
    """Pure: `ip -o addr show` -> {iface: [cidr,...]}."""
    out = {}
    for line in str(text or "").splitlines():
        m = re.match(r"^\d+:\s+(\S+)\s+inet6?\s+(\S+)", line)
        if m:
            out.setdefault(m.group(1), []).append(m.group(2))
    return out

def parse_vswitch_discovery(text):
    parts = {"networking": [], "netmap": [], "vmnetps": [],
             "iplink": [], "ipaddr": []}
    cur = "networking"
    for line in str(text or "").splitlines():
        if line.strip() == "__MOSVM_NETMAP__":
            cur = "netmap"
        elif line.strip() == "__MOSVM_VMNETPS__":
            cur = "vmnetps"
        elif line.strip() == "__MOSVM_IPLINK__":
            cur = "iplink"
        elif line.strip() == "__MOSVM_IPADDR__":
            cur = "ipaddr"
        elif line.strip() == "__MOSVM_END__":
            cur = None
        elif cur:
            parts[cur].append(line)
    switches = parse_vmware_networking("\n".join(parts["networking"]))
    for num, device in parse_netmap("\n".join(parts["netmap"])).items():
        sw = switches.setdefault(num, {
            "vmnet": num, "name": f"VMnet{num}", "type": "custom",
            "uplink_interface": "", "subnet": "", "netmask": "",
            "dhcp": False, "nat": False, "virtual_adapter": False})
        sw["device"] = device
    for num, facts in parse_vmnet_processes(
            "\n".join(parts["vmnetps"])).items():
        sw = switches.setdefault(num, {
            "vmnet": num, "name": f"VMnet{num}", "type": "custom",
            "uplink_interface": "", "subnet": "", "netmask": "",
            "dhcp": False, "nat": False, "virtual_adapter": False})
        if facts.get("uplink_interface"):
            sw["uplink_interface"] = facts["uplink_interface"]
            sw["type"] = "bridged" if num == 0 else "custom-bridged"
            sw["bridge_running"] = True
        if facts.get("nat"):
            sw["nat"] = True
            if sw["type"] == "custom":
                sw["type"] = "nat"
        if facts.get("dhcp"):
            sw["dhcp"] = True
    ifaces = parse_ip_link("\n".join(parts["iplink"]))
    addrs = parse_ip_addr("\n".join(parts["ipaddr"]))
    for iface in ifaces:
        iface["addresses"] = addrs.get(iface["name"], [])
    return {"switches": switches, "interfaces": ifaces}

def vmnet_for_nic(nic):
    conn = str((nic or {}).get("connection_type") or "").lower()
    vnet = str((nic or {}).get("vnet") or "")
    m = re.search(r"(\d+)", vnet)
    if conn == "custom" and m:
        return int(m.group(1))
    return {"bridged": 0, "hostonly": 1, "host-only": 1,
            "nat": 8}.get(conn)

def build_vswitch_view(c, host_id=None):
    """Merge discovery + labels + attached VM NICs. DB-only reads."""
    hosts = [h for h in list_hosts(c)
             if host_id is None or str(h["id"]) == str(host_id)]
    labels = {(r["host_id"], r["vmnet"]): dict(r) for r in c.execute(
        "SELECT * FROM vswitch_labels").fetchall()}
    discoveries = {}
    for r in c.execute("SELECT * FROM vswitch_discovery").fetchall():
        try:
            discoveries[r["host_id"]] = {
                "data": json.loads(r["data_json"] or "{}"),
                "discovered_at": r["discovered_at"], "error": r["error"]}
        except Exception:
            pass
    attached = {}
    for r in c.execute("SELECT * FROM vms ORDER BY name COLLATE NOCASE"
                       ).fetchall():
        nics = _json_list(r["nics_json"])
        if not nics and r["network"]:
            nics = [{"index": 0, "connection_type": r["network"],
                     "label": r["network"]}]
        for nic in nics:
            num = vmnet_for_nic(nic)
            if num is None:
                continue
            attached.setdefault((vm_host_id(r), num), []).append({
                "vm_id": r["id"], "vm_name": r["name"],
                "state": r["state"], "folder": r["folder"],
                "owner": r["owner"], "nic_index": nic.get("index", 0),
                "address": nic.get("address", ""),
                "virtual_dev": nic.get("virtual_dev", ""),
                "connection_type": nic.get("connection_type", "")})
    out_hosts = []
    for h in hosts:
        disc = discoveries.get(h["id"], {})
        data = disc.get("data") or {}
        switches = {}
        for num, sw in (data.get("switches") or {}).items():
            switches[int(num)] = dict(sw)
        # Switches referenced by VMs but absent from networking file
        # still appear (honest: not in host config / not discovered).
        for (hid, num) in attached:
            if hid == h["id"] and num not in switches:
                switches[num] = {
                    "vmnet": num, "name": f"VMnet{num}",
                    "type": {0: "bridged", 1: "host-only",
                             8: "nat"}.get(num, "custom"),
                    "uplink_interface": "", "subnet": "", "netmask": "",
                    "dhcp": False, "nat": num == 8,
                    "virtual_adapter": False,
                    "not_in_host_config": True}
        ifaces = {i["name"]: i for i in data.get("interfaces") or []}
        rows = []
        for num in sorted(switches):
            sw = switches[num]
            label = labels.get((h["id"], num), {})
            uplink = sw.get("uplink_interface") or ""
            iface = ifaces.get(uplink, {})
            rows.append({
                **sw, "host_id": h["id"],
                "host_name": h["name"] or h["address"],
                "label": label.get("label") or sw["name"],
                "notes": label.get("notes") or "",
                "uplink_parent": iface.get("parent", ""),
                "uplink_vlan": iface.get("vlan_id", ""),
                "uplink_state": iface.get("state", ""),
                "uplink_mtu": iface.get("mtu"),
                "uplink_addresses": iface.get("addresses", []),
                "vms": attached.get((h["id"], num), []),
                "vm_count": len(attached.get((h["id"], num), [])),
                "running_count": sum(
                    1 for v in attached.get((h["id"], num), [])
                    if v["state"] == "running")})
        out_hosts.append({
            "host_id": h["id"], "host_name": h["name"] or h["address"],
            "address": h["address"], "configured": bool(h["configured"]),
            "discovered_at": disc.get("discovered_at", ""),
            "discovery_error": disc.get("error", ""),
            "interfaces": data.get("interfaces") or [],
            "switches": rows})
    return {"hosts": out_hosts,
            "switches": [s for h in out_hosts for s in h["switches"]],
            "read_only": True,
            "note": "Tier 1 read-only discovery: MosVM reads "
                    "/etc/vmware/networking and interface state over "
                    "SSH. No host writes, no sudo, no service restarts. "
                    "Labels are stored in MosVM only."}

def discover_vswitches(c, user, host_id=None, ip="", transport=None):
    """Read-only SSH discovery per host. Never writes to the host."""
    results = []
    for h in list_hosts(c):
        if host_id is not None and str(h["id"]) != str(host_id):
            continue
        if not h["configured"]:
            results.append({"host_id": h["id"], "ok": False,
                            "error": "host not configured"})
            continue
        try:
            if transport is not None:
                text = transport(h)
            else:
                row, cfg = require_host(c, h["id"])
                client = None
                try:
                    client, fingerprint = ssh_connect(cfg)
                    note_fingerprint(c, cfg, fingerprint,
                                     cfg.get("host_id"))
                    rc, out, err = ssh_exec(
                        client, VSWITCH_DISCOVERY_COMMAND, timeout=30)
                    text = out
                finally:
                    if client:
                        client.close()
            data = parse_vswitch_discovery(text)
            # JSON keys must be strings.
            data["switches"] = {str(k): v for k, v in
                                data["switches"].items()}
            c.execute(
                "INSERT INTO vswitch_discovery(host_id,data_json,"
                "discovered_at,error) VALUES(?,?,?,'') "
                "ON CONFLICT(host_id) DO UPDATE SET "
                "data_json=excluded.data_json,"
                "discovered_at=excluded.discovered_at,error=''",
                (h["id"], json.dumps(data), now_iso()))
            audit(c, user["username"], "vswitch.discover",
                  h["name"] or h["address"],
                  f"read-only: {len(data['switches'])} VMnet(s), "
                  f"{len(data['interfaces'])} interface(s)", ip)
            c.commit()
            results.append({"host_id": h["id"], "ok": True,
                            "switches": len(data["switches"]),
                            "interfaces": len(data["interfaces"])})
        except Exception as exc:
            msg = exc.message if isinstance(exc, ApiError) else str(exc)
            c.execute(
                "INSERT INTO vswitch_discovery(host_id,data_json,"
                "discovered_at,error) VALUES(?,'{}',?,?) "
                "ON CONFLICT(host_id) DO UPDATE SET error=excluded.error",
                (h["id"], now_iso(), msg[:500]))
            c.commit()
            results.append({"host_id": h["id"], "ok": False,
                            "error": msg})
    return results

def vswitch_export_csv(view):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Host", "VMnet", "Label", "Type", "Uplink interface",
                "Parent NIC", "VLAN", "Subnet", "Netmask", "DHCP",
                "NAT", "VMs", "Running", "Attached VMs", "Notes"])
    for s in view["switches"]:
        w.writerow([s["host_name"], s["name"], s["label"], s["type"],
                    s["uplink_interface"], s["uplink_parent"],
                    s["uplink_vlan"], s["subnet"], s["netmask"],
                    "yes" if s["dhcp"] else "no",
                    "yes" if s["nat"] else "no", s["vm_count"],
                    s["running_count"],
                    "; ".join(v["vm_name"] for v in s["vms"]),
                    s["notes"]])
    return buf.getvalue()


class Handler(BaseHTTPRequestHandler):
    server_version = "MosVM/" + VERSION

    def log_message(self, fmt, *args):
        pass  # never log requests (may carry secrets in bodies)

    # -- plumbing
    def send_bytes(self, code, data, ctype="application/json", headers=None):
        if isinstance(data, str):
            data = data.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def send_json(self, code, obj, headers=None):
        self.send_bytes(code, json.dumps(obj), "application/json", headers)

    def error(self, status, message, extra=None):
        body = {"error": message, "ok": False, "message": message}
        body.update(extra or {})
        self.send_json(status, body)

    def read_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length > 5_000_000:
            raise ApiError(413, "request too large")
        raw = self.rfile.read(length) if length else b""
        try:
            data = json.loads(raw.decode("utf-8", "replace") or "{}")
            return data if isinstance(data, dict) else {}
        except ValueError:
            raise ApiError(400, "request body must be JSON")

    def client_ip(self):
        return self.client_address[0] if self.client_address else ""

    def current_user(self, c):
        jar = cookies.SimpleCookie(self.headers.get("Cookie", ""))
        morsel = jar.get("mosvm_session")
        if not morsel:
            return None
        token_hash = hashlib.sha256(morsel.value.encode()).hexdigest()
        row = c.execute(
            "SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id "
            "WHERE s.token_hash=? AND s.expires_at>? AND u.active=1",
            (token_hash, now_ts())).fetchone()
        return dict(row) if row else None

    def start_session(self, c, user_id):
        token = secrets.token_urlsafe(32)
        try:
            hours = int(get_setting(c, "session_hours", "12"))
        except ValueError:
            hours = 12
        hours = max(1, min(168, hours))
        c.execute("INSERT INTO sessions(token_hash,user_id,expires_at,created_at) "
                  "VALUES(?,?,?,?)",
                  (hashlib.sha256(token.encode()).hexdigest(), user_id,
                   now_ts() + hours * 3600, now_ts()))
        secure = "; Secure" if isinstance(self.connection, ssl.SSLSocket) else ""
        return {"Set-Cookie": f"mosvm_session={token}; Path=/; HttpOnly; "
                              f"SameSite=Lax; Max-Age={hours*3600}{secure}"}

    def require_user(self, c):
        user = self.current_user(c)
        if not user:
            raise ApiError(401, "Sign in required")
        return user

    def require_perm(self, c, perm):
        user = self.require_user(c)
        if perm and perm not in role_permissions(user["role"]):
            raise ApiError(403, f"Permission required: {perm}")
        return user


    def host_terminal_ws(self, host_id, params):
        """Authenticated WebSocket <-> SSH PTY (host CLI terminal)."""
        origin = self.headers.get("Origin", "")
        if origin:
            origin_host = urlparse(origin).netloc
            if origin_host and origin_host != self.headers.get("Host", ""):
                return self.error(403, "Origin check failed")
        key = self.headers.get("Sec-WebSocket-Key", "")
        if not key or "websocket" not in \
                self.headers.get("Upgrade", "").lower():
            return self.error(400, "WebSocket upgrade required")
        with connect() as c:
            user = self.current_user(c)
            if not user:
                return self.error(401, "Sign in required")
            if "host.manage" not in role_permissions(user["role"]):
                return self.error(403, "host.manage permission required "
                                       "for the host terminal")
            if not consume_host_terminal_token(params.get("token", ""),
                                               user["id"], host_id):
                return self.error(403, "Terminal token invalid or "
                                       "expired — click Connect again")
            row, cfg = require_host(c, host_id)
            host_name = host_display_name(row)
            username, user_id = user["username"], user["id"]
        session_id = host_terminal_acquire(user_id, host_id)
        if session_id is None:
            return self.error(429, "Host terminal session limit reached "
                                   "(max 2 per user) — disconnect one first")
        client = channel = None
        try:
            client, _fp = ssh_connect(cfg)
            channel = client.invoke_shell(term="xterm-256color",
                                          width=120, height=36)
            channel.settimeout(None)
        except Exception as exc:
            for obj in (channel, client):
                try:
                    if obj: obj.close()
                except Exception:
                    pass
            host_terminal_release(session_id)
            msg = str(exc) if isinstance(exc, SSHError) else \
                f"Could not open host terminal: {exc}"
            try:
                with connect() as c:
                    audit(c, username, "host.terminal.connect_failed",
                          host_name, msg, self.client_ip())
                    c.commit()
            except Exception:
                pass
            return self.error(502, msg)
        self.close_connection = True
        sock = self.connection
        sock.settimeout(None)
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except Exception:
            pass
        decoder = WSFrameDecoder()
        started = last_activity = time.time()
        bytes_in = bytes_out = 0
        reason = "session ended"
        client_closed = False
        try:
            try: self.wfile.flush()
            except Exception: pass
            # HTTP/1.1 101 is mandatory (see console_ws note).
            sock.sendall(
                b"HTTP/1.1 101 Switching Protocols\r\n"
                b"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                b"Sec-WebSocket-Accept: "
                + ws_accept_key(key).encode() + b"\r\n\r\n")
            with connect() as c:
                audit(c, username, "host.terminal.connect", host_name,
                      "SSH PTY session opened (transcript recording off)",
                      self.client_ip())
                c.commit()
            sock.sendall(ws_encode_frame(json.dumps(
                {"type": "ready", "host": host_name}), opcode=1))
            while True:
                now = time.time()
                if now - last_activity > HOST_TERMINAL_IDLE_S:
                    reason = "idle timeout (15 min)"
                    break
                if now - started > HOST_TERMINAL_MAX_S:
                    reason = "maximum session length (4 h)"
                    break
                tls_pending = False
                try:
                    tls_pending = bool(getattr(sock, "pending",
                                               lambda: 0)())
                except Exception:
                    pass
                readable, _, _ = select.select(
                    [channel] if tls_pending else [sock, channel],
                    [], [], 0 if tls_pending else 20)
                if tls_pending:
                    readable = list(readable) + [sock]
                if not readable:
                    sock.sendall(ws_encode_frame(b"", opcode=9))
                    continue
                if channel in readable:
                    data = channel.recv(65536)
                    if not data:
                        reason = "host shell closed the connection"
                        break
                    bytes_out += len(data)
                    sock.sendall(ws_encode_frame(data, opcode=2))
                if sock in readable:
                    data = sock.recv(65536)
                    if not data:
                        reason = "browser closed the connection"
                        client_closed = True
                        break
                    for opcode, payload in decoder.feed(data):
                        if opcode == 8:
                            client_closed = True
                            reason = "browser closed WebSocket"
                            raise ConnectionResetError(reason)
                        elif opcode == 9:
                            sock.sendall(ws_encode_frame(payload, opcode=10))
                        elif opcode in (1, 2):
                            last_activity = time.time()
                            if opcode == 1:
                                try:
                                    msg = json.loads(payload.decode(
                                        "utf-8", "replace"))
                                except ValueError:
                                    msg = {}
                                if msg.get("type") == "resize":
                                    cols = max(20, min(400, int(
                                        msg.get("cols") or 120)))
                                    rows = max(5, min(200, int(
                                        msg.get("rows") or 36)))
                                    try:
                                        channel.resize_pty(width=cols,
                                                           height=rows)
                                    except Exception:
                                        pass
                                    continue
                                if msg.get("type") == "input":
                                    payload = str(msg.get("data") or "")\
                                        .encode("utf-8", "replace")
                                elif msg.get("type") == "ping":
                                    continue
                                else:
                                    continue
                            if payload:
                                bytes_in += len(payload)
                                channel.sendall(payload)
        except ConnectionResetError as exc:
            reason = str(exc) or reason
        except Exception as exc:
            reason = f"{type(exc).__name__}: {exc}"
        finally:
            duration = time.time() - started
            host_terminal_release(session_id)
            if not client_closed:
                try:
                    close_payload = struct.pack(">H", 1011) + \
                        reason.encode("utf-8", "replace")[:120]
                    sock.sendall(ws_encode_frame(close_payload, opcode=8))
                except Exception:
                    pass
            for obj in (channel, client):
                try:
                    if obj: obj.close()
                except Exception:
                    pass
            try:
                with connect() as c:
                    c.execute(
                        "INSERT INTO host_terminal_sessions(host_id,"
                        "host_name,username,started_at,ended_at,"
                        "duration_s,bytes_in,bytes_out,reason) "
                        "VALUES(?,?,?,?,?,?,?,?,?)",
                        (host_id, host_name, username,
                         datetime.fromtimestamp(
                             started, timezone.utc).isoformat(),
                         now_iso(), round(duration, 1), bytes_in,
                         bytes_out, reason))
                    audit(c, username, "host.terminal.disconnect",
                          host_name,
                          f"{reason}; {duration:.1f}s, {bytes_in} bytes "
                          f"in, {bytes_out} bytes out (transcript off)",
                          self.client_ip())
                    c.commit()
            except Exception:
                pass

    def console_ws(self, vm_id, params):
        """Authenticated WebSocket <-> SSH-tunnelled VNC bridge."""
        origin = self.headers.get("Origin", "")
        if origin:
            origin_host = urlparse(origin).netloc
            if origin_host and origin_host != self.headers.get("Host", ""):
                return self.error(403, "Origin check failed")
        key = self.headers.get("Sec-WebSocket-Key", "")
        if not key or "websocket" not in \
                self.headers.get("Upgrade", "").lower():
            return self.error(400, "WebSocket upgrade required")
        with connect() as c:
            user = self.current_user(c)
            if not user:
                return self.error(401, "Sign in required")
            if "vms.operate" not in role_permissions(user["role"]) or \
                    not vm_perms(c, user, vm_id)["operate"]:
                return self.error(403, "Operate permission required for console")
            console_mode = consume_console_token_mode(
                params.get("token", ""), user["id"], vm_id)
            if console_mode is None:
                return self.error(403, "Console token invalid or expired — "
                                       "click Connect again")
            vm = c.execute("SELECT * FROM vms WHERE id=?",
                           (vm_id,)).fetchone()
            if not vm:
                return self.error(404, "VM not found")
            if not vm["vnc_enabled"] or not vm["vnc_port"]:
                return self.error(409, "VNC console is not enabled for this VM")
            if vm["state"] not in ("running", "paused"):
                return self.error(409, "VM is not running — start it first; "
                                       "VNC takes effect at power-on")
            _row, cfg = require_host(c, vm_host_id(vm))
            vm_name, port = vm["name"], int(vm["vnc_port"])
            password = decrypt_secret(vm["vnc_password_enc"]) \
                if vm["vnc_password_enc"] else ""
            username = user["username"]
            user_id = user["id"]
        session_id = console_session_acquire(user_id, vm_id)
        if session_id is None:
            return self.error(429, "Console session limit reached "
                                   "(max 4 per user) — disconnect a "
                                   "pane first")
        client = channel = None
        try:
            client, _fp = ssh_connect(cfg)
            transport = client.get_transport()
            # Tunnel only to loopback VNC on the configured Workstation host.
            channel = transport.open_channel(
                "direct-tcpip", ("127.0.0.1", port), ("127.0.0.1", 0),
                timeout=10)
            channel.settimeout(10)
            banner, security = rfb_server_handshake(channel, password)
        except Exception as exc:
            for obj in (channel, client):
                try:
                    if obj: obj.close()
                except Exception:
                    pass
            msg = str(exc) if isinstance(exc, SSHError) else \
                f"Could not open console tunnel: {exc}"
            if "refused" in msg.lower() or "connect failed" in msg.lower():
                msg = console_not_listening_message(port)
            try:
                with connect() as c:
                    audit(c, username, "vm.console.connect_failed",
                          vm_name, msg, self.client_ip())
                    c.commit()
            except Exception:
                pass
            console_session_release(session_id)
            return self.error(502, msg)
        # Upgrade only after tunnel + RFB auth succeeded. The 101
        # response MUST be HTTP/1.1: BaseHTTPRequestHandler defaults to
        # HTTP/1.0, and browsers reject/abort a WebSocket handshake that
        # answers "HTTP/1.0 101" (connect audit, then instant close).
        self.close_connection = True
        sock = self.connection
        sock.settimeout(None)
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except Exception:
            pass
        channel.settimeout(None)
        decoder = WSFrameDecoder()
        started = time.time()
        to_browser = to_vnc = 0
        reason = "session ended"
        client_closed = False
        try:
            try:
                self.wfile.flush()
            except Exception:
                pass
            sock.sendall(
                b"HTTP/1.1 101 Switching Protocols\r\n"
                b"Upgrade: websocket\r\n"
                b"Connection: Upgrade\r\n"
                b"Sec-WebSocket-Accept: "
                + ws_accept_key(key).encode() + b"\r\n\r\n")
            with connect() as c:
                audit(c, username, "vm.console.connect", vm_name,
                      f"RFB {banner}, security {security}, "
                      f"loopback port {port}"
                      + (" (pop-out window)"
                         if console_mode == "popout" else ""),
                      self.client_ip())
                c.commit()
            sock.sendall(ws_encode_frame(json.dumps(
                {"type": "ready", "banner": banner, "security": security}),
                opcode=1))
            while True:
                # SSLSocket may hold decrypted bytes select() cannot see.
                tls_pending = False
                try:
                    tls_pending = bool(getattr(sock, "pending", lambda: 0)())
                except Exception:
                    tls_pending = False
                readable, _, _ = select.select(
                    [channel] if tls_pending else [sock, channel],
                    [], [], 0 if tls_pending else 30)
                if tls_pending:
                    readable = list(readable) + [sock]
                if not readable:
                    sock.sendall(ws_encode_frame(b"", opcode=9))
                    continue
                if channel in readable:
                    data = channel.recv(65536)
                    if not data:
                        reason = "VNC server closed the connection"
                        break
                    to_browser += len(data)
                    sock.sendall(ws_encode_frame(data, opcode=2))
                if sock in readable:
                    data = sock.recv(65536)
                    if not data:
                        reason = "browser closed the connection"
                        client_closed = True
                        break
                    for opcode, payload in decoder.feed(data):
                        if opcode == 8:
                            client_closed = True
                            code = struct.unpack(">H", payload[:2])[0] \
                                if len(payload) >= 2 else 1005
                            text = payload[2:].decode(
                                "utf-8", "replace") if len(payload) > 2 else ""
                            reason = (f"browser closed WebSocket "
                                      f"(code {code}"
                                      + (f": {text}" if text else "") + ")")
                            raise ConnectionResetError(reason)
                        elif opcode == 9:
                            sock.sendall(ws_encode_frame(payload, opcode=10))
                        elif opcode in (1, 2):
                            to_vnc += len(payload)
                            channel.sendall(payload)
        except ConnectionResetError as exc:
            reason = str(exc) or reason
        except Exception as exc:
            reason = f"{type(exc).__name__}: {exc}"
        finally:
            duration = time.time() - started
            detail = (f"{reason}; {duration:.1f}s, "
                      f"{to_browser} bytes to browser, "
                      f"{to_vnc} bytes to VNC")
            print(f"MosVM console disconnect {vm_name}: {detail}",
                  flush=True)
            console_session_release(session_id)
            if not client_closed:
                try:
                    close_payload = struct.pack(">H", 1011) + \
                        reason.encode("utf-8", "replace")[:120]
                    sock.sendall(ws_encode_frame(close_payload, opcode=8))
                except Exception:
                    pass
            for obj in (channel, client):
                try:
                    if obj: obj.close()
                except Exception:
                    pass
            try:
                with connect() as c:
                    audit(c, username, "vm.console.disconnect", vm_name,
                          detail + (" (pop-out window)"
                                    if console_mode == "popout" else ""),
                          self.client_ip())
                    c.commit()
            except Exception:
                pass

    def do_GET(self):
        self.route()

    def do_POST(self):
        self.route()

    def do_PATCH(self):
        self.route()

    def do_DELETE(self):
        self.route()

    def do_HEAD(self):
        self.route()

    def do_CONNECT(self):
        """HTTPS-repo proxy tunnel for apt/dnf (1.11.3).

        apt sends CONNECT host:443 for https repos; without this it
        got 501/reset. Tunnel only: cache enabled, allowlisted host,
        port 443, token (if set) via Proxy-Authorization. TLS stays
        end-to-end, so https packages are not cached — http repos
        use absolute-URI requests and are cached.
        """
        host, _, p = str(self.path or "").rpartition(":")
        try:
            port = int(p)
        except ValueError:
            port = 0
        with connect() as c:
            cfg = patch_settings(c)
            if not cfg["cache_enabled"]:
                return self.error(403, "MosVM patch cache is disabled")
            if port != 443:
                return self.error(
                    403, "MosVM patch cache CONNECT is only allowed "
                         f"to port 443 (got {host}:{port})")
            if not patch_cache_url_allowed(
                    f"https://{host}/", cfg["cache_allowlist"]):
                record_patch_cache_blocked(
                    c, host, f"CONNECT {host}:{port} from "
                             f"{self.client_ip()}")
                return self.error(
                    403, patch_cache_blocked_message(host))
            if not self.patch_cache_token_ok(c):
                return self.error(403, "Patch cache token required")
        try:
            upstream = socket.create_connection((host, port),
                                                timeout=20)
        except Exception as exc:
            return self.error(502, f"CONNECT upstream failed: {exc}")
        try:
            self.send_response(200, "Connection Established")
            self.end_headers()
            self.close_connection = True
            client = self.connection
            client.settimeout(120)
            upstream.settimeout(120)
            socks = [client, upstream]
            total = 0
            while True:
                readable, _, _ = select.select(socks, [], [], 120)
                if not readable:
                    break
                done = False
                for src in readable:
                    data = src.recv(65536)
                    if not data:
                        done = True
                        break
                    total += len(data)
                    (upstream if src is client else client).sendall(data)
                if done:
                    break
            try:
                with connect() as c:
                    audit(c, "patch-cache", "patch.cache.connect",
                          host, f"tunnel {total} bytes to "
                                f"{self.client_ip()}")
                    c.commit()
            except Exception:
                pass
        except Exception:
            pass
        finally:
            try:
                upstream.close()
            except Exception:
                pass

    def route(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        params = {k: v[0] for k, v in parse_qs(parsed.query).items()}
        try:
            popout_match = re.match(r"^/console/(\d+)$", path)
            if self.command == "GET" and (popout_match or path == "/console"):
                vm_id = (popout_match.group(1) if popout_match
                         else params.get("vm", ""))
                if not str(vm_id).isdigit():
                    return self.error(404, "Console needs a VM id: "
                                           "/console/<vm-id>")
                if path == "/console":
                    self.send_bytes(302, b"", "text/html", {
                        "Location": f"/console/{vm_id}"})
                    return
                # Standalone pop-out console (1.4.9): same SPA in
                # pop-out mode. Unauthenticated visitors are sent to
                # the login page with a safe next= back here; operate
                # RBAC is enforced by the console token + WebSocket
                # endpoints and mirrored in the pop-out UI.
                with connect() as c:
                    authed = bool(self.current_user(c))
                    setup = setup_required(c)
                if setup or not authed:
                    nxt = urllib.parse.quote(f"/console/{vm_id}", safe="")
                    self.send_bytes(302, b"", "text/html", {
                        "Location": f"/?next={nxt}"})
                    return
                data = static_file("index.html")
                if data is None:
                    return self.error(404, "Frontend not installed yet")
                self.send_bytes(200, data, "text/html; charset=utf-8",
                                {"Cache-Control": "no-cache"})
                return
            if self.command == "GET" and path in ("/", "/index.html"):
                data = static_file("index.html")
                if data is None:
                    data = (b"<!doctype html><title>MosVM</title>"
                            b"<h1>MosVM</h1><p>Frontend not installed yet. "
                            b"API is available under /api.</p>")
                self.send_bytes(200, data, "text/html; charset=utf-8",
                                {"Cache-Control": "no-cache"})
                return
            if self.command in ("GET", "HEAD") and path == "/manifest.webmanifest":
                self.send_bytes(200, json.dumps(PWA_MANIFEST).encode(),
                                "application/manifest+json",
                                {"Cache-Control": "no-cache"})
                return
            if self.command in ("GET", "HEAD") and path == "/sw.js":
                self.send_bytes(200, pwa_service_worker(),
                                "application/javascript; charset=utf-8",
                                {"Cache-Control": "no-cache",
                                 "Service-Worker-Allowed": "/"})
                return
            if self.command in ("GET", "HEAD") and path in (
                    "/icon-192.png", "/icon-512.png",
                    "/icon-maskable-512.png", "/apple-touch-icon.png"):
                data = static_file(path.lstrip("/"))
                if data is None:
                    self.error(404, "icon not found")
                else:
                    self.send_bytes(200, data, "image/png",
                                    {"Cache-Control":
                                     "public, max-age=86400, must-revalidate"})
                return
            if self.command == "GET" and path in ("/icon.png", "/favicon.png", "/favicon.ico"):
                data = static_file("favicon.png" if "favicon" in path else "icon.png")
                if data is None:
                    self.error(404, "icon not found")
                else:
                    self.send_bytes(200, data, "image/png",
                                    {"Cache-Control": "public, max-age=86400, must-revalidate"})
                return
            term_pop = re.match(r"^/host-terminal/(\d+)$", path)
            if self.command == "GET" and term_pop:
                with connect() as c:
                    authed = bool(self.current_user(c))
                    setup = setup_required(c)
                if setup or not authed:
                    nxt = urllib.parse.quote(
                        f"/host-terminal/{term_pop.group(1)}", safe="")
                    self.send_bytes(302, b"", "text/html", {
                        "Location": f"/?next={nxt}"})
                    return
                data = static_file("index.html")
                if data is None:
                    return self.error(404, "Frontend not installed yet")
                self.send_bytes(200, data, "text/html; charset=utf-8",
                                {"Cache-Control": "no-cache"})
                return
            term_ws = re.match(r"^/api/hosts/(\d+)/terminal/ws$", path)
            if self.command == "GET" and term_ws:
                self.host_terminal_ws(int(term_ws.group(1)), params)
                return
            ws_match = re.match(r"^/api/vms/(\d+)/console/ws$", path)
            if self.command == "GET" and ws_match:
                self.console_ws(int(ws_match.group(1)), params)
                return
            iso_up = re.match(r"^/api/hosts/(\d+)/isos/upload$", path)
            if self.command == "POST" and iso_up:
                self.api_iso_upload(int(iso_up.group(1)), params)
                return
            # Patch cache for guests (1.9.0): apt/dnf HTTP proxy
            # (absolute-URI requests) + reverse proxy. No session:
            # guests have none. Gated by cache_enabled + allowlist
            # (+ optional shared token); LAN-only by design.
            cache_url = None
            if self.command in ("GET", "HEAD"):
                if self.path.startswith(("http://", "https://")):
                    cache_url = self.path
                elif path.startswith("/patch-cache/proxy/"):
                    rest = path[len("/patch-cache/proxy/"):]
                    host_part, _, tail = rest.partition("/")
                    qs = ("?" + parsed.query) if parsed.query else ""
                    cache_url = f"https://{host_part}/{tail}{qs}"
            if cache_url:
                return self.patch_cache_serve(cache_url, params)
            body = self.read_json() if self.command in ("POST", "PATCH", "DELETE") else {}
            with connect() as c:
                self.dispatch(c, path, params, body)
                c.commit()
        except BrokenPipeError:
            pass
        except ApiError as exc:
            try:
                extra = {"task_id": exc.task_id} if exc.task_id else None
                self.error(exc.status, exc.message, extra)
            except Exception:
                pass
        except Exception as exc:
            try:
                self.error(500, f"{type(exc).__name__}: {exc}")
            except Exception:
                pass

    def patch_cache_token_ok(self, c, params=None):
        token = get_setting(c, "patch_cache_token", "")
        if not token:
            return True
        supplied = self.headers.get("X-MosVM-Cache-Token", "")
        if not supplied and params:
            supplied = params.get("token", "")
        if not supplied:
            auth = self.headers.get("Proxy-Authorization", "")
            if auth.lower().startswith("basic "):
                try:
                    decoded = base64.b64decode(
                        auth[6:].strip()).decode("utf-8", "replace")
                    supplied = decoded.partition(":")[2] or decoded
                except Exception:
                    supplied = ""
        return hmac.compare_digest(token, supplied)

    def patch_cache_serve(self, url, params):
        with connect() as c:
            cfg = patch_settings(c)
            if not cfg["cache_enabled"]:
                return self.error(403, "MosVM patch cache is disabled")
            if not self.patch_cache_token_ok(c, params):
                return self.error(403, "Patch cache token required")
            try:
                item, hit = patch_cache_fetch(c, url)
            except ApiError as exc:
                return self.error(exc.status, exc.message)
            data_path = patch_cache_dir(c) / item["rel_path"]
            audit(c, "patch-cache", "patch.cache.serve",
                  item["filename"],
                  f"{'hit' if hit else 'miss'} {item['size_bytes']} bytes "
                  f"to {self.client_ip()}")
            c.commit()
        headers = {"Content-Type": item["content_type"]
                   or "application/octet-stream",
                   "X-MosVM-Cache": "HIT" if hit else "MISS",
                   "X-MosVM-SHA256": item["sha256"],
                   "Content-Length": str(item["size_bytes"])}
        self.send_response(200)
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            with open(data_path, "rb") as fh:
                while True:
                    chunk = fh.read(262144)
                    if not chunk:
                        break
                    self.wfile.write(chunk)


    def dispatch(self, c, path, params, body):
        m = self.command
        # Public
        if m == "GET" and path == "/healthz":
            host = get_host(c)
            return self.send_json(200, {
                "status": "ok", "version": VERSION,
                "setup_required": setup_required(c),
                "host_configured": bool(host and host["configured"])})
        if m == "GET" and path == "/api/status":
            user = self.current_user(c)
            host = get_host(c)
            return self.send_json(200, {
                "version": VERSION, "setup_required": setup_required(c),
                "authenticated": bool(user),
                "user": public_user(user) if user else None,
                "host_configured": bool(host and host["configured"])})
        if m == "POST" and path == "/api/setup":
            return self.api_setup(c, body)
        if m == "POST" and path == "/api/login":
            return self.api_login(c, body)
        if path.startswith("/api/v1"):
            return self.api_v1(c, path, params, body)

        # Everything below needs a session.
        user = self.require_user(c)
        if m == "POST" and path == "/api/logout":
            jar = cookies.SimpleCookie(self.headers.get("Cookie", ""))
            morsel = jar.get("mosvm_session")
            if morsel:
                c.execute("DELETE FROM sessions WHERE token_hash=?",
                          (hashlib.sha256(morsel.value.encode()).hexdigest(),))
            audit(c, user["username"], "auth.logout", "", "", self.client_ip())
            return self.send_json(200, {"ok": True}, {
                "Set-Cookie": "mosvm_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"})
        if m == "GET" and path == "/api/me":
            return self.send_json(200, {"user": public_user(user)})
        if m == "GET" and path == "/api/overview":
            return self.api_overview(c, user)
        if m == "GET" and path == "/api/help":
            return self.send_json(200, {"topics": [{"title": k, "body": v} for k, v in HELP.items()]})
        if m == "GET" and path == "/api/roles":
            return self.send_json(200, {
                "roles": [{"name": k, "permissions": v} for k, v in ROLES.items()],
                "role_permissions": ROLES, "permissions": PERMISSIONS})
        if path == "/api/host" and m == "GET":
            return self.send_json(200, {"host": public_host(get_host(c))})
        if path == "/api/host" and m == "POST":
            self.require_perm(c, "host.manage")
            return self.api_host_save(c, user, body)
        if path == "/api/host/test" and m == "POST":
            self.require_perm(c, "host.manage")
            return self.api_host_test(c, user, body)
        if path == "/api/host/isos" and m == "GET":
            self.require_perm(c, "vms.view")
            row = get_host(c)
            cfg = host_cfg(row)
            folder = cfg.get("iso_folder") or cfg.get("vm_folder") or ""
            if not row["configured"]:
                return self.send_json(200, {"ok": False, "isos": [],
                    "folder": folder,
                    "message": "Host not configured yet; ISO listing needs SSH"})
            client, _fp = ssh_connect(cfg)
            try:
                cmd = ("find " + shlex.quote(folder) +
                       " -maxdepth 2 -type f -iname '*.iso' -printf '%s\\t%p\\n' 2>/dev/null | head -200")
                _rc, out, _err = ssh_exec(client, cmd, timeout=30)
            finally:
                client.close()
            isos = []
            for line in out.splitlines():
                parts = line.split("\t", 1)
                if len(parts) == 2 and parts[1].lower().endswith(".iso"):
                    isos.append({"path": parts[1],
                                 "name": posixpath.basename(parts[1]),
                                 "size_bytes": int(parts[0]) if parts[0].isdigit() else 0})
            isos.sort(key=lambda x: x["name"].lower())
            return self.send_json(200, {"ok": True, "folder": folder, "isos": isos})
        if path == "/api/host/browse" and m == "GET":
            self.require_perm(c, "host.manage")
            return self.send_json(200, browse_host_path(
                c, int(params["host_id"]) if params.get("host_id") else None,
                params.get("path", ""), params.get("kind", "dir")))
        if path == "/api/host/browse/mkdir" and m == "POST":
            self.require_perm(c, "host.manage")
            return self.send_json(200, browse_mkdir(
                c, user, body.get("host_id"), body.get("path", ""),
                body.get("name", ""), self.client_ip()))
        if path == "/api/host/refresh" and m == "POST":
            self.require_perm(c, "vms.view")
            return self.send_json(200, refresh_host(
                c, user, self.client_ip(),
                host_id=body.get("host_id") or None))
        # ---- multi-host (1.1.0)
        if path == "/api/hosts" and m == "GET":
            self.require_perm(c, "vms.view")
            return self.send_json(200, {"hosts": public_hosts(c)})
        if path == "/api/hosts" and m == "POST":
            self.require_perm(c, "hosts.manage")
            return self.api_host_create(c, user, body)
        host_match = re.match(r"^/api/hosts/(\d+)(/.*)?$", path)
        if host_match:
            hid, rest = int(host_match.group(1)), host_match.group(2) or ""
            if rest == "" and m == "PATCH":
                self.require_perm(c, "hosts.manage")
                return self.api_host_update(c, user, hid, body)
            if rest == "" and m == "DELETE":
                self.require_perm(c, "hosts.manage")
                return self.api_host_delete(c, user, hid, body, params)
            if rest == "/refresh" and m == "POST":
                self.require_perm(c, "vms.view")
                return self.send_json(200, refresh_host(
                    c, user, self.client_ip(), host_id=hid))
            if rest == "/test" and m == "POST":
                self.require_perm(c, "hosts.manage")
                return self.api_host_test(c, user, body, host_id=hid)
            if rest == "/autostart/run" and m == "POST":
                self.require_perm(c, "vms.operate")
                return self.send_json(200, start_autostart_vms(
                    c, user, hid, self.client_ip()))
            if rest == "/isos" and m == "GET":
                self.require_perm(c, "vms.view")
                return self.send_json(200, list_isos(c, hid))
            if rest == "/isos" and m == "DELETE":
                self.require_perm(c, "iso.manage")
                if not body.get("confirm"):
                    raise ApiError(400, "Deleting an ISO needs confirm=true")
                return self.send_json(200, delete_iso(
                    c, user, hid, str(body.get("path") or ""),
                    self.client_ip()))
            if rest == "/history" and m == "GET":
                self.require_perm(c, "vms.view")
                hours = _int_range(params.get("hours", 24), 1, 24 * 31,
                                   "hours")
                return self.send_json(200, {
                    "host_id": hid, "hours": hours,
                    "samples": history_series(c, host_id=hid, hours=hours),
                    "trend": host_trends(c).get(hid),
                    "trend_text": trend_text(host_trends(c).get(hid))})
            # ---- host actions (1.7.0): terminal/diagnostics/power
            if rest == "/terminal/token" and m == "POST":
                self.require_perm(c, "host.manage")
                row, _cfg = require_host(c, hid)
                return self.send_json(200, {"ok": True,
                    "token": issue_host_terminal_token(user["id"], hid),
                    "host_name": host_display_name(row),
                    "idle_timeout_s": HOST_TERMINAL_IDLE_S})
            if rest == "/diagnostics" and m == "POST":
                self.require_perm(c, "host.manage")
                return self.send_json(200, run_host_diagnostics(
                    c, user, hid, self.client_ip()))
            if rest == "/diagnostics" and m == "GET":
                self.require_perm(c, "host.manage")
                rows = c.execute(
                    "SELECT * FROM host_diagnostics WHERE host_id=? "
                    "ORDER BY id DESC LIMIT 50", (hid,)).fetchall()
                return self.send_json(200, {"runs": [
                    host_diagnostic_public(r) for r in rows]})
            diag = re.match(r"^/diagnostics/(\d+)(/export)?$", rest)
            if diag and m == "GET":
                self.require_perm(c, "host.manage")
                row = c.execute(
                    "SELECT * FROM host_diagnostics WHERE id=? AND "
                    "host_id=?", (int(diag.group(1)), hid)).fetchone()
                if not row:
                    raise ApiError(404, "Diagnostics run not found")
                run = host_diagnostic_public(row, full=True)
                if diag.group(2):
                    fmt = params.get("format", "txt")
                    stamp = datetime.now(timezone.utc).strftime(
                        "%Y%m%d-%H%M%S")
                    if fmt == "json":
                        return self.send_bytes(
                            200, json.dumps(run, indent=2),
                            "application/json", {"Content-Disposition":
                            f'attachment; filename="mosvm-diagnostics-'
                            f'{hid}-{stamp}.json"'})
                    return self.send_bytes(
                        200, diagnostics_export_text(run), "text/plain",
                        {"Content-Disposition":
                         f'attachment; filename="mosvm-diagnostics-'
                         f'{hid}-{stamp}.txt"'})
                return self.send_json(200, {"run": run})
            if rest == "/terminal/sessions" and m == "GET":
                self.require_perm(c, "host.manage")
                rows = c.execute(
                    "SELECT * FROM host_terminal_sessions WHERE host_id=? "
                    "ORDER BY id DESC LIMIT 50", (hid,)).fetchall()
                return self.send_json(200, {"sessions": [dict(r)
                                                          for r in rows]})
            if rest == "/service-action" and m == "POST":
                self.require_perm(c, "host.manage")
                if not body.get("confirm"):
                    raise ApiError(400, "Service actions need "
                                        "confirm=true")
                return self.send_json(200, execute_host_service_action(
                    c, user, hid, str(body.get("action") or ""),
                    self.client_ip()))
            if rest == "/power" and m == "POST":
                self.require_perm(c, "host.manage")
                row, action, clean, reason = validate_host_power(
                    c, hid, body)
                running = [v["name"] for v in host_running_vms(c, hid)]
                if body.get("dry_run"):
                    return self.send_json(200, execute_host_power(
                        c, user, hid, action, clean, reason,
                        self.client_ip(), dry_run=True))
                if body.get("require_approval", True):
                    payload = {"host_id": hid,
                               "host_name": host_display_name(row),
                               "action": action,
                               "clean_shutdown_vms": clean,
                               "reason": reason}
                    approval_id, created = create_approval(
                        c, user, "host_power", None, action, payload,
                        self.client_ip())
                    audit(c, user["username"], "host.power.request",
                          host_display_name(row),
                          f"{action} requested, approval {approval_id}"
                          + (" (already pending)" if not created else ""),
                          self.client_ip())
                    c.commit()
                    return self.send_json(200, {
                        "ok": True, "approval_required": True,
                        "approval_id": approval_id,
                        "running_vms": running,
                        "message": f"Host {action} sent to Approvals — "
                                   "nothing has been executed yet"})
                return self.send_json(200, execute_host_power(
                    c, user, hid, action, clean, reason,
                    self.client_ip()))
            raise ApiError(404, "Not found")
        # ---- 1.2.0: templates / history / networks
        if path == "/api/templates" and m == "GET":
            self.require_perm(c, "vms.view")
            rows = c.execute("SELECT * FROM vms WHERE template=1 "
                             "ORDER BY name COLLATE NOCASE").fetchall()
            return self.send_json(200, {"templates":
                [public_vm(c, user, r) for r in rows]})
        tpl = re.match(r"^/api/templates/(\d+)/deploy$", path)
        if tpl and m == "POST":
            self.require_perm(c, "vms.provision")
            source = self.get_vm(c, int(tpl.group(1)))
            spec = validate_template_deploy(body, dict(source))
            result = execute_clone(
                c, user, source, spec["name"], spec["mode"], None,
                folder=spec["folder"], tags=spec["tags"],
                ip=self.client_ip(), deploy_notes=spec["deploy_notes"],
                network=spec.get("network"), vmnet=spec.get("vmnet", ""))
            audit(c, user["username"], "template.deploy", spec["name"],
                  f"deployed from template {source['name']} "
                  f"({spec['mode']})"
                  + ("; customisation notes stored"
                     if spec["deploy_notes"] else ""), self.client_ip())
            c.commit()
            if spec["start_after"]:
                fresh = self.get_vm(c, result["vm"]["id"])
                execute_vm_action(c, user, fresh, "start",
                                  self.client_ip())
                result["vm"] = public_vm(c, user, self.get_vm(c, fresh["id"]))
                result["message"] += "; started"
            return self.send_json(200, result)
        if path == "/api/history" and m == "GET":
            self.require_perm(c, "vms.view")
            hours = _int_range(params.get("hours", 24), 1, 24 * 31, "hours")
            hid = int(params["host_id"]) if params.get("host_id") else \
                (get_host(c)["id"] if get_host(c) else 1)
            vm_id = int(params["vm_id"]) if params.get("vm_id") else None
            trends = host_trends(c)
            return self.send_json(200, {
                "host_id": hid, "vm_id": vm_id, "hours": hours,
                "host_samples": history_series(c, host_id=hid, hours=hours),
                "vm_samples": history_series(c, vm_id=vm_id, hours=hours)
                              if vm_id else [],
                "trend": trends.get(hid),
                "trend_text": trend_text(trends.get(hid)),
                "settings": app_settings(c)})
        if path == "/api/networks" and m == "GET":
            self.require_perm(c, "vms.view")
            view = build_vswitch_view(
                c, int(params["host_id"]) if params.get("host_id")
                and params["host_id"].isdigit() else None)
            # Back-compat grouping for older clients.
            view["networks"] = [
                {"label": s["label"], "vms": [
                    {**v, "host_id": s["host_id"]}
                    for v in s["vms"]]} for s in view["switches"]]
            return self.send_json(200, view)
        if path == "/api/networks/discover" and m == "POST":
            self.require_perm(c, "host.manage")
            results = discover_vswitches(
                c, user,
                int(body["host_id"]) if body.get("host_id") else None,
                ip=self.client_ip())
            return self.send_json(200, {"ok": True, "results": results,
                                        **build_vswitch_view(c)})
        if path == "/api/networks/label" and m == "POST":
            self.require_perm(c, "host.manage")
            host_id = int(body.get("host_id") or 1)
            vmnet = _int_range(body.get("vmnet"), 0, 255, "vmnet")
            label = str(body.get("label") or "").strip()[:80]
            notes = str(body.get("notes") or "").strip()[:500]
            c.execute(
                "INSERT INTO vswitch_labels(host_id,vmnet,label,notes,"
                "updated_by,updated_at) VALUES(?,?,?,?,?,?) "
                "ON CONFLICT(host_id,vmnet) DO UPDATE SET "
                "label=excluded.label,notes=excluded.notes,"
                "updated_by=excluded.updated_by,"
                "updated_at=excluded.updated_at",
                (host_id, vmnet, label, notes, user["username"],
                 now_iso()))
            audit(c, user["username"], "vswitch.label",
                  f"VMnet{vmnet}",
                  f"label set in MosVM only: {label or '(cleared)'}",
                  self.client_ip())
            c.commit()
            return self.send_json(200, {"ok": True,
                                        **build_vswitch_view(c)})
        if path == "/api/networks/export" and m == "GET":
            self.require_perm(c, "vms.view")
            view = build_vswitch_view(c)
            if params.get("format") == "json":
                return self.send_bytes(
                    200, json.dumps(view, indent=2), "application/json",
                    {"Content-Disposition":
                     'attachment; filename="mosvm-vswitches.json"'})
            return self.send_bytes(
                200, vswitch_export_csv(view), "text/csv",
                {"Content-Disposition":
                 'attachment; filename="mosvm-vswitches.csv"'})
        if path == "/api/autostart" and m == "GET":
            self.require_perm(c, "vms.view")
            out = []
            for h in list_hosts(c):
                out.append({"host_id": h["id"],
                            "host_name": h["name"] or h["address"],
                            "autostart_on_boot": bool(h["autostart_on_boot"]),
                            "vms": [public_vm(c, user, v) for v in
                                    autostart_vms(c, h["id"])]})
            return self.send_json(200, {"autostart": out})

        # ---- schedules (1.1.0)
        if path == "/api/schedules" and m == "GET":
            self.require_perm(c, "vms.view")
            rows = c.execute("SELECT * FROM schedules ORDER BY name "
                             "COLLATE NOCASE").fetchall()
            return self.send_json(200, {"schedules":
                                        [schedule_public(r) for r in rows]})
        if path == "/api/schedules" and m == "POST":
            self.require_perm(c, "automation.manage")
            return self.api_schedule_create(c, user, body)
        if path == "/api/schedules/runs" and m == "GET":
            self.require_perm(c, "vms.view")
            where, args = build_filter_where(params, run_filter_spec())
            page, per = parse_pagination(params, 100)
            rows, meta = paged(c, "SELECT * FROM schedule_runs", where,
                               args, "id DESC", page, per)
            return self.send_json(200, {"runs": [dict(r) for r in rows],
                                        **meta})
        sched_match = re.match(r"^/api/schedules/(\d+)(/run)?$", path)
        if sched_match:
            sid = int(sched_match.group(1))
            if sched_match.group(2) and m == "POST":
                self.require_perm(c, "automation.manage")
                row = c.execute("SELECT * FROM schedules WHERE id=?",
                                (sid,)).fetchone()
                if not row:
                    raise ApiError(404, "Schedule not found")
                return self.send_json(200, run_schedule(
                    c, row, user, trigger="manual", ip=self.client_ip()))
            if m == "PATCH":
                self.require_perm(c, "automation.manage")
                return self.api_schedule_update(c, user, sid, body)
            if m == "DELETE":
                self.require_perm(c, "automation.manage")
                row = c.execute("SELECT * FROM schedules WHERE id=?",
                                (sid,)).fetchone()
                c.execute("DELETE FROM schedules WHERE id=?", (sid,))
                audit(c, user["username"], "schedule.delete",
                      row["name"] if row else str(sid), "",
                      self.client_ip())
                c.commit()
                return self.send_json(200, {"ok": True})

        # ---- snapshot policies (1.1.0)
        if path == "/api/snapshot-policies" and m == "GET":
            self.require_perm(c, "vms.view")
            rows = c.execute("SELECT * FROM snapshot_policies ORDER BY name "
                             "COLLATE NOCASE").fetchall()
            return self.send_json(200, {"policies":
                                        [policy_public(r) for r in rows]})
        if path == "/api/snapshot-policies" and m == "POST":
            self.require_perm(c, "automation.manage")
            return self.api_policy_create(c, user, body)
        if path == "/api/snapshot-policies/runs" and m == "GET":
            self.require_perm(c, "vms.view")
            where, args = build_filter_where(params, run_filter_spec())
            page, per = parse_pagination(params, 100)
            rows, meta = paged(c, "SELECT * FROM policy_runs", where,
                               args, "id DESC", page, per)
            return self.send_json(200, {"runs": [dict(r) for r in rows],
                                        **meta})
        pol_match = re.match(r"^/api/snapshot-policies/(\d+)(/(run|dry-run))?$",
                             path)
        if pol_match:
            pid = int(pol_match.group(1))
            if pol_match.group(2) and m == "POST":
                self.require_perm(c, "automation.manage")
                row = c.execute("SELECT * FROM snapshot_policies WHERE id=?",
                                (pid,)).fetchone()
                if not row:
                    raise ApiError(404, "Snapshot policy not found")
                dry = pol_match.group(3) == "dry-run" or bool(body.get("dry_run"))
                return self.send_json(200, run_snapshot_policy(
                    c, row, user, dry_run=dry, ip=self.client_ip()))
            if m == "PATCH":
                self.require_perm(c, "automation.manage")
                return self.api_policy_update(c, user, pid, body)
            if m == "DELETE":
                self.require_perm(c, "automation.manage")
                row = c.execute("SELECT * FROM snapshot_policies WHERE id=?",
                                (pid,)).fetchone()
                c.execute("DELETE FROM snapshot_policies WHERE id=?", (pid,))
                audit(c, user["username"], "policy.delete",
                      row["name"] if row else str(pid),
                      "policy removed; its snapshots are left in place",
                      self.client_ip())
                c.commit()
                return self.send_json(200, {"ok": True})

        # ---- alerts (1.1.0)
        if path == "/api/alerts" and m == "GET":
            self.require_perm(c, "alerts.view")
            evaluate_alerts(c)
            status = params.get("status", "open")
            where, args = build_filter_where(params, alert_filter_spec())
            if status == "open":
                where.append("al.status IN ('active','acked','snoozed')")
            elif status != "all":
                where.append("al.status=?")
                args.append(status)
            page, per = parse_pagination(params, 100)
            rows, meta = paged(
                c, "SELECT al.* FROM alerts al "
                   "LEFT JOIN vms v ON v.id=al.vm_id",
                where, args,
                "CASE al.severity WHEN 'critical' THEN 0 ELSE 1 END, "
                "al.id DESC", page, per)
            return self.send_json(200, {
                "alerts": [alert_public(r) for r in rows],
                "settings": alert_settings(c), **meta})
        if path == "/api/alerts/settings" and m == "POST":
            self.require_perm(c, "alerts.manage")
            return self.api_alert_settings_save(c, user, body)
        if path in ("/api/alerts/test-email", "/api/alerts/test-webhook") \
                and m == "POST":
            self.require_perm(c, "alerts.manage")
            return self.api_alert_test(c, user, path.endswith("test-email"))
        alert_match = re.match(r"^/api/alerts/(\d+)/(ack|snooze|resolve)$",
                               path)
        if alert_match and m == "POST":
            self.require_perm(c, "alerts.view")
            aid, verb = int(alert_match.group(1)), alert_match.group(2)
            row = c.execute("SELECT * FROM alerts WHERE id=?",
                            (aid,)).fetchone()
            if not row:
                raise ApiError(404, "Alert not found")
            if verb == "ack":
                c.execute("UPDATE alerts SET status='acked',acked_by=?,"
                          "acked_at=? WHERE id=?",
                          (user["username"], now_iso(), aid))
            elif verb == "snooze":
                hours = _int_range(body.get("hours", 4), 1, 720, "hours")
                until = (datetime.now(timezone.utc)
                         + timedelta(hours=hours)).isoformat(
                             timespec="seconds")
                c.execute("UPDATE alerts SET status='snoozed',"
                          "snoozed_until=? WHERE id=?", (until, aid))
            else:
                c.execute("UPDATE alerts SET status='resolved',"
                          "resolved_at=? WHERE id=?", (now_iso(), aid))
            audit(c, user["username"], f"alert.{verb}", row["title"], "",
                  self.client_ip())
            c.commit()
            fresh = c.execute("SELECT * FROM alerts WHERE id=?",
                              (aid,)).fetchone()
            return self.send_json(200, {"ok": True,
                                        "alert": alert_public(fresh)})


        if path == "/api/vms" and m == "POST":
            self.require_perm(c, "vms.provision")
            return self.api_vm_create(c, user, body)
        if path == "/api/vms/bulk-action" and m == "POST":
            self.require_perm(c, "vms.operate")
            return self.api_vm_bulk(c, user, body)

        vm_match = re.match(r"^/api/vms/(\d+)(/.*)?$", path)
        if vm_match:
            vm_id, rest = int(vm_match.group(1)), vm_match.group(2) or ""
            return self.api_vm_routes(c, user, vm_id, rest, params, body)

        if path == "/api/users" and m == "GET":
            self.require_perm(c, "users.manage")
            rows = c.execute("SELECT * FROM users ORDER BY username").fetchall()
            return self.send_json(200, {"users": [public_user(dict(r)) for r in rows]})
        if path == "/api/users" and m == "POST":
            self.require_perm(c, "users.manage")
            return self.api_user_create(c, user, body)
        user_match = re.match(r"^/api/users/(\d+)$", path)
        if user_match and m in ("PATCH", "DELETE"):
            self.require_perm(c, "users.manage")
            return self.api_user_modify(c, user, int(user_match.group(1)), body)

        if path == "/api/approvals" and m == "GET":
            self.require_perm(c, "approvals.view")
            status = params.get("status", "pending")
            if status == "all":
                rows = c.execute("SELECT * FROM approvals ORDER BY id DESC "
                                 "LIMIT 200").fetchall()
            else:
                rows = c.execute("SELECT * FROM approvals WHERE status=? "
                                 "ORDER BY id DESC LIMIT 200", (status,)).fetchall()
            return self.send_json(200, {"approvals": [approval_public(r) for r in rows]})
        appr = re.match(r"^/api/approvals/(\d+)/(approve|reject)$", path)
        if appr and m == "POST":
            self.require_perm(c, "approvals.approve")
            return self.api_approval_decide(c, user, int(appr.group(1)),
                                            appr.group(2), body)

        task_clear = re.match(r"^/api/tasks/(\d+)/clear-stale$", path)
        if task_clear and m == "POST":
            self.require_perm(c, "host.manage")
            row = c.execute("SELECT * FROM tasks WHERE id=?",
                            (int(task_clear.group(1)),)).fetchone()
            if not row:
                raise ApiError(404, "Task not found")
            if row["status"] not in ("running", "queued"):
                raise ApiError(409, "Task is not running — nothing to clear")
            msg = clear_stale_task(c, row, user["username"],
                                   self.client_ip(), "cleared by admin")
            fresh = c.execute("SELECT * FROM tasks WHERE id=?",
                              (row["id"],)).fetchone()
            return self.send_json(200, {"ok": True, "message": msg,
                                        "task": task_public(fresh)})
        if path == "/api/running-operations" and m == "GET":
            return self.send_json(200, running_operations(c, user))
        if path == "/api/tasks" and m == "GET":
            try:
                reconcile_stale_tasks(c)
            except Exception:
                pass
            where, args = build_filter_where(params, task_filter_spec())
            if params.get("action"):
                where.append("(t.action LIKE ? OR t.kind LIKE ?)")
                args += [_like(params["action"])] * 2
            page, per = parse_pagination(params, 100)
            rows, meta = paged(
                c, "SELECT t.* FROM tasks t "
                   "LEFT JOIN vms v ON v.id=t.vm_id",
                where, args, "t.id DESC", page, per)
            return self.send_json(200, {
                "tasks": [task_public(r) for r in rows], **meta})

        if path in ("/api/audit", "/api/audit.csv") and m == "GET":
            self.require_perm(c, "audit.view")
            return self.api_audit(c, params, csv_out=(path.endswith(".csv")))

        if path == "/api/reports/preview" and m == "POST":
            self.require_perm(c, "reports.view")
            report = self.make_report(c, user, body.get("template", "inventory"),
                                      body.get("filters") or {},
                                      body.get("options"))
            audit(c, user["username"], "report.preview", report["template"],
                  f"{len(report['rows'])} rows", self.client_ip())
            return self.send_json(200, report)
        if path == "/api/reports/export" and m == "GET":
            self.require_perm(c, "reports.export")
            return self.api_report_export(c, user, params)
        if path == "/api/reports/definitions" and m == "GET":
            self.require_perm(c, "reports.view")
            if "settings.manage" in role_permissions(user["role"]):
                rows = c.execute("SELECT * FROM report_definitions "
                                 "ORDER BY name").fetchall()
            else:
                rows = c.execute(
                    "SELECT * FROM report_definitions WHERE created_by IN "
                    "('',?) ORDER BY name", (user["username"],)).fetchall()
            return self.send_json(200, {"definitions": [self.definition_public(r)
                                                        for r in rows]})
        if path == "/api/reports/definitions" and m == "POST":
            self.require_perm(c, "reports.view")
            return self.api_definition_create(c, user, body)
        if path == "/api/reports/runs" and m == "GET":
            self.require_perm(c, "reports.view")
            where, args = build_filter_where(params, run_filter_spec(
                ts_col="created_at", q_cols=("template", "status")))
            if params.get("action"):
                where.append("template LIKE ?")
                args.append(_like(params["action"]))
            page, per = parse_pagination(params, 100)
            rows, meta = paged(c, "SELECT * FROM report_runs", where,
                               args, "id DESC", page, per)
            return self.send_json(200, {"runs": [dict(r) for r in rows],
                                        **meta})
        defn = re.match(r"^/api/reports/definitions/(\d+)(/run)?$", path)
        if defn and m == "DELETE" and not defn.group(2):
            self.require_perm(c, "reports.view")
            if "settings.manage" in role_permissions(user["role"]):
                c.execute("DELETE FROM report_definitions WHERE id=?",
                          (int(defn.group(1)),))
            else:
                c.execute("DELETE FROM report_definitions WHERE id=? "
                          "AND created_by IN ('',?)",
                          (int(defn.group(1)), user["username"]))
            audit(c, user["username"], "report.definition.delete",
                  defn.group(1), "", self.client_ip())
            return self.send_json(200, {"ok": True})
        if defn and m == "POST" and defn.group(2):
            self.require_perm(c, "reports.view")
            return self.api_definition_run(c, user, int(defn.group(1)))


        # ---- Telegram notifications, per user (1.4.8)
        if path == "/api/pwa" and m == "GET":
            pub, _pem = pwa_vapid_keys(c)
            rows = c.execute(
                "SELECT id,endpoint,user_agent,enabled,created_at,"
                "last_sent,last_status FROM pwa_push_subscriptions "
                "WHERE user_id=? ORDER BY id", (user["id"],)).fetchall()
            return self.send_json(200, {
                "version": VERSION, "vapid_public_key": pub,
                "push_default": "off",
                "note": ("Push is optional and off until you opt in on "
                         "this device. Telegram remains the primary "
                         "alert channel."),
                "subscriptions": [dict(r) for r in rows]})
        if path == "/api/pwa/push/subscribe" and m == "POST":
            endpoint = str(body.get("endpoint") or "").strip()
            keys = body.get("keys") or {}
            if not endpoint.startswith("https://") or len(endpoint) > 2000:
                return self.error(400, "A valid https push endpoint is required")
            c.execute(
                "INSERT INTO pwa_push_subscriptions(user_id,endpoint,"
                "p256dh,auth,user_agent,enabled,created_at) "
                "VALUES(?,?,?,?,?,1,?) ON CONFLICT(endpoint) DO UPDATE SET "
                "user_id=excluded.user_id,p256dh=excluded.p256dh,"
                "auth=excluded.auth,user_agent=excluded.user_agent,enabled=1",
                (user["id"], endpoint,
                 str(keys.get("p256dh") or "")[:500],
                 str(keys.get("auth") or "")[:500],
                 str(body.get("user_agent") or "")[:300], now_iso()))
            audit(c, user["username"], "pwa.push.subscribe", "",
                  "push opt-in on this device", self.client_ip())
            return self.send_json(200, {"message":
                "Push enabled on this device. Telegram remains primary."})
        if path == "/api/pwa/push/unsubscribe" and m == "POST":
            endpoint = str(body.get("endpoint") or "").strip()
            c.execute("DELETE FROM pwa_push_subscriptions "
                      "WHERE user_id=? AND endpoint=?",
                      (user["id"], endpoint))
            audit(c, user["username"], "pwa.push.unsubscribe", "",
                  "push opt-out on this device", self.client_ip())
            return self.send_json(200, {"message":
                "Push disabled on this device."})
        if path == "/api/pwa/push/test" and m == "POST":
            sent, total = pwa_push_user(c, user["id"])
            audit(c, user["username"], "pwa.push.test", "",
                  f"sent {sent}/{total}", self.client_ip())
            if not total:
                return self.error(400, "No push subscription on this "
                    "account yet — enable push on this device first.")
            return self.send_json(200, {"message":
                f"Test push sent to {sent} of {total} device(s).",
                "sent": sent, "total": total})
        if path == "/api/telegram" and m == "GET":
            st = c.execute("SELECT * FROM telegram_settings WHERE user_id=?",
                           (user["id"],)).fetchone()
            rules = c.execute("SELECT * FROM telegram_rules WHERE user_id=? "
                              "ORDER BY name", (user["id"],)).fetchall()
            hist = c.execute("SELECT * FROM telegram_history WHERE user_id=? "
                             "ORDER BY id DESC LIMIT 50",
                             (user["id"],)).fetchall()
            return self.send_json(200, {
                "global_enabled": telegram_global_enabled(c),
                "can_admin": "settings.manage" in role_permissions(user["role"]),
                "triggers": list(TELEGRAM_TRIGGERS),
                "settings": {
                    "enabled": bool(st["enabled"]) if st else False,
                    "has_token": bool(st and st["bot_token_enc"]),
                    "chat_id": st["chat_id"] if st else "",
                    "quiet_start": st["quiet_start"] if st else "",
                    "quiet_end": st["quiet_end"] if st else ""},
                "rules": [dict(r) for r in rules],
                "history": [dict(r) for r in hist]})
        if path == "/api/telegram/settings" and m == "POST":
            st = c.execute("SELECT * FROM telegram_settings WHERE user_id=?",
                           (user["id"],)).fetchone()
            token_enc = st["bot_token_enc"] if st else ""
            if body.get("clear_token"):
                token_enc = ""
            elif str(body.get("bot_token") or "").strip():
                token_enc = encrypt_secret(str(body["bot_token"]).strip())
            for f in ("quiet_start", "quiet_end"):
                v = str(body.get(f) or "")
                if v and not re.match(r"^([01]\d|2[0-3]):[0-5]\d$", v):
                    raise ApiError(400, f"{f} must be HH:MM")
            c.execute(
                "INSERT INTO telegram_settings(user_id,enabled,bot_token_enc,"
                "chat_id,quiet_start,quiet_end,updated_at) VALUES(?,?,?,?,?,?,?) "
                "ON CONFLICT(user_id) DO UPDATE SET enabled=excluded.enabled,"
                "bot_token_enc=excluded.bot_token_enc,chat_id=excluded.chat_id,"
                "quiet_start=excluded.quiet_start,quiet_end=excluded.quiet_end,"
                "updated_at=excluded.updated_at",
                (user["id"], 1 if body.get("enabled") else 0, token_enc,
                 str(body.get("chat_id") or "").strip(),
                 str(body.get("quiet_start") or ""),
                 str(body.get("quiet_end") or ""), now_iso()))
            audit(c, user["username"], "telegram.settings", user["username"],
                  f"enabled={bool(body.get('enabled'))} "
                  f"token={'set' if token_enc else 'none'}", self.client_ip())
            c.commit()
            return self.send_json(200, {"ok": True,
                "message": "Telegram settings saved (token is write-only)"})
        if path == "/api/telegram/test" and m == "POST":
            st = c.execute("SELECT * FROM telegram_settings WHERE user_id=?",
                           (user["id"],)).fetchone()
            if not st or not st["bot_token_enc"] or not st["chat_id"]:
                raise ApiError(400, "Save your bot token and chat ID first")
            telegram_send(decrypt_secret(st["bot_token_enc"]), st["chat_id"],
                          "🔔 MosVM test notification for "
                          + user["username"])
            c.execute("INSERT INTO telegram_history(user_id,rule_id,event_key,"
                      "title,detail,status,sent_at) VALUES(?,NULL,'test',"
                      "'Test notification','','sent',?)",
                      (user["id"], now_iso()))
            c.commit()
            return self.send_json(200, {"ok": True,
                                        "message": "Test message sent"})
        if path == "/api/telegram/global" and m == "POST":
            self.require_perm(c, "settings.manage")
            set_setting(c, "telegram_global_enabled",
                        "1" if body.get("enabled") else "0")
            audit(c, user["username"], "telegram.global", "",
                  f"enabled={bool(body.get('enabled'))}", self.client_ip())
            c.commit()
            return self.send_json(200, {"ok": True,
                "global_enabled": telegram_global_enabled(c)})
        if path == "/api/telegram/preview" and m == "POST":
            event = {"title": "VM web-01 stopped unexpectedly",
                     "detail": "Example event", "vm_name": "web-01",
                     "host_name": "demo-host", "severity": "warning",
                     "action": "vm.stop", "username": user["username"],
                     "time": now_iso()}
            return self.send_json(200, {"preview":
                render_telegram_template(str(body.get("template") or ""), event)})
        if path == "/api/telegram/rules" and m == "POST":
            trigger = str(body.get("trigger_kind") or "alert")
            if trigger not in TELEGRAM_TRIGGERS:
                raise ApiError(400, "Unknown trigger")
            pattern = str(body.get("pattern") or "")
            if pattern:
                try:
                    re.compile(pattern)
                except re.error as exc:
                    raise ApiError(400, f"Invalid regex: {exc}")
            cur = c.execute(
                "INSERT INTO telegram_rules(user_id,name,enabled,trigger_kind,"
                "severity_min,vm_filter,folder,host_id,owner,pattern,"
                "cooldown_min,template,created_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (user["id"], str(body.get("name") or trigger),
                 1 if body.get("enabled", True) else 0, trigger,
                 str(body.get("severity_min") or "warning"),
                 str(body.get("vm_filter") or ""),
                 str(body.get("folder") or ""),
                 int(body["host_id"]) if body.get("host_id") else None,
                 str(body.get("owner") or ""), pattern,
                 max(0, min(10080, int(body.get("cooldown_min") or 30))),
                 str(body.get("template") or ""), now_iso()))
            c.commit()
            return self.send_json(200, {"ok": True, "id": cur.lastrowid})
        tg_rule = re.match(r"^/api/telegram/rules/(\d+)$", path)
        if tg_rule and m in ("PATCH", "DELETE"):
            rid = int(tg_rule.group(1))
            row = c.execute("SELECT * FROM telegram_rules WHERE id=? AND "
                            "user_id=?", (rid, user["id"])).fetchone()
            if not row:
                raise ApiError(404, "Rule not found")
            if m == "DELETE":
                c.execute("DELETE FROM telegram_rules WHERE id=?", (rid,))
            else:
                c.execute("UPDATE telegram_rules SET enabled=? WHERE id=?",
                          (1 if body.get("enabled") else 0, rid))
            c.commit()
            return self.send_json(200, {"ok": True})

        # ---- Patch compliance + cache (1.9.0) ----
        if path == "/api/patch" and m == "GET":
            self.require_perm(c, "patch.view")
            rows = patch_rows(c, params)
            base = patch_proxy_base_url(self.headers.get('Host', ''))
            runs = [patch_run_public(
                        c, r, with_events=(r["status"] == "running"))
                    for r in c.execute(
                        "SELECT * FROM patch_runs ORDER BY id DESC "
                        "LIMIT 50").fetchall()]
            waivers = [dict(r) for r in c.execute(
                "SELECT * FROM patch_waivers WHERE status='active' "
                "ORDER BY expires_at").fetchall()]
            return self.send_json(200, {
                "settings": patch_settings(c), "rows": rows,
                "summary": patch_summary(rows),
                "cache": patch_cache_stats(c), "runs": runs,
                "waivers": waivers, "base_url": base,
                "cache_blocked_hosts": patch_cache_blocked_hosts(c),
                "apt_config": patch_apt_config(base),
                "dnf_config": patch_dnf_config(base),
                "windows_guidance": patch_windows_guidance(base)})
        patch_run_m = re.match(r"^/api/patch/runs/(\d+)(/cancel)?$",
                               path)
        if patch_run_m and ((m == "GET" and not patch_run_m.group(2))
                            or (m == "POST" and patch_run_m.group(2))):
            rid = int(patch_run_m.group(1))
            row = c.execute("SELECT * FROM patch_runs WHERE id=?",
                            (rid,)).fetchone()
            if not row:
                raise ApiError(404, "Patch run not found")
            if m == "GET":
                self.require_perm(c, "patch.view")
                return self.send_json(200, {
                    "run": patch_run_public(c, row, with_events=True)})
            self.require_perm(c, "patch.manage")
            if row["status"] != "running":
                raise ApiError(409, "Patch run is not running")
            if not row["cancel_safe"]:
                raise ApiError(
                    409, "Cancel is not safe at this stage "
                         f"({row['stage'] or 'working'}): interrupting "
                         "snapshot/install/reboot could leave the guest "
                         "half-configured. Wait for a safe stage or "
                         "completion.")
            c.execute("UPDATE patch_runs SET cancel_requested=1,"
                      "updated_at=? WHERE id=?", (now_iso(), rid))
            c.execute(
                "INSERT INTO patch_run_events(run_id,ts,stage,progress,"
                "current_package,message,line) VALUES(?,?,?,?,?,"
                "'Cancellation requested — stopping at the next safe "
                "point','')",
                (rid, now_iso(), row["stage"], row["progress"],
                 row["current_package"]))
            audit(c, user["username"], "patch.cancel", row["vm_name"],
                  f"run {rid} {row['kind']} stage={row['stage']}",
                  self.client_ip())
            c.commit()
            fresh = c.execute("SELECT * FROM patch_runs WHERE id=?",
                              (rid,)).fetchone()
            return self.send_json(200, {
                "ok": True,
                "message": "Cancellation requested — stopping at the "
                           "next safe point",
                "run": patch_run_public(c, fresh, with_events=True)})
        if path == "/api/patch/settings" and m == "POST":
            self.require_perm(c, "patch.manage")
            f = validate_patch_settings(body, patch_settings(c))
            save_patch_settings(c, f)
            if body.get("cache_token") is not None:
                set_setting(c, "patch_cache_token",
                            str(body.get("cache_token") or "")[:200])
            audit(c, user["username"], "patch.settings", "",
                  f"enabled={f['enabled']} schedule={f['schedule_enabled']} "
                  f"remediate={f['remediate_enabled']} "
                  f"cache={f['cache_enabled']} cap={f['cache_cap_mb']}MB",
                  self.client_ip())
            c.commit()
            return self.send_json(200, {"ok": True,
                                        "settings": patch_settings(c)})
        if path == "/api/patch/check" and m == "POST":
            self.require_perm(c, "patch.manage")
            dry = bool(body.get("dry_run"))
            if body.get("all"):
                results = []
                for vm in c.execute("SELECT * FROM vms ORDER BY name"
                                    ).fetchall():
                    results.append({"vm": vm["name"], **{
                        k: v for k, v in execute_patch_check(
                            c, user, vm, dry_run=dry,
                            ip=self.client_ip()).items()
                        if k != "patch"}})
                return self.send_json(200, {"ok": True,
                                            "results": results})
            raise ApiError(400, "Use /api/patch/vms/<id>/check or all=true")
        if path == "/api/patch/cache/allowlist" and m == "POST":
            self.require_perm(c, "patch.manage")
            if body.get("remove"):
                host, allow = remove_patch_cache_allowlist_host(
                    c, body.get("host") or "")
                audit(c, user["username"], "patch.cache.allowlist",
                      host, "removed from patch-cache allowlist",
                      self.client_ip())
                c.commit()
                return self.send_json(200, {
                    "ok": True, "host": host, "removed": True,
                    "cache_allowlist": allow,
                    "cache_blocked_hosts":
                        patch_cache_blocked_hosts(c, allow),
                    "message": f"{host} removed from the "
                               "patch-cache allowlist"})
            host, added, allow = add_patch_cache_allowlist_host(
                c, body.get("host") or body.get("url") or "")
            audit(c, user["username"], "patch.cache.allowlist",
                  host, "added to patch-cache allowlist",
                  self.client_ip())
            c.commit()
            return self.send_json(200, {
                "ok": True, "host": host, "added": added,
                "cache_allowlist": allow,
                "cache_blocked_hosts":
                    patch_cache_blocked_hosts(c, allow),
                "message": f"{host} is now allowed through the "
                           "patch cache — re-run the patch "
                           "(pre-patch snapshot will be reused)"})
        if path == "/api/patch/cache/prefetch" and m == "POST":
            self.require_perm(c, "patch.manage")
            item, hit = patch_cache_fetch(
                c, str(body.get("url") or ""),
                str(body.get("sha256") or ""))
            audit(c, user["username"], "patch.cache.prefetch",
                  item["filename"],
                  f"{item['size_bytes']} bytes sha256={item['sha256'][:16]}… "
                  f"{'cache hit' if hit else 'downloaded'}",
                  self.client_ip())
            c.commit()
            return self.send_json(200, {"ok": True, "item": item,
                                        "cache_hit": hit})
        if path == "/api/patch/cache/prune" and m == "POST":
            self.require_perm(c, "patch.manage")
            removed, freed = patch_cache_prune(
                c, force_all=bool(body.get("all")))
            audit(c, user["username"], "patch.cache.prune", "",
                  f"removed {removed} item(s), freed {freed} bytes",
                  self.client_ip())
            c.commit()
            return self.send_json(200, {"ok": True, "removed": removed,
                                        "freed_bytes": freed,
                                        "cache": patch_cache_stats(c)})
        if path == "/api/patch/waivers" and m == "POST":
            self.require_perm(c, "patch.manage")
            vm = c.execute("SELECT * FROM vms WHERE id=?",
                           (body.get("vm_id"),)).fetchone()
            if not vm:
                raise ApiError(404, "VM not found")
            reason = str(body.get("reason") or "").strip()
            expires = str(body.get("expires_at") or "")
            if not reason or not re.match(r"^\d{4}-\d{2}-\d{2}$", expires):
                raise ApiError(400, "Waiver needs a reason and an "
                                    "expiry date (YYYY-MM-DD)")
            cur = c.execute(
                "INSERT INTO patch_waivers(vm_id,vm_name,reason,"
                "expires_at,status,created_by,approved_by,created_at) "
                "VALUES(?,?,?,?,'active',?,?,?)",
                (vm["id"], vm["name"], reason[:500], expires,
                 user["username"], user["username"], now_iso()))
            audit(c, user["username"], "patch.waiver.create", vm["name"],
                  f"until {expires}: {reason}", self.client_ip())
            c.commit()
            patch_evaluate_alerts(c)
            return self.send_json(200, {"ok": True, "id": cur.lastrowid})
        waiver_m = re.match(r"^/api/patch/waivers/(\d+)$", path)
        if waiver_m and m == "DELETE":
            self.require_perm(c, "patch.manage")
            c.execute("UPDATE patch_waivers SET status='revoked' "
                      "WHERE id=?", (int(waiver_m.group(1)),))
            audit(c, user["username"], "patch.waiver.revoke",
                  waiver_m.group(1), "", self.client_ip())
            c.commit()
            patch_evaluate_alerts(c)
            return self.send_json(200, {"ok": True})
        patch_vm = re.match(
            r"^/api/patch/vms/(\d+)/(check|remediate|rollback)$", path)
        if patch_vm and m == "POST":
            self.require_perm(c, "patch.manage")
            vm = c.execute("SELECT * FROM vms WHERE id=?",
                           (int(patch_vm.group(1)),)).fetchone()
            if not vm:
                raise ApiError(404, "VM not found")
            action = patch_vm.group(2)
            base = patch_proxy_base_url(self.headers.get('Host', ''))
            if action == "check":
                return self.send_json(200, execute_patch_check(
                    c, user, vm, dry_run=bool(body.get("dry_run")),
                    ip=self.client_ip()))
            if action == "remediate":
                return self.send_json(200, execute_patch_remediation(
                    c, user, vm, body, ip=self.client_ip(),
                    base_url=base))
            snap = str(body.get("snapshot_name") or "")
            if not body.get("confirm"):
                raise ApiError(400, "Rollback needs confirm=true; it "
                                    "reverts the VM to the pre-patch "
                                    "snapshot and leaves it stopped")
            result = execute_snapshot_op(c, user, vm, "revert", snap,
                                         self.client_ip())
            audit(c, user["username"], "patch.rollback", vm["name"],
                  f"reverted to {snap}", self.client_ip())
            c.commit()
            return self.send_json(200, {"ok": True, **result,
                "message": f"Rolled back {vm['name']} to {snap}; "
                           "VM is stopped — start it when ready"})

        # ---- Syslog streaming out (1.5.0, admin settings.manage) ----
        if path == "/api/syslog" and m == "GET":
            self.require_perm(c, "settings.manage")
            dests = c.execute("SELECT * FROM syslog_destinations "
                              "ORDER BY name COLLATE NOCASE").fetchall()
            depths = {r[0]: r[1] for r in c.execute(
                "SELECT dest_id,COUNT(*) FROM syslog_queue "
                "GROUP BY dest_id").fetchall()}
            hist = c.execute("SELECT h.*, d.name AS dest_name FROM "
                             "syslog_history h LEFT JOIN "
                             "syslog_destinations d ON d.id=h.dest_id "
                             "ORDER BY h.id DESC LIMIT 50").fetchall()
            return self.send_json(200, {
                "sources": list(SYSLOG_SOURCES),
                "protocols": list(SYSLOG_PROTOCOLS),
                "formats": list(SYSLOG_FORMATS),
                "destinations": [syslog_destination_public(
                    d, depths.get(d["id"], 0)) for d in dests],
                "history": [dict(h) for h in hist]})
        if path == "/api/syslog/destinations" and m == "POST":
            self.require_perm(c, "settings.manage")
            f = validate_syslog_destination(body)
            cur = c.execute(
                "INSERT INTO syslog_destinations(name,enabled,host,port,"
                "protocol,format,facility,severity_min,sources,"
                "action_filter,vm_filter,owner_filter,queue_max,"
                "tls_verify,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (f["name"], f["enabled"], f["host"], f["port"],
                 f["protocol"], f["format"], f["facility"],
                 f["severity_min"], f["sources"], f["action_filter"],
                 f["vm_filter"], f["owner_filter"], f["queue_max"],
                 f["tls_verify"], now_iso(), now_iso()))
            audit(c, user["username"], "syslog.destination.create",
                  f["name"], f"{f['protocol']}://{f['host']}:{f['port']} "
                  f"{f['format']} enabled={bool(f['enabled'])}",
                  self.client_ip())
            c.commit()
            return self.send_json(200, {"ok": True, "id": cur.lastrowid,
                "message": "Syslog destination added"
                           + ("" if f["enabled"] else " (disabled)")})
        if path == "/api/syslog/preview" and m == "POST":
            self.require_perm(c, "settings.manage")
            f = validate_syslog_destination(
                {**body, "name": body.get("name") or "preview",
                 "host": body.get("host") or "syslog.example.com"})
            event = {"source": "alert", "tags": ["alert", "host_vm"],
                     "title": "VM web-01 stopped unexpectedly",
                     "detail": "Example event", "action": "vm_down",
                     "username": user["username"], "vm_id": 1,
                     "vm_name": "web-01", "folder": "Active",
                     "owner": "ops", "host_id": 1, "host_name": "demo-host",
                     "severity": "critical",
                     "event_key": "alert:vm_down:1"}
            return self.send_json(200, {"preview":
                                        format_syslog(f, event)})
        sl_dest = re.match(r"^/api/syslog/destinations/(\d+)(/test)?$", path)
        if sl_dest and m in ("POST", "PATCH", "DELETE"):
            self.require_perm(c, "settings.manage")
            did = int(sl_dest.group(1))
            row = c.execute("SELECT * FROM syslog_destinations WHERE id=?",
                            (did,)).fetchone()
            if not row:
                raise ApiError(404, "Syslog destination not found")
            if sl_dest.group(2) and m == "POST":
                event = {"source": "test", "tags": ["test"],
                         "title": "MosVM syslog test message",
                         "detail": f"Test from MosVM {VERSION} to "
                                   f"destination {row['name']}",
                         "action": "syslog.test",
                         "username": user["username"],
                         "severity": "info",
                         "event_key": f"syslog-test:{did}"}
                payload = format_syslog(row, event)
                try:
                    send_syslog_payload(row, payload, timeout=8)
                except Exception as exc:
                    err = redact_text(str(exc))[:300]
                    c.execute("UPDATE syslog_destinations SET "
                              "failed_count=failed_count+1,last_error=? "
                              "WHERE id=?", (err, did))
                    c.execute("INSERT INTO syslog_history(dest_id,"
                              "event_key,source,severity,title,status,"
                              "attempts,detail,queued_at) VALUES(?,?,'test',"
                              "'info','MosVM syslog test message','failed',"
                              "1,?,?)", (did, event["event_key"], err,
                                          now_iso()))
                    c.commit()
                    raise ApiError(502, "Syslog test failed: " + err)
                c.execute("UPDATE syslog_destinations SET "
                          "sent_count=sent_count+1,last_sent_at=?,"
                          "last_error='' WHERE id=?", (now_iso(), did))
                c.execute("INSERT INTO syslog_history(dest_id,event_key,"
                          "source,severity,title,status,attempts,queued_at,"
                          "sent_at) VALUES(?,?,'test','info',"
                          "'MosVM syslog test message','sent',1,?,?)",
                          (did, event["event_key"], now_iso(), now_iso()))
                audit(c, user["username"], "syslog.test", row["name"],
                      f"{row['protocol']}://{row['host']}:{row['port']}",
                      self.client_ip())
                c.commit()
                note = (" (UDP has no acknowledgement — check the "
                        "collector received it)"
                        if row["protocol"] == "udp" else "")
                return self.send_json(200, {"ok": True, "payload": payload,
                    "message": "Test message sent" + note})
            if m == "DELETE":
                c.execute("DELETE FROM syslog_queue WHERE dest_id=?", (did,))
                c.execute("DELETE FROM syslog_destinations WHERE id=?",
                          (did,))
                audit(c, user["username"], "syslog.destination.delete",
                      row["name"], "", self.client_ip())
                c.commit()
                return self.send_json(200, {"ok": True})
            f = validate_syslog_destination(body, existing=row)
            c.execute(
                "UPDATE syslog_destinations SET name=?,enabled=?,host=?,"
                "port=?,protocol=?,format=?,facility=?,severity_min=?,"
                "sources=?,action_filter=?,vm_filter=?,owner_filter=?,"
                "queue_max=?,tls_verify=?,updated_at=? WHERE id=?",
                (f["name"], f["enabled"], f["host"], f["port"],
                 f["protocol"], f["format"], f["facility"],
                 f["severity_min"], f["sources"], f["action_filter"],
                 f["vm_filter"], f["owner_filter"], f["queue_max"],
                 f["tls_verify"], now_iso(), did))
            audit(c, user["username"], "syslog.destination.update",
                  f["name"], f"{f['protocol']}://{f['host']}:{f['port']} "
                  f"{f['format']} enabled={bool(f['enabled'])}",
                  self.client_ip())
            c.commit()
            _syslog_wake.set()
            return self.send_json(200, {"ok": True,
                                        "message": "Destination saved"})
        if path == "/api/filter-views" and m == "GET":
            scope = params.get("scope", "")
            rows = c.execute(
                "SELECT * FROM filter_views WHERE user_id=? AND scope=? "
                "ORDER BY name", (user["id"], scope)).fetchall()
            return self.send_json(200, {"views": [
                {"id": r["id"], "name": r["name"], "scope": r["scope"],
                 "filters": json.loads(r["filters_json"] or "{}")}
                for r in rows]})
        if path == "/api/filter-views" and m == "POST":
            name = str(body.get("name") or "").strip()
            scope = str(body.get("scope") or "").strip()
            if not name or not scope:
                raise ApiError(400, "View name and scope are required")
            cur = c.execute(
                "INSERT INTO filter_views(user_id,scope,name,filters_json,"
                "created_at) VALUES(?,?,?,?,?)",
                (user["id"], scope, name,
                 json.dumps(body.get("filters") or {}), now_iso()))
            c.commit()
            return self.send_json(200, {"ok": True, "id": cur.lastrowid})
        fv = re.match(r"^/api/filter-views/(\d+)$", path)
        if fv and m == "DELETE":
            c.execute("DELETE FROM filter_views WHERE id=? AND user_id=?",
                      (int(fv.group(1)), user["id"]))
            c.commit()
            return self.send_json(200, {"ok": True})
        if path == "/api/views" and m == "GET":
            rows = c.execute("SELECT * FROM saved_views WHERE user_id=? "
                             "ORDER BY name", (user["id"],)).fetchall()
            return self.send_json(200, {"views": [
                {"id": r["id"], "name": r["name"],
                 "filters": json.loads(r["filters_json"] or "{}")} for r in rows]})
        if path == "/api/views" and m == "POST":
            name = str(body.get("name") or "").strip()
            if not name:
                raise ApiError(400, "View name is required")
            cur = c.execute("INSERT INTO saved_views(user_id,name,filters_json) "
                            "VALUES(?,?,?)",
                            (user["id"], name, json.dumps(body.get("filters") or {})))
            return self.send_json(200, {"ok": True, "id": cur.lastrowid,
                                        "view": {"id": cur.lastrowid, "name": name,
                                                 "filters": body.get("filters") or {}}})
        view = re.match(r"^/api/views/(\d+)$", path)
        if view and m == "DELETE":
            c.execute("DELETE FROM saved_views WHERE id=? AND user_id=?",
                      (int(view.group(1)), user["id"]))
            return self.send_json(200, {"ok": True})

        if path == "/api/settings" and m == "GET":
            return self.send_json(200, {
                "two_person": get_setting(c, "two_person", "1") == "1",
                "session_hours": int(get_setting(c, "session_hours", "12") or 12),
                "maintenance": maintenance_settings(c),
                "cost": cost_settings(c),
                **app_settings(c)})
        if path == "/api/settings" and m == "POST":
            self.require_perm(c, "settings.manage")
            if "two_person" in body:
                set_setting(c, "two_person", "1" if body["two_person"] else "0")
            if "session_hours" in body:
                set_setting(c, "session_hours",
                            str(_int_range(body["session_hours"], 1, 168,
                                           "session_hours")))
            for key, lo, hi in (("thumb_ttl_s", 10, 3600),
                                ("thumb_refresh_s", 10, 3600),
                                ("history_interval_s", 30, 86400),
                                ("history_retention_days", 1, 365),
                                ("iso_max_gb", 1, 200)):
                if key in body:
                    set_setting(c, key,
                                str(_int_range(body[key], lo, hi, key)))
            audit(c, user["username"], "settings.update", "",
                  "settings updated: " + ",".join(sorted(body.keys())),
                  self.client_ip())
            return self.send_json(200, {"ok": True,
                "two_person": get_setting(c, "two_person", "1") == "1",
                "session_hours": int(get_setting(c, "session_hours", "12") or 12),
                **app_settings(c)})

        if self.api_enterprise(c, user, path, params, body):
            return
        raise ApiError(404, "Not found")

    # -------------------------------------------------- 1.3.0 enterprise
    def api_enterprise(self, c, user, path, params, body):
        """Enterprise routes. Returns True when handled."""
        m = self.command
        ip = self.client_ip()
        # ---- backups
        if path == "/api/backups/jobs" and m == "GET":
            self.require_perm(c, "vms.view")
            rows = c.execute("SELECT * FROM backup_jobs ORDER BY name "
                             "COLLATE NOCASE").fetchall()
            runs = c.execute("SELECT * FROM backup_runs ORDER BY id DESC "
                             "LIMIT 50").fetchall()
            return self.send_json(200, {
                "jobs": [backup_job_public(r) for r in rows],
                "runs": [dict(r) for r in runs]}) or True
        if path == "/api/backups/jobs" and m == "POST":
            self.require_perm(c, "backup.manage")
            spec = validate_backup_job(body)
            if spec["target_type"] == "vm" and not spec["vm_id"]:
                raise ApiError(400, "Select a VM for a VM backup job")
            cur = c.execute(
                "INSERT INTO backup_jobs(name,target_type,target_value,"
                "vm_id,host_id,dest_host_id,dest_path,cron,preset,keep_n,"
                "exclude_vmem,enabled,created_by,created_at,next_run_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (spec["name"], spec["target_type"], spec["target_value"],
                 spec["vm_id"], spec["host_id"], spec["dest_host_id"],
                 spec["dest_path"], spec["cron"], spec["preset"],
                 spec["keep_n"], spec["exclude_vmem"], spec["enabled"],
                 user["username"], now_iso(),
                 cron_next_run(spec["cron"]).isoformat(timespec="seconds")
                 if spec["enabled"] and spec["cron"] else ""))
            audit(c, user["username"], "backup.job.create", spec["name"],
                  f"target={spec['target_type']} dest={spec['dest_path']} "
                  f"keep={spec['keep_n']} cron={spec['cron'] or 'manual'}",
                  ip)
            c.commit()
            row = c.execute("SELECT * FROM backup_jobs WHERE id=?",
                            (cur.lastrowid,)).fetchone()
            return self.send_json(200, {"ok": True,
                "job": backup_job_public(row),
                "message": "Backup job created (nothing runs until its "
                           "schedule or Run now)"}) or True
        job_m = re.match(r"^/api/backups/jobs/(\d+)(/(run|dry-run))?$", path)
        if job_m:
            jid = int(job_m.group(1))
            row = c.execute("SELECT * FROM backup_jobs WHERE id=?",
                            (jid,)).fetchone()
            if not row:
                raise ApiError(404, "Backup job not found")
            if job_m.group(2) and m == "POST":
                self.require_perm(c, "backup.manage")
                dry = job_m.group(3) == "dry-run" or bool(body.get("dry_run"))
                return self.send_json(200, run_backup_job(
                    c, row, user, trigger="manual", dry_run=dry,
                    ip=ip)) or True
            if m == "PATCH":
                self.require_perm(c, "backup.manage")
                spec = validate_backup_job(body, dict(row))
                c.execute(
                    "UPDATE backup_jobs SET name=?,target_type=?,"
                    "target_value=?,vm_id=?,host_id=?,dest_host_id=?,"
                    "dest_path=?,cron=?,preset=?,keep_n=?,exclude_vmem=?,"
                    "enabled=?,next_run_at=? WHERE id=?",
                    (spec["name"], spec["target_type"],
                     spec["target_value"], spec["vm_id"], spec["host_id"],
                     spec["dest_host_id"], spec["dest_path"], spec["cron"],
                     spec["preset"], spec["keep_n"], spec["exclude_vmem"],
                     spec["enabled"],
                     cron_next_run(spec["cron"]).isoformat(
                         timespec="seconds")
                     if spec["enabled"] and spec["cron"] else "", jid))
                audit(c, user["username"], "backup.job.update",
                      spec["name"], "job updated", ip)
                c.commit()
                fresh = c.execute("SELECT * FROM backup_jobs WHERE id=?",
                                  (jid,)).fetchone()
                return self.send_json(200, {"ok": True,
                    "job": backup_job_public(fresh)}) or True
            if m == "DELETE":
                self.require_perm(c, "backup.manage")
                c.execute("DELETE FROM backup_jobs WHERE id=?", (jid,))
                audit(c, user["username"], "backup.job.delete",
                      row["name"], "job removed; backup sets left in place",
                      ip)
                c.commit()
                return self.send_json(200, {"ok": True,
                    "message": "Backup job deleted; existing backup "
                               "sets were left in place"}) or True
        if path == "/api/backups" and m == "GET":
            self.require_perm(c, "vms.view")
            q = f"%{params.get('q', '')}%"
            rows = c.execute(
                "SELECT * FROM backups WHERE (vm_name LIKE ? OR "
                "dest_path LIKE ?) ORDER BY id DESC LIMIT 300",
                (q, q)).fetchall()
            return self.send_json(200, {
                "backups": [backup_public(r) for r in rows]}) or True
        if path == "/api/backups/runs" and m == "GET":
            self.require_perm(c, "vms.view")
            where, args = build_filter_where(params, run_filter_spec())
            page, per = parse_pagination(params, 100)
            rows, meta = paged(c, "SELECT * FROM backup_runs", where,
                               args, "id DESC", page, per)
            return self.send_json(200, {"runs": [dict(r) for r in rows],
                                        **meta}) or True
        if path == "/api/backups/tools" and m == "GET":
            self.require_perm(c, "vms.view")
            hid = int(params["host_id"]) if params.get("host_id") else None
            row, cfg = require_host(c, hid)
            client, _fp = ssh_connect(cfg)
            try:
                tools = detect_host_tools(client)
            finally:
                client.close()
            return self.send_json(200, {"ok": True, "host_id": row["id"],
                                        "tools": tools}) or True
        restore_m = re.match(r"^/api/backups/(\d+)/restore$", path)
        if restore_m and m == "POST":
            self.require_perm(c, "backup.manage")
            backup = c.execute("SELECT * FROM backups WHERE id=?",
                               (int(restore_m.group(1)),)).fetchone()
            if not backup or backup["status"] != "complete":
                raise ApiError(404, "Completed backup not found")
            new_name = str(body.get("name") or
                           (backup["vm_name"] + " restored")).strip()
            dest_folder = str(body.get("dest_folder") or "")
            if not dest_folder:
                _row, cfg = require_host(
                    c, backup["dest_host_id"] or backup["host_id"] or 1)
                dest_folder = cfg["vm_folder"]
            if body.get("overwrite_live"):
                if not body.get("confirm"):
                    raise ApiError(400, "Overwriting a live VM needs "
                                        "explicit confirm=true and "
                                        "approval")
                vm = c.execute("SELECT * FROM vms WHERE id=?",
                               (backup["vm_id"],)).fetchone()
                approval_id, _new = create_approval(
                    c, user, "backup_restore", vm, "restore_overwrite",
                    {"backup_id": backup["id"], "name": new_name,
                     "dest_folder": dest_folder}, ip)
                return self.send_json(202, {
                    "ok": True, "approval_required": True,
                    "approval_id": approval_id,
                    "message": "Restoring over a live VM requires "
                               "approval"}) or True
            return self.send_json(200, execute_restore(
                c, user, backup, new_name, dest_folder, ip=ip)) or True
        # ---- maintenance & change windows
        if path == "/api/maintenance" and m == "GET":
            self.require_perm(c, "vms.view")
            windows = []
            for r in c.execute("SELECT * FROM change_windows ORDER BY "
                               "name COLLATE NOCASE").fetchall():
                d = dict(r)
                d["days"] = json.loads(d.pop("days_json") or "[]")
                d["enabled"] = bool(d["enabled"])
                d["in_window_now"] = in_change_window(d, datetime.now())
                windows.append(d)
            return self.send_json(200, {
                "settings": maintenance_settings(c), "windows": windows,
                "status": maintenance_status(c)}) or True
        if path == "/api/maintenance/settings" and m == "POST":
            self.require_perm(c, "maintenance.manage")
            if "mode" in body:
                mode = str(body["mode"]).lower()
                if mode not in ("off", "warn", "block"):
                    raise ApiError(400, "mode must be off, warn or block")
                set_setting(c, "maintenance_mode", mode)
            if "global" in body:
                set_setting(c, "maintenance_global",
                            "1" if body["global"] else "0")
            if "global_reason" in body:
                set_setting(c, "maintenance_global_reason",
                            str(body["global_reason"])[:200])
            if "override_approval" in body:
                set_setting(c, "maintenance_override_approval",
                            "1" if body["override_approval"] else "0")
            audit(c, user["username"], "maintenance.settings", "",
                  "settings updated: " + ",".join(sorted(body.keys())), ip)
            c.commit()
            return self.send_json(200, {"ok": True,
                "settings": maintenance_settings(c),
                "status": maintenance_status(c)}) or True
        if path == "/api/maintenance/flag" and m == "POST":
            self.require_perm(c, "maintenance.manage")
            scope = str(body.get("scope") or "")
            enabled = 1 if body.get("enabled") else 0
            reason = str(body.get("reason") or "")[:200]
            if scope == "global":
                set_setting(c, "maintenance_global", str(enabled))
                set_setting(c, "maintenance_global_reason", reason)
                obj = "global"
            elif scope == "host":
                hid = int(body.get("host_id") or 0)
                if not get_host(c, hid):
                    raise ApiError(404, "Host not found")
                update_host_fields(c, hid, {"maintenance": enabled,
                                            "maintenance_reason": reason})
                obj = f"host {hid}"
            elif scope == "vm":
                vm = self.get_vm(c, int(body.get("vm_id") or 0))
                c.execute("UPDATE vms SET maintenance=?,"
                          "maintenance_reason=? WHERE id=?",
                          (enabled, reason, vm["id"]))
                obj = vm["name"]
            else:
                raise ApiError(400, "scope must be global, host or vm")
            audit(c, user["username"], "maintenance.flag", obj,
                  f"{'on' if enabled else 'off'}: {reason}", ip)
            c.commit()
            return self.send_json(200, {"ok": True,
                "status": maintenance_status(c),
                "message": f"Maintenance {'on' if enabled else 'off'} "
                           f"for {obj}"}) or True
        if path == "/api/maintenance/windows" and m == "POST":
            self.require_perm(c, "maintenance.manage")
            spec = validate_change_window(body)
            cur = c.execute(
                "INSERT INTO change_windows(name,scope,host_id,vm_id,"
                "days_json,start_time,end_time,enabled,created_by,"
                "created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (spec["name"], spec["scope"], spec["host_id"],
                 spec["vm_id"], json.dumps(spec["days"]),
                 spec["start_time"], spec["end_time"], spec["enabled"],
                 user["username"], now_iso()))
            audit(c, user["username"], "maintenance.window.create",
                  spec["name"], f"{spec['scope']} {spec['days']} "
                  f"{spec['start_time']}-{spec['end_time']}", ip)
            c.commit()
            return self.send_json(200, {"ok": True, "id": cur.lastrowid,
                "window": spec}) or True
        win_m = re.match(r"^/api/maintenance/windows/(\d+)$", path)
        if win_m and m in ("PATCH", "DELETE"):
            self.require_perm(c, "maintenance.manage")
            wid = int(win_m.group(1))
            row = c.execute("SELECT * FROM change_windows WHERE id=?",
                            (wid,)).fetchone()
            if not row:
                raise ApiError(404, "Change window not found")
            if m == "DELETE":
                c.execute("DELETE FROM change_windows WHERE id=?", (wid,))
                audit(c, user["username"], "maintenance.window.delete",
                      row["name"], "", ip)
                c.commit()
                return self.send_json(200, {"ok": True}) or True
            spec = validate_change_window(body, dict(row))
            c.execute("UPDATE change_windows SET name=?,scope=?,host_id=?,"
                      "vm_id=?,days_json=?,start_time=?,end_time=?,"
                      "enabled=? WHERE id=?",
                      (spec["name"], spec["scope"], spec["host_id"],
                       spec["vm_id"], json.dumps(spec["days"]),
                       spec["start_time"], spec["end_time"],
                       spec["enabled"], wid))
            audit(c, user["username"], "maintenance.window.update",
                  spec["name"], "", ip)
            c.commit()
            return self.send_json(200, {"ok": True, "window": spec}) or True
        # ---- chargeback
        if path == "/api/chargeback" and m == "GET":
            self.require_perm(c, "reports.view")
            return self.send_json(200, chargeback_report(
                c, user, params.get("group_by", "owner"),
                _int_range(params.get("days", 30), 1, 365, "days"))) or True
        if path == "/api/chargeback/rates" and m == "POST":
            if not ({"settings.manage", "backup.manage"} &
                    set(role_permissions(user["role"]))):
                raise ApiError(403, "Permission required: settings.manage")
            for key, field in (("cost_vcpu_month", "vcpu"),
                               ("cost_ram_gb_month", "ram_gb"),
                               ("cost_disk_gb_month", "disk_gb")):
                if field in body or key in body:
                    try:
                        value = float(body.get(field, body.get(key)))
                    except (TypeError, ValueError):
                        raise ApiError(400, f"{field} rate must be a number")
                    if value < 0 or value > 100000:
                        raise ApiError(400, f"{field} rate out of range")
                    set_setting(c, key, str(value))
            if body.get("currency"):
                cur_code = str(body["currency"]).strip().upper()[:8]
                if not re.match(r"^[A-Z]{3}$", cur_code):
                    raise ApiError(400, "currency must be a 3-letter code")
                set_setting(c, "cost_currency", cur_code)
            audit(c, user["username"], "chargeback.rates", "",
                  json.dumps(cost_settings(c)), ip)
            c.commit()
            return self.send_json(200, {"ok": True,
                                        "rates": cost_settings(c)}) or True
        # ---- API tokens & docs
        if path == "/api/api-tokens" and m == "GET":
            self.require_perm(c, "api.manage")
            rows = c.execute("SELECT * FROM api_tokens ORDER BY id DESC"
                             ).fetchall()
            return self.send_json(200, {"tokens": [
                {k: dict(r).get(k) for k in
                 ("id", "name", "prefix", "scope", "created_by",
                  "created_at", "expires_at", "last_used_at",
                  "use_count", "revoked")} for r in rows]}) or True
        if path == "/api/api-tokens" and m == "POST":
            self.require_perm(c, "api.manage")
            name = str(body.get("name") or "").strip()
            scope = str(body.get("scope") or "read")
            if not name:
                raise ApiError(400, "Token name is required")
            if scope not in API_SCOPES:
                raise ApiError(400, "scope must be read, operate or admin")
            days = body.get("expires_days")
            expires = now_ts() + _int_range(days, 1, 3650,
                                            "expires_days") * 86400 \
                if days else 0
            plain, prefix, digest = generate_api_token()
            cur = c.execute(
                "INSERT INTO api_tokens(name,token_hash,prefix,scope,"
                "user_id,created_by,created_at,expires_at) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (name[:80], digest, prefix, scope, user["id"],
                 user["username"], now_iso(), expires))
            audit(c, user["username"], "api.token.create", name,
                  f"scope={scope} prefix={prefix}", ip)
            c.commit()
            return self.send_json(200, {"ok": True, "id": cur.lastrowid,
                "token": plain, "prefix": prefix, "scope": scope,
                "message": "Copy this token now — it is shown once and "
                           "stored hashed"}) or True
        tok_m = re.match(r"^/api/api-tokens/(\d+)$", path)
        if tok_m and m == "DELETE":
            self.require_perm(c, "api.manage")
            row = c.execute("SELECT * FROM api_tokens WHERE id=?",
                            (int(tok_m.group(1)),)).fetchone()
            c.execute("UPDATE api_tokens SET revoked=1 WHERE id=?",
                      (int(tok_m.group(1)),))
            audit(c, user["username"], "api.token.revoke",
                  row["name"] if row else tok_m.group(1), "", ip)
            c.commit()
            return self.send_json(200, {"ok": True,
                                        "message": "Token revoked"}) or True
        if path == "/api/api-docs" and m == "GET":
            self.require_perm(c, "vms.view")
            return self.send_json(200, {"version": VERSION,
                "auth": "Authorization: Bearer <token> (scoped: read < "
                        "operate < admin; creator role permissions "
                        "also apply; rate limited per token)",
                "endpoints": [
                    {"method": "GET", "path": "/api/v1/status",
                     "scope": "read"},
                    {"method": "GET", "path": "/api/v1/hosts",
                     "scope": "read"},
                    {"method": "GET", "path": "/api/v1/vms",
                     "scope": "read"},
                    {"method": "GET", "path": "/api/v1/vms/{id}",
                     "scope": "read"},
                    {"method": "POST", "path": "/api/v1/vms/{id}/action",
                     "scope": "operate",
                     "body": {"action": "start|shutdown|restart|"
                              "suspend|pause|unpause|hard_off|"
                              "power_cycle",
                              "override_reason": "optional"}},
                    {"method": "GET", "path": "/api/v1/backups",
                     "scope": "read"},
                    {"method": "POST",
                     "path": "/api/v1/backups/jobs/{id}/run",
                     "scope": "operate"},
                    {"method": "GET",
                     "path": "/api/v1/reports/chargeback"
                             "?group_by=owner|folder|host",
                     "scope": "read"},
                    {"method": "GET", "path": "/api/v1/users",
                     "scope": "admin"}],
                "examples": [
                    "curl -H 'Authorization: Bearer mosvm_…' "
                    "http://192.168.1.100:8092/api/v1/vms",
                    "curl -X POST -H 'Authorization: Bearer mosvm_…' "
                    "-H 'Content-Type: application/json' "
                    "-d '{\"action\":\"start\"}' "
                    "http://192.168.1.100:8092/api/v1/vms/1/action"]}) or True
        # ---- webhooks
        if path == "/api/webhooks" and m == "GET":
            self.require_perm(c, "api.manage")
            rows = c.execute("SELECT * FROM webhook_endpoints ORDER BY "
                             "name COLLATE NOCASE").fetchall()
            deliveries = c.execute(
                "SELECT * FROM webhook_deliveries ORDER BY id DESC "
                "LIMIT 50").fetchall()
            return self.send_json(200, {
                "endpoints": [webhook_endpoint_public(r) for r in rows],
                "deliveries": [dict(r) for r in deliveries],
                "events": list(WEBHOOK_EVENTS)}) or True
        if path == "/api/webhooks" and m == "POST":
            self.require_perm(c, "api.manage")
            spec = validate_webhook(body)
            secret = str(body.get("secret") or "") or \
                secrets.token_urlsafe(24)
            cur = c.execute(
                "INSERT INTO webhook_endpoints(name,url,events_json,"
                "secret_enc,enabled,created_by,created_at) "
                "VALUES(?,?,?,?,?,?,?)",
                (spec["name"], spec["url"], json.dumps(spec["events"]),
                 encrypt_secret(secret), spec["enabled"],
                 user["username"], now_iso()))
            audit(c, user["username"], "webhook.create", spec["name"],
                  f"url={spec['url']} events={spec['events']} "
                  f"enabled={bool(spec['enabled'])}", ip)
            c.commit()
            row = c.execute("SELECT * FROM webhook_endpoints WHERE id=?",
                            (cur.lastrowid,)).fetchone()
            return self.send_json(200, {"ok": True,
                "endpoint": webhook_endpoint_public(row),
                "secret": secret if not body.get("secret") else None,
                "message": "Webhook created"
                           + ("" if spec["enabled"] else
                              " (disabled until enabled)")
                           + ("; signing secret shown once"
                              if not body.get("secret") else "")}) or True
        if path == "/api/webhooks/deliveries" and m == "GET":
            self.require_perm(c, "api.manage")
            rows = c.execute("SELECT * FROM webhook_deliveries ORDER BY "
                             "id DESC LIMIT 100").fetchall()
            return self.send_json(200,
                                  {"deliveries": [dict(r) for r in rows]}) or True
        wh_m = re.match(r"^/api/webhooks/(\d+)(/test)?$", path)
        if wh_m:
            self.require_perm(c, "api.manage")
            wid = int(wh_m.group(1))
            row = c.execute("SELECT * FROM webhook_endpoints WHERE id=?",
                            (wid,)).fetchone()
            if not row:
                raise ApiError(404, "Webhook endpoint not found")
            if wh_m.group(2) and m == "POST":
                ok, status, detail = send_webhook(
                    dict(row), "test",
                    {"message": "MosVM webhook test",
                     "by": user["username"]})
                c.execute("INSERT INTO webhook_deliveries(endpoint_id,"
                          "event,status,http_status,detail,created_at) "
                          "VALUES(?,'test',?,?,?,?)",
                          (wid, "success" if ok else "failed", status,
                           detail, now_iso()))
                c.execute("UPDATE webhook_endpoints SET last_status=?,"
                          "last_delivered_at=? WHERE id=?",
                          (f"{'success' if ok else 'failed'}: {detail}",
                           now_iso(), wid))
                audit(c, user["username"], "webhook.test", row["name"],
                      detail, ip)
                c.commit()
                return self.send_json(200, {"ok": ok,
                    "http_status": status,
                    "message": f"Test delivery {detail}"}) or True
            if m == "PATCH":
                spec = validate_webhook(body, dict(row))
                fields = {"name": spec["name"], "url": spec["url"],
                          "events_json": json.dumps(spec["events"]),
                          "enabled": spec["enabled"]}
                if body.get("secret"):
                    fields["secret_enc"] = encrypt_secret(body["secret"])
                c.execute("UPDATE webhook_endpoints SET " +
                          ",".join(f"{k}=?" for k in fields) +
                          " WHERE id=?", (*fields.values(), wid))
                audit(c, user["username"], "webhook.update",
                      spec["name"], f"enabled={bool(spec['enabled'])}", ip)
                c.commit()
                fresh = c.execute("SELECT * FROM webhook_endpoints "
                                  "WHERE id=?", (wid,)).fetchone()
                return self.send_json(200, {"ok": True,
                    "endpoint": webhook_endpoint_public(fresh)}) or True
            if m == "DELETE":
                c.execute("DELETE FROM webhook_endpoints WHERE id=?",
                          (wid,))
                audit(c, user["username"], "webhook.delete", row["name"],
                      "", ip)
                c.commit()
                return self.send_json(200, {"ok": True}) or True
        # ---- identity: LDAP + TOTP
        if path == "/api/identity" and m == "GET":
            me = c.execute("SELECT * FROM users WHERE id=?",
                           (user["id"],)).fetchone()
            return self.send_json(200, {
                "ldap": ldap_settings(c)
                        if "identity.manage" in
                        role_permissions(user["role"]) else
                        {"enabled": ldap_settings(c)["enabled"]},
                "totp": {"enabled": bool(me["totp_enabled"]),
                         "recovery_codes_left":
                             len(_json_list(me["totp_recovery_json"]))},
                "auth_source": me["auth_source"]}) or True
        if path == "/api/identity/ldap" and m == "POST":
            self.require_perm(c, "identity.manage")
            current = ldap_settings(c)
            spec = validate_ldap_config(body, current)
            set_setting(c, "ldap_enabled", str(spec["enabled"]))
            set_setting(c, "ldap_server", spec["server"])
            set_setting(c, "ldap_port", str(spec["port"]))
            set_setting(c, "ldap_use_tls", str(spec["use_tls"]))
            set_setting(c, "ldap_base_dn", spec["base_dn"])
            set_setting(c, "ldap_bind_dn", spec["bind_dn"])
            set_setting(c, "ldap_user_filter", spec["user_filter"])
            set_setting(c, "ldap_group_map_json",
                        json.dumps(spec["group_map"]))
            set_setting(c, "ldap_default_role", spec["default_role"])
            set_setting(c, "ldap_jit", str(spec["jit"]))
            if body.get("bind_password"):
                set_setting(c, "ldap_bind_password_enc",
                            encrypt_secret(body["bind_password"]))
            audit(c, user["username"], "identity.ldap.save", spec["server"],
                  f"enabled={bool(spec['enabled'])} base={spec['base_dn']} "
                  f"bind={spec['bind_dn']}", ip)
            c.commit()
            return self.send_json(200, {"ok": True,
                "ldap": ldap_settings(c),
                "message": "LDAP settings saved. Local admin login "
                           "always remains available."}) or True
        if path == "/api/identity/ldap/test" and m == "POST":
            self.require_perm(c, "identity.manage")
            cfg = ldap_settings(c, include_secret=True)
            if body:
                spec = validate_ldap_config(
                    {**cfg, **body, "enabled": 1}, cfg)
                cfg.update(spec)
                if body.get("bind_password"):
                    cfg["bind_password"] = body["bind_password"]
            try:
                result = ldap_test_bind(cfg)
            except Exception as exc:
                audit(c, user["username"], "identity.ldap.test",
                      cfg.get("server", ""), f"failed: {exc}", ip)
                c.commit()
                return self.send_json(200, {"ok": False,
                    "message": f"LDAP test bind failed: {exc}"}) or True
            audit(c, user["username"], "identity.ldap.test",
                  cfg.get("server", ""), result["message"], ip)
            c.commit()
            return self.send_json(200, result) or True
        if path == "/api/identity/totp/enrol" and m == "POST":
            secret = generate_totp_secret()
            c.execute("UPDATE users SET totp_pending_enc=? WHERE id=?",
                      (encrypt_secret(secret), user["id"]))
            audit(c, user["username"], "identity.totp.enrol_start",
                  user["username"], "", ip)
            c.commit()
            return self.send_json(200, {"ok": True, "secret": secret,
                "otpauth_uri": otpauth_uri(user["username"], secret),
                "message": "Add this secret to your authenticator app, "
                           "then verify a code to enable TOTP"}) or True
        if path == "/api/identity/totp/verify" and m == "POST":
            me = c.execute("SELECT * FROM users WHERE id=?",
                           (user["id"],)).fetchone()
            if not me["totp_pending_enc"]:
                raise ApiError(400, "Start TOTP enrolment first")
            secret = decrypt_secret(me["totp_pending_enc"])
            if not verify_totp(secret, body.get("code")):
                raise ApiError(400, "That code did not verify — check "
                                    "the authenticator clock and retry")
            codes = generate_recovery_codes()
            c.execute("UPDATE users SET totp_secret_enc=?,"
                      "totp_pending_enc='',totp_enabled=1,"
                      "totp_recovery_json=? WHERE id=?",
                      (me["totp_pending_enc"],
                       json.dumps([hash_recovery_code(x) for x in codes]),
                       user["id"]))
            audit(c, user["username"], "identity.totp.enable",
                  user["username"], "", ip)
            c.commit()
            return self.send_json(200, {"ok": True,
                "recovery_codes": codes,
                "message": "TOTP enabled. Save these recovery codes — "
                           "shown once, stored hashed."}) or True
        if path == "/api/identity/totp/disable" and m == "POST":
            me = c.execute("SELECT * FROM users WHERE id=?",
                           (user["id"],)).fetchone()
            if not check_password(str(body.get("password") or ""),
                                  me["password_hash"]):
                raise ApiError(403, "Password confirmation failed")
            secret = decrypt_secret(me["totp_secret_enc"]) \
                if me["totp_secret_enc"] else ""
            code_ok = secret and verify_totp(secret, body.get("code"))
            rec_ok, _rem = check_recovery_code(
                body.get("code"), _json_list(me["totp_recovery_json"]))
            if me["totp_enabled"] and not (code_ok or rec_ok):
                raise ApiError(403, "A valid TOTP or recovery code is "
                                    "required to disable TOTP")
            c.execute("UPDATE users SET totp_secret_enc='',"
                      "totp_pending_enc='',totp_enabled=0,"
                      "totp_recovery_json='[]' WHERE id=?", (user["id"],))
            audit(c, user["username"], "identity.totp.disable",
                  user["username"], "", ip)
            c.commit()
            return self.send_json(200, {"ok": True,
                                        "message": "TOTP disabled"}) or True
        if path == "/api/identity/totp/recovery" and m == "POST":
            me = c.execute("SELECT * FROM users WHERE id=?",
                           (user["id"],)).fetchone()
            if not me["totp_enabled"]:
                raise ApiError(400, "TOTP is not enabled")
            if not check_password(str(body.get("password") or ""),
                                  me["password_hash"]):
                raise ApiError(403, "Password confirmation failed")
            codes = generate_recovery_codes()
            c.execute("UPDATE users SET totp_recovery_json=? WHERE id=?",
                      (json.dumps([hash_recovery_code(x) for x in codes]),
                       user["id"]))
            audit(c, user["username"], "identity.totp.recovery_regen",
                  user["username"], "", ip)
            c.commit()
            return self.send_json(200, {"ok": True,
                                        "recovery_codes": codes}) or True
        # ---- OVF / OVA
        if path == "/api/ovf/tools" and m == "GET":
            self.require_perm(c, "vms.view")
            hid = int(params["host_id"]) if params.get("host_id") else None
            row, cfg = require_host(c, hid)
            client, _fp = ssh_connect(cfg)
            try:
                tools = detect_host_tools(client)
            finally:
                client.close()
            return self.send_json(200, {"ok": True, "host_id": row["id"],
                                        "tools": tools}) or True
        if path == "/api/ovf/jobs" and m == "GET":
            self.require_perm(c, "vms.view")
            spec = run_filter_spec(ts_col="created_at",
                                   q_cols=("vm_name", "kind", "detail",
                                           "source_path", "dest_path"))
            spec.update({"vm": ("vm_name LIKE ?", _like),
                         "action": ("kind=?", None),
                         "host_id": ("host_id=?", lambda v: int(v))})
            where, args = build_filter_where(params, spec)
            page, per = parse_pagination(params, 50)
            rows, meta = paged(c, "SELECT * FROM ovf_jobs", where, args,
                               "id DESC", page, per)
            return self.send_json(200, {"jobs": [dict(r) for r in rows],
                                        **meta}) or True
        if path == "/api/ovf/export" and m == "POST":
            self.require_perm(c, "vms.manage")
            vm = self.get_vm(c, int(body.get("vm_id") or 0))
            return self.send_json(200, execute_ovf_export(
                c, user, vm, str(body.get("dest_path") or ""), ip)) or True
        if path == "/api/ovf/import" and m == "POST":
            self.require_perm(c, "vms.provision")
            return self.send_json(200, execute_ovf_import(
                c, user, int(body.get("host_id") or 1),
                str(body.get("source_path") or ""),
                str(body.get("name") or "").strip(), ip)) or True
        return False

    def api_v1(self, c, path, params, body):
        """Token-authenticated REST API under /api/v1 (scoped)."""
        auth = self.headers.get("Authorization", "")
        plain = auth[7:].strip() if auth.lower().startswith("bearer ") \
            else str(self.headers.get("X-API-Key", "")).strip()
        if not plain:
            raise ApiError(401, "API token required "
                                "(Authorization: Bearer <token>)")
        row = c.execute("SELECT * FROM api_tokens WHERE token_hash=?",
                        (hash_api_token(plain),)).fetchone()
        ok, reason = validate_token_record(dict(row) if row else None,
                                           plain)
        if not ok:
            raise ApiError(401, f"API token rejected: {reason}")
        try:
            limit = int(get_setting(c, "api_rate_limit_min", "120") or 120)
        except ValueError:
            limit = 120
        _api_rate_limiter.limit = max(1, limit)
        if not _api_rate_limiter.allow(row["id"]):
            raise ApiError(429, "API rate limit exceeded for this token")
        owner = c.execute("SELECT * FROM users WHERE id=? AND active=1",
                          (row["user_id"],)).fetchone()
        if not owner:
            raise ApiError(401, "Token owner no longer exists/is inactive")
        user = dict(owner)
        scope = row["scope"]
        c.execute("UPDATE api_tokens SET last_used_at=?,"
                  "use_count=use_count+1 WHERE id=?",
                  (now_iso(), row["id"]))
        c.commit()
        def need(required):
            if not token_scope_allows(scope, required):
                raise ApiError(403, f"Token scope '{scope}' cannot do "
                                    f"this; '{required}' required")
        m = self.command
        rest = path[len("/api/v1"):] or "/"
        if m == "GET" and rest in ("/", "/status"):
            need("read")
            return self.send_json(200, {"version": VERSION,
                "scope": scope, "counts": counts(c),
                "maintenance": maintenance_status(c)["decision"]})
        if m == "GET" and rest == "/hosts":
            need("read")
            return self.send_json(200, {"hosts": public_hosts(c)})
        if m == "GET" and rest == "/vms":
            need("read")
            rows = c.execute("SELECT * FROM vms ORDER BY name COLLATE "
                             "NOCASE").fetchall()
            return self.send_json(200, {"vms": [
                public_vm(c, user, r) for r in rows]})
        vm_m = re.match(r"^/vms/(\d+)(/action)?$", rest)
        if vm_m and m == "GET" and not vm_m.group(2):
            need("read")
            vm = self.get_vm(c, int(vm_m.group(1)))
            return self.send_json(200, {"vm": public_vm(c, user, vm)})
        if vm_m and m == "POST" and vm_m.group(2):
            need("operate")
            if "vms.operate" not in role_permissions(user["role"]):
                raise ApiError(403, "Token owner lacks vms.operate")
            vm = self.get_vm(c, int(vm_m.group(1)))
            action = str(body.get("action") or "")
            if action not in VM_ACTIONS:
                raise ApiError(400, "action must be one of "
                                    + ", ".join(VM_ACTIONS))
            if not vm_perms(c, user, vm["id"])["operate"]:
                raise ApiError(403, "Per-VM operate permission denied")
            if action == "hard_off" and vm["critical"]:
                approval_id, _n = create_approval(
                    c, user, "hard_off", vm, "hard_off",
                    {"vm_id": vm["id"], "via": "api"}, self.client_ip())
                return self.send_json(202, {"ok": True,
                    "approval_required": True,
                    "approval_id": approval_id})
            return self.send_json(200, execute_vm_action(
                c, user, vm, action, self.client_ip(),
                override_reason=str(body.get("override_reason") or "")))
        if m == "GET" and rest == "/backups":
            need("read")
            rows = c.execute("SELECT * FROM backups ORDER BY id DESC "
                             "LIMIT 100").fetchall()
            return self.send_json(200, {"backups": [
                backup_public(r) for r in rows]})
        job_m = re.match(r"^/backups/jobs/(\d+)/run$", rest)
        if job_m and m == "POST":
            need("operate")
            if "backup.manage" not in role_permissions(user["role"]):
                raise ApiError(403, "Token owner lacks backup.manage")
            job = c.execute("SELECT * FROM backup_jobs WHERE id=?",
                            (int(job_m.group(1)),)).fetchone()
            if not job:
                raise ApiError(404, "Backup job not found")
            return self.send_json(200, run_backup_job(
                c, job, user, trigger="api",
                dry_run=bool(body.get("dry_run")), ip=self.client_ip()))
        if m == "GET" and rest == "/reports/chargeback":
            need("read")
            return self.send_json(200, chargeback_report(
                c, user, params.get("group_by", "owner"),
                _int_range(params.get("days", 30), 1, 365, "days")))
        if m == "GET" and rest == "/users":
            need("admin")
            rows = c.execute("SELECT * FROM users ORDER BY username"
                             ).fetchall()
            return self.send_json(200, {"users": [
                public_user(dict(r)) for r in rows]})
        raise ApiError(404, "Not found (see /api/api-docs)")

    # ------------------------------------------------------------ auth APIs
    def api_setup(self, c, body):
        if not setup_required(c):
            raise ApiError(409, "Setup has already been completed")
        username = str(body.get("username") or "").strip()
        password = str(body.get("password") or "")
        if not re.match(r"^[A-Za-z0-9_.-]{3,64}$", username):
            raise ApiError(400, "Username must be 3-64 letters, digits, _ . or -")
        if len(password) < 10:
            raise ApiError(400, "Password must be at least 10 characters")
        cur = c.execute(
            "INSERT INTO users(username,display_name,email,password_hash,role,"
            "active,created_at,last_login) VALUES(?,?,?,?,'Super Admin',1,?,?)",
            (username, str(body.get("display_name") or username),
             str(body.get("email") or ""), hash_password(password),
             now_iso(), now_iso()))
        user = dict(c.execute("SELECT * FROM users WHERE id=?",
                              (cur.lastrowid,)).fetchone())
        headers = self.start_session(c, user["id"])
        audit(c, username, "auth.setup", username,
              "first Super Admin created", self.client_ip())
        return self.send_json(200, {"ok": True, "user": public_user(user)}, headers)

    def api_login(self, c, body):
        username = str(body.get("username") or "").strip()
        password = str(body.get("password") or "")
        row = c.execute("SELECT * FROM users WHERE username=?",
                        (username,)).fetchone()
        if row and row["locked_until"] > now_ts():
            mins = max(1, (row["locked_until"] - now_ts() + 59) // 60)
            audit(c, username, "auth.login_failed", username,
                  "account locked", self.client_ip())
            raise ApiError(423, f"Account locked after repeated failures; "
                                f"try again in {mins} minute(s)")
        # Local password first — the local admin fallback always works,
        # even when LDAP is enabled or the directory is down.
        local_ok = bool(row and row["active"] and row["password_hash"]
                        and check_password(password, row["password_hash"]))
        auth_source = "local"
        if not local_ok and ldap_settings(c)["enabled"]:
            cfg = ldap_settings(c, include_secret=True)
            try:
                ident = ldap_authenticate(cfg, username, password)
            except Exception as exc:
                audit(c, username, "auth.login_failed", username,
                      f"LDAP: {exc}"[:300], self.client_ip())
                ident = None
            if ident:
                auth_source = "ldap"
                if row:
                    c.execute(
                        "UPDATE users SET role=?,display_name=?,email=?,"
                        "auth_source='ldap',ldap_dn=? WHERE id=?",
                        (ident["role"],
                         ident["display_name"] or row["display_name"],
                         ident["email"] or row["email"], ident["dn"],
                         row["id"]))
                elif cfg["jit"]:
                    if not re.match(r"^[A-Za-z0-9_.-]{3,64}$", username):
                        raise ApiError(401, "Invalid username or password")
                    cur = c.execute(
                        "INSERT INTO users(username,display_name,email,"
                        "password_hash,role,active,created_at,last_login,"
                        "auth_source,ldap_dn) VALUES(?,?,?,'',?,1,?,?," 
                        "'ldap',?)",
                        (username, ident["display_name"], ident["email"],
                         ident["role"], now_iso(), now_iso(), ident["dn"]))
                    audit(c, username, "auth.ldap_jit", username,
                          f"created via LDAP with role {ident['role']}",
                          self.client_ip())
                else:
                    ident = None
                if ident:
                    c.commit()
                    row = c.execute("SELECT * FROM users WHERE username=?",
                                    (username,)).fetchone()
                    local_ok = bool(row and row["active"])
        if not local_ok:
            if row:
                fails = row["failed_logins"] + 1
                locked = now_ts() + 900 if fails >= 5 else row["locked_until"]
                c.execute("UPDATE users SET failed_logins=?,locked_until=? "
                          "WHERE id=?", (fails, locked, row["id"]))
            audit(c, username, "auth.login_failed", username,
                  "bad credentials", self.client_ip())
            c.commit()
            raise ApiError(401, "Invalid username or password")
        # TOTP second factor when enrolled (local and LDAP users alike).
        if dict(row).get("totp_enabled"):
            code = str(body.get("totp_code") or body.get("code") or "")
            if not code:
                return self.send_json(401, {
                    "ok": False, "totp_required": True,
                    "error": "Enter your authenticator (TOTP) code",
                    "message": "Enter your authenticator (TOTP) code"})
            secret = decrypt_secret(row["totp_secret_enc"]) \
                if row["totp_secret_enc"] else ""
            ok = bool(secret and verify_totp(secret, code))
            if not ok:
                rec_ok, remaining = check_recovery_code(
                    code, _json_list(row["totp_recovery_json"]))
                if rec_ok:
                    ok = True
                    c.execute("UPDATE users SET totp_recovery_json=? "
                              "WHERE id=?",
                              (json.dumps(remaining), row["id"]))
                    audit(c, username, "auth.totp_recovery", username,
                          "recovery code used", self.client_ip())
            if not ok:
                fails = row["failed_logins"] + 1
                locked = now_ts() + 900 if fails >= 5 else row["locked_until"]
                c.execute("UPDATE users SET failed_logins=?,locked_until=? "
                          "WHERE id=?", (fails, locked, row["id"]))
                audit(c, username, "auth.login_failed", username,
                      "bad TOTP code", self.client_ip())
                c.commit()
                raise ApiError(401, "Invalid authenticator code")
        c.execute("UPDATE users SET failed_logins=0,locked_until=0,last_login=? "
                  "WHERE id=?", (now_iso(), row["id"]))
        headers = self.start_session(c, row["id"])
        audit(c, username, "auth.login", username,
              f"via {auth_source}" + (" + TOTP" if dict(row).get(
                  "totp_enabled") else ""), self.client_ip())
        user = dict(c.execute("SELECT * FROM users WHERE id=?",
                              (row["id"],)).fetchone())
        return self.send_json(200, {"ok": True, "user": public_user(user)}, headers)

    def api_overview(self, c, user):
        vms = [public_vm(c, user, r) for r in c.execute(
            "SELECT * FROM vms ORDER BY name COLLATE NOCASE").fetchall()]
        tasks = [task_public(r) for r in c.execute(
            "SELECT * FROM tasks ORDER BY id DESC LIMIT 25").fetchall()]
        if "audit.view" in role_permissions(user["role"]):
            audit_rows = [audit_public(r) for r in c.execute(
                "SELECT * FROM audit ORDER BY id DESC LIMIT 25").fetchall()]
        else:
            audit_rows = []
        approvals = [approval_public(r) for r in c.execute(
            "SELECT * FROM approvals WHERE status='pending' ORDER BY id DESC"
        ).fetchall()]
        hosts = public_hosts(c)
        primary = next((h for h in hosts if h["is_primary"]),
                       hosts[0] if hosts else public_host(get_host(c)))
        trends = host_trends(c)
        return self.send_json(200, {
            "host": primary, "hosts": hosts, "counts": counts(c),
            "vms": vms, "tasks": tasks, "audit": audit_rows,
            "approvals": approvals, "settings": app_settings(c),
            "trends": {str(k): v for k, v in trends.items()},
            "trend_text": {str(k): trend_text(v)
                           for k, v in trends.items()},
            "maintenance": maintenance_status(c)})

    # ------------------------------------------------------------ host APIs
    def _validate_host_body(self, body, partial=False):
        if body.get("auth_method") not in (None, "", "password", "key"):
            raise ApiError(400, "auth_method must be password or key")
        if body.get("port") not in (None, ""):
            _int_range(body["port"], 1, 65535, "port")
        for key in ("vm_folder", "iso_folder", "vmrun_path"):
            v = body.get(key)
            if v and not posixpath.isabs(str(v)):
                raise ApiError(400, f"{key} must be an absolute path on the Workstation host")

    def api_host_save(self, c, user, body):
        self._validate_host_body(body)
        row = get_host(c, body.get("host_id") or None)
        address = str(body.get("address") or row["address"]).strip()
        ssh_user = str(body.get("ssh_user") or row["ssh_user"]).strip()
        if not address or not ssh_user:
            raise ApiError(400, "Host address and SSH user are required")
        port = int(body.get("port") or row["port"] or 22)
        changed_target = (address != row["address"] or port != row["port"])
        clear_fp = changed_target or bool(body.get("accept_host_key"))
        fields = {
            "address": address, "port": port, "ssh_user": ssh_user,
            "auth_method": body.get("auth_method") or row["auth_method"],
            "vm_folder": str(body.get("vm_folder")
                             if body.get("vm_folder") is not None
                             else row["vm_folder"]),
            "iso_folder": str(body.get("iso_folder")
                              if body.get("iso_folder") is not None
                              else row["iso_folder"]),
            "vmrun_path": str(body.get("vmrun_path")
                              if body.get("vmrun_path") is not None
                              else row["vmrun_path"]),
            "workstation_version": str(
                body.get("workstation_version")
                if body.get("workstation_version") is not None
                else row["workstation_version"]),
            "configured": 1,
        }
        if body.get("name"):
            fields["name"] = str(body["name"]).strip()[:80]
        if body.get("password"):
            fields["password_enc"] = encrypt_secret(body["password"])
        if body.get("private_key"):
            fields["key_enc"] = encrypt_secret(body["private_key"])
        passphrase = body.get("key_passphrase") or body.get("passphrase")
        if passphrase:
            fields["key_pass_enc"] = encrypt_secret(passphrase)
        if clear_fp:
            fields["host_key_fingerprint"] = ""
        if changed_target:
            fields["state"] = "unknown"
        if body.get("autostart_on_boot") is not None:
            fields["autostart_on_boot"] = \
                1 if body["autostart_on_boot"] else 0
        update_host_fields(c, row["id"], fields)
        audit(c, user["username"], "host.save", address,
              f"ssh_user={ssh_user} auth={body.get('auth_method') or row['auth_method']} "
              f"vm_folder={body.get('vm_folder') or row['vm_folder']}"
              + (" (host key re-trust accepted)" if body.get("accept_host_key") else ""),
              self.client_ip())
        c.commit()
        return self.send_json(200, {"ok": True,
            "host": public_host(get_host(c, row["id"])),
            "hosts": public_hosts(c),
            "message": "Host settings saved"})

    def api_host_test(self, c, user, body, host_id=None):
        self._validate_host_body(body, partial=True)
        row = get_host(c, host_id or body.get("host_id") or None)
        cfg = host_cfg(row, body)
        result = {"ok": False, "message": "", "hostname": "",
                  "vmrun_path": "", "workstation_version": cfg["workstation_version"],
                  "running_count": 0, "vmx_count": 0,
                  "vm_folder_exists": False, "iso_folder_exists": False,
                  "host_key_fingerprint": "", "host_key_changed": False,
                  "suggested_folders": []}
        client = None
        try:
            client, fingerprint = ssh_connect(cfg)
            result["host_key_fingerprint"] = fingerprint
            stored = cfg.get("stored_fingerprint") or ""
            result["host_key_changed"] = bool(
                fingerprint and stored and fingerprint != stored)
            same_target = (cfg["address"] == row["address"]
                           and int(cfg["port"]) == int(row["port"]))
            if fingerprint and not stored and same_target:
                update_host_fields(c, row["id"],
                                   {"host_key_fingerprint": fingerprint})
                c.commit()
            _rc, out, _e = ssh_exec(client, "hostname")
            result["hostname"] = out.strip().splitlines()[0] if out.strip() else ""
            try:
                result["vmrun_path"] = resolve_vmrun(client, cfg)
            except SSHError as exc:
                result["message"] = f"SSH connected to {result['hostname'] or cfg['address']}, but {exc}"
                audit(c, user["username"], "host.test", cfg["address"],
                      result["message"], self.client_ip())
                c.commit()
                return self.send_json(200, result)
            vmrun = result["vmrun_path"]
            _rc, out, _e = ssh_exec(client, " ".join(shlex.quote(x) for x in
                                                     [vmrun, "-T", "ws", "list"]))
            result["running_count"] = len(parse_vmrun_list(out))
            _rc, out, _e = ssh_exec(
                client, "vmware --version 2>/dev/null || "
                        f"{shlex.quote(vmrun)} -T ws -h 2>&1 | head -3 || true")
            m = re.search(r"(\d+\.\d+\.\d+)", out or "")
            if m:
                result["workstation_version"] = m.group(1)
            if cfg["vm_folder"]:
                rc, out, _e = ssh_exec(
                    client, f"test -d {shlex.quote(cfg['vm_folder'])} && "
                            f"find {shlex.quote(cfg['vm_folder'])} -maxdepth 4 "
                            f"-type f -iname '*.vmx' | wc -l")
                result["vm_folder_exists"] = rc == 0
                if rc == 0 and out.strip().isdigit():
                    result["vmx_count"] = int(out.strip())
                parent = posixpath.dirname(cfg["vm_folder"].rstrip("/")) or "/"
                _rc, out, _e = ssh_exec(
                    client, f"ls -d {shlex.quote(parent)}/*/ 2>/dev/null | head -20; "
                            "ls -d ~/vmware ~/\"Virtual Machines\" 2>/dev/null || true")
                result["suggested_folders"] = [
                    l.strip().rstrip("/") for l in out.splitlines() if l.strip()]
            if cfg["iso_folder"]:
                rc, _o, _e = ssh_exec(
                    client, f"test -d {shlex.quote(cfg['iso_folder'])}")
                result["iso_folder_exists"] = rc == 0
            result["ok"] = True
            result["message"] = (
                f"Connected to {result['hostname'] or cfg['address']}: "
                f"vmrun at {vmrun}, {result['running_count']} VM(s) running, "
                f"{result['vmx_count']} .vmx file(s) in the VM folder")
            if cfg["vm_folder"] and not result["vm_folder_exists"]:
                result["message"] += f" — WARNING: VM folder {cfg['vm_folder']} does not exist"
            if result["host_key_changed"]:
                result["message"] += (" — WARNING: SSH host key fingerprint "
                                      "changed; not silently trusted")
            if same_target:
                try:
                    persist_host_stats(
                        c, collect_host_stats(client, cfg["vm_folder"]),
                        vmrun, row["id"])
                except Exception:
                    update_host_fields(c, row["id"],
                                       {"state": "connected",
                                        "last_seen": now_iso(),
                                        "last_error": ""})
            audit(c, user["username"], "host.test", cfg["address"],
                  result["message"], self.client_ip())
            c.commit()
            return self.send_json(200, result)
        except SSHError as exc:
            result["message"] = str(exc)
            if cfg["address"] == row["address"]:
                update_host_fields(c, row["id"],
                                   {"state": "disconnected",
                                    "last_error": str(exc)[:500]})
            audit(c, user["username"], "host.test", cfg["address"],
                  f"failed: {exc}", self.client_ip())
            c.commit()
            return self.send_json(200, result)
        finally:
            if client:
                try:
                    client.close()
                except Exception:
                    pass

    def api_iso_upload(self, host_id, params):
        """Stream an ISO upload straight to SFTP (never buffered whole).

        Raw body, ?name=file.iso&overwrite=1. Size guard from settings,
        progress recorded on a task, .part file renamed on success.
        """
        with connect() as c:
            user = self.require_perm(c, "iso.manage")
            row, cfg = require_host(c, host_id)
            folder = cfg.get("iso_folder") or cfg.get("vm_folder") or ""
            settings = app_settings(c)
            max_bytes = settings["iso_max_gb"] * 1073741824
            length = int(self.headers.get("Content-Length") or 0)
            name = check_iso_upload(params.get("name", ""), length,
                                    max_bytes)
            dest = iso_dest_path(folder, name)
            task_id = create_task(c, "iso", None, "upload",
                                  user["username"], f"upload ISO {name}")
            c.execute("UPDATE tasks SET vm_name=? WHERE id=?",
                      (name, task_id))
            c.commit()
            username = user["username"]
        client = None
        part = dest + ".mosvm-part"
        try:
            client, _fp = ssh_connect(cfg)
            if params.get("overwrite") != "1":
                rc, _o, _e = ssh_exec(client,
                                      f"test -e {shlex.quote(dest)}")
                if rc == 0:
                    raise ApiError(409, f"{name} already exists in the ISO "
                                        "folder (tick overwrite to replace)")
            sftp = client.open_sftp()
            sent, last_pct = 0, -1
            try:
                with sftp.open(part, "wb") as fh:
                    while sent < length:
                        chunk = self.rfile.read(min(262144, length - sent))
                        if not chunk:
                            break
                        fh.write(chunk)
                        sent += len(chunk)
                        if sent > max_bytes:
                            raise ApiError(413, "ISO larger than the "
                                                "configured upload guard")
                        pct = int(sent * 100 / length) if length else 100
                        if pct >= last_pct + 5:
                            last_pct = pct
                            with connect() as c2:
                                c2.execute(
                                    "UPDATE tasks SET progress=?,message=? "
                                    "WHERE id=?",
                                    (pct, f"uploading {name}: "
                                          f"{sent//1048576} MB", task_id))
                                c2.commit()
            finally:
                sftp.close()
            if sent != length:
                raise ApiError(400, f"Upload truncated: {sent} of "
                                    f"{length} bytes received")
            rc, _o, err = ssh_exec(
                client, f"mv -f {shlex.quote(part)} {shlex.quote(dest)}")
            if rc != 0:
                raise ApiError(502, f"Could not finish ISO upload: "
                                    f"{err.strip()[:300]}")
            with connect() as c:
                finish_task(c, task_id, True,
                            f"Uploaded ISO {name} ({sent//1048576} MB)")
                audit(c, username, "iso.upload", name,
                      f"{sent} bytes to {dest}", self.client_ip())
                c.commit()
            return self.send_json(200, {"ok": True, "task_id": task_id,
                "message": f"Uploaded {name} ({sent//1048576} MB) to "
                           "the ISO folder", "path": dest,
                "size_bytes": sent})
        except Exception as exc:
            msg = exc.message if isinstance(exc, ApiError) else str(exc)
            try:
                if client:
                    ssh_exec(client, f"rm -f {shlex.quote(part)}",
                             timeout=10)
                with connect() as c:
                    finish_task(c, task_id, False, msg)
                    audit(c, username, "iso.upload", name,
                          f"failed: {msg}", self.client_ip())
                    c.commit()
            except Exception:
                pass
            if isinstance(exc, ApiError):
                raise
            raise ApiError(502, msg, task_id=task_id)
        finally:
            if client:
                client.close()

    # -------------------------------------------------------------- VM APIs
    def get_vm(self, c, vm_id):
        row = c.execute("SELECT * FROM vms WHERE id=?", (vm_id,)).fetchone()
        if not row:
            raise ApiError(404, "VM not found")
        return row

    def api_vm_routes(self, c, user, vm_id, rest, params, body):
        m = self.command
        if rest == "" and m == "GET":
            self.require_perm(c, "vms.view")
            vm = self.get_vm(c, vm_id)
            events = [audit_public(r) for r in c.execute(
                "SELECT * FROM audit WHERE obj=? ORDER BY id DESC LIMIT 50",
                (vm["name"],)).fetchall()]
            perms = [{"user_id": r["user_id"], "username": r["username"],
                      "operate": bool(r["operate"]),
                      "delete": bool(r["delete_perm"])} for r in c.execute(
                "SELECT p.*,u.username FROM vm_permissions p "
                "JOIN users u ON u.id=p.user_id WHERE p.vm_id=?",
                (vm_id,)).fetchall()]
            out = public_vm(c, user, vm)
            out["events"] = events
            out["permissions"] = perms
            return self.send_json(200, {"vm": out, "events": events,
                                        "permissions": perms})
        if rest == "" and m == "PATCH":
            self.require_perm(c, "vms.manage")
            vm = self.get_vm(c, vm_id)
            tags = body.get("tags", _json_list(vm["tags"]))
            if isinstance(tags, str):
                tags = [t.strip() for t in tags.split(",") if t.strip()]
            new_folder = str(body.get("folder", vm["folder"]))
            c.execute(
                "UPDATE vms SET folder=?,folder_edited=?,tags=?,owner=?,"
                "critical=?,template=?,notes=?,health=?,autostart=?,"
                "boot_order=?,boot_delay_s=? WHERE id=?",
                (new_folder,
                 1 if new_folder != vm["folder"] else
                 (vm["folder_edited"] if "folder_edited" in vm.keys()
                  else 0),
                 json.dumps([str(t) for t in tags]),
                 str(body.get("owner", vm["owner"])),
                 1 if body.get("critical", vm["critical"]) else 0,
                 1 if body.get("template", vm["template"]) else 0,
                 str(body.get("notes", vm["notes"])),
                 health_for(vm["state"],
                            body.get("critical", vm["critical"]), vm["missing"]),
                 1 if body.get("autostart", vm["autostart"]) else 0,
                 _int_range(body.get("boot_order", vm["boot_order"]),
                            0, 999, "boot_order"),
                 _int_range(body.get("boot_delay_s", vm["boot_delay_s"]),
                            0, 300, "boot_delay_s"),
                 vm_id))
            if "maintenance" in body or "maintenance_reason" in body:
                c.execute("UPDATE vms SET maintenance=?,"
                          "maintenance_reason=? WHERE id=?",
                          (1 if body.get("maintenance",
                                         dict(vm).get("maintenance"))
                           else 0,
                           str(body.get("maintenance_reason",
                                        dict(vm).get(
                                            "maintenance_reason") or ""))
                           [:200], vm_id))
            audit(c, user["username"], "vm.update", vm["name"],
                  "metadata updated", self.client_ip())
            c.commit()
            return self.send_json(200, {"ok": True,
                "vm": public_vm(c, user, self.get_vm(c, vm_id))})
        if rest == "" and m == "DELETE":
            self.require_perm(c, "vms.delete")
            vm = self.get_vm(c, vm_id)
            if not vm_perms(c, user, vm_id)["delete"]:
                raise ApiError(403, "Per-VM delete permission denied")
            approval_id, _new = create_approval(
                c, user, "delete", vm, "delete", {"vm_id": vm_id},
                self.client_ip())
            return self.send_json(202, {
                "ok": True, "approval_required": True,
                "approval_id": approval_id,
                "message": f"Deleting {vm['name']} requires approval"})
        if rest == "/action" and m == "POST":
            self.require_perm(c, "vms.operate")
            vm = self.get_vm(c, vm_id)
            action = str(body.get("action") or "")
            if action not in VM_ACTIONS:
                raise ApiError(400, f"action must be one of {', '.join(VM_ACTIONS)}")
            if not vm_perms(c, user, vm_id)["operate"]:
                raise ApiError(403, "Per-VM operate permission denied")
            override_reason = str(body.get("override_reason") or "")
            status = maintenance_status(c, vm=vm)
            decision = maintenance_decision(
                status["mode"], status["active"], status["has_windows"],
                status["in_window"], override_reason)
            if status["mode"] == "block" and decision["reasons"] and \
                    override_reason and status["override_approval"]:
                approval_id, _new = create_approval(
                    c, user, "maintenance_override", vm, action,
                    {"vm_id": vm_id, "action": action,
                     "override_reason": override_reason},
                    self.client_ip())
                return self.send_json(202, {
                    "ok": True, "approval_required": True,
                    "approval_id": approval_id,
                    "message": f"{action} on {vm['name']} is blocked by "
                               "maintenance/change-window rules; "
                               "override sent for approval"})
            if action == "hard_off" and vm["critical"]:
                approval_id, _new = create_approval(
                    c, user, "hard_off", vm, "hard_off", {"vm_id": vm_id},
                    self.client_ip())
                return self.send_json(202, {
                    "ok": True, "approval_required": True,
                    "approval_id": approval_id,
                    "message": f"Hard power-off of critical VM {vm['name']} "
                               "requires approval"})
            return self.send_json(200, execute_vm_action(
                c, user, vm, action, self.client_ip(),
                override_reason=override_reason))
        if rest == "/register-inventory" and m == "POST":
            self.require_perm(c, "vms.operate")
            vm = self.get_vm(c, vm_id)
            result = register_vm_in_workstation(
                c, user, vm, ip=self.client_ip())
            return self.send_json(200, {
                "ok": True, **result,
                "vm": public_vm(c, user, self.get_vm(c, vm_id))})
        if rest == "/clone-cross-host" and m == "POST":
            self.require_perm(c, "vms.provision")
            vm = self.get_vm(c, vm_id)
            dest_host_id = int(body.get("dest_host_id") or 0)
            if not dest_host_id:
                raise ApiError(400, "dest_host_id is required")
            name = str(body.get("name") or "").strip()
            if body.get("dry_run"):
                return self.send_json(200, {"ok": True, "plan":
                    clone_cross_host_plan(c, vm, dest_host_id, name)})
            return self.send_json(200, execute_clone_cross_host(
                c, user, vm, dest_host_id, name, self.client_ip()))
        if rest == "/export-ovf" and m == "POST":
            self.require_perm(c, "vms.manage")
            vm = self.get_vm(c, vm_id)
            return self.send_json(200, execute_ovf_export(
                c, user, vm, str(body.get("dest_path") or ""),
                self.client_ip()))
        if rest == "/permissions" and m == "POST":
            if not ({"users.manage", "vms.manage"} &
                    set(role_permissions(user["role"]))):
                raise ApiError(403, "Permission required: users.manage or vms.manage")
            vm = self.get_vm(c, vm_id)
            target = c.execute("SELECT * FROM users WHERE id=?",
                               (body.get("user_id"),)).fetchone()
            if not target:
                raise ApiError(404, "User not found")
            c.execute(
                "INSERT INTO vm_permissions(vm_id,user_id,operate,delete_perm) "
                "VALUES(?,?,?,?) ON CONFLICT(vm_id,user_id) DO UPDATE SET "
                "operate=excluded.operate,delete_perm=excluded.delete_perm",
                (vm_id, target["id"], 1 if body.get("operate") else 0,
                 1 if body.get("delete") else 0))
            audit(c, user["username"], "vm.permissions", vm["name"],
                  f"{target['username']}: operate={bool(body.get('operate'))} "
                  f"delete={bool(body.get('delete'))}", self.client_ip())
            c.commit()
            return self.send_json(200, {"ok": True,
                "vm": public_vm(c, user, self.get_vm(c, vm_id))})
        if rest == "/permissions" and m == "GET":
            self.require_perm(c, "vms.view")
            vm = self.get_vm(c, vm_id)
            perms = [{"user_id": r["user_id"], "username": r["username"],
                      "operate": bool(r["operate"]),
                      "delete": bool(r["delete_perm"])} for r in c.execute(
                "SELECT p.*,u.username FROM vm_permissions p "
                "JOIN users u ON u.id=p.user_id WHERE p.vm_id=?",
                (vm_id,)).fetchall()]
            return self.send_json(200, {"permissions": perms})
        _snap_m = re.match(r"^/snapshots/(.+?)(/(revert|clone))?$", rest)
        if _snap_m and rest not in ("/snapshots/revert", "/snapshots/delete"):
            from urllib.parse import unquote as _uq
            snap = _uq(_snap_m.group(1)); sub = _snap_m.group(3)
            self.require_perm(c, "snapshots.manage" if sub != "clone"
                              else "vms.provision")
            vm = self.get_vm(c, vm_id)
            if not valid_snapshot_name(snap):
                raise ApiError(400, "Invalid snapshot name")
            if sub == "revert" and m == "POST":
                return self.send_json(200, execute_snapshot_op(
                    c, user, vm, "revert", snap, self.client_ip()))
            if sub == "clone" and m == "POST":
                return self.send_json(200, execute_clone(
                    c, user, vm, str(body.get("name") or ""),
                    str(body.get("mode") or body.get("clone_type") or "full"),
                    snap, ip=self.client_ip(),
                    network=body.get("network"),
                    vmnet=body.get("vmnet", "")))
            if sub is None and m == "DELETE":
                if vm["critical"]:
                    approval_id, _new = create_approval(
                        c, user, "snapshot_delete", vm, "snapshot_delete",
                        {"vm_id": vm_id, "snapshot": snap}, self.client_ip())
                    return self.send_json(202, {
                        "ok": True, "approval_required": True,
                        "approval_id": approval_id,
                        "message": f"Deleting snapshot '{snap}' on critical VM "
                                   f"{vm['name']} requires approval"})
                return self.send_json(200, execute_snapshot_op(
                    c, user, vm, "delete", snap, self.client_ip()))
        if rest == "/snapshots" and m == "POST":
            self.require_perm(c, "snapshots.manage")
            vm = self.get_vm(c, vm_id)
            return self.send_json(200, execute_snapshot_op(
                c, user, vm, "create", str(body.get("name") or ""),
                self.client_ip()))
        if rest == "/snapshots/revert" and m == "POST":
            self.require_perm(c, "snapshots.manage")
            vm = self.get_vm(c, vm_id)
            return self.send_json(200, execute_snapshot_op(
                c, user, vm, "revert", str(body.get("name") or ""),
                self.client_ip()))
        if rest == "/snapshots/delete" and m == "POST":
            self.require_perm(c, "snapshots.manage")
            vm = self.get_vm(c, vm_id)
            snap = str(body.get("name") or "")
            if not valid_snapshot_name(snap):
                raise ApiError(400, "Invalid snapshot name")
            if vm["critical"]:
                approval_id, _new = create_approval(
                    c, user, "snapshot_delete", vm, "snapshot_delete",
                    {"vm_id": vm_id, "snapshot": snap}, self.client_ip())
                return self.send_json(202, {
                    "ok": True, "approval_required": True,
                    "approval_id": approval_id,
                    "message": f"Deleting snapshot '{snap}' on critical VM "
                               f"{vm['name']} requires approval"})
            return self.send_json(200, execute_snapshot_op(
                c, user, vm, "delete", snap, self.client_ip()))
        if rest == "/clone" and m == "POST":
            self.require_perm(c, "vms.provision")
            vm = self.get_vm(c, vm_id)
            return self.send_json(200, execute_clone(
                c, user, vm, str(body.get("name") or ""),
                str(body.get("mode") or body.get("clone_type") or "full"),
                body.get("snapshot") or None, ip=self.client_ip(),
                network=body.get("network"),
                vmnet=body.get("vmnet", "")))
        if rest == "/hardware" and m == "PATCH":
            self.require_perm(c, "vms.manage")
            return self.api_vm_hardware(c, user, vm_id, body)
        if rest == "/console" and m == "GET":
            self.require_perm(c, "vms.view")
            vm = self.get_vm(c, vm_id)
            running = vm["state"] in ("running", "paused")
            listening, detail = (None, "")
            if vm["vnc_enabled"] and running:
                listening, detail = console_preflight(c, vm)
            return self.send_json(200, {
                "enabled": bool(vm["vnc_enabled"]), "port": vm["vnc_port"],
                "streaming": True, "state": vm["state"],
                "listening": listening,
                "needs_power_cycle": bool(vm["vnc_enabled"] and running
                                          and listening is False),
                "needs_restart": bool(vm["vnc_enabled"] and not running),
                "has_password": bool(vm["vnc_password_enc"]),
                "message": detail or (
                    "In-browser console streams over an SSH tunnel "
                    "to loopback VNC on the Workstation host; raw VNC is "
                    "never exposed on the LAN. Enabling VNC takes "
                    "effect only after a full power off/on — a guest "
                    "restart is not enough.")})
        if rest == "/console/token" and m == "POST":
            self.require_perm(c, "vms.operate")
            vm = self.get_vm(c, vm_id)
            if not vm_perms(c, user, vm_id)["operate"]:
                raise ApiError(403, "Per-VM operate permission denied")
            if not vm["vnc_enabled"] or not vm["vnc_port"]:
                raise ApiError(409, "VNC console is not enabled for this VM "
                                    "— enable it below, then power cycle the VM")
            if vm["state"] not in ("running", "paused"):
                raise ApiError(409, "VM is not running — start it first; "
                                    "VNC takes effect at power-on")
            if console_session_counts() >= CONSOLE_MAX_TOTAL:
                raise ApiError(429, "Too many console sessions open "
                                    "(max 8) — disconnect one first")
            ok, detail = console_preflight(c, vm)
            if not ok:
                audit(c, user["username"], "vm.console.connect_failed",
                      vm["name"], detail, self.client_ip())
                c.commit()
                raise ApiError(409, detail)
            return self.send_json(200, {
                "ok": True,
                "token": issue_console_token(
                    user["id"], vm_id, str(body.get("mode") or "single")),
                "ws_path": f"/api/vms/{vm_id}/console/ws"})
        if rest == "/console" and m == "POST":
            self.require_perm(c, "vms.manage")
            return self.api_vm_console(c, user, vm_id, body)
        # ---- 1.2.0 VM sub-routes
        if rest == "/thumbnail" and m == "GET":
            self.require_perm(c, "vms.view")
            vm = self.get_vm(c, vm_id)
            info = capture_thumbnail(
                c, user, vm,
                allow_capture=("vms.operate" in
                               role_permissions(user["role"]) and
                               vm_perms(c, user, vm_id)["operate"]))
            cache = thumb_cache_path(vm_id)
            if not info["placeholder"] and cache.is_file():
                return self.send_bytes(200, cache.read_bytes(), "image/png",
                    {"Cache-Control": "private, max-age=30",
                     "X-MosVM-Thumbnail": "stale" if info.get("stale")
                                          else "live",
                     "X-MosVM-Thumb-At": str(info["thumb_at"])})
            return self.send_bytes(200, placeholder_png(), "image/png",
                {"Cache-Control": "private, max-age=10",
                 "X-MosVM-Thumbnail": "placeholder",
                 "X-MosVM-Thumb-Error": (info["thumb_error"] or "")
                     .encode("ascii", "replace").decode()[:200]})
        if rest == "/thumbnail/info" and m == "GET":
            self.require_perm(c, "vms.view")
            vm = self.get_vm(c, vm_id)
            return self.send_json(200, capture_thumbnail(
                c, user, vm,
                allow_capture=("vms.operate" in
                               role_permissions(user["role"]) and
                               vm_perms(c, user, vm_id)["operate"])))
        if rest == "/thumbnail/refresh" and m == "POST":
            self.require_perm(c, "vms.operate")
            vm = self.get_vm(c, vm_id)
            info = capture_thumbnail(c, user, vm, force=True)
            audit(c, user["username"], "vm.thumbnail", vm["name"],
                  "captured" if not info["placeholder"]
                  else f"placeholder: {info['thumb_error'][:200]}",
                  self.client_ip())
            c.commit()
            return self.send_json(200, {"ok": not info["placeholder"],
                                        **info})
        if rest == "/history" and m == "GET":
            self.require_perm(c, "vms.view")
            vm = self.get_vm(c, vm_id)
            hours = _int_range(params.get("hours", 24), 1, 24 * 31, "hours")
            return self.send_json(200, {
                "vm_id": vm_id, "hours": hours,
                "samples": history_series(c, vm_id=vm_id, hours=hours),
                "host_samples": history_series(
                    c, host_id=vm_host_id(vm), hours=hours),
                "trend": host_trends(c).get(vm_host_id(vm)),
                "trend_text": trend_text(
                    host_trends(c).get(vm_host_id(vm)))})
        if rest == "/guest" and m == "GET":
            self.require_perm(c, "vms.view")
            vm = self.get_vm(c, vm_id)
            return self.send_json(200, guest_info(c, user, vm,
                                                  self.client_ip()))
        guest_m = re.match(r"^/guest/(run|copy-in|copy-out)$", rest)
        if guest_m and m == "POST":
            self.require_perm(c, "guest.operate")
            vm = self.get_vm(c, vm_id)
            if not vm_perms(c, user, vm_id)["operate"]:
                raise ApiError(403, "Per-VM operate permission denied")
            op = guest_m.group(1).replace("-", "_")
            return self.send_json(200, execute_guest_op(
                c, user, vm, op, body, self.client_ip()))
        if rest == "/guest/vault" and m == "POST":
            self.require_perm(c, "guest.operate")
            vm = self.get_vm(c, vm_id)
            username = str(body.get("guest_username")
                           or body.get("username") or "").strip()
            password = str(body.get("guest_password")
                           or body.get("password") or "")
            if not username or not password:
                raise ApiError(400, "Guest username and password required")
            c.execute("UPDATE vms SET guest_user_enc=?,guest_pass_enc=? "
                      "WHERE id=?", (encrypt_secret(username),
                                     encrypt_secret(password), vm_id))
            audit(c, user["username"], "guest.vault.save", vm["name"],
                  "guest credentials saved to encrypted vault",
                  self.client_ip())
            c.commit()
            return self.send_json(200, {"ok": True,
                "message": "Guest credentials saved encrypted for "
                           f"{vm['name']}"})
        if rest == "/guest/vault" and m == "DELETE":
            self.require_perm(c, "guest.operate")
            vm = self.get_vm(c, vm_id)
            c.execute("UPDATE vms SET guest_user_enc='',guest_pass_enc='' "
                      "WHERE id=?", (vm_id,))
            audit(c, user["username"], "guest.vault.clear", vm["name"],
                  "guest credential vault cleared", self.client_ip())
            c.commit()
            return self.send_json(200, {"ok": True,
                                        "message": "Vault cleared"})
        if rest == "/nics" and m == "GET":
            self.require_perm(c, "vms.view")
            vm = self.get_vm(c, vm_id)
            return self.send_json(200, {"nics": _json_list(vm["nics_json"]),
                                        "network": vm["network"]})
        if rest == "/nics" and m == "POST":
            self.require_perm(c, "vms.manage")
            vm = self.get_vm(c, vm_id)
            _require_stopped(vm, "adding a NIC")
            chosen = {}
            def _add(kv):
                idx = next_nic_index(kv)
                chosen["index"] = idx
                return nic_updates(idx, body)
            vmx_edit(c, user, vm, _add, "vm.nic.add",
                     f"added ethernet{chosen.get('index')} "
                     f"({body.get('connection_type') or 'nat'})",
                     self.client_ip())
            fresh = self.get_vm(c, vm_id)
            return self.send_json(200, {"ok": True,
                "message": f"Added ethernet{chosen['index']} to "
                           f"{vm['name']} (.vmx backed up)",
                "nics": _json_list(fresh["nics_json"])})
        nic_m = re.match(r"^/nics/(\d+)$", rest)
        if nic_m and m == "PATCH":
            self.require_perm(c, "vms.manage")
            vm = self.get_vm(c, vm_id)
            _require_stopped(vm, "editing a NIC")
            idx = int(nic_m.group(1))
            def _edit(kv):
                existing = [n for n in parse_nics(kv)
                            if n["index"] == idx]
                if not existing:
                    raise ApiError(404, f"ethernet{idx} not found")
                return nic_updates(idx, body, existing=existing[0])
            vmx_edit(c, user, vm, _edit, "vm.nic.edit",
                     f"ethernet{idx} -> "
                     f"{body.get('connection_type') or body.get('network')}",
                     self.client_ip())
            fresh = self.get_vm(c, vm_id)
            return self.send_json(200, {"ok": True,
                "message": f"Updated ethernet{idx} on {vm['name']} "
                           "(.vmx backed up)",
                "nics": _json_list(fresh["nics_json"])})
        if nic_m and m == "DELETE":
            self.require_perm(c, "vms.manage")
            vm = self.get_vm(c, vm_id)
            _require_stopped(vm, "removing a NIC")
            idx = int(nic_m.group(1))
            approval_id, _new = create_approval(
                c, user, "nic_remove", vm, "nic_remove",
                {"vm_id": vm_id, "index": idx}, self.client_ip())
            return self.send_json(202, {"ok": True,
                "approval_required": True, "approval_id": approval_id,
                "message": f"Removing ethernet{idx} from {vm['name']} "
                           "requires approval"})
        if rest == "/disks" and m == "GET":
            self.require_perm(c, "vms.view")
            vm = self.get_vm(c, vm_id)
            return self.send_json(200, {
                "disks": _json_list(vm["disks_json"]),
                "cdroms": _json_list(vm["cdroms_json"])})
        if rest == "/disks" and m == "POST":
            self.require_perm(c, "vms.manage")
            vm = self.get_vm(c, vm_id)
            return self.send_json(200, execute_add_disk(
                c, user, vm, body.get("size_gb"), self.client_ip()))
        if rest == "/disks/resize" and m == "POST":
            self.require_perm(c, "vms.manage")
            vm = self.get_vm(c, vm_id)
            return self.send_json(200, execute_resize_disk(
                c, user, vm, str(body.get("device") or ""),
                body.get("new_size_gb"), self.client_ip()))
        disk_m = re.match(r"^/disks/([a-z]+\d+:\d+)$", rest)
        if disk_m and m == "DELETE":
            self.require_perm(c, "vms.manage")
            vm = self.get_vm(c, vm_id)
            _require_stopped(vm, "removing a disk")
            approval_id, _new = create_approval(
                c, user, "disk_remove", vm, "disk_remove",
                {"vm_id": vm_id, "device": disk_m.group(1),
                 "delete_file": bool(body.get("delete_file"))},
                self.client_ip())
            return self.send_json(202, {"ok": True,
                "approval_required": True, "approval_id": approval_id,
                "message": f"Removing disk {disk_m.group(1)} from "
                           f"{vm['name']} requires approval"})
        if rest == "/cdrom" and m == "GET":
            self.require_perm(c, "vms.view")
            vm = self.get_vm(c, vm_id)
            return self.send_json(200,
                                  {"cdroms": _json_list(vm["cdroms_json"])})
        if rest == "/cdrom" and m == "POST":
            self.require_perm(c, "vms.manage")
            vm = self.get_vm(c, vm_id)
            iso = "" if body.get("detach") else str(
                body.get("iso_path") or "")
            if not body.get("detach") and not iso:
                raise ApiError(400, "iso_path is required (or detach=true)")
            return self.send_json(200, attach_cd(
                c, user, vm, iso, body.get("device") or None,
                self.client_ip()))
        raise ApiError(404, "Not found")

    def api_vm_bulk(self, c, user, body):
        action = str(body.get("action") or "")
        if action not in VM_ACTIONS:
            raise ApiError(400, f"action must be one of {', '.join(VM_ACTIONS)}")
        results = []
        for vm_id in body.get("ids") or body.get("vm_ids") or []:
            row = c.execute("SELECT * FROM vms WHERE id=?", (vm_id,)).fetchone()
            if not row:
                results.append({"id": vm_id, "name": "", "ok": False,
                                "message": "VM not found"})
                continue
            if not vm_perms(c, user, row["id"])["operate"]:
                results.append({"id": row["id"], "name": row["name"],
                                "ok": False,
                                "message": "Per-VM operate permission denied"})
                continue
            if action == "hard_off" and row["critical"]:
                approval_id, _n = create_approval(
                    c, user, "hard_off", row, "hard_off", {"vm_id": row["id"]},
                    self.client_ip())
                results.append({"id": row["id"], "name": row["name"],
                                "ok": False, "approval_id": approval_id,
                                "message": "Approval required (critical VM)"})
                continue
            try:
                res = execute_vm_action(
                    c, user, row, action, self.client_ip(),
                    override_reason=str(body.get("override_reason")
                                        or ""))
                results.append({"id": row["id"], "name": row["name"],
                                "ok": True, "message": res["message"]})
            except ApiError as exc:
                results.append({"id": row["id"], "name": row["name"],
                                "ok": False, "message": exc.message})
        return self.send_json(200, {"ok": all(r["ok"] for r in results),
                                    "results": results})

    def _edit_vmx(self, c, user, vm, updates, audit_action, detail):
        """Backup + SFTP-edit .vmx keys; returns backup path."""
        row, cfg = require_host(c, vm_host_id(vm))
        check_vmx_path(cfg, vm["vmx_path"])
        c.commit()
        client = None
        try:
            client, fingerprint = ssh_connect(cfg)
            note_fingerprint(c, cfg, fingerprint, cfg.get('host_id'))
            backup = backup_vmx(client, vm["vmx_path"])
            text = sftp_read(client, vm["vmx_path"])
            sftp_write(client, vm["vmx_path"], set_vmx_keys(text, updates))
            audit(c, user["username"], audit_action, vm["name"],
                  f"{detail} (backup {posixpath.basename(backup)})",
                  self.client_ip())
            c.commit()
            return backup
        except SSHError as exc:
            raise ApiError(502, str(exc))
        finally:
            if client:
                try:
                    client.close()
                except Exception:
                    pass

    def api_vm_hardware(self, c, user, vm_id, body):
        vm = self.get_vm(c, vm_id)
        if vm["state"] == "running":
            raise ApiError(409, "Stop the VM before editing hardware")
        updates, changed = {}, []
        vcpus, ram_mb = vm["vcpus"], vm["ram_mb"]
        if body.get("vcpus") is not None:
            vcpus = _int_range(body["vcpus"], 1, 32, "vcpus")
            updates["numvcpus"] = str(vcpus)
            updates["cpuid.coresPerSocket"] = str(vcpus)
            changed.append(f"vcpus={vcpus}")
        if body.get("ram_mb") is not None:
            ram_mb = _int_range(body["ram_mb"], 256, 262144, "ram_mb")
            updates["memsize"] = str(ram_mb)
            changed.append(f"ram_mb={ram_mb}")
        network = vm["network"]
        if body.get("network"):
            network = str(body["network"]).lower()
            if network not in ("bridged", "nat", "hostonly", "host-only", "custom"):
                raise ApiError(400, "network must be bridged, nat, hostonly or custom")
            updates["ethernet0.connectionType"] = "hostonly" if network == "host-only" else network
            if network == "custom":
                vmnet = normalise_vmnet(body.get("vmnet"))
                if not vmnet:
                    raise ApiError(400, "vmnet is required for custom networking")
                updates["ethernet0.vnet"] = vmnet
                network = f"custom ({vmnet})"
            else:
                updates["ethernet0.vnet"] = None
            changed.append(f"network={network}")
        if not updates:
            raise ApiError(400, "Nothing to change")
        self._edit_vmx(c, user, vm, updates, "vm.hardware",
                       "hardware: " + ", ".join(changed))
        c.execute("UPDATE vms SET vcpus=?,ram_mb=?,network=? WHERE id=?",
                  (vcpus, ram_mb, network, vm_id))
        c.commit()
        return self.send_json(200, {"ok": True,
            "message": f"Hardware updated for {vm['name']} (.vmx backed up on host)",
            "vm": public_vm(c, user, self.get_vm(c, vm_id))})

    def api_vm_console(self, c, user, vm_id, body):
        vm = self.get_vm(c, vm_id)
        enabled = bool(body.get("enabled"))
        port = vm["vnc_port"]
        password_enc = vm["vnc_password_enc"]
        if enabled:
            if body.get("port"):
                port = _int_range(body["port"], 5901, 65535, "port")
            elif not port:
                port = allocate_vnc_port(c)
            password = str(body.get("password") or "")
            if password:
                password_enc = encrypt_secret(password)
            elif password_enc:
                password = decrypt_secret(password_enc)
            else:
                password = secrets.token_urlsafe(12)[:8]
                password_enc = encrypt_secret(password)
            updates = {"RemoteDisplay.vnc.enabled": "TRUE",
                       "RemoteDisplay.vnc.port": str(port),
                       "RemoteDisplay.vnc.password": password,
                       "RemoteDisplay.vnc.ip": "127.0.0.1"}
        else:
            updates = {"RemoteDisplay.vnc.enabled": "FALSE",
                       "RemoteDisplay.vnc.password": None}
            password_enc = ""
        self._edit_vmx(c, user, vm, updates, "vm.console",
                       f"VNC {'enabled on loopback port ' + str(port) if enabled else 'disabled'}")
        c.execute("UPDATE vms SET vnc_enabled=?,vnc_port=?,vnc_password_enc=? "
                  "WHERE id=?", (1 if enabled else 0, port, password_enc, vm_id))
        c.commit()
        message = (f"VNC {'enabled' if enabled else 'disabled'} for {vm['name']}"
                   + (f" on loopback port {port}" if enabled else ""))
        if vm["state"] in ("running", "paused"):
            message += ("; takes effect only after a full power off/on "
                        "— a guest restart is not enough. Use 'Power "
                        "cycle now' in the Console tab (MosVM re-applies "
                        "the VNC keys after shutdown, before start, "
                        "because Workstation strips them on shutdown)")
        return self.send_json(200, {"ok": True, "message": message,
                                    "enabled": enabled, "port": port,
                                    "vm": public_vm(c, user,
                                                    self.get_vm(c, vm_id))})

    def api_vm_create(self, c, user, body):
        mode = str(body.get("mode") or "blank")
        name = str(body.get("name") or "")
        if not valid_vm_name(name):
            raise ApiError(400, "Invalid VM name (letters, digits, space, . _ -; "
                                "max 64 chars)")
        tags = body.get("tags") or []
        if isinstance(tags, str):
            tags = [t.strip() for t in tags.split(",") if t.strip()]
        if mode == "clone":
            source = self.get_vm(c, body.get("source_id") or body.get("source_vm_id"))
            result = execute_clone(
                c, user, source, name,
                str(body.get("clone_mode") or body.get("clone_type") or "full"),
                body.get("snapshot") or None,
                folder=str(body.get("folder") or source["folder"]),
                tags=[str(t) for t in tags], ip=self.client_ip(),
                network=body.get("network"),
                vmnet=body.get("vmnet", ""))
            if body.get("start_after") or body.get("start_after_create"):
                fresh = self.get_vm(c, result["vm"]["id"])
                execute_vm_action(c, user, fresh, "start", self.client_ip())
                result["vm"] = public_vm(c, user, self.get_vm(c, fresh["id"]))
                result["message"] += "; started"
            return self.send_json(200, result)
        if mode != "blank":
            raise ApiError(400, "mode must be blank or clone")
        vcpus = _int_range(body.get("vcpus", 2), 1, 32, "vcpus")
        ram_mb = _int_range(body.get("ram_mb", 4096), 256, 262144, "ram_mb")
        disk_gb = _int_range(body.get("disk_gb", 40), 1, 4096, "disk_gb")
        firmware = str(body.get("firmware") or "bios").lower()
        if firmware not in ("bios", "efi"):
            raise ApiError(400, "firmware must be bios or efi")
        network = str(body.get("network") or "nat").lower()
        if network not in ("bridged", "nat", "hostonly", "host-only", "custom"):
            raise ApiError(400, "network must be bridged, nat, hostonly or custom")
        vmnet = normalise_vmnet(body.get("vmnet")) if network == "custom" else ""
        if network == "custom" and not vmnet:
            raise ApiError(400, "vmnet is required for custom networking")
        iso_path = str(body.get("iso_path") or "")
        if iso_path and not posixpath.isabs(iso_path):
            raise ApiError(400, "iso_path must be an absolute path on the Workstation host")
        guest_os = str(body.get("guest_os") or "ubuntu-64")
        if not re.match(r"^[A-Za-z0-9._-]{1,64}$", guest_os):
            raise ApiError(400, "Invalid guest_os")
        row, cfg = require_host(c, body.get("host_id") or None)
        dest_dir = posixpath.join(cfg["vm_folder"], name)
        dest_vmx = posixpath.join(dest_dir, name + ".vmx")
        if c.execute("SELECT id FROM vms WHERE host_id=? AND vmx_path=?",
                     (row["id"], dest_vmx)).fetchone():
            raise ApiError(409, f"A VM already exists at {dest_vmx}")
        vnc_enabled = bool(body.get("vnc_enabled") or body.get("enable_vnc"))
        vnc_port = allocate_vnc_port(c) if vnc_enabled else None
        vnc_password = secrets.token_urlsafe(12)[:8] if vnc_enabled else ""
        task_id = create_task(c, "provision", None, "create", user["username"],
                              f"create blank VM {name}")
        c.execute("UPDATE tasks SET vm_name=? WHERE id=?", (name, task_id))
        c.commit()
        client = None
        try:
            client, fingerprint = ssh_connect(cfg)
            note_fingerprint(c, cfg, fingerprint, cfg.get('host_id'))
            rc, _o, _e = ssh_exec(client, f"test -e {shlex.quote(dest_dir)}")
            if rc == 0:
                raise SSHError(f"Destination already exists on host: {dest_dir}")
            rc, out, _e = ssh_exec(
                client, "command -v vmware-vdiskmanager || "
                        "ls /usr/bin/vmware-vdiskmanager 2>/dev/null || true")
            vdisk = out.strip().splitlines()[0].strip() if out.strip() else ""
            if not vdisk:
                raise SSHError("vmware-vdiskmanager not found on the Workstation host; "
                               "cannot create the virtual disk")
            if iso_path:
                rc, _o, _e = ssh_exec(client, f"test -f {shlex.quote(iso_path)}")
                if rc != 0:
                    raise SSHError(f"ISO not found on host: {iso_path}")
            rc, _o, err = ssh_exec(client, f"mkdir -p {shlex.quote(dest_dir)}")
            if rc != 0:
                raise SSHError(f"Could not create {dest_dir}: {err.strip()}")
            disk_path = posixpath.join(dest_dir, name + ".vmdk")
            rc, out, err = ssh_exec(
                client, " ".join(shlex.quote(x) for x in
                                 [vdisk, "-c", "-s", f"{disk_gb}GB", "-a",
                                  "lsilogic", "-t", "0", disk_path]),
                timeout=600)
            if rc != 0:
                ssh_exec(client, f"rmdir {shlex.quote(dest_dir)} 2>/dev/null || true")
                raise SSHError("vmware-vdiskmanager failed: " +
                               ((err or out).strip()[:400] or f"exit {rc}"))
            vmx_text = build_vmx(name, vcpus=vcpus, ram_mb=ram_mb,
                                 guest_os=guest_os, network=network,
                                 vmnet=vmnet, iso_path=iso_path,
                                 firmware=firmware, vnc_enabled=vnc_enabled,
                                 vnc_port=vnc_port, vnc_password=vnc_password)
            sftp_write(client, dest_vmx, vmx_text)
            display_network = f"custom ({vmnet})" if network == "custom" else network
            cur = c.execute(
                "INSERT INTO vms(host_id,vmx_path,name,guest_os,state,vcpus,"
                "ram_mb,disk_gb,network,firmware,folder,tags,health,"
                "vnc_enabled,vnc_port,vnc_password_enc,last_seen) "
                "VALUES(?,?,?,?,'stopped',?,?,?,?,?,?,?,?,?,?,?,?)",
                (row["id"], dest_vmx, name, guest_os, vcpus, ram_mb,
                 float(disk_gb),
                 display_network, firmware, str(body.get("folder") or ""),
                 json.dumps([str(t) for t in tags]), "ok",
                 1 if vnc_enabled else 0, vnc_port,
                 encrypt_secret(vnc_password) if vnc_password else "",
                 now_iso()))
            vm_id = cur.lastrowid
            c.execute("UPDATE tasks SET vm_id=? WHERE id=?", (vm_id, task_id))
            c.commit()
            reg = register_vm_in_workstation(
                c, user, self.get_vm(c, vm_id), client=client, cfg=cfg,
                ip=self.client_ip())
            message = f"Created blank VM {name}. " + reg["message"]
            if vnc_enabled:
                message += (f" with VNC on loopback port {vnc_port} "
                            "(password generated and stored encrypted)")
            finish_task(c, task_id, True, message)
            audit(c, user["username"], "vm.create", name,
                  f"blank VM {vcpus} vCPU {ram_mb} MB {disk_gb} GB {network}",
                  self.client_ip())
            c.commit()
            if body.get("start_after") or body.get("start_after_create"):
                execute_vm_action(c, user, self.get_vm(c, vm_id), "start",
                                  self.client_ip())
                message += "; started"
            return self.send_json(200, {"ok": True, "task_id": task_id,
                "message": message,
                "vm": public_vm(c, user, self.get_vm(c, vm_id))})
        except (SSHError, ApiError) as exc:
            msg = exc.message if isinstance(exc, ApiError) else str(exc)
            finish_task(c, task_id, False, msg)
            audit(c, user["username"], "vm.create", name, f"failed: {msg}",
                  self.client_ip())
            c.commit()
            raise ApiError(502, msg, task_id=task_id)
        finally:
            if client:
                try:
                    client.close()
                except Exception:
                    pass

    # ------------------------------------------------- multi-host APIs
    def api_host_isos(self, c, host_id):
        row = get_host(c, host_id)
        cfg = host_cfg(row)
        folder = cfg.get("iso_folder") or cfg.get("vm_folder") or ""
        if not row["configured"]:
            return self.send_json(200, {"ok": False, "isos": [],
                "folder": folder,
                "message": "Host not configured yet; ISO listing needs SSH"})
        client, _fp = ssh_connect(cfg)
        try:
            cmd = ("find " + shlex.quote(folder) +
                   " -maxdepth 2 -type f -iname '*.iso' -printf '%s\\t%p\\n' 2>/dev/null | head -200")
            _rc, out, _err = ssh_exec(client, cmd, timeout=30)
        finally:
            client.close()
        isos = []
        for line in out.splitlines():
            parts = line.split("\t", 1)
            if len(parts) == 2 and parts[1].lower().endswith(".iso"):
                isos.append({"path": parts[1],
                             "name": posixpath.basename(parts[1]),
                             "size_bytes": int(parts[0])
                             if parts[0].isdigit() else 0})
        isos.sort(key=lambda x: x["name"].lower())
        return self.send_json(200, {"ok": True, "folder": folder,
                                    "isos": isos})

    def _host_fields_from_body(self, c, user, body, existing=None):
        self._validate_host_body(body)
        base = dict(existing) if existing else {}
        def pick(key, default=""):
            v = body.get(key)
            return base.get(key, default) if v is None else v
        address = str(pick("address")).strip()
        ssh_user = str(pick("ssh_user")).strip()
        if not address or not ssh_user:
            raise ApiError(400, "Host address and SSH user are required")
        fields = {
            "name": str(pick("name") or address).strip()[:80],
            "address": address,
            "port": int(body.get("port") or base.get("port") or 22),
            "ssh_user": ssh_user,
            "auth_method": body.get("auth_method")
                           or base.get("auth_method") or "password",
            "vm_folder": str(pick("vm_folder")),
            "iso_folder": str(pick("iso_folder")),
            "vmrun_path": str(pick("vmrun_path")),
            "workstation_version": str(pick("workstation_version")),
            "configured": 1,
        }
        if body.get("password"):
            fields["password_enc"] = encrypt_secret(body["password"])
        if body.get("private_key"):
            fields["key_enc"] = encrypt_secret(body["private_key"])
        passphrase = body.get("key_passphrase") or body.get("passphrase")
        if passphrase:
            fields["key_pass_enc"] = encrypt_secret(passphrase)
        if existing:
            changed_target = (address != base["address"]
                              or fields["port"] != base["port"])
            if changed_target or body.get("accept_host_key"):
                fields["host_key_fingerprint"] = ""
            if changed_target:
                fields["state"] = "unknown"
        if body.get("autostart_on_boot") is not None:
            fields["autostart_on_boot"] = \
                1 if body["autostart_on_boot"] else 0
        return fields

    def api_host_create(self, c, user, body):
        fields = self._host_fields_from_body(c, user, body)
        fields["created_at"] = now_iso()
        cols = ",".join(fields)
        marks = ",".join("?" * len(fields))
        cur = c.execute(f"INSERT INTO hosts({cols}) VALUES({marks})",
                        tuple(fields.values()))
        if body.get("is_primary"):
            c.execute("UPDATE hosts SET is_primary=0")
            c.execute("UPDATE hosts SET is_primary=1 WHERE id=?",
                      (cur.lastrowid,))
        audit(c, user["username"], "host.create", fields["address"],
              f"name={fields['name']} ssh_user={fields['ssh_user']} "
              f"auth={fields['auth_method']}", self.client_ip())
        c.commit()
        return self.send_json(200, {"ok": True,
            "host": public_host(get_host(c, cur.lastrowid)),
            "hosts": public_hosts(c),
            "message": f"Host {fields['name']} added"})

    def api_host_update(self, c, user, host_id, body):
        row = get_host(c, host_id)
        fields = self._host_fields_from_body(c, user, body, existing=row)
        update_host_fields(c, host_id, fields)
        if body.get("is_primary"):
            c.execute("UPDATE hosts SET is_primary=0")
            c.execute("UPDATE hosts SET is_primary=1 WHERE id=?",
                      (host_id,))
        audit(c, user["username"], "host.update", fields["address"],
              f"name={fields['name']} autostart_on_boot="
              f"{fields.get('autostart_on_boot', row['autostart_on_boot'])}",
              self.client_ip())
        c.commit()
        return self.send_json(200, {"ok": True,
            "host": public_host(get_host(c, host_id)),
            "hosts": public_hosts(c), "message": "Host saved"})

    def api_host_delete(self, c, user, host_id, body, params):
        row = get_host(c, host_id)
        if c.execute("SELECT COUNT(*) FROM hosts").fetchone()[0] <= 1:
            raise ApiError(409, "Cannot remove the only host")
        vm_count = c.execute("SELECT COUNT(*) FROM vms WHERE host_id=?",
                             (host_id,)).fetchone()[0]
        cascade = bool((body or {}).get("cascade")
                       or params.get("cascade") in ("1", "true"))
        if vm_count and not cascade:
            raise ApiError(409,
                f"Host has {vm_count} VM record(s). Removing it would "
                "delete MosVM's metadata for them (VM files on the host "
                "are never touched). Re-send with cascade=true to confirm.")
        if vm_count:
            c.execute("DELETE FROM vm_permissions WHERE vm_id IN "
                      "(SELECT id FROM vms WHERE host_id=?)", (host_id,))
            c.execute("DELETE FROM vms WHERE host_id=?", (host_id,))
        was_primary = bool(row["is_primary"])
        c.execute("DELETE FROM hosts WHERE id=?", (host_id,))
        if was_primary:
            nxt = c.execute("SELECT id FROM hosts ORDER BY id LIMIT 1"
                            ).fetchone()
            if nxt:
                c.execute("UPDATE hosts SET is_primary=1 WHERE id=?",
                          (nxt[0],))
        audit(c, user["username"], "host.delete", row["address"],
              f"name={row['name']} vm_metadata_removed={vm_count} "
              "(host files untouched)", self.client_ip())
        c.commit()
        return self.send_json(200, {"ok": True, "hosts": public_hosts(c),
            "message": f"Host {row['name'] or row['address']} removed"
                       + (f" with {vm_count} VM record(s)" if vm_count
                          else "")})

    # -------------------------------------------------- schedule APIs
    def _schedule_fields(self, body, existing=None):
        base = dict(existing) if existing else {}
        def pick(key, default=None):
            v = body.get(key)
            return base.get(key, default) if v is None else v
        name = str(pick("name", "") or "").strip()
        if not name:
            raise ApiError(400, "Schedule name is required")
        action = str(pick("action", "start"))
        if action not in SCHEDULE_ACTIONS:
            raise ApiError(400, "action must be one of "
                                + ", ".join(SCHEDULE_ACTIONS))
        target_type = str(pick("target_type", "vm"))
        if target_type not in ("vm", "folder", "tag"):
            raise ApiError(400, "target_type must be vm, folder or tag")
        vm_id = pick("vm_id")
        target_value = str(pick("target_value", "") or "")
        if target_type == "vm" and not vm_id:
            raise ApiError(400, "vm_id is required for a VM target")
        if target_type in ("folder", "tag") and not target_value:
            raise ApiError(400, f"target_value is required for a "
                                f"{target_type} target")
        preset = str(pick("preset", "") or "")
        cron = str(pick("cron", "") or "").strip()
        if preset and preset != "custom":
            cron = cron_from_preset(preset, pick("time", "02:00"),
                                    pick("weekday", 0))
        if not cron:
            raise ApiError(400, "Provide a cron expression or a preset")
        parse_cron(cron)  # validate
        prefix = str(pick("snapshot_prefix", "scheduled") or "scheduled")
        if not valid_snapshot_name(prefix):
            raise ApiError(400, "Invalid snapshot prefix")
        enabled = pick("enabled", 1)
        return {"name": name[:80], "action": action,
                "target_type": target_type, "target_value": target_value,
                "vm_id": int(vm_id) if vm_id else None,
                "host_id": int(pick("host_id")) if pick("host_id") else None,
                "cron": cron, "preset": preset,
                "enabled": 1 if enabled else 0,
                "require_approval": 1 if pick("require_approval") else 0,
                "snapshot_prefix": prefix,
                "next_run_at": cron_next_run(cron).isoformat(
                    timespec="seconds") if enabled else ""}

    def api_schedule_create(self, c, user, body):
        fields = self._schedule_fields(body)
        fields["created_by"] = user["username"]
        fields["created_at"] = now_iso()
        cols = ",".join(fields)
        cur = c.execute(
            f"INSERT INTO schedules({cols}) VALUES"
            f"({','.join('?' * len(fields))})", tuple(fields.values()))
        audit(c, user["username"], "schedule.create", fields["name"],
              f"{fields['action']} {fields['target_type']}="
              f"{fields['target_value'] or fields['vm_id']} "
              f"cron={fields['cron']} enabled={fields['enabled']}",
              self.client_ip())
        c.commit()
        row = c.execute("SELECT * FROM schedules WHERE id=?",
                        (cur.lastrowid,)).fetchone()
        return self.send_json(200, {"ok": True,
                                    "schedule": schedule_public(row)})

    def api_schedule_update(self, c, user, schedule_id, body):
        row = c.execute("SELECT * FROM schedules WHERE id=?",
                        (schedule_id,)).fetchone()
        if not row:
            raise ApiError(404, "Schedule not found")
        fields = self._schedule_fields(body, existing=row)
        sets = ",".join(f"{k}=?" for k in fields)
        c.execute(f"UPDATE schedules SET {sets} WHERE id=?",
                  (*fields.values(), schedule_id))
        audit(c, user["username"], "schedule.update", fields["name"],
              f"enabled={fields['enabled']} cron={fields['cron']}",
              self.client_ip())
        c.commit()
        fresh = c.execute("SELECT * FROM schedules WHERE id=?",
                          (schedule_id,)).fetchone()
        return self.send_json(200, {"ok": True,
                                    "schedule": schedule_public(fresh)})

    # ---------------------------------------------------- policy APIs
    def _policy_fields(self, body, existing=None):
        base = dict(existing) if existing else {}
        def pick(key, default=None):
            v = body.get(key)
            return base.get(key, default) if v is None else v
        name = str(pick("name", "") or "").strip()
        if not name:
            raise ApiError(400, "Policy name is required")
        target_type = str(pick("target_type", "vm"))
        if target_type not in ("vm", "folder", "tag"):
            raise ApiError(400, "target_type must be vm, folder or tag")
        vm_id = pick("vm_id")
        target_value = str(pick("target_value", "") or "")
        if target_type == "vm" and not vm_id:
            raise ApiError(400, "vm_id is required for a VM target")
        if target_type in ("folder", "tag") and not target_value:
            raise ApiError(400, f"target_value is required for a "
                                f"{target_type} target")
        frequency = str(pick("frequency", "daily"))
        if frequency not in ("daily", "weekly"):
            raise ApiError(400, "frequency must be daily or weekly")
        time_hhmm = str(pick("time_hhmm", None) or pick("time", "02:00"))
        if not re.match(r"^([01]\d|2[0-3]):[0-5]\d$", time_hhmm):
            raise ApiError(400, "time must be HH:MM")
        prefix = str(pick("name_prefix", "auto") or "auto")
        if not valid_snapshot_name(prefix):
            raise ApiError(400, "Invalid snapshot name prefix")
        enabled = pick("enabled", 1)
        fields = {"name": name[:80], "target_type": target_type,
                  "target_value": target_value,
                  "vm_id": int(vm_id) if vm_id else None,
                  "host_id": int(pick("host_id"))
                             if pick("host_id") else None,
                  "frequency": frequency, "time_hhmm": time_hhmm,
                  "weekday": _int_range(pick("weekday", 0), 0, 6,
                                        "weekday"),
                  "keep_n": _int_range(pick("keep_n", 7), 1, 365, "keep_n"),
                  "name_prefix": prefix,
                  "enabled": 1 if enabled else 0}
        fields["next_run_at"] = policy_next_run(fields).isoformat(
            timespec="seconds") if enabled else ""
        return fields

    def api_policy_create(self, c, user, body):
        fields = self._policy_fields(body)
        fields["created_by"] = user["username"]
        fields["created_at"] = now_iso()
        cols = ",".join(fields)
        cur = c.execute(
            f"INSERT INTO snapshot_policies({cols}) VALUES"
            f"({','.join('?' * len(fields))})", tuple(fields.values()))
        audit(c, user["username"], "policy.create", fields["name"],
              f"{fields['frequency']} {fields['time_hhmm']} keep "
              f"{fields['keep_n']} prefix={fields['name_prefix']} "
              f"enabled={fields['enabled']}", self.client_ip())
        c.commit()
        row = c.execute("SELECT * FROM snapshot_policies WHERE id=?",
                        (cur.lastrowid,)).fetchone()
        return self.send_json(200, {"ok": True,
                                    "policy": policy_public(row)})

    def api_policy_update(self, c, user, policy_id, body):
        row = c.execute("SELECT * FROM snapshot_policies WHERE id=?",
                        (policy_id,)).fetchone()
        if not row:
            raise ApiError(404, "Snapshot policy not found")
        fields = self._policy_fields(body, existing=row)
        sets = ",".join(f"{k}=?" for k in fields)
        c.execute(f"UPDATE snapshot_policies SET {sets} WHERE id=?",
                  (*fields.values(), policy_id))
        audit(c, user["username"], "policy.update", fields["name"],
              f"enabled={fields['enabled']} keep={fields['keep_n']}",
              self.client_ip())
        c.commit()
        fresh = c.execute("SELECT * FROM snapshot_policies WHERE id=?",
                          (policy_id,)).fetchone()
        return self.send_json(200, {"ok": True,
                                    "policy": policy_public(fresh)})

    # ----------------------------------------------------- alert APIs
    def api_alert_settings_save(self, c, user, body):
        numeric = {"alert_cpu_warn": (0, 100), "alert_cpu_crit": (0, 100),
                   "alert_mem_warn": (0, 100), "alert_mem_crit": (0, 100),
                   "alert_disk_warn": (0, 100), "alert_disk_crit": (0, 100),
                   "alert_cooldown_min": (0, 10080), "smtp_port": (1, 65535)}
        for key, (lo, hi) in numeric.items():
            short = key.replace("alert_", "")
            if body.get(short) is not None:
                set_setting(c, key, str(_int_range(body[short], lo, hi,
                                                   short)))
            elif body.get(key) is not None:
                set_setting(c, key, str(_int_range(body[key], lo, hi, key)))
        for key in ("smtp_host", "smtp_user", "smtp_from", "smtp_to",
                    "webhook_url"):
            if body.get(key) is not None:
                value = str(body[key]).strip()
                if key == "webhook_url" and value and not \
                        value.startswith(("http://", "https://")):
                    raise ApiError(400, "webhook_url must start with "
                                        "http:// or https://")
                set_setting(c, key, value)
        for key in ("smtp_enabled", "smtp_tls", "webhook_enabled"):
            if body.get(key) is not None:
                set_setting(c, key, "1" if body[key] else "0")
        if body.get("smtp_password"):
            set_setting(c, "smtp_password_enc",
                        encrypt_secret(str(body["smtp_password"])))
        if body.get("webhook_auth"):
            set_setting(c, "webhook_auth_enc",
                        encrypt_secret(str(body["webhook_auth"])))
        audit(c, user["username"], "alerts.settings", "",
              "thresholds/channels updated (secrets not logged)",
              self.client_ip())
        c.commit()
        evaluate_alerts(c)
        return self.send_json(200, {"ok": True,
                                    "settings": alert_settings(c),
                                    "message": "Alert settings saved"})

    def api_alert_test(self, c, user, email=True):
        cfg = alert_settings(c)
        fake = {"id": 0, "alert_key": "test", "severity": "info",
                "category": "test", "title": "MosVM test alert",
                "detail": "This is a test from MosVM alert settings.",
                "host_id": None, "vm_id": None, "status": "active",
                "first_seen": now_iso(), "last_seen": now_iso(),
                "occurrence_count": 1}
        try:
            if email:
                if not cfg["smtp_host"] or not cfg["smtp_to"]:
                    raise ApiError(400, "Configure SMTP host and recipient "
                                        "first")
                send_alert_email(c, fake)
            else:
                if not cfg["webhook_url"]:
                    raise ApiError(400, "Configure a webhook URL first")
                send_alert_webhook(c, fake)
        except ApiError:
            raise
        except Exception as exc:
            raise ApiError(502, f"Test {'email' if email else 'webhook'} "
                                f"failed: {exc}")
        audit(c, user["username"], "alerts.test", "email" if email
              else "webhook", "test notification sent", self.client_ip())
        c.commit()
        return self.send_json(200, {"ok": True,
            "message": f"Test {'email' if email else 'webhook'} sent"})

    # ------------------------------------------------------------ user APIs
    def api_user_create(self, c, user, body):
        username = str(body.get("username") or "").strip()
        password = str(body.get("password") or "")
        role = str(body.get("role") or "Read-only")
        if not re.match(r"^[A-Za-z0-9_.-]{3,64}$", username):
            raise ApiError(400, "Username must be 3-64 letters, digits, _ . or -")
        if len(password) < 10:
            raise ApiError(400, "Password must be at least 10 characters")
        if role not in ROLES:
            raise ApiError(400, f"role must be one of {', '.join(ROLES)}")
        if c.execute("SELECT id FROM users WHERE username=?",
                     (username,)).fetchone():
            raise ApiError(409, "Username already exists")
        cur = c.execute(
            "INSERT INTO users(username,display_name,email,password_hash,role,"
            "active,created_at) VALUES(?,?,?,?,?,1,?)",
            (username, str(body.get("display_name") or username),
             str(body.get("email") or ""), hash_password(password), role,
             now_iso()))
        audit(c, user["username"], "user.create", username, f"role {role}",
              self.client_ip())
        c.commit()
        row = c.execute("SELECT * FROM users WHERE id=?",
                        (cur.lastrowid,)).fetchone()
        return self.send_json(200, {"ok": True, "user": public_user(dict(row))})

    def api_user_modify(self, c, user, user_id, body):
        row = c.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        if not row:
            raise ApiError(404, "User not found")
        if self.command == "DELETE":
            if user_id == user["id"]:
                raise ApiError(400, "You cannot delete your own account")
            if row["role"] == "Super Admin" and c.execute(
                    "SELECT COUNT(*) FROM users WHERE role='Super Admin' "
                    "AND active=1").fetchone()[0] <= 1:
                raise ApiError(400, "Cannot delete the last Super Admin")
            c.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
            c.execute("DELETE FROM vm_permissions WHERE user_id=?", (user_id,))
            c.execute("DELETE FROM saved_views WHERE user_id=?", (user_id,))
            c.execute("DELETE FROM users WHERE id=?", (user_id,))
            audit(c, user["username"], "user.delete", row["username"], "",
                  self.client_ip())
            c.commit()
            return self.send_json(200, {"ok": True,
                                        "message": f"User {row['username']} deleted"})
        role = str(body.get("role") or row["role"])
        if role not in ROLES:
            raise ApiError(400, f"role must be one of {', '.join(ROLES)}")
        active = 1 if body.get("active", row["active"]) else 0
        if row["role"] == "Super Admin" and (role != "Super Admin" or not active) \
                and c.execute("SELECT COUNT(*) FROM users WHERE "
                              "role='Super Admin' AND active=1").fetchone()[0] <= 1:
            raise ApiError(400, "Cannot demote or disable the last Super Admin")
        password_hash = row["password_hash"]
        if body.get("password"):
            if len(str(body["password"])) < 10:
                raise ApiError(400, "Password must be at least 10 characters")
            password_hash = hash_password(str(body["password"]))
        c.execute("UPDATE users SET display_name=?,email=?,role=?,active=?,"
                  "password_hash=? WHERE id=?",
                  (str(body.get("display_name", row["display_name"])),
                   str(body.get("email", row["email"])), role, active,
                   password_hash, user_id))
        if not active:
            c.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
        audit(c, user["username"], "user.update", row["username"],
              f"role {role} active={bool(active)}", self.client_ip())
        c.commit()
        fresh = c.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        return self.send_json(200, {"ok": True, "user": public_user(dict(fresh))})

    # -------------------------------------------------------- approvals API
    def api_approval_decide(self, c, user, approval_id, decision, body):
        row = c.execute("SELECT * FROM approvals WHERE id=?",
                        (approval_id,)).fetchone()
        if not row:
            raise ApiError(404, "Approval not found")
        if row["status"] != "pending":
            raise ApiError(409, f"Approval already {row['status']}")
        reason = str(body.get("reason") or "")
        if decision == "reject":
            c.execute("UPDATE approvals SET status='rejected',decided_by=?,"
                      "reason=?,decided_at=? WHERE id=?",
                      (user["username"], reason, now_iso(), approval_id))
            audit(c, user["username"], "approval.reject", row["vm_name"],
                  f"{row['kind']} rejected: {reason}", self.client_ip())
            c.commit()
            fresh = c.execute("SELECT * FROM approvals WHERE id=?",
                              (approval_id,)).fetchone()
            return self.send_json(200, {"ok": True,
                "approval": approval_public(fresh),
                "message": "Request rejected"})
        # approve
        if get_setting(c, "two_person", "1") == "1" and \
                row["requested_by"] == user["username"]:
            approvers = [r for r in c.execute(
                "SELECT username,role FROM users WHERE active=1").fetchall()
                if "approvals.approve" in role_permissions(r["role"])]
            if len(approvers) > 1:
                raise ApiError(403, "Two-person rule: the requester cannot "
                                    "approve their own request")
        c.execute("UPDATE approvals SET status='approved',decided_by=?,reason=?,"
                  "decided_at=? WHERE id=?",
                  (user["username"], reason, now_iso(), approval_id))
        audit(c, user["username"], "approval.approve", row["vm_name"],
              f"{row['kind']} approved: {reason}", self.client_ip())
        c.commit()
        payload = json.loads(row["payload_json"] or "{}")
        vm = c.execute("SELECT * FROM vms WHERE id=?",
                       (row["vm_id"],)).fetchone()
        result, task_id = None, None
        try:
            if row["kind"] == "host_power":
                result = execute_host_power(
                    c, user, int(payload.get("host_id") or 0),
                    payload.get("action", ""),
                    bool(payload.get("clean_shutdown_vms")),
                    payload.get("reason", ""), ip=self.client_ip())
            elif row["kind"] == "backup_restore":
                backup = c.execute("SELECT * FROM backups WHERE id=?",
                                   (payload.get("backup_id"),)).fetchone()
                if not backup:
                    raise ApiError(404, "Backup no longer exists")
                result = execute_restore(
                    c, user, backup, payload.get("name", ""),
                    payload.get("dest_folder", ""), overwrite_live=True,
                    confirm=True, ip=self.client_ip())
            elif row["kind"] not in ("backup_restore", "host_power") \
                    and not vm:
                raise ApiError(404, "VM no longer exists")
            if row["kind"] in ("backup_restore", "host_power"):
                pass
            elif row["kind"] == "delete":
                result = execute_delete_vm(c, user, vm, self.client_ip())
            elif row["kind"] == "hard_off":
                result = execute_vm_action(c, user, vm, "hard_off",
                                           self.client_ip())
            elif row["kind"] == "snapshot_delete":
                result = execute_snapshot_op(c, user, vm, "delete",
                                             payload.get("snapshot", ""),
                                             self.client_ip())
            elif row["kind"] == "nic_remove":
                result = execute_remove_nic(
                    c, user, vm, int(payload.get("index", 0)),
                    self.client_ip())
            elif row["kind"] == "disk_remove":
                result = execute_remove_disk(
                    c, user, vm, str(payload.get("device", "")),
                    bool(payload.get("delete_file")), self.client_ip())
            elif row["kind"] == "maintenance_override":
                result = execute_vm_action(
                    c, user, vm, payload.get("action", ""),
                    self.client_ip(),
                    override_reason=payload.get("override_reason", ""),
                    bypass_maintenance=True)
            elif row["kind"] == "patch_remediate":
                result = execute_patch_remediation(
                    c, user, vm, payload, ip=self.client_ip(),
                    bypass_approval=True,
                    base_url=patch_proxy_base_url(self.headers.get('Host', '')))
            elif row["kind"] == "schedule_action":
                result = execute_vm_action(c, user, vm,
                                           payload.get("action", ""),
                                           self.client_ip())
            else:
                raise ApiError(400, f"Unknown approval kind: {row['kind']}")
            task_id = result.get("task_id")
            message = result.get("message", "Approved action completed")
            ok = True
        except ApiError as exc:
            message = f"Approved, but execution failed: {exc.message}"
            task_id = exc.task_id
            ok = False
        fresh = c.execute("SELECT * FROM approvals WHERE id=?",
                          (approval_id,)).fetchone()
        return self.send_json(200, {"ok": ok,
            "approval": approval_public(fresh), "task_id": task_id,
            "message": message})

    # ------------------------------------------------------------ audit API
    def api_audit(self, c, params, csv_out=False):
        where, args = build_filter_where(params, audit_filter_spec())
        base = ("SELECT a.* FROM audit a "
                "LEFT JOIN vms v ON v.name=a.obj")
        if csv_out:
            clause = (" WHERE " + " AND ".join(where)) if where else ""
            rows = c.execute(base + clause + " ORDER BY a.id DESC LIMIT 5000",
                             args).fetchall()
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["id", "ts", "username", "action", "obj", "detail", "ip"])
            for r in rows:
                w.writerow([r["id"], r["ts"], r["username"], r["action"],
                            r["obj"], r["detail"], r["ip"]])
            return self.send_bytes(200, buf.getvalue(), "text/csv", {
                "Content-Disposition": 'attachment; filename="mosvm-audit.csv"'})
        page, per = parse_pagination(params, 50)
        rows, meta = paged(c, base, where, args, "a.id DESC", page, per)
        return self.send_json(200, {"audit": [audit_public(r) for r in rows],
                                    **meta})

    # ----------------------------------------------------------- report APIs
    def report_context(self, c):
        """Alerts/backups/history for report charts (best-effort)."""
        def rows(sql):
            try:
                return [dict(r) for r in c.execute(sql).fetchall()]
            except Exception:
                return []
        return {
            "alerts": rows("SELECT severity,status,category,title,host_id,"
                           "vm_id,first_seen,last_seen FROM alerts "
                           "ORDER BY id DESC LIMIT 1000"),
            "backups": rows("SELECT vm_name,status,method,size_bytes,"
                            "file_count,created_at FROM backups "
                            "ORDER BY id DESC LIMIT 1000"),
            "patch": patch_rows(c),
            "samples": rows("SELECT ts,ts_epoch,host_id,cpu_pct,mem_pct,"
                            "disk_pct,disk_free_gb,disk_total_gb "
                            "FROM metric_samples WHERE vm_id IS NULL "
                            "ORDER BY ts_epoch DESC LIMIT 600")[::-1],
        }

    def make_report(self, c, user, template, filters, options=None):
        ctx = self.report_context(c)
        if template == "chargeback":
            filters = filters or {}
            return chargeback_report(
                c, user, str(filters.get("group_by") or "owner"),
                _int_range(filters.get("days", 30), 1, 365, "days"),
                options=options, context=ctx)
        if template not in REPORT_TEMPLATES:
            raise ApiError(400, f"template must be one of "
                                f"{', '.join(REPORT_TEMPLATES)}")
        vms = [public_vm(c, user, r) for r in c.execute(
            "SELECT * FROM vms ORDER BY name COLLATE NOCASE").fetchall()]
        audit_rows = [audit_public(r) for r in c.execute(
            "SELECT * FROM audit ORDER BY id DESC LIMIT 2000").fetchall()]
        return build_report(template, vms=vms, host=public_host(get_host(c)),
                            audit=audit_rows, filters=filters or {},
                            hosts=public_hosts(c), trends=host_trends(c),
                            alerts=ctx["alerts"], backups=ctx["backups"],
                            samples=ctx["samples"], options=options,
                            patch=ctx.get("patch"))

    def api_report_export(self, c, user, params):
        template = params.get("template", "inventory")
        fmt = params.get("format", "csv")
        if fmt not in ("csv", "pdf"):
            raise ApiError(400, "format must be csv or pdf")
        filters = {k: params[k] for k in ("state", "folder", "tag", "owner",
                                          "q", "host_id", "group_by", "days",
                                          "from", "to", "vm", "user", "action")
                   if params.get(k)}
        options = None
        if params.get("options"):
            try:
                options = json.loads(params["options"])
            except Exception:
                raise ApiError(400, "options must be valid JSON")
        report = self.make_report(c, user, template, filters, options)
        audit(c, user["username"], "report.export", template,
              f"{fmt} export, {len(report['rows'])} rows", self.client_ip())
        c.commit()
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        if fmt == "pdf":
            return self.send_bytes(200, report_pdf(report, user["username"]),
                                   "application/pdf", {"Content-Disposition":
                                   f'attachment; filename="mosvm-{template}-{stamp}.pdf"'})
        return self.send_bytes(200, report_csv(report), "text/csv",
                               {"Content-Disposition":
                                f'attachment; filename="mosvm-{template}-{stamp}.csv"'})

    def definition_public(self, row):
        d = dict(row)
        return {"id": d["id"], "name": d["name"], "template": d["template"],
                "filters": json.loads(d["filters_json"] or "{}"),
                "options": normalize_report_options(
                    json.loads(d.get("options_json") or "{}"),
                    d["template"]),
                "schedule": d["schedule"], "schedule_time": d["schedule_time"],
                "created_by": d["created_by"], "last_run": d["last_run"],
                "created_at": d["created_at"]}

    def api_definition_create(self, c, user, body):
        name = str(body.get("name") or "").strip()
        template = str(body.get("template") or "inventory")
        schedule = str(body.get("schedule") or "none")
        schedule_time = str(body.get("schedule_time") or body.get("time") or "09:00")
        if not name:
            raise ApiError(400, "Definition name is required")
        if template not in REPORT_TEMPLATES:
            raise ApiError(400, f"template must be one of {', '.join(REPORT_TEMPLATES)}")
        if schedule not in ("none", "daily", "weekly"):
            raise ApiError(400, "schedule must be none, daily or weekly")
        if not re.match(r"^([01]\d|2[0-3]):[0-5]\d$", schedule_time):
            raise ApiError(400, "schedule_time must be HH:MM")
        options = normalize_report_options(body.get("options"), template)
        cur = c.execute(
            "INSERT INTO report_definitions(name,template,filters_json,schedule,"
            "schedule_time,created_by,created_at,options_json) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (name, template, json.dumps(body.get("filters") or {}), schedule,
             schedule_time, user["username"], now_iso(),
             json.dumps(options)))
        audit(c, user["username"], "report.definition.create", name,
              f"{template} schedule={schedule}", self.client_ip())
        c.commit()
        row = c.execute("SELECT * FROM report_definitions WHERE id=?",
                        (cur.lastrowid,)).fetchone()
        return self.send_json(200, {"ok": True,
                                    "definition": self.definition_public(row)})

    def api_definition_run(self, c, user, definition_id):
        row = c.execute("SELECT * FROM report_definitions WHERE id=?",
                        (definition_id,)).fetchone()
        if not row:
            raise ApiError(404, "Report definition not found")
        if row["created_by"] not in ("", user["username"]) and \
                "settings.manage" not in role_permissions(user["role"]):
            raise ApiError(403, "That report template belongs to "
                                "another user")
        report = self.make_report(
            c, user, row["template"],
            json.loads(row["filters_json"] or "{}"),
            json.loads(dict(row).get("options_json") or "{}"))
        cur = c.execute(
            "INSERT INTO report_runs(definition_id,template,status,rows,"
            "created_by,created_at) VALUES(?,?,'success',?,?,?)",
            (definition_id, row["template"], len(report["rows"]),
             user["username"], now_iso()))
        c.execute("UPDATE report_definitions SET last_run=? WHERE id=?",
                  (now_iso(), definition_id))
        audit(c, user["username"], "report.run", row["name"],
              f"{row['template']}: {len(report['rows'])} rows",
              self.client_ip())
        c.commit()
        run = dict(c.execute("SELECT * FROM report_runs WHERE id=?",
                             (cur.lastrowid,)).fetchone())
        return self.send_json(200, {"ok": True, "run": run, "report": report})

# ------------------------------------------------------- scheduled reports
def report_scheduler():
    while True:
        try:
            time.sleep(60)
            now_local = datetime.now()
            with _db_lock, connect() as c:
                # Opportunistic session cleanup.
                c.execute("DELETE FROM sessions WHERE expires_at<?", (now_ts(),))
                defs = c.execute(
                    "SELECT * FROM report_definitions WHERE schedule IN "
                    "('daily','weekly')").fetchall()
                for d in defs:
                    if now_local.strftime("%H:%M") < d["schedule_time"]:
                        continue
                    last = d["last_run"][:10] if d["last_run"] else ""
                    today = now_local.strftime("%Y-%m-%d")
                    if d["schedule"] == "daily" and last >= today:
                        continue
                    if d["schedule"] == "weekly" and last:
                        try:
                            last_date = datetime.strptime(last, "%Y-%m-%d").date()
                            if (now_local.date() - last_date).days < 7:
                                continue
                        except ValueError:
                            pass
                    vms = [public_vm(c, None, r) for r in
                           c.execute("SELECT * FROM vms").fetchall()]
                    audit_rows = [audit_public(r) for r in c.execute(
                        "SELECT * FROM audit ORDER BY id DESC LIMIT 2000").fetchall()]
                    report = build_report(
                        d["template"], vms=vms, host=public_host(get_host(c)),
                        audit=audit_rows,
                        filters=json.loads(d["filters_json"] or "{}"),
                        hosts=public_hosts(c), trends=host_trends(c),
                        options=json.loads(
                            dict(d).get("options_json") or "{}"))
                    c.execute(
                        "INSERT INTO report_runs(definition_id,template,status,"
                        "rows,created_by,created_at) VALUES(?,?,'success',?,"
                        "'system',?)",
                        (d["id"], d["template"], len(report["rows"]), now_iso()))
                    c.execute("UPDATE report_definitions SET last_run=? WHERE id=?",
                              (now_iso(), d["id"]))
                    audit(c, "system", "report.scheduled", d["name"],
                          f"{d['template']}: {len(report['rows'])} rows")
                c.commit()
        except Exception:
            pass  # scheduler must never take the app down

# --------------------------------------------------------------------- TLS
def ensure_certificate():
    cert, key = DATA_DIR / "tls.crt", DATA_DIR / "tls.key"
    if cert.exists() and key.exists():
        return cert, key
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "MosVM")])
        sans = [x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                x509.IPAddress(ipaddress.ip_address("192.168.1.100"))]
        certificate = (x509.CertificateBuilder().subject_name(subject)
                       .issuer_name(subject).public_key(private.public_key())
                       .serial_number(x509.random_serial_number())
                       .not_valid_before(datetime.now(timezone.utc) - timedelta(days=1))
                       .not_valid_after(datetime.now(timezone.utc) + timedelta(days=3650))
                       .add_extension(x509.SubjectAlternativeName(sans), critical=False)
                       .sign(private, hashes.SHA256()))
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        cert.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
        key.write_bytes(private.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        key.chmod(0o600)
        return cert, key
    except Exception:
        return None, None

def main():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    init_db()
    try:
        with connect() as _c:
            reconcile_stale_tasks(_c, force_all=True)
    except Exception:
        pass
    threading.Thread(target=report_scheduler, daemon=True).start()
    threading.Thread(target=automation_scheduler, daemon=True).start()
    threading.Thread(target=syslog_worker, daemon=True).start()
    try:
        with connect() as _c:
            evaluate_alerts(_c)
    except Exception:
        pass
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"MosVM {VERSION} listening on http://{HOST}:{PORT}", flush=True)
    if HTTPS_PORT:
        cert, key = ensure_certificate()
        if cert:
            try:
                https_server = ThreadingHTTPServer((HOST, HTTPS_PORT), Handler)
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(cert, key)
                https_server.socket = context.wrap_socket(
                    https_server.socket, server_side=True)
                threading.Thread(target=https_server.serve_forever,
                                 daemon=True).start()
                print(f"MosVM {VERSION} listening on https://{HOST}:{HTTPS_PORT}",
                      flush=True)
            except Exception as exc:
                print(f"HTTPS disabled: {exc}", flush=True)
        else:
            print("HTTPS disabled: could not create self-signed certificate "
                  "(cryptography unavailable)", flush=True)
    server.serve_forever()

if __name__ == "__main__":
    main()
