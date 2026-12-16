# MosVM — Mo's VMware Workstation Manager

<img src="icon.png" alt="Mo" width="128" />

**MosVM gives VMware Workstation an enterprise-style web console —
vSphere-flavoured management for the hypervisor you already run.**

VMware Workstation is brilliant for homelabs, dev/test, training labs and
small-team benches, but it has no real web UI: no central console, no
multi-user access, no RBAC, no approvals, no audit trail, no reporting.
MosVM fills that gap. It runs in Docker anywhere on your network and drives
your Workstation host **agentlessly over SSH** using the already-installed
`vmrun` — **nothing is installed on the Workstation host itself.**

> Current version: **1.3.5**. See [CHANGELOG.md](CHANGELOG.md).

![MosVM Enterprise Ops console in dark mode with demo data](docs/screenshots/console-dark.png)

## Who is this for? The use case

Plenty of people run serious workloads on VMware Workstation rather than
ESXi/vSphere or Proxmox: a beefy workstation or mini-PC hosting a home lab,
EVE-NG/GNS3 network labs, Windows/Linux test fleets, Kubernetes nodes,
training environments, or a small team's shared lab bench. The VMs matter —
but management is still "RDP into the host and click around the desktop
app", with one shared login and no record of who deleted what.

MosVM brings the enterprise management layer to that setup:

- **Central web console** — every VM, folder, tag, state, guest IP and
  snapshot in one searchable, filterable inventory, from any browser.
- **Multi-user with RBAC** — Super Admin / VM Admin / Operator / Read-only,
  plus per-VM operate-vs-delete permissions. Give a colleague console and
  power access to the lab VMs without giving them the host.
- **Approvals for destructive actions** — VM delete always needs approval;
  hard power-off and snapshot delete on CRITICAL-tagged VMs too, with a
  two-person rule.
- **Audit trail** — every power, clone, snapshot, delete, login and report
  action recorded with user, VM/host and result, filterable and exportable.
- **Reporting** — inventory & status, host capacity/utilisation, snapshot
  age, user activity and power events, with preview, CSV/PDF export, saved
  definitions and schedules — the kind of evidence enterprise change
  processes ask for.
- **Provisioning** — clone from template (full/linked), clone existing VMs,
  or build a blank VM with an ISO, sized and networked from a wizard.
- **Browser console** — in-browser VNC console tunnelled over SSH, so you
  can reach a guest's screen without exposing VNC on the LAN.
- **Host visibility** — CPU/MEM/disk/uptime and running count in the status
  strip, Workstation folder tree imported from the host inventory.

All without vCenter licensing, without ESXi, and without installing an
agent on the Workstation machine. If you outgrow a single host you will
still want a real cluster — but for one hard-working Workstation host,
MosVM makes it feel managed.

## Screenshots

Dark mode (Midnight Teal), shown with demo data. Daylight and Graphite
Violet themes are also included.

**Enterprise Ops console** — inventory tree with folders/tags, bulk
actions, saved views, filters, VM table, inspector and host status strip.

![MosVM console in dark mode with demo data](docs/screenshots/console-dark.png)

**VM console tab** — in-browser VNC over an SSH tunnel; raw VNC is never
exposed on the LAN and the VNC password never reaches the browser.

![MosVM VM console tab in dark mode](docs/screenshots/vm-console-dark.png)

**Provisioning wizard** — clone full/linked, from template or snapshot, or
blank VM + ISO.

![MosVM provisioning in dark mode](docs/screenshots/provision-dark.png)

**Approvals** — destructive actions wait for a second pair of eyes.

![MosVM approvals in dark mode](docs/screenshots/approvals-dark.png)

**Reports & schedules** — inventory, capacity, snapshot age, activity and
power-event reports with CSV/PDF export.

![MosVM reports in dark mode](docs/screenshots/reports-dark.png)

**Multi-host fleet** — several Workstation hosts, host switcher and
All-hosts view, per-host refresh/stats and admin-only host management.

![MosVM hosts page in dark mode with demo data](docs/screenshots/hosts-dark.png)

**Schedules & autostart** — per-VM autostart order/delay, host-boot
detection (off by default) and cron/preset power & snapshot schedules.

![MosVM schedules page in dark mode with demo data](docs/screenshots/schedules-dark.png)

**Snapshot policies** — daily/weekly snapshots with keep-N retention;
only policy-created snapshots are ever pruned, with a dry-run preview.

![MosVM snapshot policies page in dark mode with demo data](docs/screenshots/policies-dark.png)

**Alerts centre** — threshold/unreachable/missing-VM alerts with
dedupe, cooldown, ack/snooze, and optional SMTP/webhook delivery.

![MosVM alerts page in dark mode with demo data](docs/screenshots/alerts-dark.png)

**Live screen grid (1.2.0)** — thumbnail tiles captured read-only
(`vmrun captureScreen`, VNC framebuffer fallback), cached with a TTL,
honest placeholder when a guest has no live screen.

![MosVM grid view with demo thumbnails](docs/screenshots/grid-dark.png)

**Resource history & capacity trend (1.2.0)** — host/VM CPU, RAM and
disk charts from recorded samples, with a "disk full in ~X days"
forecast when the history supports one.

![MosVM monitor history charts in dark mode](docs/screenshots/monitor-dark.png)

**Templates & deploy (1.2.0)** — mark templates and deploy full/linked
clones with folder, tags and guest-customisation notes.

![MosVM templates page in dark mode](docs/screenshots/templates-dark.png)

**ISO library (1.2.0)** — browse, upload (streamed, progress, size
guard), attach/detach CD/DVD and guarded delete.

![MosVM ISO library in dark mode](docs/screenshots/iso-dark.png)

**Guest operations & NIC editor (1.2.0)** — run programs and copy
files in/out of guests with per-operation credentials (opt-in
encrypted vault, full audit); per-VM NIC editing and a vmnet
overview of which VMs sit on which network.

![MosVM guest operations tab in dark mode](docs/screenshots/guest-dark.png)

![MosVM networks overview in dark mode](docs/screenshots/networks-dark.png)

**Backups (1.3.2)** — scheduled VM-folder backup jobs to a host/NAS
target via rsync over SSH (tar fallback, second-host SFTP relay),
keep-N retention over catalogued sets only, dry-run preview that
copies nothing, and a restore wizard that lands in a new folder/name
(overwriting a live VM needs confirmation + approval).

![MosVM backups page in dark mode with demo data](docs/screenshots/backups-dark.png)

**Maintenance & change windows (1.3.2)** — global/per-host/per-VM
maintenance flags and change windows with block/warn/off power-action
gating (off by default), reasoned overrides and a UI banner.

![MosVM maintenance page in dark mode](docs/screenshots/maintenance-dark.png)

**Chargeback (1.3.2)** — ownership/usage report by owner, folder or
host with cost rates and powered-on-hour estimates from history
samples, CSV/PDF export.

![MosVM chargeback page in dark mode with demo data](docs/screenshots/chargeback-dark.png)

**REST API, tokens & webhooks (1.3.2)** — scoped API tokens
(read/operate/admin, shown once, hashed, expiring, revocable,
rate-limited), an API docs page, and signed outbound webhooks for
power/snapshot/alert/backup events (disabled by default).

![MosVM API and webhooks page in dark mode](docs/screenshots/api-dark.png)

**Identity — LDAP SSO & TOTP (1.3.2)** — optional LDAP login with
group→role mapping, test bind and just-in-time users (local admin
fallback always; not yet proven against a live directory), plus
per-user TOTP enrolment with recovery codes.

![MosVM identity page in dark mode](docs/screenshots/identity-dark.png)

**OVF/OVA & cross-host clone (1.3.2)** — export/import via host
`ovftool` when present (honest detection + install guidance when
missing) and clone-to-another-host through the MosVM SFTP relay
with dry-run estimate, collision guard and verification.

![MosVM OVF and migration page in dark mode](docs/screenshots/ovf-dark.png)

**Login** — MosSuite login card, first-run Super Admin, no default
credentials.

![MosVM login in dark mode](docs/screenshots/login-dark.png)

## Features

- **B1 Enterprise Ops GUI**: global search (Ctrl+K), approvals/tasks badges,
  host status strip (CPU/MEM/disk/uptime, running count), inventory tree
  (Workstation folders + tags), bulk actions, saved views, column chooser,
  filters, collapsible panels, VM table, right inspector
  (Summary / Monitor / Console / Snapshots / Permissions / Events), bottom
  tasks & audit pane. Themes: Daylight, Midnight Teal, Graphite Violet.
- **VM discovery**: recursive `.vmx` scan of your VM folder plus the
  Workstation folder tree from `~/.vmware/inventory.vmls`; power state,
  guest IP (VMware Tools), vCPU/RAM/disk, network, firmware, snapshots.
  Two-phase refresh — every VM imports first, guest-IP/snapshot enrichment
  is best-effort per VM so one slow `vmrun` call cannot abort the refresh.
- **VM control** via `vmrun -T ws` over SSH: start (headless), graceful
  shutdown, restart, suspend, pause/unpause, hard power-off. Bulk actions
  with per-VM results; every action is a task + audit entry.
- **Provisioning wizard**: clone existing/template (full/linked, optional
  snapshot), or blank VM (generated `.vmx`, `vmware-vdiskmanager` disk, ISO
  attach) with vCPU/RAM/disk/firmware/network (bridged/NAT/host-only/custom
  VMnet), start-after-create and optional VNC console enablement.
- **Snapshots**: list, create, revert, delete, clone from snapshot.
- **Hardware editing** while powered off (CPU/RAM/NIC) with a timestamped
  `.vmx` backup written on the host before any edit.
- **Browser console**: per-VM VNC (`RemoteDisplay.vnc.*`) bound to loopback
  on the Workstation host, streamed over an authenticated WebSocket + SSH
  tunnel to a canvas RFB client (pointer/keyboard, Ctrl+Alt+Del,
  fullscreen). RFB password authentication happens server-side.
- **Approvals**: VM delete always requires approval; hard power-off and
  snapshot delete on CRITICAL-tagged VMs too. Two-person rule by default.
- **Multi-user RBAC**: Super Admin / VM Admin / Operator / Read-only, plus
  per-VM operate vs delete permission overrides. Argon2id passwords,
  lockout, hashed session tokens.
- **SSH password and key auth**, secrets Fernet-encrypted at rest and
  write-only in the UI, host-key fingerprint pinning with change warnings.
- **Reporting**: VM inventory & status, host capacity/utilisation, snapshot
  age, user activity/audit, power events — preview, CSV and PDF export,
  saved definitions and daily/weekly schedules.
- **Multi-host**: several Workstation hosts with a host switcher,
  All-hosts fleet view, per-host refresh/stats/folders and admin-only
  host add/edit/remove (removal is guarded and never touches host
  files). Reports span all hosts.
- **Autostart & schedules**: per-VM autostart flag, boot order and
  delay; Start autostart VMs; optional host-boot detection (uptime
  reset / offline-to-online, OFF by default); cron expressions and
  presets for power/snapshot actions per VM, folder or tag, with
  optional approval for destructive actions and full run history.
- **Snapshot policies**: daily/weekly per VM, folder or tag with
  keep-N retention. Auto-prune only deletes snapshots the policy
  itself created and recorded — manual snapshots are never pruned.
  Dry-run preview included; no policies by default.
- **Health alerts**: CPU/RAM/disk thresholds (disk warn 90% / crit
  95%), host unreachable, repeated refresh failures, missing VMs and
  unexpected stops. Alerts centre with dedupe/cooldown, ack/snooze
  and history; SMTP email and generic webhook delivery only after
  you configure and enable a channel.
- **Day-to-day operations (1.2.0)**: live VM thumbnails (grid view,
  TTL cache, honest placeholders); resource-history sampling with
  charts and capacity-trend forecast; templates + deploy wizard;
  ISO library with streamed upload and CD attach/detach; guest
  operations (run/copy, per-operation credentials, opt-in encrypted
  vault, `guest.operate` RBAC, full audit); per-VM NIC editor and
  vmnet overview; disk add/grow via `vmware-vdiskmanager`.
  Structural edits need the VM stopped, back up the .vmx first, and
  removing a NIC or disk needs approval.
- **Enterprise (1.3.2)**: backup jobs + restore wizard, maintenance
  mode + change windows, ownership/chargeback reporting, REST API
  with scoped tokens, signed outbound webhooks, LDAP SSO + TOTP,
  OVF/OVA import/export and clone-to-another-host. Safe defaults:
  no backup jobs, maintenance blocking off, no API tokens, LDAP
  off, webhooks disabled until configured.
- **Logs & audit**: filter and CSV export across tasks and audit events.

## Architecture

One container, deliberately boring:

- **`mosvm-app`** — Python UI/API (stdlib HTTP server + Paramiko,
  Cryptography, Argon2). SQLite (WAL) in the `mosvm-data` volume; master
  key and self-signed TLS certificate generated in the volume on first
  start.
- It SSHes to the Workstation host and runs `vmrun`, reads/edits `.vmx`
  files over SFTP, and tunnels loopback VNC for the browser console.
  **Nothing is installed or left running on the Workstation host.**

Developed and verified against VMware Workstation 16.2.5 on Linux Mint;
any Linux host with Workstation + `vmrun` + SSH should work the same way.

## Quickstart

Requirements: Docker and Docker Compose (legacy `docker-compose` 1.29.2
also works), and a Linux VMware Workstation host reachable over SSH with
`vmrun` installed.

```bash
git clone https://github.com/moislamm/MosVM.git
cd MosVM
docker compose up -d --build
docker compose ps
curl http://127.0.0.1:8092/healthz
```

Then open:

```text
http://<mosvm-host>:8092/
https://<mosvm-host>:8446/   (self-signed; browser will warn)
```

1. Create the first Super Admin account. There are no default credentials.
2. In the host setup wizard enter your Workstation host, SSH user, VM
   folder and ISO folder, then the SSH password **or** a private key.
3. **Test connection**, then **Save & connect** — your VMs, folders and
   host stats populate from the host.

## Configuration

| Setting | Default | Notes |
| --- | --- | --- |
| HTTP port | `8092` | host port mapped to container `8080` |
| HTTPS port | `8446` | self-signed cert in the data volume |
| `MOSVM_DATA` | `/data` | SQLite DB, master key, TLS cert/key |
| `MOSVM_PORT` / `MOSVM_HTTPS_PORT` | `8080` / `8443` | container-side ports |
| `MOSVM_MASTER_KEY` | generated | optional; protect it like a password |

Host connection (address, SSH user, password/key, VM/ISO folders, vmrun
path) is configured in the UI wizard, not in files. Secrets are encrypted
at rest and write-only in the UI.

## Security

- First-run Super Admin creation; no default credentials; Argon2id
  password hashing, login lockout, hashed session tokens.
- RBAC with per-VM operate/delete overrides; approvals (two-person rule)
  for delete and critical destructive actions.
- SSH secrets Fernet-encrypted at rest, never displayed or logged;
  host-key fingerprint pinning with change warnings.
- VNC binds to loopback on the Workstation host only and is tunnelled over
  SSH; the console WebSocket requires an authenticated session, operate
  permission and a one-time token; RFB password auth is server-side.
- MosVM holds SSH credentials for your hypervisor host — run it on a
  trusted LAN/VPN, use HTTPS, and treat its data volume as sensitive.
  Do not expose it to the public internet.

## Data, backup and upgrade

The `mosvm-data` volume holds the SQLite database, master key and TLS
certificate. Back it up as a set (the database's encrypted secrets need
the master key):

```bash
docker run --rm -v mosvm-data:/data -v "$PWD":/backup \
  alpine tar czf /backup/mosvm-data.tgz -C /data .
```

To upgrade, pull or replace the source and run
`docker compose up -d --build`; the schema upgrades idempotently and the
volume (users, host config, inventory metadata) is preserved.

## Honest limits

- **Not vCenter.** MosVM manages Workstation hosts (one or several)
  but has no clustering, HA, DRS or live migration — Workstation itself
  does not offer those. Schedules and policies run in MosVM's own
  scheduler, so MosVM must be running for them to fire.
- Workstation, not ESXi: it drives `vmrun -T ws` over SSH. Encrypted VMs
  and VMs outside the configured VM folder are not managed.
- Browser console needs VNC enabled per VM, which takes effect only
  after a full power off/on (a guest restart does not reload the .vmx;
  use the guarded Power cycle action in the Console tab).
- Guest IP needs VMware Tools running in the guest; otherwise MosVM says
  so rather than guessing.
- `vmrun` does not expose snapshot creation dates, so snapshot reporting
  is names/counts. Per-VM CPU/RAM usage appears only where obtainable.
- Paused state is tracked from MosVM actions (Workstation does not report
  it reliably via `vmrun list`).

## Development

```bash
python3 tests/test_mosvm.py   # or: python3 -m pytest tests/ -q
```

## Licence

MIT — see [LICENSE](LICENSE).

## Keywords

#vmware #vmwareworkstation #virtualization #vmmanagement #homelab
#selfhosted #docker #vsphere #vcenter #hypervisor #virtualmachines
#rbac #auditlog #novnc #vnc #ssh #python #sqlite #enterprise #lab
#devops #sysadmin #networklab #eveng #gns3 #homelabsetup #virtualisation
#vmwarelab #infrastructure #automation #monitoring #webui #opensource
#mit #mosvm #mossuite

self-hosted, VMware Workstation web UI, vmrun GUI, vSphere-style
management, vCenter alternative for Workstation, homelab VM management,
enterprise VM console, agentless SSH, browser VNC console, RBAC,
approvals, audit trail, reporting, Docker, Python, SQLite.
