# MosVM

MosSuite web UI for **VMware Workstation on Linux Mint** — control, provision
and monitor VMs from the browser, agentlessly. MosVM runs in Docker (on the
NetBox VM, 192.168.1.20) and drives the Mint host remotely over SSH using the
already-installed `vmrun`. **Nothing is installed on the Mint host.**

Version **1.4.1**. GUI: Option B1 — Enterprise Ops.

## Screenshots (dark theme, demo data)

![Sidebar expanded](docs/screenshots/sidebar-expanded-dark.png)
![Sidebar collapsed](docs/screenshots/sidebar-collapsed-dark.png)
![Pinned logs panel](docs/screenshots/bottom-panel-scrolled-dark.png)
![Screen wall](docs/screenshots/screen-wall-dark.png)
![Multi-console](docs/screenshots/multi-console-dark.png)
![Console](docs/screenshots/console-dark.png)
![Login](docs/screenshots/login-dark.png)

## Run

```bash
docker compose up -d --build
```

- HTTP: `http://<host>:8092/`
- HTTPS: `https://<host>:8446/` (self-signed certificate generated on first
  start in the data volume; browsers will warn until trusted)
- First visit creates the local Super Admin. There are no default credentials.
- Then the host setup wizard connects MosVM to the Mint host. Prefilled for
  your host: `192.168.1.10`, SSH user `youruser`, VM + ISO folder
  `/home/you/VMWare`, Workstation 16.2.5. Enter the SSH password
  **or** paste a private key, Test connection, then Save & connect.

The stack is separate: one `mosvm-app` container, one `mosvm-data` volume,
one bridge network. It does not touch NetBox, MosInbox, MosLog or MosAutomate.

Rollback: `docker compose down` in the stack directory stops MosVM only; data
persists in the `mosvm_mosvm-data` volume.

## Features

- **B1 Enterprise Ops GUI**: global search (Ctrl+K), approvals/tasks badges,
  host status strip, inventory tree (folders/tags), bulk actions, saved
  views, column chooser, filters, collapsible panels, VM table, right
  inspector (Summary / Monitor / Console / Snapshots / Permissions / Events),
  bottom tasks & audit pane. MosSuite themes: Daylight, Midnight Teal,
  Graphite Violet; MosNIC-style login; mo-icon throughout.
- **VM control** via `vmrun -T ws` over SSH: start (headless), graceful
  shutdown, restart, suspend, pause/unpause, hard power-off. Bulk actions
  with per-VM results; every action is a task + audit entry.
- **Workstation library registration**: clones/creates/restores/imports
  are registered in `~/.vmware/inventory.vmls` so they appear in the
  Workstation GUI (queued safely while the GUI is running, applied
  when it closes; visible next Workstation start).
- **Provisioning wizard**: clone existing/template (full/linked, optional
  snapshot), or blank VM (generated `.vmx`, `vmware-vdiskmanager` disk, ISO
  attach) with vCPU/RAM/disk/firmware/network (bridged/NAT/host-only/custom
  VMnet), start-after-create and optional VNC console enablement.
- **Snapshots**: list, create, revert, delete, clone from snapshot.
- **Hardware editing** while powered off (CPU/RAM/NIC) with a timestamped
  `.vmx` backup written on the Mint host before any edit.
- **Approvals**: VM delete always requires approval; hard power-off and
  snapshot delete on CRITICAL-tagged VMs too. Two-person rule by default
  (requester cannot approve their own request when another admin exists).
- **Multi-user RBAC**: Super Admin / VM Admin / Operator / Read-only, plus
  per-VM operate vs delete permission overrides. Argon2id passwords,
  lockout, hashed session tokens.
- **SSH password and key auth**, secrets Fernet-encrypted at rest and
  write-only in the UI, host-key fingerprint pinning with change warnings.
- **Reporting**: VM inventory & status, host capacity/utilisation, snapshot
  age, user activity/audit, power events — preview, CSV and PDF export,
  saved definitions and daily/weekly schedules.
- **Multi-host (1.1.0)**: several Workstation hosts, host switcher +
  All-hosts fleet view, per-host refresh/stats, admin-only host
  management, cross-host reports. Legacy `host_config` is kept as a
  compat mirror of host 1.
- **Autostart & schedules (1.1.0)**: per-VM autostart/order/delay,
  host-boot detection (off by default), cron/preset schedules per
  VM/folder/tag with optional approval for destructive actions.
- **Snapshot policies (1.1.0)**: daily/weekly, keep-N; pruning only
  ever removes policy-created, DB-tracked snapshots. Dry-run preview.
- **Health alerts (1.1.0)**: thresholds (disk 90/95), unreachable,
  refresh failures, missing/unexpectedly-stopped VMs; alerts centre
  with ack/snooze; SMTP + webhook only once configured and enabled.
- **Console input fix + collapsible sidebar + pinned logs (1.4.1)**:
  console clicks/keys survive the 30s auto-refresh and reconnects
  (canvas listeners delegate to the current session; the inspector is
  not re-rendered under a live console; re-renders re-bind and request
  a full framebuffer). The left sidebar collapses to an icon rail
  (tooltips, count badges, persisted). The VM area scrolls
  independently while the bottom tasks/logs panel stays pinned to the
  viewport bottom — drag or arrow-key resize, collapse, persisted.
- **Screen wall & multi-console (1.4.0)**: live thumbnail wall
  (server-side VNC framebuffer capture over the SSH tunnel, cached,
  shared, backoff, 5/10/30s refresh, filters, tile sizes) and up to
  4 independent consoles in 1/2/4-pane layouts with per-pane focus,
  Ctrl+Alt+Del/fullscreen/disconnect, session limits and audit.
- **Day-to-day (1.2.0)**: live VM screen thumbnails in a grid view
  (VNC framebuffer, cached with TTL, honest placeholder on failure); resource-history charts for host and VM
  with a "disk full in ~X days" capacity trend; Templates page +
  deploy-from-template wizard with customisation notes; ISO library
  (browse, streamed SFTP upload with progress/size guard, attach/
  detach CD, guarded delete); guest operations (run program, copy
  files in/out, per-operation credentials with opt-in encrypted
  vault, full audit); per-VM NIC editor + vmnet overview; disk
  add/resize via `vmware-vdiskmanager`. Removing a NIC or disk
  needs approval; structural edits need the VM stopped and always
  back up the .vmx first.
- **Enterprise (1.3.0)**: scheduled VM-folder **backup jobs** to a
  host/NAS target path via rsync over SSH (tar fallback, second-host
  SFTP relay), keep-N retention over catalogued sets only, dry-run
  preview (real `rsync --dry-run`, copies nothing) and a restore
  wizard that always lands in a new folder/name — overwriting a live
  VM needs explicit confirmation + approval. **Maintenance mode +
  change windows** (global/per-host/per-VM flags, overnight windows,
  block/warn/off power-action gating — off by default, override with
  reason + audit, optional approval, UI banner). **Ownership &
  chargeback** report by owner/folder/host with cost rates and
  powered-on-hour estimates from history samples (labelled as
  estimates), CSV/PDF. **REST API** (`/api/v1`) with scoped tokens
  (read/operate/admin, shown once, hashed, expiry, revoke, rate
  limit) + API docs page, and signed **outbound webhooks** for power/
  snapshot/alert/backup events with test button and delivery history
  (disabled by default). **LDAP SSO** (bind config, user filter,
  group→role mapping, test bind, JIT users, local admin fallback
  always) and per-user **TOTP** enrolment with recovery codes.
  **OVF/OVA** export/import via host `ovftool` when present (honest
  detection + install guidance when missing) and **clone-to-another-
  host** through the MosVM SFTP relay with dry-run estimate,
  collision guard and verification.
- **Logs & audit**: every power/clone/snapshot/delete/login/report action
  with user, VM/host and result; filter and CSV export.

## Honest limits

- Live VM control is only proven once MosVM is connected to the real Mint
  host and a refresh + power action succeed there. Until then the app shows
  an empty inventory and the setup wizard — never demo VMs.
- Guest IP needs VMware Tools running in the guest; otherwise MosVM says so.
- Browser console streams per-VM VNC (`RemoteDisplay.vnc.*`, bound to
  loopback on the Mint host, password encrypted at rest) over an SSH tunnel
  with RFB authentication done server-side. VNC is never exposed raw on the
  LAN; enabling it takes effect at next VM power-on.
- Encrypted VMs and VMs outside the configured VM folder are not managed.
- Per-VM CPU/RAM usage is best-effort from the host's `vmware-vmx`
  process stats; history charts show gaps where it cannot be measured.
- Thumbnails use `vmrun captureScreen` first, falling back to a
  read-only VNC framebuffer grab over the SSH tunnel when the console
  is enabled (captureScreen needs guest login on some VMs). A guest
  with no display yet yields a placeholder, not a fake screen.
- LDAP has not been proven against a live directory in this
  deployment (bind/search codec is unit-tested with fake messages);
  use Test bind and keep the local admin as fallback. Backing up a
  running VM is crash-consistent at best — stop/suspend for a clean
  copy. Cross-host clone and OVF need a second host / `ovftool`
  respectively; both report honestly when unavailable.
- Guest operations need VMware Tools; `vmrun` passes the guest password
  on its host command line, briefly visible in the host process list.
  Credentials are stored only in the opt-in encrypted per-VM vault.

## Tests

```bash
python3 -m pytest tests/ -q   # or: python3 tests/test_mosvm.py
```

#vmware #vmwareworkstation #virtualization #vmmanagement #homelab #selfhosted #docker #vspherealternative #vcenteralternative #hypervisor #virtualmachines #rbac #auditlog #novnc #vnc #ssh #python #sqlite #enterprise #sysadmin #screenwall #multiconsole
