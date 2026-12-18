# MosVM

![MosVM](icon.png)

**Enterprise-style web console for VMware Workstation** — control, provision
and monitor VMs from the browser, agentlessly. MosVM runs in Docker anywhere
on your network and drives one or more Linux Workstation hosts remotely over
SSH using the already-installed `vmrun`. **Nothing is installed on the
Workstation host.**

Version **1.12.1**. GUI: Enterprise Ops (dark Midnight Teal theme shown;
Daylight and Graphite Violet included).

## Who is this for? The use case

VMware Workstation is a great hypervisor with no web console: Broadcom ships
only the `vmrest` API and an API Explorer page, and expects anyone wanting
browser management to buy vSphere/ESXi. MosVM fills that gap for people
running Workstation in a **homelab, dev/test bench, training lab, small team
or MSP lab** who want vSphere-style management without vCenter:

- one central web console for several Workstation hosts (fleet view)
- multi-user accounts with RBAC, approvals for destructive actions, audit
- folders/tags, bulk actions, saved views, reporting and capacity trends
- browser console (incl. pop-out console windows), live screen wall and
  multi-console — no VNC exposed raw
- provisioning/cloning, templates, snapshots with retention policies
- autostart/schedules, health alerts, backup jobs, REST API, webhooks
  and syslog streaming out (UDP/TCP/TLS, RFC 5424/CEF)

All agentless: MosVM connects over SSH (password or key) and uses the
`vmrun` already on the host. Screenshots below use demo data only.

## Screenshots

![MosVM main console](docs/screenshots/main-dark.png)

| Screen wall | Multi-console |
|---|---|
| ![Screen wall](docs/screenshots/screen-wall-dark.png) | ![Multi-console](docs/screenshots/multi-console-dark.png) |

| Command palette (Ctrl+K) | Keyboard shortcuts (?) |
|---|---|
| ![Command palette](docs/screenshots/command-palette-dark.png) | ![Keyboard shortcuts](docs/screenshots/shortcuts-help-dark.png) |

| Console clipboard (paste / type / copy) | Pop-out console window |
|---|---|
| ![Console clipboard](docs/screenshots/console-clipboard-dark.png) | ![Pop-out console](docs/screenshots/console-popout-dark.png) |

| Sticky host-stats header | Compact actions menu |
|---|---|
| ![Sticky header](docs/screenshots/sticky-header-dark.png) | ![Actions menu](docs/screenshots/actions-menu-compact-dark.png) |

| Manage menu groups (1.10.2) | Manage groups collapsed |
|---|---|
| ![Manage groups](docs/screenshots/manage-groups-expanded-dark.png) | ![Manage groups collapsed](docs/screenshots/manage-groups-collapsed-dark.png) |

| Collapsible sidebar sections | Collapsed icon rail |
|---|---|
| ![Sidebar sections](docs/screenshots/tree-sections-collapsed-dark.png) | ![Icon rail](docs/screenshots/manage-groups-rail-dark.png) |

| Collapsible inspector | Inspector expanded |
|---|---|
| ![Inspector collapsed](docs/screenshots/inspector-collapsed-dark.png) | ![Inspector expanded](docs/screenshots/inspector-expanded-dark.png) |

| Enterprise report builder | Report charts (live preview) |
|---|---|
| ![Report builder](docs/screenshots/reports-builder-controls-dark.png) | ![Report charts](docs/screenshots/reports-charts-dark.png) |

| Report PDF cover | Report PDF charts |
|---|---|
| ![Report PDF cover](docs/screenshots/reports-pdf-cover-dark.png) | ![Report PDF charts](docs/screenshots/reports-pdf-charts-dark.png) |

| Report PDF table (no truncation) | Report preview (light theme) |
|---|---|
| ![Report PDF table](docs/screenshots/reports-pdf-table-dark.png) | ![Report light](docs/screenshots/reports-builder-light.png) |

| Syslog streaming | Telegram notifications (per user) |
|---|---|
| ![Syslog streaming](docs/screenshots/syslog-dark.png) | ![Telegram](docs/screenshots/telegram-dark.png) |

| Patch compliance & cache | Virtual switches (Tier 1) |
|---|---|
| ![Patch compliance](docs/screenshots/patch-compliance-dark.png) | ![Virtual switches](docs/screenshots/vswitch-dark.png) |
| Live patch progress | |
| ![Live patch progress](docs/screenshots/patch-live-progress-dark.png) | ![Snapshot progress](docs/screenshots/patch-snapshot-progress-dark.png) |
| ![Running-operations banner](docs/screenshots/ops-banner-dark.png) | ![Patch banner + live card](docs/screenshots/patch-live-banner-dark.png) |
| Host actions — CLI terminal & diagnostics | Host reboot/shutdown safeguards |
| ![Host actions](docs/screenshots/host-actions-dark.png) | ![Host power](docs/screenshots/host-power-dark.png) |

| MosNIC-style filters (audit) | Remote path browser |
|---|---|
| ![Filters](docs/screenshots/filters-audit-dark.png) | ![Path browser](docs/screenshots/path-browser-dark.png) |

| Pinned logs panel | |
|---|---|
| ![Pinned logs](docs/screenshots/bottom-panel-scrolled-dark.png) | |

| PWA mobile — Home | PWA mobile — VM cards |
|---|---|
| ![PWA home](docs/screenshots/pwa-home-mobile-dark.png) | ![PWA VMs](docs/screenshots/pwa-vms-mobile-dark.png) |

| PWA mobile — Screen wall | PWA mobile — More / install / push |
|---|---|
| ![PWA wall](docs/screenshots/pwa-wall-mobile-dark.png) | ![PWA more](docs/screenshots/pwa-more-mobile-dark.png) |

| Login | |
|---|---|
| ![Login](docs/screenshots/login-dark.png) | |


## Run

```bash
docker compose up -d --build
```

- HTTP: `http://<host>:8092/`
- HTTPS: `https://<host>:8446/` (self-signed certificate generated on first
  start in the data volume; browsers will warn until trusted)
- First visit creates the local Super Admin. There are no default credentials.
- Then the host setup wizard connects MosVM to the Workstation host. Example values: `192.168.1.10`, SSH user `youruser`, VM + ISO folder
  `/home/you/VMWare`, your Workstation version. Enter the SSH password
  **or** paste a private key, Test connection, then Save & connect.

The stack is separate: one `mosvm-app` container, one `mosvm-data` volume,
one bridge network. It is a standalone stack.

Rollback: `docker compose down` in the stack directory stops MosVM only; data
persists in the `mosvm_mosvm-data` volume.

## Features

- **B1 Enterprise Ops GUI**: command palette (Ctrl+K), keyboard shortcuts (? for help), approvals/tasks badges,
  host status strip, inventory tree (folders/tags), bulk actions, saved
  views, column chooser, filters, collapsible panels, VM table, right
  inspector (Summary / Monitor / Console / Snapshots / Permissions / Events),
  bottom tasks & audit pane. MosSuite themes: Daylight, Midnight Teal,
  Graphite Violet; suite-style login; app icon throughout.

- **Running-operations banner (1.12.1)**: any patch/power/clone/snapshot
  operation shows a live banner under the header on **every** page
  (desktop + mobile) with stage, progress bar, elapsed/ETA and
  **View patch progress / View task** links, polling every 2s while
  work runs. Patch remediation's guest reboot no longer blocks on
  its own running task, apt uses `--with-new-pkgs` so kept-back
  packages needing new dependencies install, and a failed reboot
  after a successful patch is a warning, not a failed patch.
- **PWA / mobile app (1.12.0)**: same codebase and container — install
  MosVM on your phone (manifest + service worker + 192/512/maskable
  icons), full-screen with a bottom nav (**Home / VMs / Wall / Alerts /
  More**), VM cards with touch actions, touch console, 2-column screen
  wall, patch and alerts/approvals from the phone. Desktop layout is
  unchanged. Offline: the app shell and last known overview are cached
  and clearly labelled stale; power actions queued offline always need
  re-confirmation on reconnect, never run silently. Push notifications
  are **optional and off by default** (per-device opt-in, VAPID);
  Telegram remains the primary alert channel.
  - **Install (Android/Chrome):** open MosVM over HTTPS → menu →
    **Install app** (or the Install button in More).
  - **Install (iPhone/iPad):** Safari → **Share → Add to Home Screen**.
    iOS install/push need HTTPS with a **trusted** certificate —
    MosVM's self-signed certificate makes iOS fiddly. A free
    Let's Encrypt certificate (DNS-01) on your own domain fixes that
    properly. Over plain HTTP the mobile layout still works in the
    browser, but install/push/service worker need a secure context.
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
  `.vmx` backup written on the Workstation host before any edit.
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
- **Command palette, shortcuts & console clipboard (1.6.1)**:
  Ctrl+K fuzzy-searches VMs, per-VM actions (console/pop-out/power/
  snapshot/clone/delete), pages, hosts, folders and global actions —
  RBAC-filtered, recent commands, full keyboard navigation, and
  destructive actions still confirm/approve as usual. Keyboard
  shortcuts throughout (`/` search, `?` help, `[`/`]`/`b` panels,
  `v`/`w`/`m` pages, `r` refresh, `j`/`k` VM list) that never fire
  while typing or in a console. Console clipboard in single, multi
  and pop-out consoles: Ctrl+V (or Ctrl+Shift+V) pastes your
  clipboard by typing it into the guest and setting the guest
  clipboard (RFB ClientCutText), so paste works in CLI guests with
  no clipboard agent; guest copy back to your browser
  (ServerCutText, Ctrl+Shift+C) and a Type text… fallback. Text-only,
  Latin-1; clipboard sync alone needs VMware Tools/a VNC agent.
  A "Ctrl+V pastes here" toggle restores raw Ctrl+V to the guest.
- **Virtual switches Tier 1 (1.10.0/1.10.1)**: VMnets as switches
  via **read-only discovery** (`/etc/vmware/networking`,
  `netmap.conf`, `vmnet-bridge` processes, interface/sub-interface
  state over SSH): type, uplink/VLAN mapping, subnet/DHCP/NAT,
  attached VMs/NICs, topology map, filters, CSV/JSON export,
  MosVM-only display labels. **No host changes, no sudo, no
  service restarts.**
- **Patch compliance & cache (1.9.0)**: per-VM OS/version, pending/
  security updates, last patch, reboot-pending, EOL and RAG status
  with SLA policy, waivers, filters, alerts and a charted patch
  report. Agentless checks (Linux guest SSH apt/dnf; Windows via
  VMware Tools guest operations), vault credentials, honest Unknown.
  **MosVM patch cache (model 2)**: packages downloaded once and
  served to guests on the LAN (apt/dnf HTTP proxy + reverse proxy,
  allowlist, SHA-256, LRU cap/retention, Windows .msu/.cab staging —
  not a WSUS server). Off by default, conservative 1 GB cap.
  Remediation off by default: snapshot first, window gate,
  approvals for critical/production, reboot if needed, re-check,
  rollback offer. **Snapshot timeout + reuse (1.11.1)**: snapshot operations allow 30 minutes by default (configurable), verify via listSnapshots on SSH timeout before declaring failure, show elapsed time live, and patch remediation reuses a recent pre-patch snapshot instead of creating another. **sudo + honest progress (1.11.2)**: Linux remediation probes passwordless sudo first, else feeds the vault guest password to `sudo -S` via SSH stdin only (never in command/logs/audit/output); snapshot/no-feedback stages show an animated indeterminate bar with elapsed + typical snapshot duration for that VM instead of a frozen percentage. **Patch-cache proxy (1.11.3)**: guests are always sent to the plain-HTTP proxy port (never the TLS port); https repos use CONNECT tunnelling to allowlisted hosts (incl. tailscale.com by default), http repos are cached.
- **Live patch progress (1.11.0)**: streaming guest
  output with per-VM progress bar, stage, current package, elapsed
  and honest ETA in the Patch page, run history and linked task;
  apt/dnf/Windows percentages parsed where reported (Windows
  guest-operations install is stage-based); cancel only at safe
  stages, never during snapshot/install/reboot.
- **Enterprise reports (1.8.0)**: report builder with colourful
  bar/donut/line/area charts (VM state/folder/host/owner, host
  CPU/RAM/disk, capacity history, snapshots, alerts severity,
  backups, audit actions, chargeback by owner/group), KPI cards and
  insights — identical in the live preview and the PDF. Customise
  title/company/logo text/footer, theme, palette/accent colour,
  page size/orientation, chart style, density and sections (cover,
  contents, summary, charts, operations, insights, data table).
  PDFs are properly laid out: cover page with icon, contents,
  headers/footers with page numbers, wrapping tables with repeating
  headers and wide tables split into readable column groups — long
  values are never truncated. Per-user saved report templates
  (filters + builder options) with daily/weekly scheduled runs
  recorded in-app.
- **Host actions (1.7.0)**: Hosts page (`host.manage`) — browser
  SSH CLI terminal (PTY over the saved credentials, pop-out
  window, resize, session limits + idle timeout; start/end
  audited, transcript recording off), one-click diagnostics
  bundle (vmrun/Workstation, processes, CPU/RAM/disk, network,
  SSH + VMware services, journal tail, VM lock files, inventory,
  datastore usage) with filterable sections, run history and
  txt/JSON export, service actions (restart VMware services,
  restart SSH, clear demonstrably stale VM locks), and host
  reboot/shutdown with safeguards: running VMs listed, optional
  clean VM shutdown first, typed host-name confirmation,
  approval flow, maintenance flag, audit + Telegram/syslog
  events, and a dry-run that executes nothing. Nothing is
  installed on the host.
- **Syslog streaming out (1.5.0)**: stream audit, task, alert and
  host/VM events to multiple syslog destinations — UDP, TCP or TLS,
  RFC 5424 with structured data (source, action, user, VM, host,
  folder, owner, severity) or CEF, facility and severity mapping
  (info/warning/critical → syslog 6/4/2), per-destination source and
  action/VM/owner filters, persistent retry queue with backoff,
  backpressure cap (oldest dropped and counted), delivery
  stats/history, format preview and test messages. Admin-only
  (`settings.manage`), off until a destination is added and enabled;
  point it at MosLog, rsyslog, syslog-ng, Splunk or Wazuh. Secrets
  are redacted before formatting and never streamed.
- **Telegram notifications, per user (1.4.8)**: each user has their
  own bot token (encrypted, write-only), chat ID, rules and quiet
  hours. Triggers cover alerts by severity, VM power/down, host
  events, task success/failure, audit/log regex matches and
  snapshot/backup/policy events, with VM/folder/host/owner filters,
  cooldown dedupe, message templates and sent history. Delivery is
  RBAC-scoped; admins can disable Telegram globally. Off until a
  user configures and enables it.
- **MosNIC-style filters & saved views (1.4.7)**: audit, tasks,
  alerts, reports and run histories filter by date/time range, VM,
  owner, user, action/type, severity/status, host, folder, tag and
  free text — server-side with pagination, saved filter views per
  user, and filtered CSV/PDF exports that honour the filters.
- **Remote path browser (1.4.6)**: Browse buttons beside VM/ISO
  folder, ISO attach, backup target and OVF paths open an SFTP
  folder/file picker (per-context `.iso`/`.vmx`/`.ova` filters,
  sizes/dates, parent navigation, create folder) instead of typing
  host paths from memory.
- **Collapsible inspector (1.4.5)**: the right inspector collapses
  to a slim rail (centre expands, live console survives, persisted),
  matching the collapsible left sidebar, its per-section chevrons
  and the pinned, resizable bottom logs panel.
- **Collapsible sidebar sections (1.4.4)**: Inventory, Folders, Tags,
  Manage and Hosts each collapse/expand independently via chevron
  headers, persisted per section; the icon rail keeps every
  destination reachable. **Manage regrouped (1.10.2)**
  into collapsible sub-sections — Workloads, Infrastructure,
  Operations, Monitoring, Access, Integrations, System — each page
  in exactly one group, groups with no RBAC-visible items hidden,
  state persisted.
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
- **Pop-out console window (1.4.9)**: "Open console in new window"
  from the VM Actions menu, the Console tab, a Screen wall tile
  (Pop out) or a Multi-console pane opens a standalone minimal-chrome
  console at `/console/<vm-id>` (1280×860, VM name in the window
  title) that auto-connects with Connect/reconnect, Disconnect,
  Ctrl+Alt+Del and Fullscreen. Same operate RBAC, same session
  limits (4 per user, 8 total) and audit (noted as pop-out);
  VNC-disabled/not-listening VMs get the same plain guidance with a
  confirmed power-cycle offer — never an automatic power action.
  Unauthenticated visits redirect to login and back; a blocked
  popup falls back to a clickable link.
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

- Live VM control is only proven once MosVM is connected to the real Linux host
  host and a refresh + power action succeed there. Until then the app shows
  an empty inventory and the setup wizard — never demo VMs.
- Guest IP needs VMware Tools running in the guest; otherwise MosVM says so.
- Browser console streams per-VM VNC (`RemoteDisplay.vnc.*`, bound to
  loopback on the Workstation host, password encrypted at rest) over an SSH tunnel
  with RFB authentication done server-side. VNC is never exposed raw on the
  LAN; enabling it takes effect at next VM power-on.
- Encrypted VMs and VMs outside the configured VM folder are not managed.
- Per-VM CPU/RAM usage is best-effort from the host's `vmware-vmx`
  process stats; history charts show gaps where it cannot be measured.
- Thumbnails use `vmrun captureScreen` first, falling back to a
  read-only VNC framebuffer grab over the SSH tunnel when the console
  is enabled (captureScreen needs guest login on some VMs). A guest
  with no display yet yields a placeholder, not a fake screen.
- LDAP has not been proven against a live directory yet (bind/search codec is unit-tested with fake messages);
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

## Keywords

#vmware #vmwareworkstation #virtualization #vmmanagement #homelab
#selfhosted #docker #vspherealternative #vcenteralternative #hypervisor
#virtualmachines #rbac #auditlog #vnc #ssh #python #sqlite #enterprise
#sysadmin #devops #lab #networklab #proxmoxalternative #webconsole
#reporting #charts #pdf #syslog #hostterminal #diagnostics #siem #cef #rfc5424 #telegram #notifications #logstreaming
#commandpalette #keyboardshortcuts #clipboard
