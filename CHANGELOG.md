# Changelog

## 1.12.1 — patch reboot self-block fix + running-operations banner

- **Root cause of "Another power/clone operation is already running
  … (patch remediate …)"**: patch remediation's reboot step called
  the power-action guard, which saw the remediation's own running
  task row and blocked itself at 92% — after apt had already
  completed. The reboot now excludes its own task
  (`exclude_task_id`); other operations still block, and the error
  now names the blocking Task #.
- A failed guest reboot after a successful patch is now a warning
  ("reboot the guest manually"), not a failed patch run.
- apt remediation uses `apt-get -y upgrade --with-new-pkgs` so
  packages kept back for new dependencies (e.g. fwupd,
  linux-firmware) install; anything still kept back is named in
  the run detail.
- **Running-operations banner**: live progress was previously only
  on the Patch page (polling stopped on navigation) with the bottom
  tasks pane refreshing every 30s, so a fast run could start and
  finish invisibly. A banner under the header now shows on every
  page (desktop + mobile) while anything runs — stage, bar,
  elapsed/ETA, package, Task # — with View patch progress / View
  task links, polling `/api/running-operations` every 2s while
  busy (15s idle). Blocked-operation errors offer a
  "View running task" toast action; the Patch page live card is
  now first, with a "Patch starting…" placeholder.

## 1.12.0 — PWA: installable mobile app, offline shell, optional push

- Same codebase/container, desktop unchanged: web app manifest,
  service worker (versioned cached shell; API responses never cached),
  192/512/maskable + Apple touch icons, install prompt guidance.
- Responsive mobile layout (<=820px): bottom nav Home / VMs / Wall /
  Alerts / More, Home KPIs + needs-attention, VM cards with touch
  actions, VM detail below the list, touch console, 2-column screen
  wall, patch compliance and alerts/approvals on the phone. RBAC
  unchanged — mobile shows only what your account may see/do.
- Offline: cached shell + last known overview with an honest stale
  banner; power actions queued offline require re-confirmation on
  reconnect and never run silently.
- Push notifications optional and OFF by default: per-device opt-in
  (VAPID, private key encrypted at rest, dead subscriptions disabled),
  test push; Telegram remains the primary alert channel.
- iOS caveat documented in-app and in the README: install/push need
  HTTPS with a trusted certificate; the self-signed certificate makes
  iOS fiddly (Let's Encrypt DNS-01 on your domain fixes it).

## 1.11.4 — patch-cache allowlist: vendor repos + Allow-from-failure

- Default patch-cache allowlist now includes common distro/vendor
  apt/dnf repo hosts: Docker (`docker.com`, `download.docker.com`),
  Microsoft, Google, MongoDB, PostgreSQL, GitLab, MySQL, Elastic,
  NodeSource, Yarn, Zabbix, Grafana, Proxmox, Sury and Launchpad
  PPAs (one-time migration for existing databases; edits afterwards
  stick). A guest patch that fetched `docker-compose-plugin` from
  `download.docker.com` previously failed with proxy 403.
- Allowlist is editable on the Patch page: full suffix list in
  Policy settings, removable chips and an Allow-host form in the
  patch-cache card (`POST /api/patch/cache/allowlist`,
  patch.manage, audited).
- Blocked upstreams are remembered: CONNECT/fetch denials record
  the host, the Patch page shows it with a one-click
  "Allow <host>" button, and the 403 error itself names the host
  and how to allow it. Guest patch failures append the same hint.
  Re-running after allowing reuses the pre-patch snapshot.

## 1.11.3 — patch-cache proxy endpoint + CONNECT tunnel

- Fix: guest patch-cache proxy URL was built from the admin's Host
  header, so browsing MosVM over HTTPS sent apt to plain HTTP on the
  TLS port (connection reset). Proxy base is now always the published
  plain-HTTP port (`MOSVM_PUBLIC_HTTP_PORT`, default 8092).
- HTTPS repos: implement proxy `CONNECT host:443` tunnelling
  (allowlisted hosts only, cache must be enabled, token via
  Proxy-Authorization). TLS stays end-to-end; https packages are
  tunnelled, http packages are cached.
- `tailscale.com` added to the default patch-cache allowlist
  (one-time migration for existing databases).
- Cache token, when set, is passed to guests as proxy basic-auth
  and redacted from output.


## 1.11.2 — sudo -S patch remediation + honest progress

- Linux patch remediation no longer requires passwordless sudo:
  MosVM probes `sudo -n true` first and uses passwordless sudo when
  available; otherwise it feeds the encrypted-vault guest password
  to `sudo -S -p ''` over the SSH channel stdin only. The password
  is never in the command/argv, progress output, task output,
  audit detail or error messages (exact-value redaction on all
  guest output). Root guests skip sudo. Sudo auth/permission
  failures produce a clear error naming the vault/sudoers check.
  One sudo invocation wraps the whole apt/dnf upgrade, and the
  patch-cache proxy env is passed through sudo via `env`.
- Honest progress for no-feedback stages: snapshot (and
  connecting/scan/reboot/re-check, Windows install) show an
  animated indeterminate bar with elapsed time and, for snapshots,
  the typical duration for that VM from its snapshot history
  (median of recent successful creates) — in the Patch page live
  card, per-VM mini bar, run history, Tasks page and bottom tasks
  pane. No more frozen 5%/10% stage markers; the stored progress
  still advances stage-weighted (elapsed vs typical during
  snapshot) and becomes determinate once apt/dnf reports real
  download/install percentages.

## 1.11.1 — Snapshot timeout + pre-patch snapshot reuse

- Snapshot create/revert/delete SSH timeout raised from a hard 180s
  to 30 minutes by default (configurable 1–240 min in Patch
  compliance settings; applies to patch pre-patch snapshots, general
  snapshot operations and linked-clone auto-snapshots). A running VM
  with several GB of RAM writes a multi-GB memory file during
  snapshot and can legitimately take many minutes; MosVM previously
  declared failure at 180s while vmrun completed on the host.
- On SSH timeout MosVM now verifies via `listSnapshots` (fresh
  connection if needed) before declaring failure: create is success
  if the snapshot exists, delete if it is gone, with the verification
  noted in the result/audit. Unverified timeouts say vmrun may still
  be running and to check before retrying.
- Patch remediation reuses a recent `mosvm-prepatch-*` snapshot
  (default within 24h, configurable, 0 = never) instead of creating
  another, after live-refreshing the snapshot list so one completed
  after an earlier timeout is seen. Not reused if a patch already
  succeeded after it. UI notes the reuse; dry-run plan shows it;
  `force_new_snapshot` bypasses.
- Snapshot stage shows elapsed time live (heartbeat every 15s in
  patch progress, task message and run events).

## 1.11.0 — Live patch progress

- Patch check/remediation now stream progress live: per-VM progress
  bar in the Patch page, stage (snapshot / download / install /
  reboot / re-check / scan / analyse), current package, elapsed,
  honest ETA (only once enough progress is known), and scrolling
  guest output (1s polling of persisted run events/output).
- Linux guest SSH output is streamed line-by-line; apt/dpkg,
  dnf/yum and Windows Update percentages and package names are
  parsed where reported. Windows guest-operations install remains
  stage-based (not streamed) and is labelled as such.
- Every patch run is linked to a task; progress/message/output show
  in the bottom tasks pane, Tasks page detail and patch run history.
- Cancel button at safe stages only (check, download, re-check).
  Cancel is unavailable during snapshot/install/reboot, where
  interrupting could leave the guest half-configured; the API
  refuses unsafe cancels with a plain explanation.
- Lossless DB migration: progress/stage/package/task/cancel columns
  on patch_runs plus a bounded patch_run_events log.

## 1.10.3 — Patch actions JSON fix + vault save button

- Fix "request body must be JSON" on Patch compliance actions (check,
  dry check, patch, waive, settings, cache pre-fetch/prune): the UI
  passed plain objects as the fetch body, which browsers send as
  "[object Object]". `api()` now JSON-stringifies object bodies
  centrally, which also fixes the same latent bug in Telegram, syslog,
  virtual-switch discovery, filter-view save and switch-label actions.
- Guest tab gains an explicit "Save credentials to vault" button
  (previously credentials could only be saved by ticking remember while
  running a guest program). Patch checks read credentials from this
  encrypted per-VM vault.

## 1.10.2 — Manage menu regrouped

- The flat Manage list is regrouped into collapsible sub-sections:
  **Workloads** (Virtual Machines, Screen wall, Multi-console,
  Provision, Snapshots, OVF & migration), **Infrastructure** (Hosts,
  Virtual switches, ISO library, Templates), **Operations** (Backups,
  Schedules & autostart, Snapshot policies, Patch compliance,
  Maintenance & windows), **Monitoring** (Alerts, Logs & audit,
  Reports & schedules, Tasks, Chargeback), **Access** (Users &
  roles, Approvals, Identity (SSO/TOTP)), **Integrations** (Telegram
  notifications, Syslog streaming, API & webhooks) and **System**
  (Host & SSH settings, Help).
- Every page appears in exactly one group (test-enforced); groups
  whose items are all hidden by RBAC are not rendered. Sub-section
  collapse state persists per browser; the icon rail keeps every
  destination reachable with tooltips. Command palette unchanged.

## 1.10.1 — vSwitch discovery: vmnet-bridge uplinks

- Live discovery showed custom bridged VMnets are absent from
  `/etc/vmware/networking` on Linux Workstation; the running
  `vmnet-bridge -n <vmnet> -i<interface>` processes (plus
  `netmap.conf`) are the authoritative uplink mapping. Discovery
  now also reads those (still read-only: cat + ps, no writes, no
  sudo, no restarts), so custom-bridged switches show their real
  sub-interface/VLAN uplink.

## 1.10.0 — Virtual switches Tier 1 (read-only discovery)

- Networks page becomes **Virtual switches**: VMnets listed as
  switches with type (bridged / custom-bridged / host-only / NAT),
  uplink interface and VLAN sub-interface mapping, subnet/DHCP/NAT
  where readable from `/etc/vmware/networking`, attached VMs/NICs,
  host interface/sub-interface table, and a topology map
  (host NIC → sub-interface → switch → VMs).
- **Read-only only, as approved**: discovery runs
  `cat /etc/vmware/networking`, `ip -d -o link show` and
  `ip -o addr show` over the existing SSH connection. No host
  writes, no sudo, no VMware service restarts. Switches referenced
  by VM NICs but absent from the host config are shown honestly as
  not in host config.
- Renameable display labels + notes per switch, stored **in
  MosVM's database only** (host unchanged), audited.
- Filters (search/type/host) and CSV/JSON export.
- Creating new bridged VMnets (host sub-interface + VMware
  networking edit + VLAN provisioning on switch/router) is a
  later tier and is not implemented here.

## 1.9.0 — Patch compliance + MosVM patch cache (model 2)

- **Patch compliance page** (`patch.view`/`patch.manage`): per-VM
  OS/version, pending + security updates, last patch, reboot
  pending, EOL status and RAG (green/amber/red/unknown/waived),
  summary bars, filters (search/RAG/folder/owner/OS), run history.
- **Agentless checks**: Linux via SSH to the guest IP (apt/dnf,
  read-only), Windows via VMware Tools guest operations running a
  PowerShell update scan and copying JSON back. Credentials from
  the encrypted per-VM vault; no credentials / VM off / unreachable
  is honestly **Unknown**. Scheduled checks optional, off by
  default; dry-run never contacts the guest.
- **SLA policy + waivers**: critical/security SLA (7d) and
  important SLA (30d) drive red status; waivers with reason +
  expiry; overdue/security alerts flow to Telegram/syslog through
  the existing alerts centre. Patch report template added to the
  enterprise report builder (RAG/pending/security/OS/EOL charts,
  KPI cards, PDF/CSV).
- **MosVM patch cache (model 2)**: guests fetch packages from
  MosVM on the LAN instead of each downloading from the internet.
  apt/dnf HTTP-proxy mode (absolute-URI) + reverse proxy
  (`/patch-cache/proxy/<host>/<path>`), upstream host allowlist
  (SSRF guard, no IP literals), SHA-256 recorded/verified,
  pre-fetch by URL with optional expected hash (Windows .msu/.cab
  staging — **not** a WSUS server/protocol), hit/miss stats,
  LRU cap + retention pruning, purge, optional shared token.
  **Off by default, 1 GB cap default** because the MosVM VM disk
  is tight (4.3 GB free at release); cache path configurable to a
  NAS mount inside the container.
- **Remediation** (off by default): snapshot first, patch/change
  window gate with audited override, approval for critical/
  production-tagged VMs, guest patch via SSH/guest operations
  (through the cache proxy when enabled), reboot only if needed
  and requested, re-check afterwards, snapshot rollback endpoint.
  No live guest was patched during development — fake-guest and
  dry-run proof only; first real patch run is owed.

## 1.8.0 — Enterprise reports: charts, builder, proper PDFs

- **Fixed rubbish PDFs**: the old exporter printed pipe-joined rows
  on portrait A4 and hard-truncated every line at 165 characters.
  Replaced with a real PDF layout engine: cover page (icon, company,
  title, metadata, KPI strip), contents page, section headings,
  headers/footers with "Page X of Y", KPI cards, insights, and
  tables that wrap cell text in full, repeat their header row on
  every page, zebra-stripe and right-align numbers. Wide tables
  (e.g. 17-column inventory) split into readable column groups with
  the key column repeated instead of squeezing columns to slivers.
- **Colourful charts in preview and PDF** (same chart specs):
  bar/donut/line/area for VM state/folder/host/owner, allocated
  disk/vCPUs, host CPU/memory/disk utilisation, datastore capacity,
  disk-free and utilisation history, snapshots by VM/folder/coverage,
  alerts by severity/status/category, backups by status/size, audit
  events by user/action/day, power events, and chargeback cost/share/
  resources by group. Legends, value labels, gridlines and tooltips
  in the preview (SVG); vector-drawn in the PDF.
- **Customisable report builder**: title, company, logo text, footer,
  show/hide logo, theme (Midnight Teal/Daylight/Graphite Violet/
  Corporate Light), chart palette (Vibrant/Teal/Violet/Corporate/
  Sunset), accent colour, page size (A4/Letter/A3), orientation
  (auto/portrait/landscape), chart style, density and section
  toggles. Options persist per browser and apply live to the preview.
- **Per-user saved report templates**: definitions now store builder
  options (`options_json`, lossless migration), are listed/run/deleted
  per user (admins see all), can be applied back into the builder,
  and keep daily/weekly scheduled runs (recorded in-app; no email).
- CSV export gains the KPI block; chargeback exports carry the same
  builder options.

## 1.7.0 — Host actions: CLI terminal, diagnostics, reboot/shutdown

- **Host actions card on the Hosts page** (`host.manage` only).
- **Browser SSH terminal**: full PTY shell on the host over the
  saved SSH credentials (server-side), xterm-style rendering,
  resize, paste, pop-out window at `/host-terminal/<host-id>`,
  max 2 sessions per user / 4 total, 15-minute idle timeout and
  4-hour cap. Session start/end audited with duration/byte counts;
  **transcript recording is off** (metadata only, stored in
  `host_terminal_sessions`).
- **Diagnostics bundle**: one click runs read-only checks over SSH
  — host identity/uptime, vmrun + running VMs, Workstation
  processes, CPU/RAM, disks + datastore usage, network
  interfaces/routes/listening sockets, SSH and VMware services,
  journal tail, VM `.lck` lock files and Workstation inventory.
  Sections are filterable (text + status), runs are stored with
  history, and any run exports as txt or JSON. Output is redacted
  and truncated per section.
- **Service actions** (confirm first, audited, tasks): restart
  VMware services, restart SSH (delayed/detached so the session
  can finish), and clear stale VM locks — locks are only removed
  when no running VM lives in that folder.
- **Host reboot/shutdown with safeguards**: running VMs are
  listed, optional clean VM shutdown first (waits up to 2 min and
  aborts if any VM remains), typed host-name confirmation,
  approval flow by default (Approvals page; two-person rule
  applies), host maintenance flag set, audit plus Telegram
  (host trigger, critical) and syslog events, and a Dry run
  button that validates and reports without executing anything.
  Power/service commands use `sudo -n systemctl …` scheduled
  detached, and fail honestly when passwordless sudo is missing.
- Nothing is installed on the host; everything runs over the
  existing SSH connection.

## 1.6.1 — Ctrl+V paste works in CLI guests

- Plain **Ctrl+V** in a console (single, multi-console panes and
  pop-out) is now intercepted by default: MosVM reads your browser
  clipboard, sets the guest clipboard (RFB ClientCutText) **and**
  types the text key by key, so paste works in a Linux CLI guest
  with no VMware Tools / VNC clipboard agent. The Ctrl+V key itself
  is never sent to the guest, so GUI guests do not paste twice, and
  held Ctrl/Shift modifiers are released first so typed text does
  not arrive as control characters.
- If the browser blocks clipboard access, a paste box appears and
  the entered text is pasted the same way. A toast explains that
  clipboard sync alone needs Tools/an agent and typing is the
  fallback (guest keyboard layout applies to symbols).
- **Ctrl+V pastes here** toggle in the console toolbar (remembered
  per browser) turns interception off and sends raw Ctrl+V to the
  guest; Ctrl+Shift+V always pastes, Ctrl+Shift+C copies the guest
  clipboard, and other Ctrl combos (Ctrl+C etc.) always go to the
  guest.

## 1.6.0 — Command palette, keyboard shortcuts, console clipboard

- **Ctrl+K command palette** (also the Commands button in the header):
  fuzzy search across VMs, per-VM actions (console, pop-out,
  multi-console, power, snapshot, clone, register, delete), pages,
  hosts, folders, themes and global actions, with recent commands,
  keyboard navigation (↑/↓/Home/End/PageUp/PageDown, Enter, Esc) and
  mouse support. Commands are RBAC-filtered with the same checks as
  the menus they mirror, and destructive actions still go through
  the usual confirmation and approval flow — the palette never
  bypasses a confirmation.
- **Keyboard shortcuts**: `/` focuses the VM filter, `?` opens the
  shortcuts help, `[` / `]` / `b` toggle sidebar / inspector / logs
  panel, `v` / `w` / `m` jump to Virtual Machines / Screen wall /
  Multi-console, `r` refreshes inventory, and on the VM list
  `j`/`k` (or ↑/↓ on a row) moves the selection, Enter inspects,
  `o` opens the console tab, `x`/Space ticks for bulk actions.
  Single-key shortcuts never fire while typing in a field or a VM
  console — the guest keeps its keys.
- **Console clipboard** (single, multi-console panes and pop-out):
  Paste to guest sends your browser clipboard to the guest clipboard
  over RFB ClientCutText (Ctrl+Shift+V in the console; then Ctrl+V
  inside the guest), copying inside the guest sends ServerCutText
  back to your browser clipboard, Copy guest clipboard re-copies the
  last received text (Ctrl+Shift+C), and Type text… types key by key
  as a fallback where the guest clipboard does not work. Honest
  limits, stated in the UI: text-only, Latin-1, and the guest needs
  VMware Tools / a VNC clipboard agent for clipboard sync; typing is
  slower and the guest keyboard layout applies.

## 1.5.0 — Syslog streaming out

- New **Syslog streaming** page (admin, `settings.manage`): stream
  MosVM audit, task, alert and host/VM events out to one or more
  syslog destinations (MosLog, rsyslog, syslog-ng, Splunk, Wazuh).
- Per destination: host/port, UDP / TCP / TLS (certificate verify
  toggle for self-signed collectors), RFC 5424 with structured data
  (source, action, user, VM, host, folder, owner, severity) or CEF,
  facility, minimum severity (info/warning/critical mapped to syslog
  6/4/2), event sources, and action/VM/owner filters.
- Persistent per-destination queue with background delivery,
  retry/backoff, delivery stats + history, format preview and a
  Send test button (UDP success means sent — no acknowledgement).
  Backpressure: a queue cap drops and counts the oldest events, so a
  dead collector never blocks MosVM.
- Off by default: no destinations exist until an admin adds and
  enables one. Secrets are redacted before formatting and never
  streamed; destination changes are audited (and not themselves
  streamed).

## 1.4.10 — VM list / connection display fix

- Fixed a state-key collision introduced with the 1.4.7 list filters:
  the scoped audit/tasks/alerts filters reused the `filters` key and
  overwrote the VM-list filters, so rendering the VM list threw
  (`f.q` undefined). Clicking Virtual Machines left the previous page
  in the centre pane, and a hard refresh aborted shell startup before
  the overview loaded, showing "SSH not configured" even though the
  host connection was healthy. Scoped filters now live in
  `S.listFilters`; VM filters are untouched.
- `filteredVms()` tolerates missing filter fields, and the centre
  pane has a render error boundary: a view fault now shows a plain
  error instead of leaving a stale/wrong page in the middle.

## 1.4.9 — Pop-out console window

- "Open console in new window" in the VM Actions menu and Console
  tab, a Pop out button on each Screen wall tile, and Pop out on
  each Multi-console pane (popping out disconnects that pane's
  session so it does not double-count).
- Standalone console page at `/console/<vm-id>` (also
  `/console?vm=<id>`): MosSuite theme/icon, minimal chrome, VM name
  in the document title and header, auto-connect, Connect/reconnect,
  Disconnect, Ctrl+Alt+Del, Fullscreen and Close window. The same
  RFB client streams over the SSH tunnel; the VNC password still
  never reaches the browser.
- Authenticated only: unauthenticated visits redirect to the login
  page with a safe `next=` back to the console. Operate RBAC is
  enforced server-side (console token + WebSocket, incl. per-VM
  overrides) and mirrored in the pop-out UI.
- Pop-out sessions count toward the existing console session limits
  (4 per user, 8 total); connect/disconnect audit entries note
  "(pop-out window)".
- VNC disabled, VM stopped or VNC not listening shows the same plain
  guidance as the Console tab, with a confirmed "Power cycle now"
  offer when VNC needs a power cycle — no automatic power action.
- The window opens at 1280×860; if the browser blocks the popup, a
  message with a clickable link is shown instead.

## 1.4.8 — Telegram notifications (per user)

- Each user has their own Telegram bot token (encrypted, write-only),
  chat ID, rules and quiet hours under Telegram notifications; off by
  default until that user configures and enables it. Admins can disable
  Telegram globally.
- Rules: alert raised (severity ≥), VM power/down, host unreachable /
  disk / CPU / memory, task failed/succeeded, audit/log regex match,
  snapshot/backup/policy events; VM/folder/host/owner filters, cooldown
  dedupe, message template with preview, enable/disable, sent history.
- Delivery is RBAC-scoped: a user only receives events their role and
  per-VM permissions allow them to see. Tokens are never logged.

## 1.4.7 — MosNIC-style filters everywhere

- Collapsible filter bar (MosSuite style) on Audit, Tasks, Alerts, Reports
  and snapshot-policy / schedule / backup run histories: date/time range,
  VM name, owner, user, action/type, severity/status, host, folder, tag
  and free-text search, with Clear all.
- Server-side filtering + pagination (total/page/pages) for audit, tasks,
  alerts and run histories; filtered CSV export for audit/tasks and
  filtered CSV/PDF for reports (exports now honour the filters).
- Saved filter views per user per page (save/apply from the filter bar).

## 1.4.6 — 2026-12-16
- **Remote path browser**: Browse buttons beside VM folder, ISO
  folder, ISO attach/provision paths, backup target and OVF
  import/export paths open a modal folder/file picker over SSH/SFTP
  on the host. Server-side listing (`GET /api/host/browse`,
  `host.manage` only) filters by context (folders only, .iso, .vmx,
  .ova/.ovf), shows sizes/dates, parent navigation and a
  create-folder option (`POST /api/host/browse/mkdir`, audited);
  paths must be absolute and normalised, folder names are single
  components, and mkdir refuses system directories.

## 1.4.5 — 2026-12-16
- **Collapsible inspector (right panel)**: like the left sidebar, the
  VM inspector now collapses to a slim rail with a vertical
  "Inspector" label and an expand handle, so the centre VM area
  fills the freed width. State persists in `localStorage`
  (`mosvm-inspector`); the toggle is a native button
  (`aria-expanded`/`aria-controls`, visible focus, focus retained).
  Content is hidden, not destroyed, so a live console session and
  its canvas survive collapse/expand; screen wall and multi-console
  are unaffected. On narrow layouts the collapsed inspector becomes
  a slim horizontal bar above the main column.

## 1.4.4 — 2026-12-16
- **Fix: custom VMnet on clone always defaulted to the source's
  (e.g. VMnet12).** The provision form sent network/vmnet, but
  `execute_clone` ignored them and the clone inherited the source
  NIC. Clone/template/snapshot-clone now honour an explicit network:
  `ethernet0.connectionType`/`ethernet0.vnet` are rewritten in the
  destination `.vmx` (backup first, validated) and recorded in
  MosVM. Provision clone defaults to "Keep source network" so an
  unspecified network never rewrites the NIC. `public_vm` now
  exposes `vmnet` so the hardware form shows the current value.

## 1.4.3 — 2026-12-16
- **Fix: cloned VMs renamed to "Clone of <source>".** `vmrun clone`
  sets `displayName` to "Clone of <source>" regardless of the name
  chosen in MosVM, and refresh overwrote the MosVM name from that
  stale displayName (Workstation inventory synced it too). Clone and
  OVF import now rewrite `displayName` to the chosen name while the
  VM is stopped (`.vmx` backed up first) before registration.
  Refresh no longer clobbers a MosVM-chosen name (`name_edited`);
  existing stale "Clone of …" names are repaired on refresh when the
  VM is stopped and the Workstation GUI is closed (`.vmx` +
  inventory DisplayName, backups taken, audited), with a clear
  warning otherwise.

## 1.4.2 — 2026-12-16
- **Collapsible sidebar sections**: each left-menu section
  (Inventory, Folders, Tags, Manage, Hosts) now has its own chevron
  header to collapse/expand independently, on top of the whole-sidebar
  icon-rail collapse from 1.4.1. Per-section state persists in
  `localStorage` (`mosvm-tree-sections`); headers are native buttons
  (`aria-expanded`/`aria-controls`, visible focus, focus restored
  after toggling). In the collapsed icon rail, section headers hide
  and all section bodies stay shown so every destination remains
  reachable; section state applies again when the sidebar expands.

## 1.4.1 — 2026-12-16
- **Fix: console tab would not accept clicks/keys.** Root causes:
  (a) the 30s auto-refresh re-rendered the inspector, destroying
  `#consoleCanvas` and its focus; the replacement canvas was never
  re-bound (binding only happened in `connect()`), so input was dead
  until reconnect. (b) `consoleConnect()` created a brand-new session
  object each time, but the canvas bound-guard kept the old listeners
  closing over the previous dead session. Fixes: listeners delegate
  to the current `RFB_SESSIONS[key]`; the single session is reused on
  reconnect; auto-refresh no longer re-renders the inspector while a
  single console is connected (same protection as wall/multi-console);
  any render that replaces a canvas re-binds it, restores framebuffer
  size, requests a full framebuffer update and restores focus; the
  canvas shows a visible focus outline. Verified headless in Chromium
  with a fake VNC/WebSocket: click/key after connect, reconnect,
  auto-refresh and forced re-render all send pointer/key bytes on the
  current socket with the canvas focused.
- **Collapsible left sidebar**: toggle in the header collapses the
  inventory tree to an icon rail (per-page/folder/tag/host glyphs,
  labels hidden, tooltips + aria-labels, counts as badges, tree
  buttons still clickable) and expands it back. Keyboard accessible
  (`aria-expanded`, visible focus), persisted in `localStorage`
  (`mosvm-sidebar`), and at narrow widths the rail sits beside the
  content instead of stacking above it.
- **Pinned, resizable bottom logs/activity panel**: the centre VM
  area now scrolls independently while the tasks/logs panel stays
  pinned at the bottom of the viewport under the sticky header.
  Drag the handle (or focus it and use Arrow Up/Down, Shift for
  larger steps, Home/End; double-click resets), collapse/expand as
  before; height and collapsed state persist in `localStorage`
  (`mosvm-bottom-h`, `mosvm-bottom-collapsed`). Inspector keeps its
  own scroll column on desktop and moves above the main column at
  narrower widths so the panel stays pinned.

## 1.4.0 — 2026-12-16
- **Screen wall**: dedicated live thumbnail wall for running VMs —
  VNC framebuffer captured server-side over the SSH tunnel, cached,
  shared between viewers (per-VM lock, max 3 concurrent captures,
  30s failure backoff), 5/10/30s refresh, pause when tab hidden,
  folder/host/state filters, S/M/L tiles, click tile to open console,
  honest placeholder + enable-VNC shortcut. Operate permission.
- **Multi-console**: up to 4 independent consoles in 1/2/4-pane
  layouts with tab strip, per-pane focus indicator, Ctrl+Alt+Del,
  fullscreen and disconnect. Server enforces max 4 sessions per user
  (8 total); every connect/disconnect audited. Single console kept.
- Thumbnail capture is operate-gated; read-only users get cache only.

## 1.3.11 — 2026-12-16
- Fix truncated icon asset in deployed image (login/header showed only top strip); icon optimised to 256px, cache-busted URL, deploy script verifies file checksums after transfer.

## 1.3.10 — 2026-12-16

- **Mo-icon fully visible with breathing room**: the portrait artwork
  runs edge-to-edge (cap at the top, shoulders in the bottom
  corners), so the rounded tile corners still clipped it. The icon
  now sits in a padded light tile (52px header / 42px narrow / 96px
  login, `object-fit:contain`) so the whole portrait is inside the
  corners with margin to spare.

## 1.3.9 — 2026-12-16

- **Mo-icon shows in full in the header and on login/setup**: the
  square icon was forced into a circle with `object-fit:cover`,
  cropping the cap and shoulders. It now renders as a larger
  rounded square with `object-fit:contain` (46px header, 36px
  narrow, 88px login) so nothing is clipped.
- **Folder counts reconcile with Workstation on refresh**: refresh
  previously only backfilled empty/Unfiled folders, so reorganising
  VMs in the Workstation GUI never showed in MosVM. The inventory
  folder now wins on refresh unless the folder was explicitly edited
  in MosVM metadata (`folder_edited`). Library VMs living outside
  the configured VM folder are now imported too instead of being
  invisible.

## 1.3.8 — 2026-12-16

- **Header stats labelled unambiguously**: RAM figures now say "RAM",
  and the disk meter is "VM disk (<mount>)" with device/mount recorded
  from `df` of the VM folder — the disk meter has always reported the
  filesystem holding the VM folder, not the host root filesystem.

## 1.3.7 — 2026-12-16

- **Host stats are part of the sticky header**: the top bar and the
  host stats strip (CPU/MEM/disk meters, RAM, disk free, uptime,
  running count, last-updated) now stick together at the top and
  stay visible while scrolling, in all themes and at narrow widths.
  The tree/inspector offsets follow the real header height.
- **Actions menu is compact and auto-sized**: the hover/click menu
  now sizes to its options (content width, tighter padding) instead
  of opening as a large fixed panel. Hover, click, keyboard and
  edge-flipping behaviour unchanged.

## 1.3.6 — 2026-12-16

- **Cloned/created VMs now register in the Workstation GUI library**:
  `vmrun clone` does not update `~/.vmware/inventory.vmls` and the
  GUI never rescans the VM folder, so MosVM clones were invisible in
  Workstation. Clone/create/restore/OVF-import/cross-host clone now
  append a `vmlist` entry (correct GUI folder, backup first,
  validated) — but only while the Workstation GUI is closed, because
  the GUI rewrites inventory.vmls from memory on exit/change and
  would drop external edits. While the GUI runs, registration is
  queued and applied automatically by refresh/scheduler once it is
  closed; the VM appears next Workstation start. VM summary and
  Actions menu show library status with a "Register in Workstation"
  action for existing VMs.

## 1.3.5 — 2026-12-16

- **Linked clone died with `OperationalError: 18 values for 17
  columns`**: the clone INSERT had one placeholder too many, so the
  clone succeeded on the host then failed to record in MosVM. Fixed;
  a full audit of every static INSERT in the app also found and fixed
  the same class of bug in OVF export (8 values for 9 columns). A
  regression test now audits all INSERTs and runs a linked clone
  end-to-end against a fake vmrun. Clone DB errors now finish the
  task with a plain message instead of leaking raw SQL errors.
- **Linked clone from "Current state"**: selecting current state no
  longer demands a snapshot. Workstation requires one for linked
  clones, so MosVM auto-creates a `mosvm-linked-<timestamp>`
  snapshot first (audited), then clones from it — labelled in the UI
  as "Current state (MosVM will snapshot first for linked clones)".
  Template linked deploy uses the same flow.

## 1.3.4 — 2026-12-16

- **Console disconnects immediately after connecting**: the WebSocket
  upgrade answered `HTTP/1.0 101` (the stdlib handler default), which
  browsers abort right after the handshake — connect was audited, then
  the socket closed within a second, even though VNC was listening and
  RFB auth had succeeded. The upgrade now answers `HTTP/1.1 101`.
  Disconnects are also diagnosable now: the audit/log record the actual
  reason (browser close code, VNC server close, or error), duration and
  byte counts, the server sends a close reason, and the UI message says
  what actually happened instead of always suggesting a power cycle.

## 1.3.3 — 2026-12-16

- **Console VNC keys stripped on shutdown**: Workstation rewrites
  the .vmx on shutdown from its in-memory config, dropping
  `RemoteDisplay.vnc.*` keys added while the VM was running — so
  enable-VNC → power cycle started the VM with no VNC listening.
  Power cycle (and start) now re-applies the VNC keys after
  shutdown completes and before start whenever MosVM has VNC
  enabled for the VM (.vmx backed up, existing password kept,
  audited). Refresh warnings now say MosVM re-applies automatically
  on the next power cycle/start.

## 1.3.2 — 2026-12-16

- **Stale operation locks**: tasks orphaned by an app restart (e.g. a
  snapshot-create left "running" by the 1.3.1 deploy) no longer block
  power/clone operations forever. Running tasks are reconciled on
  startup, expire after a sane per-kind duration, and admins can
  clear a stuck operation from Tasks → "Clear stale operation"
  (audited). Guard messages now name the operation kind + action.

## 1.3.1 — 2026-12-16

- **Start/power-cycle "file is already in use"**: start now retries
  with lock-release waits and auto-clears demonstrably stale `.lck`
  folders (only when the VM is not in `vmrun list`), audited. Plain
  guidance when the VM is open in the Workstation GUI or another
  operation is running; concurrent power/clone ops on the same VM
  are refused with a clear message.
- **Clone**: preflight refuses cloning a running VM (files locked),
  linked clones require a snapshot, destination-exists is explicit,
  partial destination folder MosVM created is cleaned up on failure,
  raw vmrun errors mapped to plain language.
- **Thumbnails**: VNC framebuffer capture first; anonymous
  `captureScreen` guest operations are no longer attempted, and the
  raw VIX login error is never shown — honest placeholder pointing
  to Console tab (enable VNC + power cycle) instead.

## 1.3.0 — 2026-12-15

Enterprise release — final stage of "build all suggested features".
No live VM is touched by the upgrade; new tables/columns migrate
losslessly. Safe defaults: no backup jobs, maintenance blocking OFF,
no API tokens, LDAP off, webhooks disabled until configured.

- **Backup jobs**: scheduled (cron/preset) VM-folder backup per VM/
  folder/tag to a configurable target path (host-local/NAS mount, or
  a second host via SFTP relay) using host-side rsync over SSH when
  present (detected read-only), tar archive fallback otherwise.
  Versioned sets (`<target>/<vm>/<timestamp>/`), keep-N retention
  that only ever removes MosVM-catalogued sets, optional
  `*.vmem`/`*.lck` exclusion, dry-run preview (file list, size and a
  real `rsync --dry-run` against a /tmp preview target — copies
  nothing), run history + audit. Restore wizard lists catalogued
  sets and restores to a new folder/name; overwriting a live VM
  needs explicit confirm + approval. Running-VM backups warn
  (crash-consistent at best).
- **Maintenance mode + change windows**: global/per-host/per-VM
  maintenance flags with reasons, change windows (days/times,
  overnight aware, global/host/VM scope), power actions blocked or
  warned in maintenance / outside windows (configurable
  block/warn/off, default off), override with reason + audit,
  optional approval routing, UI banner.
- **Ownership & chargeback**: cost rates (per vCPU / RAM GB / disk
  GB per month + currency), usage/chargeback report grouped by
  owner/folder/host with CSV/PDF export (also a Reports template),
  powered-on hours estimated from history state samples (gaps
  capped, labelled as estimates; no samples = 0, said honestly).
- **REST API + tokens + webhooks**: `/api/v1` (status, hosts, VMs,
  power action, backups, chargeback, users) with scoped tokens
  (read/operate/admin; shown once, SHA-256 hashed at rest, optional
  expiry, revocable, last-used/use-count, per-token rate limit;
  creator role permissions also apply) and an API docs page with
  examples. Outbound webhooks for `vm.power`, `vm.snapshot`,
  `alert.raised`, `backup.completed/failed`: HMAC-SHA256 signing,
  test button, delivery history, disabled by default.
- **SSO/LDAP + TOTP**: LDAP bind config (server/port/LDAPS, base DN,
  bind DN/password encrypted, user filter with RFC 4515 escaping,
  group→role mapping, default role, JIT user creation, test bind);
  minimal built-in LDAPv3 bind/search codec (no new dependency),
  unit-tested with fake messages — **not yet proven against a live
  directory**. Local admin login always remains as fallback. TOTP
  enrolment per user (secret encrypted, otpauth URI + manual key,
  verify-to-enable, recovery codes shown once and stored hashed,
  consumed on use); login enforces TOTP when enrolled (local and
  LDAP users).
- **OVF/OVA + cross-host clone**: read-only detection of
  rsync/ovftool/vmware-vdiskmanager/tar on the host; export VM to
  OVF/OVA and import OVF/OVA as a new VM via `ovftool` with job
  history — when ovftool is missing the UI shows detection plus
  exact install guidance. Clone-to-another-host copies the VM
  folder through the MosVM SFTP relay (progress on the task,
  name-collision guard, stopped-VM requirement, post-copy file-count
  + .vmx-parse verification, dry-run size estimate).
- New permissions: `backup.manage`, `maintenance.manage`,
  `api.manage`, `identity.manage` (VM Admin and above).
- Tests: 308 checks (backup retention/dry-run safety, maintenance
  window logic, chargeback maths, token hashing/scope/expiry/rate
  limit, webhook signing, TOTP RFC 6238 vectors, LDAP config/filter/
  BER parsing, OVF command construction, clone plan validation, and
  an API smoke covering safe defaults, maintenance block + override
  approval, tokens, webhooks, LDAP failure honesty and the full
  TOTP login/recovery flow).

## 1.2.0 — 2026-12-15

Day-to-day operations release. No live VM is touched by the upgrade;
new tables/columns migrate losslessly and every new feature is
opt-in or read-only until used.

- **Live VM thumbnails**: grid view with screen tiles captured
  read-only via `vmrun captureScreen` over SSH, cached in the data
  volume with a TTL, configurable grid refresh interval, manual
  recapture, and an honest placeholder (with reason) when capture
  fails or the VM is not running. When the VNC console is enabled, a
  read-only framebuffer grab over the SSH tunnel is the fallback
  (captureScreen needs guest login on some VMs).
- **Resource history**: host + per-VM CPU/RAM/disk time series
  recorded on refresh and by a background sampler (configurable
  interval/retention, pruning), canvas charts in Monitor and on the
  Hosts page, per-VM usage best-effort from host `vmware-vmx`
  process stats, and a capacity trend ("disk full in ~X days") in
  the host-capacity report, a new Capacity trend report, the Hosts
  page and Monitor — only with enough shrinking history.
- **Templates & deploy**: Templates page, mark/unmark template,
  deploy wizard (full/linked clone, name, folder/tags, guest
  customisation notes stored/shown on the new VM, start-after
  optional, default off), templates-only filter and menu action.
- **ISO library**: per-host browse (name/size/date), streamed SFTP
  upload with size guard + progress + overwrite guard, attach/
  detach CD/DVD in the .vmx with backup and running-VM guidance,
  admin-only delete with confirmation and audit.
- **Guest operations**: run program in guest, copy file in/out
  (10 MB guard) via vmrun guest ops; credentials per-operation,
  never stored unless opt-in encrypted per-VM vault (clearable);
  guest IP/hostname/Tools panel; RBAC `guest.operate` (Operator+),
  every op audited with truncated command, no passwords.
- **Network editor**: per-VM NIC list from `ethernetN.*`
  (bridged/NAT/host-only/custom VMnet), edit/add/remove with .vmx
  backup and stopped-VM checks, plus a vmnet overview page.
- **Hardware editor expansion**: add disk and grow-only resize via
  `vmware-vdiskmanager` when present on the host (honest error when
  missing), NIC add/remove (with Network editor), CD attach/detach;
  all guarded, stopped checks, .vmx backups, and approval required
  to remove a NIC or disk (disk files kept unless delete is chosen).
- New permissions: `guest.operate` (Operator+), `iso.manage`
  (admins). New settings: thumbnail TTL/refresh, history
  interval/retention, ISO upload guard.

## 1.1.1 — 2026-12-15

- Fix per-VM Actions menu: it was an inline absolutely-positioned menu
  inside the table's `overflow-x:auto` container (clipped, especially
  on the last rows) and opening it re-rendered the table, resetting
  scroll ("click Actions and it scrolls back"). Menus now open in a
  fixed-position portal on `<body>` — fully visible, flips near
  viewport edges, no scroll jump on open/close, outside-click/Escape
  to close, keyboard navigable (arrows/Home/End, focus returns to the
  button). Hovering the Actions button opens it after a short intent
  delay and it stays open over the menu; click still works for
  touch/keyboard. The Columns menu uses the same portal. The 30s
  auto-refresh no longer re-renders under an open menu and preserves
  scroll position.
- Sortable table headers (click to toggle asc/desc, indicator shown,
  persisted in local state and saved views): VM table, snapshots,
  tasks, audit log and users.

## 1.1.0 — 2026-12-15

- **Multi-host**: `hosts` table migrated losslessly from the single
  `host_config` (kept as a compat mirror for host 1); VMs are scoped by
  `host_id` (existing VMs -> host 1, composite unique on
  `(host_id, vmx_path)`). Host switcher + All-hosts fleet view, per-host
  refresh/stats/folders, admin-only host add/edit/remove (password or
  key, encrypted; removal refuses while VM records exist unless cascade
  is confirmed, and never touches files on the host). Reports cover all
  hosts with a host filter.
- **Autostart & schedules**: per-VM autostart flag, boot order and delay;
  Start autostart VMs per host; optional host-boot detection (uptime
  reset / offline-to-online) — OFF by default per host. Cron schedules
  (5-field expressions + presets) for power on/off/restart/hard-off and
  snapshots per VM, folder or tag, with enable/disable, next-run, run
  history and optional approval for destructive actions. In-container
  scheduler with DB-claimed firings (no double-run).
- **Snapshot policies**: daily/weekly per VM, folder or tag, keep-N
  retention and name prefix. Auto-prune only ever deletes snapshots the
  same policy created and recorded in the DB — manual snapshots are
  never pruned. Dry-run preview, run history and audit. No policies by
  default.
- **Health alerts**: host CPU/RAM/disk thresholds (disk warn 90% / crit
  95%), host unreachable, repeated refresh failures, missing VMs and
  unexpected VM stops. In-app alerts centre with dedupe/cooldown,
  ack/snooze and history; SMTP email and generic webhook settings —
  nothing is sent externally until a channel is configured and enabled.
- New permissions: `hosts.manage`, `automation.manage` (admins),
  `alerts.view` (operators+), `alerts.manage` (admins).
- Safety defaults after upgrade: no schedules, no policies, no autostart
  VMs, host-boot autostart off, no alert channels configured.

## 1.0.2 — 2026-12-15

- Fix console disconnect with no explanation: enabling VNC on a running
  VM only takes effect after a full power off/on (a guest restart keeps
  the same vmx process and does not reload the .vmx, so no VNC server
  starts). Console connect now preflight-checks VNC through the SSH
  tunnel and shows a specific error instead of silently disconnecting;
  failures are audited.
- Console tab detects "enabled but not listening" and offers a guarded
  **Power cycle now** action (clean guest shutdown, wait for power-off,
  start again; never forces a hard stop).
- New `power_cycle` VM action with confirmation in the UI.

## 1.0.1 — 2026-12-15

- Fix refresh timeout / missing VMs: refresh is now two-phase. Phase 1
  imports/updates every discovered VM and commits; phase 2 enrichment
  (guest IP, snapshots) is best-effort per VM with shorter timeouts
  (8s/10s) — a slow `vmrun` call records a warning instead of aborting
  the refresh or marking the host disconnected.
- SSH command timeouts are now reported as command timeouts (not
  connection timeouts); transport keepalive enabled.
- Folders: parse Workstation `~/.vmware/inventory.vmls` folder tree during
  refresh; fallback derives group folders from the path and root VMs get
  the VM-folder name (e.g. "VMWare") instead of "Unfiled". User-edited
  folders are never clobbered.
- Host stats (CPU/MEM/disk/uptime) are collected first in refresh and
  persisted immediately, and also updated on Test Connection; the status
  strip shows them with last-updated time.
- Browser console: real in-browser VNC streaming (canvas RFB client,
  pointer/keyboard, Ctrl+Alt+Del, fullscreen) over an authenticated
  WebSocket + SSH tunnel to loopback VNC; RFB password auth is server-side.

## 1.0.0 — 2026-12-15

- First release. B1 Enterprise Ops GUI (MosSuite themes, login, mo-icon).
- Agentless SSH/`vmrun -T ws` engine for VMware Workstation 16.2.5 on Linux
  Linux; SSH password and private-key auth, encrypted secrets, host-key
  fingerprint pinning. Wizard prefilled for 192.168.1.10 / youruser /
  `/home/you/VMWare`.
- VM discovery (recursive `.vmx` scan), power control, bulk actions,
  provisioning (clone full/linked, blank + ISO), snapshots, hardware edits
  with `.vmx` backups, per-VM VNC console management (streaming pending
  live-host proof).
- Multi-user RBAC (Super Admin / VM Admin / Operator / Read-only), per-VM
  operate/delete permissions, approval workflow for delete and critical
  destructive actions, tasks queue, logs & audit with CSV export.
- Reporting (inventory, host capacity, snapshot age, user activity, power
  events) with preview, CSV/PDF export, saved definitions and schedules.
- Separate Docker stack on 192.168.1.100: HTTP 8092, HTTPS 8446.
