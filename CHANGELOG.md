# Changelog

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
  Mint; SSH password and private-key auth, encrypted secrets, host-key
  fingerprint pinning. Wizard prefilled with example host values.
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
