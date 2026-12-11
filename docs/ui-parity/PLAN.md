# UI parity plan — match `assets/ref/*` exactly

Goal: the app must look like the reference screenshots (1344×756 mockups in `assets/ref/`),
while showing **live Framework data only** (see README: "Connection status is evidence-based").
Where the backend has no data, render the same component in an empty state — never invented numbers.

`i2.jpeg` and `i5.jpeg` are byte-identical. `[ignoreshell]` images (i10–i13): copy their page body,
but use the shell (header / status bar / sidebar) from i1–i9.

## Reference map
| Image | Screen | Route | Component |
|---|---|---|---|
| i9 | Dashboard | `/` | `DashboardView` |
| i8 | Target Map | `/target-map` | `TargetMapView` |
| i6 | Module Browser | `/modules` | `ModuleBrowserView` |
| i2 / i5 | Session Manager | `/sessions` | `SessionManagerView` |
| i4 | Credentials & Loot Vault | `/loot` | `LootVaultView` |
| i7 | Scan & Recon | `/recon` | `ScanReconView` |
| i3 | Task & Job Manager | `/tasks` | `TaskJobManagerView` |
| i1 | Notifications & Alerts | `/notifications` | `NotificationsView` |
| i10 | Listeners & Payloads | `/listeners` | `ListenersView` |
| i11 | Settings & RPC | `/settings` | `SettingsRpcView` |
| i12 | Pivots & Routing | `/pivots` | `PivotsRoutingView` |
| i13 | AI Copilot (Backend Rule-Based) | `/copilot` | `CopilotView` |

## Measured reference palette (dark)
page `#0d141e` · panels/header/sidebar/status bar `#1a2430` · table header row `#263344` · border `#2b3743`
primary button `#43b6ed` · success `#2eb66e` · warning/orange `#ef8426` · critical `#d64645`

## Steps (one per session; tick when merged)
- [x] **0. Foundations** — Inter font, palette tokens, shared primitives in `web/components/ui/primitives.tsx`.
- [x] **1. Shell** — top bar, status bar, ~66px sidebar, bottom stats, inline `msfconsole` panel on every page (i1–i9).
- [x] **2. Dashboard** (i9) — KPI cards w/ sparkline + segmented bars, scan-activity chart, vuln donut, sessions table, events log, resource card.
- [x] **3. Session Manager** (i2) · **Tasks** (i3)
- [x] **4. Alerts** (i1) · **Credentials/Loot** (i4)
- [x] **5. Module Browser** (i6) · **Scan & Recon** (i7)
- [x] **6. Target Map** (i8)
- [x] **7. Listeners & Payloads** (i10)
- [x] **8. New pages** — Settings & RPC (i11), Pivots & Routing (i12), and local backend rule-based AI Copilot (i13).

## Per-step checklist
1. Read the reference image(s) and the component.  2. Change only that component (+ primitives).
3. `npm run typecheck && npm run lint`.  4. Render at 1344×756 and compare, if a browser is available.
5. Commit on `ui-parity/step-N-…`, open a PR, tick the box here.
