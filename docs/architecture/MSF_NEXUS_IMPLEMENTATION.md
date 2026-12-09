# MSF Nexus — Backend Architecture and Implementation Plan

**Status:** Architecture baseline with coordinated startup, interactive Framework RPC authentication, operator authentication and explicit Framework session recovery foundations implemented. Live integration remains dependent on verification against a real Framework instance.  
**Current application:** Next.js 15 / React 19 / TypeScript  
**Target integration:** Metasploit Framework through its supported RPC interface  
**Working branch:** `main`

## 1. Architectural decisions

### 1.1 Keep the existing web application

The current Next.js application remains the operator interface and the server-side API boundary. Do not replace the Stitch-derived UI or move the product into a different frontend framework.

The browser must never connect directly to Metasploit RPC. All RPC calls, credentials, tokens, authorization checks, validation, audit recording and response normalization belong on the server.

### 1.2 Treat Metasploit as an external engine

Nexus is an orchestration and operator interface around Metasploit Framework; it is not a fork of the Framework and must not modify its source tree.

Nexus connects to an already-running Framework RPC service (for example, `msgrpc` or `msfrpcd`). It must not silently start arbitrary local processes or assume that the Framework is installed on the same host.

### 1.3 Make the RPC protocol explicit

Metasploit documents both HTTP/MessagePack and HTTP/JSON RPC variants. The current `web/app/api/auth/login/route.ts` sends a JSON object with `method` and `params`; that request must not be treated as universally compatible with every Framework RPC endpoint.

Create a protocol adapter with an explicit configuration value:
- `MSF_RPC_PROTOCOL=msgpack` for the MessagePack RPC interface.
- `MSF_RPC_PROTOCOL=json` only when the configured endpoint is confirmed to expose the JSON-RPC interface.

The adapter owns encoding, decoding, endpoint paths, authentication and error normalization. Do not scatter protocol details through route handlers.

### 1.4 Nexus workspaces are application-level scopes

A Nexus workspace owns its scope definition and the Nexus records associated with that assessment: targets, findings, task records, loot metadata, notes, and audit history.

A Metasploit database workspace may be linked to a Nexus workspace, but the two are not interchangeable. Store the optional Framework workspace identifier separately. Every Nexus query and mutation involving assessment data must be scoped by the Nexus workspace ID.

### 1.5 Separate requested work from engine execution

A UI action creates a validated operation request. A server-side service checks authorization, scope and safety policy before calling the RPC adapter. Long-running operations become tracked jobs and are reconciled against Framework job/session state.

Never mark a task as running or completed merely because the browser submitted a request. A successful RPC response, subsequent state observation, and persisted result are separate events.

## 2. Proposed repository structure

The existing `web/` directory remains the Next.js application. Add the following structure incrementally; do not create empty modules that are not yet used.

```text
msf-nexus/
├── docs/
│   └── architecture/
│       └── MSF_NEXUS_IMPLEMENTATION.md
├── backend/                        # Rust application API and orchestration service
│   ├── Cargo.toml
│   └── src/
│       ├── api/                    # HTTP routes (auth, health, engine status and reconnect)
│       ├── config.rs               # Backend bind configuration
│       ├── lib.rs                  # Router composition
│       └── main.rs                 # Tokio/Axum process entry point
├── rpc/                            # Rust Metasploit Framework RPC crate
│   ├── Cargo.toml
│   └── src/
│       ├── auth/                   # Framework authentication and token lifecycle
│       ├── client/                 # Protocol-neutral RPC client
│       ├── config.rs               # Endpoint/protocol/timeout validation
│       ├── errors.rs               # Normalized transport/protocol errors
│       ├── methods/                # Typed Framework method groups
│       ├── services/               # Engine health/version and composed RPC services
│       ├── transport/              # MessagePack and optional JSON-RPC adapters
│       ├── types/                  # Protocol-neutral request/response types
│       └── lib.rs
├── database/
│   ├── migrations/
│   └── seeds/
├── web/                            # Existing Next.js operator interface
│   ├── app/                        # UI routes and temporary API bridge
│   ├── components/                 # Existing Stitch-derived UI retained
│   └── lib/                        # Browser-safe UI state and API client
├── worker/                         # Later: durable job polling/reconciliation
│   └── src/
│       ├── consumers/
│       ├── msf/
│       └── main.rs
├── .env.example
└── README.md
```

The Rust `backend/` is the application service and owns authorization, policies, orchestration, persistence and API contracts. The Rust `rpc/` crate is a focused integration library used by that backend; it does not own application authorization or workspace policy. The existing Next.js application remains the operator UI and may temporarily bridge browser requests to the backend during migration. The worker is a later deployment component, introduced when durable, long-running job execution and reconciliation are implemented.

## 3. Core domain model

Use stable IDs and explicit foreign keys. The first persistent schema should cover:

| Entity | Purpose | Important relationships |
|---|---|---|
| `operators` | Nexus operator identity | owns preferences and audit events |
| `operator_sessions` | Nexus login/session lifecycle | belongs to operator |
| `workspaces` | Assessment scope and metadata | owns targets, tasks, findings, loot metadata |
| `workspace_scopes` | Allowed CIDRs, hosts and exclusions | belongs to workspace |
| `engine_connections` | RPC endpoint metadata and protocol | credentials remain in server secret storage |
| `targets` | Discovered/registered hosts and services | belongs to workspace |
| `modules_cache` | Cached Framework module metadata | keyed by engine and module path |
| `operations` | Requested action and approval state | belongs to workspace and operator |
| `jobs` | Framework job mapping and observed state | linked to operation and workspace |
| `sessions` | Framework session metadata | linked to workspace and engine session ID |
| `listeners` | Listener configuration and observed state | linked to workspace and Framework job |
| `findings` | Vulnerability/posture findings | belongs to workspace and optional target |
| `loot_items` | Loot metadata and protected storage reference | belongs to workspace and source session/operation |
| `notifications` | Persisted event records | belongs to workspace and/or operator |
| `operator_preferences` | Theme, console and profile preferences | belongs to operator |
| `notification_preferences` | Notification rule configuration | belongs to operator |
| `audit_events` | Append-only record of sensitive actions | records operator, workspace, operation and outcome |

Do not store raw passwords, RPC credentials, or reusable tokens in ordinary workspace tables. Keep secrets in server-side environment/configuration or a dedicated secret store. Loot contents require separate access controls and protected storage; the database should store metadata and a storage reference, not casually expose file contents to the browser.

## 4. UI-to-service mapping

| Existing UI | Backend responsibility |
|---|---|
| Dashboard | aggregate workspace-scoped targets, findings, sessions, jobs and engine health |
| Target Map | targets, services, scope checks, discovery operation requests |
| Module Browser | module search/info/options; validated execution requests |
| Recon | discovery job creation, status, results and evidence |
| Task Manager | durable operation/job queue, status, cancellation and output |
| Task Settings | persisted policy/configuration; apply only settings supported by the worker |
| Session Manager | list, inspect, interact and close authorized Framework sessions |
| Listeners | create/configure/observe/stop Framework handlers and their jobs |
| Loot Vault | metadata, protected artifact retrieval and audit trail |
| Vulnerabilities | findings, evidence, remediation state and source references |
| Notifications | persisted event feed and operator notification preferences |
| Operator Profile | persisted operator preferences and identity settings |
| Workspace Selector | create, list, archive and switch Nexus workspaces |

A UI label such as “Active”, “Verified”, “Listening”, or “Completed” must be driven by observed server/Framework state, not by a local button click.

## 5. Security and operational rules

1. Bind the RPC service to a trusted interface and protect it with TLS where traffic crosses a host boundary. Do not expose the Framework RPC port publicly.
2. Treat Framework RPC credentials and tokens as highly privileged secrets. Never return them to the browser or write them to logs.
3. Use an HTTP-only, Secure-in-production, SameSite cookie for the Nexus session. Add CSRF protection to state-changing routes and rate-limit authentication.
4. Validate every request on the server. Client-side validation is for usability, not authorization.
5. Enforce workspace scope on every target operation. Reject targets outside the workspace allowlist and apply exclusions before dispatch.
6. Keep safe mode enabled by default. Start with read-only engine capabilities. Require explicit authorization and confirmation for state-changing or intrusive operations.
7. Use an allowlist of supported Framework RPC methods. Do not expose a generic arbitrary RPC method proxy to the browser.
8. Record who requested an operation, its workspace, validated scope, policy decision, RPC method, timestamps, result and failure. Never log secrets or sensitive loot contents.
9. Normalize and sanitize command output before rendering it. Treat output from a remote target as untrusted text.
10. Make cancellation and timeout behavior explicit. A browser disconnect must not be mistaken for a cancelled Framework job.

## 6. Implementation sequence

### Phase 0 — UI and domain contract
- Preserve all current UI screens and intended controls.
- Define canonical workspace IDs, workspace registry and scope model.
- Replace the current three-value workspace type/casts with a stable workspace ID type.
- Persist workspace records, operator preferences and notification preferences in shared state as a temporary local persistence layer; label it accurately until a database is connected.
- Define shared domain types and API response envelopes.
- Remove remaining UI-only actions that imply remote state changes.

**Exit condition:** workspace switching is consistent across screens; preferences survive reload; no UI component invents Framework state.

### Phase 1 — RPC connectivity (read-only)
- Confirm the exact Framework version and RPC implementation used in the deployment.
- Implement the selected MessagePack or JSON-RPC transport adapter and protocol-specific tests.
- Implemented the server-side MessagePack RPC client with bounded request/response handling and timeouts.
- Implemented server-side Framework token storage, login/logout and a read-only `core.version` probe.
- The root startup supervisor prompts for Framework RPC credentials with password echo disabled, then hands them to the backend through a private stdin pipe. They are not placed in command-line arguments, environment variables or `.env`, and are never passed to the web process.
- Backend startup authenticates with Framework and verifies `core.version` before opening the API listener. The web process starts only after the backend health endpoint is ready.
- The RPC crate is a library embedded in the backend process, not a separate daemon. The startup script coordinates the RPC integration, backend and web processes as one application.
- Implemented authenticated engine status and explicit session recovery at `POST /api/v1/engine/reconnect`; recovery uses optional paired `MSF_RPC_USERNAME` and `MSF_RPC_PASSWORD` server-side settings, then verifies the new token with `core.version`.
- Recovery does not start or stop the external Framework process. Automatic retries of non-idempotent Framework operations remain out of scope.
- Pending: integration verification against a dedicated, real Metasploit Framework RPC instance and complete operator-facing connection management.
- Root `stop.sh` and Ctrl+C both request coordinated shutdown of the backend and web processes.
- Display connection state from a real health check.

**Exit condition:** an operator can authenticate, read engine version/status, and disconnect without exposing the RPC token to the browser.

### Phase 2 — Workspace and discovery data
- Add database migrations and repository layer.
- Persist Nexus workspaces, CIDR allowlists, exclusions, targets, services and findings.
- Implement workspace-scoped list/read APIs.
- Add module catalogue search and module metadata retrieval.
- Map Framework database workspace identifiers only when the Framework database integration is enabled.

**Exit condition:** switching workspaces returns isolated, persisted records; read-only data matches the connected engine/database.

### Phase 3 — Controlled operation lifecycle
- Define operation request, approval, dispatch, job reconciliation and result models.
- Implement safe-mode and scope-policy enforcement on the server.
- Start with low-risk, explicitly authorized discovery/check operations.
- Persist every request before dispatch and every state transition after dispatch.
- Add worker-based polling/reconciliation for long-running jobs.

**Exit condition:** tasks show truthful queued/running/completed/failed states based on observed engine state and persisted results.

### Phase 4 — Sessions, listeners and loot
- Implement session inventory and inspection.
- Add session interaction and termination behind explicit policy checks.
- Implement listener lifecycle using supported Framework handler/job methods.
- Store loot metadata and artifacts in protected storage with per-workspace access checks.
- Audit every access and state-changing action.

**Exit condition:** the session, listener and loot screens reflect real Framework state and cannot cross workspace authorization boundaries.

### Phase 5 — Findings, notifications and operator controls
- Persist findings and their evidence/source provenance.
- Reconcile notifications from actual engine/job/session events.
- Persist notification and operator preferences.
- Implement webhook integrations only after secret management, destination validation and delivery auditing exist.

**Exit condition:** alert feeds and preferences survive reload and are driven by persisted events/configuration.

### Phase 6 — Hardening and release
- Add unit, integration and end-to-end tests.
- Test RPC loss, token expiry, malformed responses, duplicate requests, worker restarts and partial failures.
- Add structured logs, metrics, health checks and backup/restore procedures.
- Document installation, Framework RPC setup, TLS, environment variables and recovery.

**Exit condition:** reproducible deployment with documented operational and security controls.

## 7. Current repository gaps to address first

- The repository contains the Next.js application under `web/` and a new Rust application API under `backend/`. Database migrations, repositories and the worker are not implemented yet.
- `web/lib/nexus-store.tsx` temporarily persists the workspace registry and operator/notification preferences in browser local storage while the server-persisted workspace registry is introduced. Operational host/session/task/finding/listener/loot records remain sample fixtures held in memory.
- Workspace slug is currently the UI-level local identifier. The database model must introduce an immutable UUID `workspace_id` and keep a unique human-readable slug separate.
- The current UI workspace context does not yet isolate operational records by workspace. Do not treat local workspace selection as a security boundary.
- `web/lib/shared/api-contracts.ts` defines initial UI API envelopes and DTOs. The root `rpc/` Rust crate owns the RPC boundary and now contains a MessagePack transport plus typed authentication and core-version methods. The backend now uses that crate for the read-only engine status check.
- The Next.js login route proxies credentials to the Rust backend; the backend owns operator password verification and browser session issuance. The backend exposes `GET /healthz` for API-process health and authenticated read-only `GET /api/v1/engine/status`, `GET /api/v1/engine/sessions`, and `GET /api/v1/engine/jobs` routes.
- Workspace-scoped operations persist in SQLite and are exposed through approval, dispatch, reconciliation, and cancellation routes. Dispatch is restricted to the allowlisted `auxiliary/scanner/portscan/tcp` module and does not expose arbitrary RPC methods.
- Findings and remediation status are persisted per workspace; notification records and read state are persisted per workspace; operator preferences are persisted server-side in SQLite.
- Framework session termination is available through a CSRF-protected, workspace-scoped API that verifies the live session inventory and target scope before calling `session.stop`.
- Workspace loot metadata and listener configurations are persisted in SQLite. Loot items store metadata and protected storage references, not browser-exposed artifact contents. Listener records are configuration records until typed Framework handler/job lifecycle methods are verified.
- The web GitHub Actions workflow runs ESLint, TypeScript typechecking and the Next.js production build. The separate Rust services workflow now checks both `rpc/` and `backend/`; the Rust jobs passed on commit `5201563`.

## 8. Implementation progress (2026-12-09)

### RPC foundation added
- Added a root-level Rust crate at `rpc/`, independent of the Next.js `web/` directory.
- Established modules for configuration, protocol-neutral client, transport contract, authentication, method groups, services, shared types and normalized errors.
- Added explicit MessagePack and JSON-RPC protocol selection. The implementation must not guess or silently fall back between protocols.
- Added endpoint validation: HTTPS is required remotely; HTTP is permitted only for loopback development; credentials, query strings and fragments are rejected; a service path and non-zero timeout are required.
- RPC request tokens use a secret wrapper so ordinary debug formatting does not reveal token values.
- Added configuration unit tests for HTTPS, loopback HTTP, remote HTTP rejection, embedded credentials, missing service paths and zero timeouts.
- Added a dedicated GitHub Actions workflow for Rust formatting, Clippy and crate tests. The first run exposed a token-wrapper type mismatch; that issue was corrected and a regression test was added. The follow-up workflow result has not yet been confirmed.
- The RPC crate now includes a concrete MessagePack HTTP transport, typed `auth.login`/`auth.logout` methods and a read-only `core.version` method. These are implemented protocol components; no connection to a real Framework instance has been verified.

### Rust backend foundation added
- Added a root-level `backend/` Rust application crate, separate from both `web/` and `rpc/`.
- Added an Axum/Tokio HTTP server with a default bind address of `127.0.0.1:8081`. Non-loopback bind addresses are rejected until operator authentication is implemented.
- Added request tracing and retained the process-only `GET /healthz` endpoint.
- Added a path dependency on `rpc/`, shared backend state, and startup initialization from server-side RPC environment variables.
- Added `GET /api/v1/engine/status`. When an existing `MSF_RPC_TOKEN` is configured, the route calls the real `core.version` RPC method and returns `connected` only after a successful response. Without configuration it reports `not_configured`; without a token it reports `unauthenticated`; unsupported JSON-RPC configuration is reported explicitly. RPC failure is reported as `unavailable`, without exposing raw error details.
- Added route tests for process-only health, unconfigured engine state and unauthenticated engine state.
- The backend now uses the RPC crate and includes a SQLite-backed single-operator login/session foundation, persistent workspaces, and persistent controlled operations. Live Framework inventory uses typed `session.list` and `job.list` wrappers, and operation dispatch uses an allowlisted TCP portscan module. Full workspace authorization, the durable worker, and audit persistence remain pending. No live Framework instance has been configured or verified.

### Completed in the UI foundation
- Centralized workspace records in `NexusProvider`; selector cards, operator workspace controls and the workbench dropdown now read the same registry.
- Workspace creation validates IPv4 CIDR input, rejects duplicate workspace names, selects the new workspace and persists the record in browser local storage.
- Selected workspace, registry, operator display preferences, terminal density, notification rule toggles, theme and existing UI preferences are persisted together.
- Fixed hydration ordering so the initial default state is not written over existing local storage before it is read.
- Restores a previously selected workspace into the registry if older local state contains its name but no corresponding workspace record.
- Increased the shared typography scale and improved secondary-text/border contrast while retaining the dark slate-blue and cyan visual language.
- Added a GitHub Actions workflow to run the web lint and production build on pushes and pull requests affecting the web application. The workflow has been committed, but no completed run/check result is available yet.

### Current limitations (deliberate and visible)
- Browser local storage is temporary single-browser persistence, not database persistence or multi-operator synchronization.
- Host, session, finding, task, listener and loot fixtures are still global sample records. Selecting a workspace changes the active context, but does not yet isolate those records by workspace. The UI now states this limitation; therefore the Phase 0 exit condition is not yet fully met.
- No live Framework RPC connection has yet been verified against a deployed instance. The engine status route can make a real read-only version request when `MSF_RPC_URL`, `MSF_RPC_PROTOCOL=msgpack` and a valid server-side `MSF_RPC_TOKEN` are configured.
- Nexus operator login now uses the Rust backend's Argon2id verification and server-issued HttpOnly session cookie. Browser login no longer submits credentials directly to Framework RPC. Session storage is currently in-memory and therefore development-stage only; process restart invalidates sessions.

## 9. Immediate next implementation tasks

1. Finish workspace isolation: associate operational records with a workspace and ensure switching scopes cannot show or mutate another workspace's records. Treat this as UI-state correctness only; server authorization will enforce the real boundary.
2. Choose the database and migration strategy, then add immutable workspace UUIDs, unique slugs, CIDR allowlists/exclusions and workspace-scoped repositories.
3. Confirm the target Framework version and RPC service/endpoint, then run a controlled connection test against that actual instance. The standard `msfrpcd`/`msgrpc` interface uses MessagePack; JSON-RPC is a separate implementation.
4. Replace in-memory operator sessions with durable, revocable database-backed sessions and add session rotation/revocation controls.
5. Add role/workspace authorization and audit logging before exposing state-changing API routes. Apply CSRF validation to every cookie-authenticated mutation.
6. Verify the read-only engine status route against the actual configured Framework instance, then add integration tests for authentication, token expiry, RPC timeout and malformed responses.
7. Add database migrations, workspace-scoped repositories and integration tests for workspace isolation and session handling.

## Backup and restore

Stop the backend before restoring the SQLite database. Create a consistent backup with:

```bash
python3 scripts/backup_nexus_db.py backup .nexus/nexus.db .nexus/nexus-backup.db
```

Restore a verified backup after stopping the backend:

```bash
python3 scripts/backup_nexus_db.py restore .nexus/nexus-backup.db .nexus/nexus.db
```

Keep database backups private and encrypted according to operational policy; the database contains session digests, workspace records, findings, loot metadata and audit events.

## References

- Rapid7, [Metasploit RPC API](https://docs.rapid7.com/metasploit/rpc-api/)
- Rapid7, [Standard API Methods Reference](https://docs.rapid7.com/metasploit/standard-api-methods-reference/)
- Rapid7, [How to use Metasploit MessagePack RPC](https://docs.metasploit.com/docs/using-metasploit/advanced/RPC/how-to-use-metasploit-messagepack-rpc.html)


### Backend-to-RPC integration (in progress)
- Added the msf-nexus-rpc crate as a local path dependency of the Rust backend.
- Backend startup now builds a MessagePack transport and typed RPC client from MSF_RPC_URL, MSF_RPC_PROTOCOL and MSF_RPC_TIMEOUT_MS. The backend process remains restricted to loopback interfaces. The health endpoint is process-only; engine status requires a valid Nexus operator session. It reads an optional existing Framework token from MSF_RPC_TOKEN; the value remains in server-side memory and is never returned by an API route.
- Added GET /api/v1/engine/status as a read-only live check. The route calls core.version through the RPC crate and reports connected only after a successful Framework response. It distinguishes not_configured, unsupported_protocol, unauthenticated and unavailable states.
- The route deliberately does not accept arbitrary RPC method names, does not expose raw RPC errors, and does not provide a browser-facing Framework token.
- A valid MSF_RPC_TOKEN must currently be provisioned server-side. Nexus operator login is a separate Argon2id-backed identity and browser session; it does not yet provision or authenticate a Framework RPC session. No live Framework instance has been tested yet.


### RPC transport hardening pass (2026-12-09)
- Added a 1 MiB encoded request limit and a 256-parameter ceiling before sending MessagePack requests.
- Added a 16 MiB response limit enforced both from Content-Length and incrementally while reading response chunks, so chunked responses cannot bypass the cap.
- Added an explicit connection timeout bounded by the configured total request timeout.
- Kept redirects disabled to prevent credentials/tokens from being forwarded to a redirect destination.
- Sanitized reqwest client, connection and response-read errors so endpoint URLs are not copied into error strings.
- Sanitized invalid endpoint URL parsing errors so malformed values are not echoed back.
- Tightened timeout validation to 1–120 seconds in the constructor itself, not only when reading environment variables.
- Corrected loopback validation to use parsed IPv4/IPv6 address semantics, including IPv6 loopback.
- Redacted complete RPC response payloads from Debug formatting because authentication responses contain Framework tokens.
- Added regression tests for request size, parameter count, timeout bounds, IPv6 loopback and response debug redaction.
- GitHub Actions passed Rust formatting, Clippy and tests for both `rpc/` and `backend/` on commit `81621fc`. A real Framework endpoint has not yet been used for integration testing.


### Framework token lifecycle foundation
- Added a generic `FrameworkSession<T>` manager in `rpc/src/auth/session.rs`.
- The session manager owns the Framework token behind an asynchronous lock. It exposes login, logout, authentication-state and read-only version operations, but no token getter or token serialization. A separate operation lock serializes login, logout and version calls so concurrent lifecycle changes cannot race.
- Logout clears the local token before attempting remote invalidation, so a failed remote logout does not leave the local process treating that token as active.
- Backend engine state now retains a managed session rather than holding the token as a directly accessible field.
- Added mock-transport tests for login → version → logout, unauthenticated version access and logout without an active session. These tests exercise the session lifecycle without pretending to contact a real Framework instance.
- This is the Framework RPC session layer only. Nexus operator identity and browser cookie/CSRF foundations have since been added separately. Durable operator sessions, per-operator authorization and complete Framework credential provisioning remain pending.


### Real Framework connection verification
- Added an opt-in ignored integration test at `rpc/tests/framework_integration.rs`.
- Against a dedicated running Framework RPC instance, it performs the actual MessagePack login, read-only `core.version` call and logout sequence, then verifies that the local session token is cleared.
- The test is excluded from ordinary CI because CI does not have a dedicated Framework instance or credentials. It must be explicitly enabled by the operator using the environment variables documented in the test file.
- Do not point this test at an untrusted or shared Framework endpoint. Use a controlled test instance and keep the username/password in the process environment or a secrets manager, never in source control.


### Nexus operator authentication foundation
- Added a single-operator authentication provider in `backend/src/auth.rs`. It verifies a configured Argon2id PHC password hash; plaintext operator passwords are not stored in configuration.
- Added a secure password-hash helper at `backend/examples/hash_operator_password.rs`. It prompts without echoing the password or placing it in process arguments and emits a PHC hash for server configuration.
- Added backend routes: `POST /api/v1/auth/login`, `GET /api/v1/auth/session` and `POST /api/v1/auth/logout`.
- Login issues an opaque, random, HttpOnly, SameSite=Strict cookie with an eight-hour lifetime. Only the SHA-256 digest of the session identifier is stored in memory. The CSRF token is returned separately and checked on logout using a constant-time comparison.
- Added a five-failure lockout for 60 seconds. This is currently a process-wide throttle suitable only for the single-operator development deployment; it must be replaced with a distributed/IP-aware policy before multi-operator exposure.
- Engine status now requires a valid Nexus operator session. The API body limit is 16 KiB. Health remains an unauthenticated process-health endpoint.
- Replaced the Next.js login handler's direct JSON-RPC call to Framework with a server-side proxy to the Rust operator-auth API. Added proxy routes for session inspection and CSRF-protected logout. The backend URL is validated to require HTTPS or loopback HTTP.
- Added Next.js middleware that validates the session against the Rust backend before allowing access to application pages and protected API routes. It fails closed when the backend is unavailable. The login page and auth proxy routes remain reachable.
- Added a workbench sign-out control. It retrieves a CSRF token from the current session when needed, calls the logout proxy, and redirects to the login page after server-side revocation.
- Updated the login UI to ask for Nexus operator credentials rather than Metasploit Framework credentials.
- Configuration: copy root `.env.example` to `.env`, then set `NEXUS_OPERATOR_USERNAME` and `NEXUS_OPERATOR_PASSWORD_HASH` together. Generate the hash with `cargo run --manifest-path backend/Cargo.toml --example hash_operator_password`. The backend loads root `.env` when started from the repository root. Set `NEXUS_COOKIE_SECURE=true` when the application is served over HTTPS. The Next.js proxy defaults to `http://127.0.0.1:8081`; override it in `web/.env.local` using the template in `web/.env.example` if needed.
- Important limitations: sessions are in-memory and are lost on backend restart; this is not yet suitable for production or multiple operators. Framework credentials/session provisioning remains a separate integration concern. Durable storage, session rotation, account recovery, role/workspace authorization, and audit persistence remain outstanding. Existing UI records are still browser-local fixtures and are not protected data repositories.


### Operator-authentication verification
- Rust CI run `48204899940` passed formatting, Clippy and tests for both RPC and backend crates on `fb1a46a`.
- Web CI run `48204812496` passed lint, TypeScript checking and production build after the backend proxy, route guard, logout control and local font fallback changes.
- Backend operator-auth tests cover successful login, invalid credentials, CSRF validation, session revocation, cookie attributes and cookie parsing.
