<p align="center">
  <img src="assets/branding/logo.png" alt="MSF Nexus logo" width="220">
</p>

<h1 align="center">MSF Nexus</h1>

<p align="center">
  A unified operational interface for Metasploit Framework.
</p>

<p align="center">
  <strong>Active development</strong> · Next.js · Rust · Metasploit RPC
</p>

---

## Overview

MSF Nexus is a web-based application designed to provide a unified interface for working with the Metasploit Framework. It combines an operator-facing web application with a Rust backend and a dedicated Framework RPC client.

The project is being developed as an integration with the actual Metasploit Framework. The interface defines the intended operator workflows; each workflow becomes operational as its corresponding backend and Framework integration is implemented and verified.

## Architecture

The repository is divided into three primary components:

| Component | Technology | Responsibility |
| --- | --- | --- |
| `web/` | Next.js, React, TypeScript | Operator interface and application workflows |
| `backend/` | Rust, Axum, Tokio | Application API, authentication, state and orchestration |
| `rpc/` | Rust | MessagePack-based client for Metasploit Framework RPC |

Supporting project resources are maintained in `docs/` and `assets/`.

## Implementation status

The project is under active development. The following foundations are currently implemented:

- **Operator authentication:** Argon2id password verification, server-managed sessions, HttpOnly session cookies and CSRF-protected logout.
- **Protected application routes:** Backend-validated sessions are required to access protected application areas.
- **Framework RPC foundation:** MessagePack transport and typed authentication and version-query operations.
- **Engine status endpoint:** Reports the Framework connection state based on an actual RPC version response when a Framework endpoint and token are configured.
- **Reporting integrity:** Reports distinguish local browser state from verified live Framework data.

The following areas remain under development:

- Persistent session storage and session lifecycle management.
- Multi-operator accounts, roles and workspace-level authorization.
- Persistent audit logging.
- A complete operator workflow for configuring and managing Framework connections.
- End-to-end verification against a dedicated Metasploit Framework RPC instance.

A configured endpoint is not considered connected until the backend successfully communicates with the Framework. Interface elements that are not yet backed by verified operations should not be interpreted as live Framework functionality.

## Repository structure

```text
.
├── assets/
│   └── branding/       # Project branding assets
├── backend/            # Rust application API and orchestration
├── docs/               # Architecture and implementation documentation
├── rpc/                # Metasploit Framework RPC client
└── web/                # Next.js operator interface
```

## Security

Security controls are being implemented alongside the application architecture.

- The backend currently binds to loopback interfaces only.
- Framework RPC credentials and tokens are handled server-side and must never be exposed to the browser.
- Environment files containing secrets must remain local and must not be committed.
- Network deployment should remain disabled until durable sessions, authorization, audit logging and production deployment controls are complete.

## Documentation

For architecture details, implementation decisions, verification status and outstanding engineering work, see the [MSF Nexus implementation notes](docs/architecture/MSF_NEXUS_IMPLEMENTATION.md).

## Project status

MSF Nexus is not yet a production-ready replacement for the Metasploit console. It is an actively developed application whose interface, backend services and Framework integration are being built and validated incrementally.
