<p align="center">
  <img src="assets/branding/logo.png" alt="MSF Nexus" width="100%" style="max-width: 1000px; height: auto;">
</p>

<h1 align="center">MSF Nexus</h1>

<p align="center"><strong>A unified operational interface for Metasploit Framework.</strong></p>

<p align="center">
  <strong>ACTIVE DEVELOPMENT</strong> &nbsp;·&nbsp; Next.js &nbsp;·&nbsp; Rust &nbsp;·&nbsp; Metasploit RPC
</p>

---

## Overview

**MSF Nexus** is a web-based application designed to provide a unified interface for working with the **Metasploit Framework**. It combines an operator-facing web application with a Rust backend and a dedicated Framework RPC client.

The project is being developed as an integration with the **actual Metasploit Framework**. The interface defines the intended operator workflows; each workflow becomes operational as its corresponding backend and Framework integration is implemented and verified.

## Architecture

MSF Nexus is built around **three cooperating layers**:

| **Layer** | **Technology** | **Responsibility** |
|:---|:---|:---|
| **Web application** | Next.js, React, TypeScript | Operator interface and application workflows |
| **Backend services** | Rust, Axum, Tokio | Application API, authentication, state and orchestration |
| **Framework integration** | Rust, MessagePack | Communication with Metasploit Framework RPC |

## Implementation status

**Implemented foundations**

- **Operator authentication** — Argon2id password verification, server-managed sessions, HttpOnly session cookies and CSRF-protected logout.
- **Protected application routes** — Backend-validated sessions are required to access protected application areas.
- **Framework RPC foundation** — MessagePack transport and typed authentication and version-query operations.
- **Engine status and session recovery endpoints** — Reports connection state from an actual RPC version response; an authenticated, CSRF-protected recovery endpoint can obtain a fresh Framework token from paired server-side credentials and verify the connection.
- **Reporting integrity** — Reports distinguish local browser state from verified live Framework data.

**In progress**

- Persistent session storage and durable session lifecycle management.
- Multi-operator accounts, roles and workspace-level authorization.
- Persistent audit logging.
- A complete operator workflow for configuring and managing Framework connections.
- End-to-end verification against a dedicated Metasploit Framework RPC instance.

> **Connection status is evidence-based:** a configured endpoint is not considered connected until the backend successfully communicates with the Framework. Interface elements that are not yet backed by verified operations must not be interpreted as live Framework functionality.

## Security

Security controls are being implemented alongside the application architecture.

- **Loopback-only backend:** the backend currently binds to loopback interfaces.
- **Server-side secrets:** Framework RPC credentials and tokens must never be exposed to the browser.
- **Environment protection:** files containing secrets must remain local and must not be committed.
- **Deployment restriction:** network deployment should remain disabled until durable sessions, authorization, audit logging and production deployment controls are complete.

## Running MSF Nexus

The repository includes coordinated startup and shutdown scripts. The RPC integration is a Rust library hosted inside the backend process, not a separate daemon.

1. Copy `.env.example` to `.env` if you want an RPC connection restored automatically at startup. RPC settings are optional; you can configure a runtime connection later under Settings & RPC.
2. For startup RPC, configure `MSF_RPC_URL` and set `MSF_RPC_PROTOCOL=msgpack` for the standard Metasploit MessagePack RPC service.
3. For startup RPC, set `MSF_RPC_USERNAME` and `MSF_RPC_PASSWORD` in `.env` using the credentials printed when the Framework RPC service starts. Alternatively, provide an existing `MSF_RPC_TOKEN`.
   For a private HTTPS certificate, set `MSF_RPC_CA_CERT` to a PEM CA certificate; the RPC certificate must include a SAN matching the host in `MSF_RPC_URL`. Certificate verification remains enabled.
4. Configure `NEXUS_OPERATOR_USERNAME` and `NEXUS_OPERATOR_PASSWORD` in `.env` when operator authentication is enabled. Use a password 12-1024 bytes long; the backend creates an Argon2id hash in memory at startup. Keep `.env` private and never commit it.
5. Start all services from the repository root:

   ```bash
   bash ./start.sh
   ```

6. The backend attempts to authenticate and verify a configured startup connection using `core.version`. If RPC is unavailable or not configured, Nexus still starts so you can configure it in Settings & RPC. Connections made in Settings are held in server memory and end when the backend restarts; use `.env` for startup restoration. The web application runs with Next.js's production server against the `.next` build; startup builds it if the build is missing. After changing web source, run `cd web && bun run build` to refresh it. Credentials remain server-side and must never be committed.

Open `http://127.0.0.1:3000` after startup. Press `Ctrl+C` in the startup terminal or run `bash ./stop.sh` from another terminal to stop the coordinated services.

The startup flow requires Rust/Cargo, Bun, Node.js, and curl. For live Framework features, an already-running Metasploit Framework RPC service is required; Nexus does not start or stop the Framework process.

## Documentation

For architecture details, implementation decisions, verification status and outstanding engineering work, see the **[implementation notes](docs/architecture/MSF_NEXUS_IMPLEMENTATION.md)**.

## Project status

**MSF Nexus is under active development.** It is not yet a production-ready replacement for the Metasploit console. Its interface, backend services and Framework integration are being built and validated incrementally.
