<p align="center">
  <img src="assets/branding/logo.png" alt="MSF Nexus logo" width="220">
</p>

<h1 align="center">MSF Nexus</h1>

<p align="center">
  A unified operational interface for Metasploit Framework.
</p>

---

> **Project status:** Active development. The interface, backend API and Framework RPC integration are being developed in stages. Not all screens or operations are connected to a live Framework instance yet.

## Overview

MSF Nexus is an application built around Metasploit Framework, with a web interface and a server-side integration layer.

The repository is organized into three main areas:

| Directory | Responsibility |
| --- | --- |
| `web/` | Next.js application and operator interface |
| `backend/` | Rust API, application state and orchestration |
| `rpc/` | Rust client for the Metasploit Framework RPC protocol |

## Development status

- Web interface: actively developed.
- Rust backend: API foundation and engine status integration.
- Framework RPC: MessagePack transport, authentication primitives and session lifecycle.
- Real Framework integration: opt-in test available; requires a dedicated Framework RPC instance.
- Operator authentication: Argon2id-backed login, HttpOnly session cookies, CSRF-protected logout and protected application routes are implemented.
- Persistent session storage, multi-operator authorization and audit persistence: in progress.

The UI is intended to represent the actual application workflows. Individual features should be considered operational only when their backend integration has been implemented and verified.

## Repository layout

```text
.
├── assets/
│   └── branding/       # Project logo and brand assets
├── backend/            # Rust application API
├── docs/               # Architecture and implementation notes
├── rpc/                # Metasploit Framework RPC client
└── web/                # Next.js interface
```

## Logo

Place the project logo at:

```text
assets/branding/logo.png
```

The README image reference is already configured. Add the image locally and commit it to make the logo appear here.

## Security and deployment

The backend currently enforces a loopback-only bind address. Do not expose it to a network interface until operator authentication, authorization, CSRF protections and production session storage are complete.

Framework RPC credentials and tokens must remain server-side. Never commit credentials, tokens, private keys or populated environment files.

## Development documentation

See [MSF Nexus implementation notes](docs/architecture/MSF_NEXUS_IMPLEMENTATION.md) for the current architecture, completed work and outstanding integration requirements.
