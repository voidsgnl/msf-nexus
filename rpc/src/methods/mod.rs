pub mod console;
//! Typed wrappers for supported Metasploit Framework RPC method groups.
//!
//! Add wrappers by Framework domain (core, console, module, session, job, db,
//! plugin). Do not expose an arbitrary method proxy to browser callers.

pub mod auth;
pub mod core;
pub mod db;
pub mod inventory;
pub mod module;
