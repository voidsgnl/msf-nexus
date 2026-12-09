//! Application-facing RPC services.
//!
//! Services compose typed method wrappers into operations such as engine
//! health/version checks. Authorization, scope validation and audit recording
//! remain responsibilities of the application backend.

pub mod engine;
