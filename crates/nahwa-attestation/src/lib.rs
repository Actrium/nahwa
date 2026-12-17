//! Client-side verification and encrypted transport for a protected launch.
//! Loran remains the authority for policy, current state and signed results.

pub use actr_protocol::verifier::compute::{authorization, channel, multiplex};
