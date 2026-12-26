//! TLS may name the TLS library.
// rustls:: in a comment counts for nothing
use rustls::ServerConfig;
fn f() { let _ = rustls::version::TLS13; }
