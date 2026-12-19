//! Lifecycle tests that need their own process (the embedded runtime is a
//! process-wide singleton that can't be restarted once shut down).

use osquery::{OsqueryError, OsqueryInstance};

// Regression: osquery::Initializer::shutdown() tears down the database and
// frees gflags' storage, but the shim kept routing queries into the
// shut-down runtime afterwards.
#[test]
fn query_after_shutdown_is_refused() {
    let mut instance = OsqueryInstance::start().expect("failed to start embedded osquery");
    instance
        .query_row("SELECT 1")
        .expect("SELECT 1 before shutdown");

    instance.shutdown().expect("shutdown should succeed");

    match instance.query_row("SELECT 1") {
        Err(OsqueryError::NotInitialized) => {}
        other => panic!("expected NotInitialized after shutdown, got {other:?}"),
    }
}
