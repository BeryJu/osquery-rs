//! Passing an osquery config from Rust. Own process: the runtime is a
//! singleton and these tests need it started with a config.

use std::sync::OnceLock;

use osquery::{OsqueryError, OsqueryInstance};

static INSTANCE: OnceLock<OsqueryInstance> = OnceLock::new();

fn flag(instance: &OsqueryInstance, name: &str) -> String {
    let rows = instance
        .query_row(&format!(
            "SELECT value FROM osquery_flags WHERE name = '{name}'"
        ))
        .unwrap()
        .rows;
    rows[0]["value"].clone()
}

fn instance() -> &'static OsqueryInstance {
    INSTANCE.get_or_init(|| {
        // An invalid config must not consume the one-shot start.
        match OsqueryInstance::start_with_config("{not json") {
            Err(OsqueryError::InvalidConfig { .. }) => {}
            other => panic!("expected InvalidConfig, got {:?}", other.map(|_| ())),
        }

        // Rejected flags must not exit the process (gflags would on
        // --help/--version or unknown flags) or consume the start either.
        for (name, value) in [
            ("no_such_flag", "1"),
            ("help", "true"),
            ("version", "true"),
            ("disable_extensions", "false"),
            ("logger_plugin", "filesystem"),
            ("table_delay", "not-a-number"),
        ] {
            match OsqueryInstance::builder().flag(name, value).start() {
                Err(OsqueryError::InvalidFlag { .. }) => {}
                other => panic!(
                    "--{name}={value}: expected InvalidFlag, got {:?}",
                    other.map(|_| ())
                ),
            }
        }

        OsqueryInstance::builder()
            .flag("disable_tables", "curl,curl_certificate")
            .config(
                r#"
            // comment lines are allowed, as in osquery.conf
            {
              "options": { "table_delay": 7 },
              "views": { "answer": "SELECT 42 AS value" }
            }"#,
            )
            .start()
            .expect("start with a valid config")
    })
}

// One sequential test: set_config replaces the whole config on the shared
// instance, so start-time and runtime checks can't run in parallel.
#[test]
fn config_applied_at_start_then_replaced_at_runtime() {
    let instance = instance();
    assert_eq!(flag(instance, "table_delay"), "7");
    let rows = instance.query_row("SELECT value FROM answer").unwrap().rows;
    assert_eq!(rows[0]["value"], "42");

    instance
        .set_config(r#"{"options": {"table_delay": 9}}"#)
        .expect("valid runtime config");
    assert_eq!(flag(instance, "table_delay"), "9");

    match instance.set_config("[1, 2]") {
        Err(OsqueryError::InvalidConfig { message }) => {
            assert!(!message.is_empty())
        }
        other => panic!("expected InvalidConfig, got {other:?}"),
    }
}

#[test]
fn cli_only_flag_set_at_start() {
    let instance = instance();
    assert_eq!(flag(instance, "disable_tables"), "curl,curl_certificate");
    let err = instance
        .query_row("SELECT * FROM curl WHERE url = 'http://127.0.0.1:9/'")
        .expect_err("curl should be disabled");
    assert!(
        matches!(&err, OsqueryError::QueryFailed { message } if message.contains("no such table")),
        "unexpected error: {err:?}"
    );
}
