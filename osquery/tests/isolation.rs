//! The embedded runtime must not pick up or leave behind host-wide osquery
//! state. Own process: it points HOME at a scratch directory before start.

use std::collections::HashMap;

use osquery::OsqueryInstance;

#[test]
fn embedded_runtime_is_isolated_from_host_state() {
    let home = std::env::temp_dir().join(format!("osquery-rs-isolation-{}", std::process::id()));
    std::fs::create_dir_all(&home).unwrap();
    // SAFETY: set before anything else in this process spawns threads.
    unsafe { std::env::set_var("HOME", &home) };

    let instance = OsqueryInstance::start().expect("failed to start embedded osquery");

    let flags: HashMap<String, String> = instance
        .query_row(
            // `--flagfile=` (skips /etc/osquery/osquery.flags.default) is a
            // gflags built-in and doesn't show up in osquery_flags.
            "SELECT name, value FROM osquery_flags WHERE name IN \
             ('embedded', 'config_plugin', 'logger_plugin', \
              'disable_extensions', 'disable_database')",
        )
        .expect("osquery_flags should be queryable")
        .rows
        .into_iter()
        .map(|row| (row["name"].clone(), row["value"].clone()))
        .collect();
    assert_eq!(flags.get("embedded").map(String::as_str), Some("true"));
    assert_eq!(
        flags.get("config_plugin").map(String::as_str),
        Some("rust_bridge")
    );
    assert_eq!(
        flags.get("logger_plugin").map(String::as_str),
        Some("rust_bridge")
    );
    assert_eq!(
        flags.get("disable_extensions").map(String::as_str),
        Some("true")
    );
    assert_eq!(
        flags.get("disable_database").map(String::as_str),
        Some("true")
    );

    assert!(
        !home.join(".osquery").exists(),
        "embedded runtime created a shell home directory in $HOME"
    );
    let _ = std::fs::remove_dir_all(&home);
}
