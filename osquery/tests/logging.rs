//! osquery's internal status logs must reach the `log` crate (target
//! "osquery") instead of glog's stderr. Own process: installs a global
//! logger.

use std::sync::Mutex;

use osquery::OsqueryInstance;

static RECORDS: Mutex<Vec<(log::Level, String)>> = Mutex::new(Vec::new());

struct Capture;

impl log::Log for Capture {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.target() == "osquery"
    }

    fn log(&self, record: &log::Record) {
        if self.enabled(record.metadata()) {
            RECORDS
                .lock()
                .unwrap()
                .push((record.level(), record.args().to_string()));
        }
    }

    fn flush(&self) {}
}

#[test]
fn status_logs_are_forwarded_to_log_crate() {
    log::set_logger(&Capture).unwrap();
    log::set_max_level(log::LevelFilter::Trace);

    // `views` must be an object; osquery LOG(WARNING)s about it.
    let _instance = OsqueryInstance::start_with_config(r#"{"views": 5}"#).unwrap();

    let records = RECORDS.lock().unwrap();
    assert!(
        records
            .iter()
            .any(|(level, message)| *level == log::Level::Warn
                && message.contains("views should be an array or object")),
        "expected the config warning via the log crate, got {records:?}"
    );
}
