use std::ffi::c_char;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::de::DeserializeOwned;

use crate::Row;
use crate::error::OsqueryError;
use crate::types::QueryResult;

/// Guards against constructing more than one `OsqueryInstance` in this
/// process, ever. `osquery::Initializer` (the C++ type this wraps) relies on
/// one-shot global state (gflags, google logging); it was not designed to
/// be constructed and destroyed more than once per process. This flag is
/// intentionally never reset to `false` after a `shutdown()`/`Drop` --
/// re-starting after a shutdown in the same process is refused rather than
/// attempted, since doing so has not been verified safe upstream.
static INITIALIZED: AtomicBool = AtomicBool::new(false);

/// A running, in-process, embedded osquery runtime.
///
/// This is a process-wide singleton, not a per-instance resource: at most
/// one `OsqueryInstance` may ever be started in a given process (see
/// `INITIALIZED` above). It leaves the host's signal handlers alone (see
/// osquery-sys's `--embedded` patch). There is no on-disk Unix socket involved -- the embedded
/// runtime is started with osquery's extensions API disabled, which is what
/// actually suppresses the socket bind that would otherwise occur.
pub struct OsqueryInstance {
    shutdown_called: bool,
}

/// Builder for an [`OsqueryInstance`] with a config and/or startup flags.
///
/// ```no_run
/// # fn main() -> Result<(), osquery::OsqueryError> {
/// let osquery = osquery::OsqueryInstance::builder()
///     .config(r#"{ "views": { "root_procs": "SELECT pid, name FROM processes WHERE uid = 0" } }"#)
///     .flag("disable_tables", "curl,curl_certificate")
///     .start()?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Default, Clone)]
pub struct OsqueryBuilder {
    config: Option<String>,
    flags: Vec<(String, String)>,
}

impl OsqueryBuilder {
    /// osquery config JSON (`options`, `views`, `auto_table_construction`,
    /// `decorators`, `yara`, ...; `#`/`//` comment lines allowed). Scheduled
    /// queries and packs are accepted but never run -- there is no scheduler
    /// in an embedded runtime. The host's own `/etc/osquery` config is never
    /// read either way. `start` returns `OsqueryError::InvalidConfig` if it
    /// isn't a JSON object.
    pub fn config(mut self, config: impl Into<String>) -> Self {
        self.config = Some(config.into());
        self
    }

    /// An osquery flag (name without leading dashes) to start with,
    /// including CLI-only flags a config's `options` can't set, such as
    /// `disable_tables`/`enable_tables`. `start` returns
    /// `OsqueryError::InvalidFlag` for unknown flags, values that don't parse
    /// for the flag's type, and flags reserved by the embedded runtime
    /// (`embedded`, `disable_extensions`, `config_plugin`, `logger_plugin`,
    /// `S`, `D`, `daemonize`).
    pub fn flag(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.flags.push((name.into(), value.into()));
        self
    }

    /// Starts the runtime. Same singleton rules as
    /// [`OsqueryInstance::start`]; a config or flag error doesn't use up the
    /// process's one start.
    pub fn start(self) -> Result<OsqueryInstance, OsqueryError> {
        OsqueryInstance::start_inner(self.config.as_deref(), &self.flags)
    }
}

impl OsqueryInstance {
    /// Starts the embedded osquery runtime with an empty config. Returns
    /// `OsqueryError::AlreadyInitialized` if an `OsqueryInstance` has
    /// already been started in this process (whether or not it has since
    /// been shut down).
    pub fn start() -> Result<Self, OsqueryError> {
        Self::start_inner(None, &[])
    }

    /// Starts the embedded osquery runtime with `config`. Shorthand for
    /// `OsqueryInstance::builder().config(config).start()`.
    pub fn start_with_config(config: &str) -> Result<Self, OsqueryError> {
        Self::builder().config(config).start()
    }

    /// Configures the runtime before starting it: an osquery config and/or
    /// startup flags. See [`OsqueryBuilder`].
    pub fn builder() -> OsqueryBuilder {
        OsqueryBuilder::default()
    }

    fn start_inner(config: Option<&str>, flags: &[(String, String)]) -> Result<Self, OsqueryError> {
        if INITIALIZED.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            != Ok(false)
        {
            return Err(OsqueryError::AlreadyInitialized);
        }

        // Done after claiming INITIALIZED so neither can race into another
        // instance's runtime. On failure nothing was started, so release
        // the claim and let the caller retry. (Flags set before a failing
        // one keep their values for that retry.)
        let prepare = || -> Result<(), OsqueryError> {
            for (name, value) in flags {
                set_flag(name, value)?;
            }
            if let Some(config) = config {
                // Before init this only validates and stores the config
                // for the shim's config plugin to serve during startup.
                set_config(config)?;
            }
            Ok(())
        };
        if let Err(e) = prepare() {
            INITIALIZED.store(false, Ordering::SeqCst);
            return Err(e);
        }

        // Must happen before osquery_embed_init: the callback is wired
        // into osquery's own logger plugin registry as part of startup,
        // and registering it first means early startup log lines are
        // captured too, not just ones logged after this call returns.
        crate::logging::install();

        // The shim ignores argc/argv today (it constructs its own fixed
        // argv internally); the parameters exist for future flexibility.
        // See shim/shim.cpp.
        let code = unsafe { osquery_sys::osquery_embed_init(0, ptr::null_mut()) };
        match code as u32 {
            osquery_sys::OSQUERY_EMBED_OK => Ok(OsqueryInstance {
                shutdown_called: false,
            }),
            osquery_sys::OSQUERY_EMBED_ALREADY_INITIALIZED => Err(OsqueryError::AlreadyInitialized),
            _ => Err(OsqueryError::Ffi { code }),
        }
    }

    /// Replaces the running config (same format as
    /// [`start_with_config`](Self::start_with_config)). Applied through
    /// osquery's own config update path; returns
    /// `OsqueryError::InvalidConfig` if osquery rejects it, in which case
    /// the previous config stays in effect.
    pub fn set_config(&self, config: &str) -> Result<(), OsqueryError> {
        set_config(config)
    }

    pub fn query_row(&self, sql: &str) -> Result<QueryResult<Row>, OsqueryError> {
        self.query(sql)
    }

    /// Runs a SQL query in-process and parses the JSON result into rows.
    pub fn query<T: DeserializeOwned>(&self, sql: &str) -> Result<QueryResult<T>, OsqueryError> {
        let mut out_json: *mut c_char = ptr::null_mut();
        let mut out_len: usize = 0;

        let code = unsafe {
            osquery_sys::osquery_embed_query(
                sql.as_ptr() as *const c_char,
                sql.len(),
                &mut out_json,
                &mut out_len,
            )
        };

        let json_bytes = read_and_free(out_json, out_len);

        match code as u32 {
            osquery_sys::OSQUERY_EMBED_OK => {
                let json = json_bytes.ok_or(OsqueryError::Ffi { code })?;
                let result: QueryResult<T> = serde_json::from_slice(&json)?;
                Ok(result)
            }
            osquery_sys::OSQUERY_EMBED_QUERY_FAILED => Err(OsqueryError::QueryFailed {
                message: error_message(json_bytes).unwrap_or_else(|| "query failed".to_string()),
            }),
            // A C++ exception escaped osquery (e.g. from a table generator);
            // the shim forwards its what() when it has one.
            osquery_sys::OSQUERY_EMBED_EXCEPTION => match error_message(json_bytes) {
                Some(message) => Err(OsqueryError::QueryFailed { message }),
                None => Err(OsqueryError::Ffi { code }),
            },
            osquery_sys::OSQUERY_EMBED_NOT_INITIALIZED => Err(OsqueryError::NotInitialized),
            _ => Err(OsqueryError::Ffi { code }),
        }
    }

    /// Cleanly shuts down the embedded runtime. Safe to call more than
    /// once; also called automatically on `Drop`.
    pub fn shutdown(&mut self) -> Result<(), OsqueryError> {
        if self.shutdown_called {
            return Ok(());
        }
        let code = unsafe { osquery_sys::osquery_embed_shutdown() };
        self.shutdown_called = true;
        match code as u32 {
            osquery_sys::OSQUERY_EMBED_OK => Ok(()),
            osquery_sys::OSQUERY_EMBED_NOT_INITIALIZED => Err(OsqueryError::NotInitialized),
            _ => Err(OsqueryError::Ffi { code }),
        }
    }
}

impl Drop for OsqueryInstance {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

fn set_flag(name: &str, value: &str) -> Result<(), OsqueryError> {
    let mut out_json: *mut c_char = ptr::null_mut();
    let mut out_len: usize = 0;
    let code = unsafe {
        osquery_sys::osquery_embed_set_flag(
            name.as_ptr() as *const c_char,
            name.len(),
            value.as_ptr() as *const c_char,
            value.len(),
            &mut out_json,
            &mut out_len,
        )
    };
    let json_bytes = read_and_free(out_json, out_len);
    match code as u32 {
        osquery_sys::OSQUERY_EMBED_OK => Ok(()),
        osquery_sys::OSQUERY_EMBED_ALREADY_INITIALIZED => Err(OsqueryError::AlreadyInitialized),
        _ => match error_message(json_bytes) {
            Some(message) => Err(OsqueryError::InvalidFlag { message }),
            None => Err(OsqueryError::Ffi { code }),
        },
    }
}

fn set_config(config: &str) -> Result<(), OsqueryError> {
    let mut out_json: *mut c_char = ptr::null_mut();
    let mut out_len: usize = 0;
    let code = unsafe {
        osquery_sys::osquery_embed_set_config(
            config.as_ptr() as *const c_char,
            config.len(),
            &mut out_json,
            &mut out_len,
        )
    };
    let json_bytes = read_and_free(out_json, out_len);
    match code as u32 {
        osquery_sys::OSQUERY_EMBED_OK => Ok(()),
        osquery_sys::OSQUERY_EMBED_INVALID_CONFIG => Err(OsqueryError::InvalidConfig {
            message: error_message(json_bytes).unwrap_or_else(|| "invalid config".to_string()),
        }),
        osquery_sys::OSQUERY_EMBED_NOT_INITIALIZED => Err(OsqueryError::NotInitialized),
        _ => match error_message(json_bytes) {
            Some(message) => Err(OsqueryError::InvalidConfig { message }),
            None => Err(OsqueryError::Ffi { code }),
        },
    }
}

/// Extracts `message` from the shim's `{"error": message}` envelope. Lossy on
/// invalid UTF-8: osquery messages can embed raw bytes from the system.
fn error_message(json_bytes: Option<Vec<u8>>) -> Option<String> {
    let json = String::from_utf8_lossy(&json_bytes?).into_owned();
    let value: serde_json::Value = serde_json::from_str(&json).ok()?;
    value.get("error")?.as_str().map(str::to_string)
}

fn read_and_free(ptr: *mut c_char, len: usize) -> Option<Vec<u8>> {
    if ptr.is_null() {
        return None;
    }
    let bytes = unsafe { std::slice::from_raw_parts(ptr as *const u8, len) }.to_vec();
    unsafe { osquery_sys::osquery_embed_free_string(ptr) };
    Some(bytes)
}
