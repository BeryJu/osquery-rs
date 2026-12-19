// Copyright (c) 2014-present, The osquery authors
// SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)

#include "shim.h"

#include <atomic>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <future>
#include <iterator>
#include <memory>
#include <mutex>
#include <new>
#include <string>
#include <thread>
#include <vector>

#include <glog/logging.h>
#include <osquery/config/config.h>
#include <osquery/core/flags.h>
#include <osquery/core/plugins/logger.h>
#include <osquery/core/sql/query_data.h>
#include <osquery/core/system.h>
#include <osquery/registry/registry_factory.h>
#include <osquery/sql/sql.h>
#include <osquery/utils/info/tool_type.h>
#include <osquery/utils/json/json.h>

// Declared (CLI_FLAG) in osquery/extensions/extensions.cpp; default false.
// startExtensionManager()/initShellSocket() both check this flag first and
// return/no-op before ever computing a socket path or binding one -- setting
// it true is what actually keeps this process socket-free.
//
// CLI_FLAG in extensions.cpp is invoked from inside `namespace osquery`, so
// the actual linked symbol is `osquery::fLB::FLAGS_disable_extensions` (with
// `osquery::FLAGS_disable_extensions` as gflags' usual unqualified alias
// inside that namespace) -- DECLARE_bool must be issued in the same
// namespace to reference the same symbol, not the global one.
namespace osquery {
DECLARE_bool(disable_extensions);
}

namespace {

std::mutex g_mutex;
std::unique_ptr<osquery::Initializer> g_initializer;
bool g_init_called = false;
bool g_shutdown_called = false;

// osquery::Initializer::shutdown() enforces (via its own file-local
// kMainThreadId, set to std::this_thread::get_id() inside the constructor
// -- see osquery/core/init.cpp) that it is only ever called from the exact
// OS thread that constructed the Initializer; any other caller gets an
// immediate std::runtime_error("Requested shutdown from service thread").
// Rust's own test harness (and, more generally, any caller that lazily
// initializes a shared/static OsqueryInstance) runs the code that first
// calls osquery_embed_init on an arbitrary, often short-lived worker
// thread -- never the process's real main thread. A later shutdown
// (whether triggered by OsqueryInstance::Drop or a process-exit hook) is
// very likely to run from a *different* thread (e.g. the real CRT main
// thread at process exit), so calling Initializer::shutdown() directly
// from wherever osquery_embed_shutdown happens to be called throws
// immediately, gets swallowed by this file's own catch blocks, and
// silently no-ops -- Dispatcher::stopServices()/joinServices() never
// actually run, leaving Windows's UsersService/GroupsService (started by
// initWorkerWatcher() below) running unjoined at process exit. This is
// the actual cause of a Windows STATUS_STACK_BUFFER_OVERRUN observed at
// exit even after every test passed.
//
// Fix: dedicate one persistent OS thread to own the Initializer's entire
// lifetime. osquery_embed_init spawns it and blocks (via a promise/future)
// until construction+start() finish on that thread; the thread then parks
// on a condition variable until osquery_embed_shutdown signals it, at
// which point it calls Initializer::shutdown() itself -- always from the
// same thread that did the constructing, satisfying kMainThreadId
// regardless of which arbitrary caller thread requested init or shutdown.
// Queries are unaffected: osquery::query() has no such thread-affinity
// check (confirmed by reading virtual_table.cpp/sql.cpp), so
// osquery_embed_query keeps running directly on whichever thread calls it.
std::thread g_owner_thread;
std::mutex g_owner_mutex;
std::condition_variable g_owner_cv;
bool g_owner_shutdown_requested = false;

// osquery::Initializer stores pointers to the argc/argv it's given for its
// entire lifetime (see osquery/core/system.h), so these must outlive it --
// static storage duration, not locals of osquery_embed_init.
//
// Every flag here keeps the embedded runtime from reaching outside the
// host process:
// - --embedded: added by patches/0001-init-embedded-mode.patch. No
//   signal handlers (they'd replace the host's), no ~/.osquery or
//   predictable /tmp/osquery-<n> home directory, no shell database, and
//   extensions (and with them the extensions socket) forced off.
// - --disable_extensions: also set by --embedded; kept so the
//   no-socket guarantee doesn't hinge on the patch alone.
// - --flagfile= (empty): any --flagfile argument stops the Initializer
//   from auto-loading the host's OSQUERY_HOME/osquery.flags.default
//   (/etc/osquery/ on Linux), which could otherwise point this process at
//   a TLS config/logger endpoint with the host daemon's enrollment secret.
// - --config_plugin=rust_bridge: an empty in-memory config (below)
//   instead of the default filesystem plugin, which would read the host
//   daemon's /etc/osquery/osquery.conf (options, packs, ATC tables).
// - --logger_plugin=rust_bridge: status logs go to
//   osquery_embed_set_log_callback, not on-disk log files. The flag is
//   `logger_plugin`; "logger" is only the registry category name.
char g_arg0[] = "osquery_embed";
char g_arg1[] = "--embedded=true";
char g_arg2[] = "--disable_extensions=true";
char g_arg3[] = "--flagfile=";
char g_arg4[] = "--config_plugin=rust_bridge";
char g_arg5[] = "--logger_plugin=rust_bridge";
char* g_argv_storage[] = {
    g_arg0, g_arg1, g_arg2, g_arg3, g_arg4, g_arg5, nullptr};
int g_argc = static_cast<int>(std::size(g_argv_storage)) - 1;
char** g_argv = g_argv_storage;

// Config JSON served by RustBridgeConfigPlugin (see
// osquery_embed_set_config). Its own mutex, not g_mutex: genConfig runs on
// the owner thread during Initializer::start(), while osquery_embed_init
// holds g_mutex.
std::mutex g_config_mutex;
std::string g_config = "{}";

// Guarded by std::atomic rather than g_mutex: RustBridgeLoggerPlugin::
// logStatus (below) reads this from whatever internal osquery thread is
// relaying a status log, which must never block on the same mutex
// osquery_embed_query/init/shutdown hold for unrelated reasons.
std::atomic<osquery_embed_log_callback> g_log_callback{nullptr};

char* dup_cstr(const std::string& s) {
  char* out = new (std::nothrow) char[s.size() + 1];
  if (out == nullptr) {
    return nullptr;
  }
  std::memcpy(out, s.data(), s.size());
  out[s.size()] = '\0';
  return out;
}

// Hands `s` to the caller via the (nullable) out-params. Returns false if
// the copy couldn't be allocated.
bool set_out(const std::string& s, char** out_json, size_t* out_len) {
  char* buf = dup_cstr(s);
  if (buf == nullptr) {
    return false;
  }
  if (out_json != nullptr) {
    *out_json = buf;
  } else {
    delete[] buf;
  }
  if (out_len != nullptr) {
    *out_len = s.size();
  }
  return true;
}

// Writes `{"error": message}` with real JSON string escaping (osquery's own
// rapidjson wrapper) -- SQLite messages routinely contain quotes, e.g.
// `near "SELEC": syntax error`.
void set_error(const std::string& message, char** out_json, size_t* out_len) {
  std::string json;
  try {
    auto doc = osquery::JSON::newObject();
    doc.addCopy("error", message);
    if (!doc.toString(json).ok()) {
      json.clear();
    }
  } catch (...) {
    json.clear();
  }
  if (json.empty()) {
    json = "{\"error\":\"failed to serialize osquery error message\"}";
  }
  set_out(json, out_json, out_len);
}


} // namespace

namespace osquery {

// Bridges osquery's own pluggable logger registry (NOT a raw glog log
// sink -- see README/project notes for why the plugin registry is the
// right layer to hook) to a single C callback, so a Rust consumer can
// route osquery's internal status logs (INFO/WARNING/ERROR/FATAL)
// through its own logging setup (e.g. the `log` crate) instead of them
// going straight to stderr or an on-disk log file uncontrolled.
class RustBridgeLoggerPlugin : public LoggerPlugin {
 public:
  bool usesLogStatus() override {
    return true;
  }

 protected:
  // Scheduled query *result* logging is a separate concern from internal
  // status logging -- not routed through osquery_embed_log_callback here.
  Status logString(const std::string& /*s*/) override {
    return Status::success();
  }

  void init(const std::string& /*name*/,
            const std::vector<StatusLogLine>& log) override {
    // Matches upstream's own StdoutLoggerPlugin::init
    // (plugins/logger/stdout.cpp): now that a plugin is actively
    // receiving every status log instead, stop Glog's own direct-to-
    // stderr writing so messages aren't duplicated.
    FLAGS_alsologtostderr = false;
    FLAGS_logtostderr = false;
    FLAGS_stderrthreshold = 5;

    // Replay whatever status logs accumulated before this plugin was
    // activated (early startup logging -- see LoggerPlugin::init's own
    // doc comment).
    logStatus(log);
  }

  Status logStatus(const std::vector<StatusLogLine>& log) override {
    auto callback = g_log_callback.load(std::memory_order_relaxed);
    if (callback != nullptr) {
      for (const auto& item : log) {
        callback(static_cast<int32_t>(item.severity),
                 item.filename.data(),
                 item.filename.size(),
                 static_cast<int32_t>(item.line),
                 item.message.data(),
                 item.message.size());
      }
    }
    return Status::success();
  }
};

REGISTER(RustBridgeLoggerPlugin, "logger", "rust_bridge");

// Serves the config set via osquery_embed_set_config (default `{}`), so the
// embedded runtime never adopts the host osqueryd's on-disk config (see
// g_argv's comment).
class RustBridgeConfigPlugin : public ConfigPlugin {
 public:
  Status genConfig(std::map<std::string, std::string>& config) override {
    std::lock_guard<std::mutex> lock(g_config_mutex);
    config["rust_bridge"] = g_config;
    return Status::success();
  }
};

REGISTER(RustBridgeConfigPlugin, "config", "rust_bridge");

} // namespace osquery

extern "C" int32_t osquery_embed_init(int argc, char** argv) {
  (void)argc;
  (void)argv;

  std::lock_guard<std::mutex> lock(g_mutex);
  if (g_init_called) {
    return OSQUERY_EMBED_ALREADY_INITIALIZED;
  }
  g_init_called = true;

  // See g_owner_thread's own doc comment above for the full reasoning.
  // Construction/start() run on a dedicated thread that then parks until
  // shutdown is requested, so Initializer::shutdown() is always called
  // from the same thread that constructed it, regardless of which
  // arbitrary caller thread called osquery_embed_init/osquery_embed_shutdown.
  std::promise<int32_t> init_result_promise;
  auto init_result_future = init_result_promise.get_future();

  g_owner_thread = std::thread([&init_result_promise]() {
    int32_t result_code = OSQUERY_EMBED_OK;
    try {
      // Belt-and-suspenders #1: set before construction, in case anything
      // during construction (before flag parsing) reads it.
      osquery::FLAGS_disable_extensions = true;

      g_initializer = std::make_unique<osquery::Initializer>(
          g_argc, g_argv, osquery::ToolType::SHELL);

      // Belt-and-suspenders #2 (argv above) already covers flag parsing;
      // set again explicitly before start() per the confirmed recipe, in
      // case a config/flagfile the shell auto-loads tried to flip it back.
      osquery::FLAGS_disable_extensions = true;

      // Mirrors upstream osquery/main/main.cpp's own call order
      // (initDaemon() then initWorkerWatcher(), both before start()).
      // initDaemon() is a no-op here (its own !isDaemon() guard returns
      // immediately for ToolType::SHELL), but initWorkerWatcher() is NOT:
      // on Windows it's the only place that arms GlobalUsersGroupsCache's
      // std::shared_future<void> members and starts the UsersService/
      // GroupsService background services that actually populate the
      // users/groups tables (see
      // osquery/core/windows/global_users_groups_cache.{h,cpp} and
      // osquery/core/init.cpp's Initializer::initWorkerWatcher). Nothing
      // else in this shim ever called it, so on Windows that future stayed
      // a default-constructed (no shared state) std::shared_future forever
      // -- GlobalUsersGroupsCache::getUsersCache()'s wait_for() on it
      // throws std::future_error(future_errc::no_state), surfacing as a
      // "no state" QueryFailed error from virtual_table.cpp on every
      // `users`/`groups` query. Safe to call unconditionally on every
      // platform: with the shell tool type forcing
      // FLAGS_disable_watchdog=true (set inside the Initializer
      // constructor above, before ParseCommandLineFlags returns) and no
      // autoloaded extensions, isWatcher() is false, so the rest of
      // initWorkerWatcher()'s body (initWatcher()) returns without
      // blocking or spawning any process -- exactly what osquery's own
      // shell tool does, not something novel to this shim.
      g_initializer->initDaemon();
      g_initializer->initWorkerWatcher();

      g_initializer->start();
    } catch (const std::exception&) {
      g_initializer.reset();
      result_code = OSQUERY_EMBED_EXCEPTION;
    } catch (...) {
      g_initializer.reset();
      result_code = OSQUERY_EMBED_UNKNOWN;
    }

    init_result_promise.set_value(result_code);

    if (result_code != OSQUERY_EMBED_OK) {
      // Init itself failed; nothing was started, so there's nothing to
      // wait around to shut down -- exit immediately.
      return;
    }

    {
      std::unique_lock<std::mutex> owner_lock(g_owner_mutex);
      g_owner_cv.wait(owner_lock, [] { return g_owner_shutdown_requested; });
    }

    try {
      g_initializer->shutdown(0);
    } catch (...) {
      // Nothing more this thread can do about a failed shutdown; let it
      // exit regardless so osquery_embed_shutdown's join() doesn't hang.
    }
    // shutdown() stopped all services, closed the database and freed
    // gflags' storage (ShutDownCommandLineFlags) -- the runtime is unusable
    // from here on. Dropping the Initializer makes osquery_embed_query
    // return NOT_INITIALIZED instead of running against freed state.
    // Safe without g_mutex: osquery_embed_shutdown holds it while joining
    // this thread.
    g_initializer.reset();
  });

  auto code = init_result_future.get();
  if (code == OSQUERY_EMBED_OK) {
    // Backstop: guarantees a clean shutdown (stopping/joining
    // UsersService/GroupsService et al.) runs before process teardown even
    // if no Rust Drop ever fires for a leaked/static-held OsqueryInstance.
    // osquery_embed_shutdown is idempotent (see g_shutdown_called), so this
    // is harmless even when the Rust side also calls it explicitly.
    std::atexit([]() { osquery_embed_shutdown(); });
  } else {
    // Failed init already returned on the owner thread; join it and allow
    // a later call to try again.
    g_owner_thread.join();
    g_init_called = false;
  }
  return code;
}

extern "C" int32_t osquery_embed_shutdown(void) {
  std::lock_guard<std::mutex> lock(g_mutex);
  if (!g_init_called) {
    return OSQUERY_EMBED_NOT_INITIALIZED;
  }
  if (g_shutdown_called) {
    return OSQUERY_EMBED_OK;
  }
  g_shutdown_called = true;

  {
    std::lock_guard<std::mutex> owner_lock(g_owner_mutex);
    g_owner_shutdown_requested = true;
  }
  g_owner_cv.notify_all();
  g_owner_thread.join();

  return OSQUERY_EMBED_OK;
}

extern "C" int32_t osquery_embed_query(const char* sql,
                                       size_t sql_len,
                                       char** out_json,
                                       size_t* out_len) {
  if (out_json != nullptr) {
    *out_json = nullptr;
  }
  if (out_len != nullptr) {
    *out_len = 0;
  }

  // Held for the whole call, not just the init check below: osquery's
  // query engine and table generators (e.g. the `users` table's
  // getpwnam/getpwuid, which use process-wide static buffers rather than
  // the thread-safe `_r` variants, and macOS's OpenDirectory calls) plus
  // its internal logger plumbing are not safe for concurrent invocation
  // from multiple threads at once -- osquery's own dispatcher normally
  // only ever runs one query at a time. Without this, two Rust callers
  // (or two tests running in parallel against a shared OsqueryInstance)
  // racing into osquery::query() concurrently intermittently throws a
  // std::future_errc::no_state exception, surfacing here as a generic
  // "no state" QueryFailed error from virtual_table.cpp's own catch block.
  std::lock_guard<std::mutex> lock(g_mutex);
  if (g_initializer == nullptr) {
    return OSQUERY_EMBED_NOT_INITIALIZED;
  }

  try {
    std::string sql_str(sql, sql_len);
    osquery::QueryData results;
    auto status = osquery::query(sql_str, results);
    if (!status.ok()) {
      set_error(status.getMessage(), out_json, out_len);
      return OSQUERY_EMBED_QUERY_FAILED;
    }

    std::string json;
    auto json_status = osquery::serializeQueryDataJSON(results, json);
    if (!json_status.ok()) {
      set_error("failed to serialize query results: " +
                    json_status.getMessage(),
                out_json,
                out_len);
      return OSQUERY_EMBED_EXCEPTION;
    }

    return set_out(json, out_json, out_len) ? OSQUERY_EMBED_OK
                                            : OSQUERY_EMBED_UNKNOWN;
  } catch (const std::exception& e) {
    // Table generators can throw (e.g. std::future_error); keep the message
    // instead of collapsing it into a bare status code.
    set_error(e.what(), out_json, out_len);
    return OSQUERY_EMBED_EXCEPTION;
  } catch (...) {
    return OSQUERY_EMBED_UNKNOWN;
  }
}

extern "C" int32_t osquery_embed_set_config(const char* json,
                                            size_t json_len,
                                            char** out_json,
                                            size_t* out_len) {
  if (out_json != nullptr) {
    *out_json = nullptr;
  }
  if (out_len != nullptr) {
    *out_len = 0;
  }

  // Serializes against init/query/shutdown: osquery's config update touches
  // the same registries and SQL state queries use.
  std::lock_guard<std::mutex> lock(g_mutex);
  if (g_shutdown_called) {
    return OSQUERY_EMBED_NOT_INITIALIZED;
  }

  try {
    std::string config(json, json_len);

    if (g_initializer == nullptr) {
      // Not started yet: validate the way Config::update will parse it.
      auto stripped = config;
      osquery::stripConfigComments(stripped);
      auto doc = osquery::JSON::newObject();
      if (!doc.fromString(stripped).ok() || !doc.doc().IsObject()) {
        set_error("config is not a valid JSON object", out_json, out_len);
        return OSQUERY_EMBED_INVALID_CONFIG;
      }
    } else {
      auto status = osquery::Config::get().update({{"rust_bridge", config}});
      // Code 2: identical to the config already applied.
      if (!status.ok() && status.getCode() != 2) {
        set_error(status.getMessage(), out_json, out_len);
        return OSQUERY_EMBED_INVALID_CONFIG;
      }
    }

    std::lock_guard<std::mutex> config_lock(g_config_mutex);
    g_config = std::move(config);
    return OSQUERY_EMBED_OK;
  } catch (const std::exception& e) {
    set_error(e.what(), out_json, out_len);
    return OSQUERY_EMBED_EXCEPTION;
  } catch (...) {
    return OSQUERY_EMBED_UNKNOWN;
  }
}

extern "C" int32_t osquery_embed_set_flag(const char* name,
                                          size_t name_len,
                                          const char* value,
                                          size_t value_len,
                                          char** out_json,
                                          size_t* out_len) {
  if (out_json != nullptr) {
    *out_json = nullptr;
  }
  if (out_len != nullptr) {
    *out_len = 0;
  }

  std::lock_guard<std::mutex> lock(g_mutex);
  if (g_init_called) {
    return OSQUERY_EMBED_ALREADY_INITIALIZED;
  }

  try {
    std::string flag(name, name_len);
    std::string val(value, value_len);

    // Flags that keep the runtime embedded/isolated (see g_argv) or change
    // the tool type. g_argv would override most of them anyway; rejecting
    // gives the caller an error instead of a silently ignored value.
    static const char* const kReserved[] = {"embedded",
                                            "disable_extensions",
                                            "config_plugin",
                                            "logger_plugin",
                                            "S",
                                            "D",
                                            "daemonize"};
    for (const auto* reserved : kReserved) {
      if (flag == reserved) {
        set_error("flag '" + flag + "' is reserved by the embedded runtime",
                  out_json,
                  out_len);
        return OSQUERY_EMBED_INVALID_FLAG;
      }
    }

    // Only osquery's own flags: gflags/glog built-ins such as --help or
    // --version make ParseCommandLineFlags print and exit() the process.
    if (osquery::Flag::flags().count(flag) == 0) {
      set_error("'" + flag + "' is not an osquery flag", out_json, out_len);
      return OSQUERY_EMBED_INVALID_FLAG;
    }

    // Straight to gflags rather than Flag::updateValue, which ignores a
    // value that doesn't parse for the flag's type. Returns "" on failure.
    if (GFLAGS_NAMESPACE::SetCommandLineOption(flag.c_str(), val.c_str())
            .empty()) {
      set_error("invalid value '" + val + "' for flag '" + flag + "'",
                out_json,
                out_len);
      return OSQUERY_EMBED_INVALID_FLAG;
    }
    return OSQUERY_EMBED_OK;
  } catch (const std::exception& e) {
    set_error(e.what(), out_json, out_len);
    return OSQUERY_EMBED_EXCEPTION;
  } catch (...) {
    return OSQUERY_EMBED_UNKNOWN;
  }
}

extern "C" void osquery_embed_free_string(char* ptr) {
  delete[] ptr;
}

extern "C" void osquery_embed_set_log_callback(
    osquery_embed_log_callback callback) {
  g_log_callback.store(callback, std::memory_order_relaxed);
}
