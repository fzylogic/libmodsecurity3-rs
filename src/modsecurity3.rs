//! The ModSecurity engine handle.

use std::ffi::{CStr, c_void};
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

use crate::error::{Error, Result, cstring};
use crate::ffi;

/// A callback invoked for every log line libmodsecurity emits.
///
/// The slice is the raw log text, without a trailing newline or NUL, and is
/// only valid for the duration of the call.
pub type LogCallback = dyn Fn(&[u8]) + Send + Sync + 'static;

/// Stable, heap-pinned home for one handle's log callback.
///
/// Its address is handed to C as the per-transaction `logCbData`, so it must
/// not move while any transaction is alive. Boxing it keeps the address fixed
/// even if the owning [`ModSecurity`] handle is moved.
struct LogCallbackCell {
    callback: Option<Box<LogCallback>>,
}

/// The first libmodsecurity release whose shared collection store locks its
/// readers as well as its writers (upstream PR #3216, in 3.0.13).
const FIRST_CONCURRENT_RELEASE: (u32, u32, u32) = (3, 0, 13);

/// The one `modsecurity::ModSecurity` object this process will ever have.
pub(crate) struct SharedEngine {
    raw: NonNull<ffi::ModSecurity>,
    /// `msc_who_am_i()`, copied once during initialisation.
    banner: String,
    /// Whether transactions must evaluate one at a time; see
    /// [`ModSecurity::serialises_evaluation`].
    serialise_evaluation: bool,
}

// SAFETY: the pointer is created once and never freed. After initialisation
// the only write to the C++ object is `msc_set_connector_info`, which is
// excluded from every transaction by `CONNECTOR` (see `set_connector_info`).
// The banner was produced before the engine was published, so the lazily
// filled `m_whoami` is never written again.
unsafe impl Send for SharedEngine {}
// SAFETY: see above.
unsafe impl Sync for SharedEngine {}

static ENGINE: OnceLock<Option<SharedEngine>> = OnceLock::new();

/// Returns the process-wide engine, creating it on first use.
///
/// Anything that calls into libmodsecurity should go through this first: the
/// engine's constructor is what runs `curl_global_init()` and
/// `xmlInitParser()`, which the rule parser and `SecRemoteRules` rely on.
pub(crate) fn shared_engine() -> Result<&'static SharedEngine> {
    let engine = ENGINE.get_or_init(|| {
        // SAFETY: takes no arguments and has no preconditions. `OnceLock`
        // guarantees this runs exactly once, which matters because
        // `ModSecurity`'s constructor initialises process-global libxml2 state.
        let raw = unsafe { ffi::msc_init() };
        let raw = NonNull::new(raw)?;

        // Install the trampoline once, for the life of the process. It is a
        // no-op until a handle registers a callback, so the C-side state never
        // changes again.
        //
        // SAFETY: `raw` is a freshly created engine, and `log_trampoline` has
        // the signature `ModSecLogCb` requires.
        unsafe { ffi::msc_set_log_cb(raw.as_ptr(), Some(log_trampoline)) };

        // `ModSecurity::whoAmI()` fills its `m_whoami` member on first call,
        // and every transaction that writes a JSON audit log calls it. Calling
        // it here, before any other thread can see the engine, means every
        // later call only reads.
        //
        // SAFETY: `raw` is live and not yet shared. The returned pointer
        // belongs to `m_whoami`, which nothing writes again; the bytes are
        // copied out before this closure returns.
        let ptr = unsafe { ffi::msc_who_am_i(raw.as_ptr()) };
        let banner = if ptr.is_null() {
            String::new()
        } else {
            // SAFETY: non-NULL and NUL-terminated, and not mutated during the
            // copy.
            unsafe { CStr::from_ptr(ptr) }
                .to_string_lossy()
                .into_owned()
        };

        // An unrecognised banner is treated as an old release: serialising
        // costs throughput, guessing wrong costs memory safety.
        let serialise_evaluation =
            parse_version(&banner).is_none_or(|version| version < FIRST_CONCURRENT_RELEASE);

        Some(SharedEngine {
            raw,
            banner,
            serialise_evaluation,
        })
    });

    engine.as_ref().ok_or(Error::NullHandle("msc_init"))
}

/// Extracts `(major, minor, patch)` from a banner such as
/// `"ModSecurity v3.0.12 (Linux)"`.
fn parse_version(banner: &str) -> Option<(u32, u32, u32)> {
    let (_, rest) = banner.split_once(" v")?;
    let version = rest
        .split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .next()?;
    let mut parts = version.split('.').map(|part| part.parse::<u32>().ok());
    Some((parts.next()??, parts.next()??, parts.next()??))
}

/// The connector string most recently written to the engine.
///
/// Held across the write in `set_connector_info` and across sealing in
/// [`seal_connector_info`], so a write can never overlap a transaction.
static CONNECTOR: Mutex<Option<String>> = Mutex::new(None);

/// Set, under `CONNECTOR`, once the first transaction is created. From then
/// on the engine's connector string is read by transactions and never written.
static CONNECTOR_SEALED: AtomicBool = AtomicBool::new(false);

/// Fixes the connector string for the rest of the process.
///
/// Called before every transaction is created. Only the first call takes the
/// lock; after that it is one atomic load.
pub(crate) fn seal_connector_info() {
    if CONNECTOR_SEALED.load(Ordering::Acquire) {
        return;
    }
    let _guard = CONNECTOR
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    CONNECTOR_SEALED.store(true, Ordering::Release);
}

/// A handle to the ModSecurity engine.
///
/// # One engine per process
///
/// libmodsecurity's `ModSecurity` destructor calls libxml2's
/// `xmlCleanupParser()`, which tears down state shared by the whole process.
/// Running it while another thread — or another engine, or any other libxml2
/// user linked into the program — is working is a use-after-free, and nothing
/// in the C API lets a caller prevent that.
///
/// So this crate creates exactly one engine, lazily, and never destroys it. A
/// `ModSecurity` value is a cheap handle to it: constructing one is cheap after
/// the first, and dropping one frees only the handle's own callback. The object
/// is reclaimed by the operating system at exit; if you need the destructor to
/// run anyway, see [`shutdown`](Self::shutdown).
///
/// Two consequences follow, both of which only matter if you hold more than one
/// handle at a time:
///
/// * [`set_connector_info`](Self::set_connector_info) writes to shared state.
///   Set it once, at start-up: it is fixed from the first transaction onward.
/// * [`set_log_callback`](Self::set_log_callback) is *per handle*: transactions
///   report to the callback of the handle that created them.
///
/// # Concurrency and the libmodsecurity version
///
/// libmodsecurity keeps persistent collections (`ip`, `global`, `resource`,
/// `session`, `user`) in one store per engine. Before 3.0.13 that store did
/// not lock its readers, so two transactions evaluating at once could race on
/// it. On those releases this crate serialises evaluation process-wide; see
/// [`serialises_evaluation`](Self::serialises_evaluation).
///
/// # Example
///
/// ```no_run
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use modsecurity::ModSecurity;
///
/// let mut ms = ModSecurity::new()?;
/// ms.set_connector_info("my-proxy/1.0")?;
/// ms.set_log_callback(|msg: &[u8]| {
///     eprintln!("[modsec] {}", String::from_utf8_lossy(msg));
/// });
/// println!("{}", ms.who_am_i());
/// # Ok(()) }
/// ```
pub struct ModSecurity {
    engine: &'static SharedEngine,
    log: Box<LogCallbackCell>,
}

impl ModSecurity {
    /// Returns a handle to the engine, initialising it on first use.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NullHandle`] if `msc_init()` failed. The failure is
    /// recorded, so later calls report it too rather than retrying.
    pub fn new() -> Result<Self> {
        Ok(Self {
            engine: shared_engine()?,
            log: Box::new(LogCallbackCell { callback: None }),
        })
    }

    /// Identifies the host connector to ModSecurity, e.g. `"my-proxy/1.0"`.
    ///
    /// Recommended by upstream; it appears in audit logs. This writes to
    /// process-wide state shared by every handle, which transactions read, so
    /// it can only change until the first [`Transaction`](crate::Transaction)
    /// is created anywhere in the process. Call it at start-up.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InteriorNul`] if `connector` contains a NUL byte, or
    /// [`Error::ConnectorInfoLocked`] if a transaction has already been
    /// created and `connector` differs from the value already set.
    pub fn set_connector_info(&mut self, connector: &str) -> Result<()> {
        let c = cstring(connector, "connector")?;
        let mut current = CONNECTOR
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if CONNECTOR_SEALED.load(Ordering::Acquire) {
            return if current.as_deref() == Some(connector) {
                Ok(())
            } else {
                Err(Error::ConnectorInfoLocked)
            };
        }
        // SAFETY: `self.engine.raw` is the live engine, `c` outlives the call,
        // and the callee copies the string into a `std::string`. No
        // transaction exists yet — `CONNECTOR_SEALED` is clear — and none can
        // be created until `current` is released, so nothing reads the string
        // concurrently. Concurrent writers are excluded by the same lock.
        unsafe { ffi::msc_set_connector_info(self.engine.raw.as_ptr(), c.as_ptr()) };
        *current = Some(connector.to_owned());
        Ok(())
    }

    /// Builder form of [`set_connector_info`](Self::set_connector_info).
    ///
    /// # Errors
    ///
    /// As [`set_connector_info`](Self::set_connector_info).
    pub fn with_connector_info(mut self, connector: &str) -> Result<Self> {
        self.set_connector_info(connector)?;
        Ok(self)
    }

    /// Returns libmodsecurity's self-description, e.g.
    /// `"ModSecurity v3.0.12 (Linux)"`.
    #[must_use]
    pub fn who_am_i(&self) -> String {
        self.engine.banner.clone()
    }

    /// Whether transactions evaluate one at a time, process-wide.
    ///
    /// `true` when the linked libmodsecurity is older than 3.0.13, or reports
    /// a version this crate cannot parse. Those releases read persistent
    /// collections without a lock (fixed upstream in PR #3216), so evaluating
    /// two transactions at once is a data race whenever a rule uses `initcol`,
    /// `setsid`, `setuid` or a `global`/`ip`/`resource`/`session`/`user`
    /// variable — as the OWASP Core Rule Set does. Every libmodsecurity call a
    /// [`Transaction`](crate::Transaction) makes then holds one process-wide
    /// lock. Rule parsing is unaffected.
    ///
    /// Upgrade libmodsecurity to 3.0.13 or later to evaluate concurrently.
    #[must_use]
    pub fn serialises_evaluation(&self) -> bool {
        self.engine.serialise_evaluation
    }

    /// Registers a callback for libmodsecurity's log output.
    ///
    /// It applies to transactions created from *this* handle, including ones
    /// created before the call — but the borrow checker makes that impossible,
    /// since outstanding transactions borrow the handle.
    ///
    /// The callback runs on whichever thread is evaluating a transaction, so it
    /// must be `Send + Sync`. A panic inside it is caught at the FFI boundary
    /// and discarded rather than unwinding into C++. It must not drive a
    /// transaction itself: where [evaluation is
    /// serialised](Self::serialises_evaluation) it runs under the evaluation
    /// lock, and doing so deadlocks.
    ///
    /// Without a callback, log output is discarded. (libmodsecurity's own
    /// default, printing to standard error, is not available: the crate
    /// installs its dispatcher once, for every handle.)
    ///
    /// # What arrives here
    ///
    /// Only **non-disruptive** matches — a rule with `log` that does not deny,
    /// drop or redirect. A disruptive match is delivered as an
    /// [`Intervention`](crate::Intervention) returned by the phase method, with
    /// its message in [`Intervention::log`](crate::Intervention::log), and
    /// never reaches this callback. Handle both to see every match.
    pub fn set_log_callback<F>(&mut self, callback: F)
    where
        F: Fn(&[u8]) + Send + Sync + 'static,
    {
        self.log.callback = Some(Box::new(callback));
    }

    /// Removes a previously registered log callback.
    pub fn clear_log_callback(&mut self) {
        self.log.callback = None;
    }

    /// Destroys the process-wide engine.
    ///
    /// You almost certainly do not want this: the engine is meant to live for
    /// the life of the process, and the operating system reclaims it at exit.
    /// It exists for programs that must satisfy a leak checker.
    ///
    /// # Safety
    ///
    /// The caller must guarantee that, for the rest of the process's life:
    ///
    /// * no [`ModSecurity`], [`Rules`](crate::Rules) or
    ///   [`Transaction`](crate::Transaction) value exists or will be created;
    /// * no other thread is running, or any that are use neither this crate nor
    ///   libxml2 — libmodsecurity's destructor calls `xmlCleanupParser()`,
    ///   which frees state shared by every libxml2 user in the process.
    ///
    /// Calling it more than once is a double free.
    pub unsafe fn shutdown() {
        if let Some(Some(engine)) = ENGINE.get() {
            // SAFETY: the caller guarantees nothing else refers to the engine
            // or to libxml2, and that this runs once.
            unsafe { ffi::msc_cleanup(engine.raw.as_ptr()) };
        }
    }

    /// Raw engine pointer, for [`Transaction`](crate::Transaction).
    pub(crate) fn as_ptr(&self) -> *mut ffi::ModSecurity {
        self.engine.raw.as_ptr()
    }

    /// Address of this handle's pinned callback cell, passed to C as
    /// `logCbData`.
    ///
    /// Valid for as long as `&self` is borrowed: the cell lives in a `Box`, and
    /// replacing the callback requires `&mut self`.
    pub(crate) fn log_data(&self) -> *mut c_void {
        (&*self.log as *const LogCallbackCell).cast_mut().cast()
    }
}

impl fmt::Debug for ModSecurity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ModSecurity")
            .field("who_am_i", &self.who_am_i())
            .field("serialises_evaluation", &self.serialises_evaluation())
            .field("log_callback", &self.log.callback.is_some())
            .finish()
    }
}

/// `ModSecLogCb` trampoline: turns a C callback into a Rust closure call.
///
/// # Safety
///
/// Called only by libmodsecurity, with the `logCbData` this crate supplied in
/// `msc_new_transaction` (the address of a live `LogCallbackCell`) and a
/// NUL-terminated `const char *` message.
unsafe extern "C" fn log_trampoline(data: *mut c_void, msg: *const c_void) {
    if data.is_null() || msg.is_null() {
        return;
    }
    // Never let a panic cross back into C++.
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `data` is the address of a `LogCallbackCell` owned by a
        // `ModSecurity` handle that is borrowed for the whole life of the
        // transaction that produced this message. Only shared access is taken,
        // and replacing the callback requires `&mut ModSecurity`, which cannot
        // overlap with that borrow.
        let cell = unsafe { &*data.cast::<LogCallbackCell>() };
        let Some(callback) = cell.callback.as_ref() else {
            return;
        };
        // SAFETY: with the default log properties libmodsecurity passes a
        // NUL-terminated C string that stays valid for the duration of the call.
        let bytes = unsafe { CStr::from_ptr(msg.cast::<std::ffi::c_char>()) }.to_bytes();
        callback(bytes);
    }));
}

#[cfg(test)]
mod tests {
    use super::parse_version;

    #[test]
    fn parses_release_banners() {
        assert_eq!(
            parse_version("ModSecurity v3.0.12 (Linux)"),
            Some((3, 0, 12))
        );
        assert_eq!(
            parse_version("ModSecurity v3.0.13 (Apple)"),
            Some((3, 0, 13))
        );
        assert_eq!(
            parse_version("ModSecurity v3.1.0-rc1 (Linux)"),
            Some((3, 1, 0))
        );
        assert!((3, 0, 12) < super::FIRST_CONCURRENT_RELEASE);
        assert!((3, 0, 13) >= super::FIRST_CONCURRENT_RELEASE);
        assert!((3, 1, 0) > super::FIRST_CONCURRENT_RELEASE);
    }

    #[test]
    fn rejects_what_it_cannot_read() {
        assert_eq!(parse_version(""), None);
        assert_eq!(parse_version("ModSecurity"), None);
        assert_eq!(parse_version("ModSecurity v3.0 (Linux)"), None);
        assert_eq!(parse_version("ModSecurity vX.Y.Z"), None);
        assert_eq!(parse_version("ModSecurity v99999999999.0.0"), None);
    }
}
