//! Locates and links `libmodsecurity` (ModSecurity v3).
//!
//! Override discovery with:
//!   * `MODSECURITY_LIB_DIR`  - directory containing `libmodsecurity.so` / `.a`
//!   * `MODSECURITY_STATIC=1` - link libmodsecurity statically
//!   * `MODSECURITY_LIB_NAME` - link name, defaults to `modsecurity`
//!   * `MODSECURITY_STATIC_DEPS` - with `MODSECURITY_STATIC`, the libraries
//!     libmodsecurity itself links against, as space-separated link names
//!     (e.g. `"curl xml2 pcre2-8 yajl"`). Replaces asking pkg-config.
//!   * `PKG_CONFIG` - the pkg-config binary to ask, defaults to `pkg-config`
//!
//! A static libmodsecurity carries no record of its own dependencies, and
//! which ones it has depends on how it was configured (curl, GeoIP, MaxMind,
//! libxml2, LMDB, Lua, PCRE or PCRE2, ssdeep, YAJL). They are therefore taken
//! from `pkg-config --static --libs modsecurity`, which reads the
//! `modsecurity.pc` installed alongside the library.

use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    for var in [
        "MODSECURITY_LIB_DIR",
        "MODSECURITY_STATIC",
        "MODSECURITY_LIB_NAME",
        "MODSECURITY_STATIC_DEPS",
        "PKG_CONFIG",
        "PKG_CONFIG_PATH",
        "PKG_CONFIG_LIBDIR",
        "PKG_CONFIG_SYSROOT_DIR",
    ] {
        println!("cargo:rerun-if-env-changed={var}");
    }
    println!("cargo:rerun-if-changed=build.rs");

    let name = std::env::var("MODSECURITY_LIB_NAME").unwrap_or_else(|_| "modsecurity".to_string());
    let static_link = matches!(
        std::env::var("MODSECURITY_STATIC").as_deref(),
        Ok("1") | Ok("true") | Ok("yes")
    );

    let mut search_dirs = Vec::new();
    if let Ok(dir) = std::env::var("MODSECURITY_LIB_DIR") {
        search_dirs.push(PathBuf::from(dir));
    } else if std::env::var("HOST") == std::env::var("TARGET") {
        // Common install prefixes that are not always on the default search
        // path. Only when building for the machine we are running on: these
        // hold host libraries, which would poison a cross build.
        for dir in [
            "/usr/local/lib",
            "/opt/homebrew/lib",
            "/usr/local/modsecurity/lib",
        ] {
            if Path::new(dir).is_dir() {
                search_dirs.push(PathBuf::from(dir));
            }
        }
    }

    if !static_link {
        for dir in &search_dirs {
            println!("cargo:rustc-link-search=native={}", dir.display());
        }
        println!("cargo:rustc-link-lib=dylib={name}");
        return;
    }

    let deps = match std::env::var("MODSECURITY_STATIC_DEPS") {
        Ok(list) => list.split_whitespace().map(str::to_owned).collect(),
        Err(_) => {
            let (pc_dirs, mut deps) = pkg_config_static_libs(&name);
            search_dirs.extend(pc_dirs);
            // pkg-config leaves system directories out of `-L`, but rustc only
            // looks for a `static=` library on paths it is given explicitly.
            if std::env::var_os("MODSECURITY_LIB_DIR").is_none() {
                search_dirs.extend(pkg_config_libdir());
            }
            add_missing_pcre(&mut deps, &name, &search_dirs);
            deps
        }
    };

    for dir in &search_dirs {
        println!("cargo:rustc-link-search=native={}", dir.display());
    }
    println!("cargo:rustc-link-lib=static={name}");
    for dep in &deps {
        println!("cargo:rustc-link-lib=dylib={dep}");
    }
    // libmodsecurity is C++, so a static link must also pull in the C++
    // runtime, which no `.pc` file lists.
    let cxx = if std::env::var("CARGO_CFG_TARGET_VENDOR").as_deref() == Ok("apple") {
        "c++"
    } else {
        "stdc++"
    };
    println!("cargo:rustc-link-lib=dylib={cxx}");
}

/// Asks pkg-config for the libraries a static libmodsecurity needs, returning
/// the `-L` directories and the `-l` names other than libmodsecurity itself.
fn pkg_config_static_libs(name: &str) -> (Vec<PathBuf>, Vec<String>) {
    let pkg_config = std::env::var("PKG_CONFIG").unwrap_or_else(|_| "pkg-config".to_string());
    let output = Command::new(&pkg_config)
        .args(["--static", "--libs", "modsecurity"])
        .output();
    let stdout = match output {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).into_owned(),
        Ok(out) => fail_static(&format!(
            "`{pkg_config} --static --libs modsecurity` failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )),
        Err(e) => fail_static(&format!("could not run `{pkg_config}`: {e}")),
    };

    let mut dirs = Vec::new();
    let mut deps: Vec<String> = Vec::new();
    for token in stdout.split_whitespace() {
        if let Some(dir) = token.strip_prefix("-L") {
            dirs.push(PathBuf::from(dir));
        } else if let Some(lib) = token.strip_prefix("-l") {
            if lib != name && !deps.iter().any(|d| d == lib) {
                deps.push(lib.to_owned());
            }
        } else {
            println!("cargo:warning=ignoring pkg-config flag `{token}` for libmodsecurity");
        }
    }
    (dirs, deps)
}

/// Adds the PCRE library a static libmodsecurity references when pkg-config
/// did not list one.
///
/// libmodsecurity's `modsecurity.pc.in` omitted `@PCRE2_LDADD@` until after
/// 3.0.12, so a PCRE2 build — Debian's and Ubuntu's included — reports every
/// dependency but that one. The archive's own symbol references say which
/// PCRE it was built against.
fn add_missing_pcre(deps: &mut Vec<String>, name: &str, search_dirs: &[PathBuf]) {
    if deps.iter().any(|d| d.starts_with("pcre")) {
        return;
    }
    let archive_name = format!("lib{name}.a");
    let Some(bytes) = search_dirs
        .iter()
        .map(|dir| dir.join(&archive_name))
        .find_map(|path| std::fs::read(path).ok())
    else {
        // Not found here; the linker searches its default paths and will
        // name any unresolved PCRE symbols itself.
        return;
    };
    if contains(&bytes, b"pcre2_match_8") {
        deps.push("pcre2-8".to_owned());
    } else if contains(&bytes, b"pcre_exec") {
        deps.push("pcre".to_owned());
    }
}

/// The `libdir` variable from `modsecurity.pc`, where the archive normally is.
fn pkg_config_libdir() -> Option<PathBuf> {
    let pkg_config = std::env::var("PKG_CONFIG").unwrap_or_else(|_| "pkg-config".to_string());
    let out = Command::new(pkg_config)
        .args(["--variable=libdir", "modsecurity"])
        .output()
        .ok()?;
    let dir = String::from_utf8(out.stdout).ok()?;
    let dir = dir.trim();
    (out.status.success() && !dir.is_empty()).then(|| PathBuf::from(dir))
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn fail_static(reason: &str) -> ! {
    panic!(
        "MODSECURITY_STATIC is set, so libmodsecurity's own dependencies must be \
         linked too, and {reason}. Install pkg-config and make sure it finds \
         modsecurity.pc (set PKG_CONFIG_PATH, or PKG_CONFIG to the right binary), \
         or list the libraries yourself in MODSECURITY_STATIC_DEPS, e.g. \
         MODSECURITY_STATIC_DEPS=\"curl xml2 pcre2-8 yajl\"."
    )
}
