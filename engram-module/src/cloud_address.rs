//! The cloud backup address.
//!
//! Production builds talk to one built-in address. Whether a computer uses it
//! is decided by its enrollment, never by a setting: a cloud enrollment backs
//! up there, and a local-only enrollment makes no cloud requests.
//!
//! Development builds (`debug_assertions`) accept an override in the
//! `ENGRAM_DEV_CLOUD_URL` environment variable so tests and the real-Worker
//! harness can point Engram at a local Worker. Release builds compile the
//! override out: they neither read the variable nor accept a per-request
//! `workerUrl` parameter.

/// The production cloud backup service.
pub(crate) const CLOUD_URL: &str = "https://backup.cortexkit.io";

/// Development-build override for the cloud address. A non-empty value is
/// used instead of [`CLOUD_URL`]; an empty value means "no cloud address", so
/// a test daemon makes no cloud requests unless the test names a Worker.
#[cfg(debug_assertions)]
#[cfg_attr(
    test,
    expect(
        dead_code,
        reason = "unit tests share one process, so each state carries its own test address"
    )
)]
pub(crate) const DEV_CLOUD_URL_ENV: &str = "ENGRAM_DEV_CLOUD_URL";

/// Whether a management request may name its own Worker with `workerUrl`.
/// Only development builds allow it; release builds refuse such a request.
pub(crate) const REQUEST_OVERRIDE_ALLOWED: bool = cfg!(debug_assertions);

/// The cloud address this process uses, or `None` when a development build
/// was told to use none.
#[cfg_attr(
    test,
    expect(
        dead_code,
        reason = "unit tests share one process, so each state carries its own test address"
    )
)]
pub(crate) fn process_address() -> Option<String> {
    #[cfg(debug_assertions)]
    let dev = std::env::var_os(DEV_CLOUD_URL_ENV);
    #[cfg(not(debug_assertions))]
    let dev: Option<std::ffi::OsString> = None;
    address_from(dev)
}

/// The address for a given development override. Release builds ignore the
/// override entirely, whatever its value.
fn address_from(dev: Option<std::ffi::OsString>) -> Option<String> {
    if cfg!(debug_assertions) {
        if let Some(dev) = dev {
            let dev = dev.to_string_lossy();
            return (!dev.is_empty()).then(|| dev.trim_end_matches('/').to_owned());
        }
    }
    Some(CLOUD_URL.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run this test in both build configurations. In a release
    /// configuration (`debug_assertions` off) a set override must still
    /// resolve to the production address and request overrides must be
    /// refused; in a development configuration the override wins.
    #[test]
    fn the_dev_override_is_honoured_only_with_debug_assertions() {
        let local = Some(std::ffi::OsString::from("http://127.0.0.1:8787/"));
        let none = Some(std::ffi::OsString::new());
        if cfg!(debug_assertions) {
            assert_eq!(
                address_from(local).as_deref(),
                Some("http://127.0.0.1:8787")
            );
            assert_eq!(address_from(none), None);
        } else {
            assert_eq!(address_from(local).as_deref(), Some(CLOUD_URL));
            assert_eq!(address_from(none).as_deref(), Some(CLOUD_URL));
        }
        assert_eq!(REQUEST_OVERRIDE_ALLOWED, cfg!(debug_assertions));
        assert_eq!(address_from(None).as_deref(), Some(CLOUD_URL));
    }

    #[test]
    fn the_built_in_address_is_https_without_a_trailing_slash() {
        let url = reqwest::Url::parse(CLOUD_URL).unwrap();
        assert_eq!(url.scheme(), "https");
        assert_eq!(url.host_str(), Some("backup.cortexkit.io"));
        assert!(!CLOUD_URL.ends_with('/'));
    }
}
