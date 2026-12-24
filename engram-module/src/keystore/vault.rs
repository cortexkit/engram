//! Engram's private vault space, reached through claustrum's module-secret
//! methods, and the one rule every caller of it depends on: the vault never
//! says "no keys" except through a successful `list`.
//!
//! The Credential Vault answers `not_found` both for an absent item and for a caller it
//! does not admit, so a `not_found` from `get` or `delete` cannot mean
//! "absent". Absence is read only from a `list` that succeeded on the same
//! session (one consumer connection), and every other failure is reported as
//! the vault being unavailable.

// Unit tests run without a daemon and use the in-memory vault, so the
// claustrum client path is compiled there but not called.
#![cfg_attr(test, allow(dead_code))]

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use cortexkit_claustrum_client::{
    ClaustrumCredentialResolver, CredentialErrorClass, ModuleSecretError, Secret,
};
use zeroize::Zeroizing;

/// One `list` entry: the item's name and current version. Values are never
/// listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ItemSummary {
    pub(crate) name: String,
    pub(crate) version: u64,
}

/// One item read with `get`.
pub(crate) struct ItemValue {
    pub(crate) version: u64,
    pub(crate) value: Zeroizing<Vec<u8>>,
}

/// A vault failure, carrying no value bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum VaultError {
    /// The vault did not answer, refused for now, is too old to know the
    /// method, or does not admit engram. Retrying may succeed.
    Unavailable(String),
    /// The item changed since the version this request expected.
    VersionConflict,
}

/// One connection to the vault. `list` answers for this connection only, so a
/// caller that needs to know an item is absent lists on the session it then
/// writes through.
pub(crate) trait VaultSession: Send {
    fn list(&mut self) -> Result<Vec<ItemSummary>, VaultError>;
    fn get(&mut self, name: &str) -> Result<ItemValue, VaultError>;
    /// Create or replace. With `expected_version`, the write happens only if
    /// the item is at that version. Never sets `protected`, so unenroll can
    /// always delete the item.
    fn put(
        &mut self,
        name: &str,
        value: Zeroizing<Vec<u8>>,
        expected_version: Option<u64>,
    ) -> Result<u64, VaultError>;
    fn delete(&mut self, name: &str, expected_version: Option<u64>) -> Result<(), VaultError>;
}

/// Opens vault sessions.
pub(crate) trait KeysVault: Send + Sync {
    fn open(&self) -> Result<Box<dyn VaultSession>, VaultError>;
}

/// How long one vault call, including connecting, may take before engram
/// reports the vault unavailable. The Credential Vault bounds each request to 10s.
const CALL_DEADLINE: Duration = Duration::from_secs(15);

/// The production vault: claustrum, reached over a self-claim consumer
/// connection so the daemon attests the caller as engram itself.
pub(crate) struct ClaustrumVault {
    connection_file_path: PathBuf,
}

impl ClaustrumVault {
    pub(crate) fn new(connection_file_path: PathBuf) -> Self {
        Self {
            connection_file_path,
        }
    }
}

impl KeysVault for ClaustrumVault {
    fn open(&self) -> Result<Box<dyn VaultSession>, VaultError> {
        // A self claim is minted on the registration connection, and its reply
        // is read by the frame loop. Before that loop serves, a mint would
        // wait out its whole deadline, so the vault reads as unavailable.
        if !crate::outgoing::serving() {
            return Err(VaultError::Unavailable(
                "engram's daemon connection is not serving replies yet".into(),
            ));
        }
        let path = self.connection_file_path.clone();
        let consumer = run(async move {
            subc_client_rs::SubcConsumer::connect(&path, subc_client_rs::ConsumerOptions::default())
                .await
        })?
        .map_err(|error| {
            VaultError::Unavailable(format!("connecting to the daemon failed: {error}"))
        })?;
        let consumer = Arc::new(consumer);
        let resolver = Arc::new(ClaustrumCredentialResolver::with_consumer(Arc::clone(
            &consumer,
        )));
        Ok(Box::new(ClaustrumSession {
            consumer: Some(consumer),
            resolver: Some(resolver),
        }))
    }
}

struct ClaustrumSession {
    consumer: Option<Arc<subc_client_rs::SubcConsumer>>,
    resolver: Option<Arc<ClaustrumCredentialResolver>>,
}

impl ClaustrumSession {
    fn resolver(&self) -> Arc<ClaustrumCredentialResolver> {
        Arc::clone(self.resolver.as_ref().expect("resolver lives until drop"))
    }
}

impl Drop for ClaustrumSession {
    fn drop(&mut self) {
        // The resolver shares the consumer; release it first so closing the
        // consumer ends its connection.
        self.resolver.take();
        if let Some(consumer) = self.consumer.take() {
            if let Some(runtime) = runtime() {
                runtime.spawn(async move { consumer.close().await });
            }
        }
    }
}

impl VaultSession for ClaustrumSession {
    fn list(&mut self) -> Result<Vec<ItemSummary>, VaultError> {
        let resolver = self.resolver();
        let items = run(async move { resolver.module_secret_list().await })?
            .map_err(|error| map_error("list", error))?;
        Ok(items
            .into_iter()
            .map(|item| ItemSummary {
                name: item.name,
                version: item.version,
            })
            .collect())
    }

    fn get(&mut self, name: &str) -> Result<ItemValue, VaultError> {
        let resolver = self.resolver();
        let name = name.to_owned();
        let secret = run(async move { resolver.module_secret_get(&name).await })?
            .map_err(|error| map_error("get", error))?;
        Ok(ItemValue {
            version: secret.version,
            value: Zeroizing::new(secret.value.expose().clone()),
        })
    }

    fn put(
        &mut self,
        name: &str,
        mut value: Zeroizing<Vec<u8>>,
        expected_version: Option<u64>,
    ) -> Result<u64, VaultError> {
        let resolver = self.resolver();
        let name = name.to_owned();
        // Move the buffer into the client's scrubbing wrapper rather than
        // copying it, so exactly one owner holds it.
        let value = Secret::new(std::mem::take(&mut *value));
        let written = run(async move {
            resolver
                .module_secret_put(&name, value, expected_version, None)
                .await
        })?
        .map_err(|error| map_error("put", error))?;
        Ok(written.version)
    }

    fn delete(&mut self, name: &str, expected_version: Option<u64>) -> Result<(), VaultError> {
        let resolver = self.resolver();
        let name = name.to_owned();
        run(async move { resolver.module_secret_delete(&name, expected_version).await })?
            .map_err(|error| map_error("delete", error))
    }
}

/// Map a client failure. Only a version conflict keeps its own meaning. A
/// `not_found` is reported as unavailable, since it may mean engram is not
/// admitted. An `unknown_method` from a vault that predates module secrets,
/// and the transient `vault_locked` and `store_error`, are unavailable too.
pub(crate) fn map_error(operation: &str, error: ModuleSecretError) -> VaultError {
    match error {
        ModuleSecretError::VersionConflict => VaultError::VersionConflict,
        ModuleSecretError::Other(inner)
            if inner.class == CredentialErrorClass::CredentialAbsent =>
        {
            VaultError::Unavailable(format!(
                "the vault answered not_found to {operation}; engram may not be admitted to its \
                 vault space"
            ))
        }
        other => VaultError::Unavailable(format!("the vault refused {operation}: {other}")),
    }
}

/// The runtime vault calls run on. Callers are synchronous and may be on any
/// thread, including one inside the module's own runtime, where blocking on
/// that runtime would panic. So each call is spawned here and the caller waits
/// for its reply on a plain channel.
fn runtime() -> Option<&'static tokio::runtime::Runtime> {
    static RUNTIME: OnceLock<Option<tokio::runtime::Runtime>> = OnceLock::new();
    RUNTIME
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .thread_name("engram-vault")
                .on_thread_start(|| {
                    crate::thread_protection::protect_current_thread("vault runtime")
                })
                .enable_all()
                .build()
                .map_err(|error| {
                    tracing::error!(
                    error = %error,
                    "could not start the connection to the vault")
                })
                .ok()
        })
        .as_ref()
}

/// Start the threads vault calls run on, if no call has done so yet.
pub(crate) fn start_runtime() {
    runtime();
}

pub(crate) fn run<T: Send + 'static>(
    future: impl std::future::Future<Output = T> + Send + 'static,
) -> Result<T, VaultError> {
    let runtime = runtime()
        .ok_or_else(|| VaultError::Unavailable("the vault runtime is not running".into()))?;
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    runtime.spawn(async move {
        let _ = sender.send(tokio::time::timeout(CALL_DEADLINE, future).await);
    });
    match receiver.recv() {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(_)) => Err(VaultError::Unavailable(format!(
            "the vault did not answer within {CALL_DEADLINE:?}"
        ))),
        Err(_) => Err(VaultError::Unavailable("the vault call was dropped".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortexkit_claustrum_client::{decode_wire_error, CredentialResolverError};

    /// The errors the client builds for each refusal class the vault contract
    /// names. `unknown_method` comes from the client's own Error-frame decoder,
    /// as a vault older than module secrets sends it.
    #[test]
    fn only_a_version_conflict_keeps_its_meaning_and_not_found_is_never_absence() {
        assert_eq!(
            map_error("put", ModuleSecretError::VersionConflict),
            VaultError::VersionConflict
        );
        let unknown_method = decode_wire_error(
            br#"{"code":"unknown_method","message":"unknown method 'module_secret.list'"}"#,
        );
        for (error, mentions) in [
            (
                ModuleSecretError::Other(CredentialResolverError::new(
                    CredentialErrorClass::CredentialAbsent,
                    "credential service rejected the request: not_found",
                )),
                "not_found",
            ),
            (ModuleSecretError::Other(unknown_method), "unknown_method"),
            (
                ModuleSecretError::Other(CredentialResolverError::new(
                    CredentialErrorClass::Transient,
                    "credential service rejected the request: vault_locked",
                )),
                "vault_locked",
            ),
            (
                ModuleSecretError::Other(CredentialResolverError::new(
                    CredentialErrorClass::Transient,
                    "credential service rejected the request: store_error",
                )),
                "store_error",
            ),
            (ModuleSecretError::Protected, "protected"),
            (ModuleSecretError::Limit, "limit"),
        ] {
            match map_error("list", error) {
                VaultError::Unavailable(detail) => {
                    assert!(detail.contains(mentions), "{detail}")
                }
                other => panic!("{mentions}: {other:?}"),
            }
        }
    }
}
