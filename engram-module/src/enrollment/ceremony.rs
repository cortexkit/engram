use crate::keystore::ceremony::{self, Ceremonies, CeremonyGuard, CeremonyKey};
use crate::keystore::{ceremony_failure, KeystoreFile};
use crate::{now_micros, store_error, EngramState};
use engram_store::EngramStore;

type Refusal = (String, String);

#[cfg(test)]
thread_local! {
    pub(super) static APPROVAL_CLOCK: std::cell::RefCell<Option<Box<dyn Fn() -> i64>>> =
        const { std::cell::RefCell::new(None) };
}

pub(super) fn approval_now_ms() -> i64 {
    #[cfg(test)]
    if let Some(now) = APPROVAL_CLOCK.with_borrow(|clock| clock.as_ref().map(|read| read())) {
        return now;
    }
    (now_micros() / 1_000) as i64
}

pub(super) fn promote_request(
    kf: &KeystoreFile,
    store: &EngramStore,
    ceremonies: &mut Ceremonies<'_>,
    ks: &crate::keystore::Keystore,
    roots: &[u8],
    digest: [u8; 32],
) -> Result<(), Refusal> {
    // Keep the requester secret until its operational keys and roots are
    // durable and its SQLite witness has been removed.
    kf.store_recovered(ks).map_err(ceremony_failure)?;
    store.put_root_set(roots).map_err(store_error)?;
    finish_request(store, ceremonies, digest)
}

pub(super) fn resume_promoted_request(
    store: &EngramStore,
    ceremonies: &mut Ceremonies<'_>,
    roots: &[u8],
    digest: [u8; 32],
) -> Result<(), Refusal> {
    store
        .put_enrollment_roots_if_missing(roots)
        .map_err(store_error)?;
    finish_request(store, ceremonies, digest)
}

fn finish_request(
    store: &EngramStore,
    ceremonies: &mut Ceremonies<'_>,
    digest: [u8; 32],
) -> Result<(), Refusal> {
    store
        .clear_pending_enrollment(digest)
        .map_err(store_error)?;
    ceremonies
        .remove([CeremonyKey::Requester(digest)])
        .map_err(ceremony_failure)
}

pub(super) fn open<'a>(
    guard: &'a CeremonyGuard,
    store: &EngramStore,
    kf: &KeystoreFile,
) -> Result<Ceremonies<'a>, Refusal> {
    kf.require_no_erasure().map_err(ceremony_failure)?;
    // Expiry is an abandonment: drop the referring rows before erasing the
    // corresponding secrets. A crash between the two is safe to sweep again.
    store
        .clear_expired_enrollment_ceremonies(approval_now_ms())
        .map_err(store_error)?;
    let mut ceremonies = guard.open(kf).map_err(ceremony_failure)?;
    remove_orphans(store, &mut ceremonies)?;
    Ok(ceremonies)
}

pub(super) fn remove_orphans(
    store: &EngramStore,
    ceremonies: &mut Ceremonies<'_>,
) -> Result<(), Refusal> {
    let pending = store.pending_enrollment().map_err(store_error)?;
    let mut orphaned = Vec::new();
    for key in ceremonies.keys() {
        let referred = match key {
            CeremonyKey::Requester(id) => {
                pending.as_ref().is_some_and(|row| row.request_digest == id)
            }
            CeremonyKey::Responder(id) => store.has_approval_ceremony(id).map_err(store_error)?,
        };
        if !referred {
            orphaned.push(key);
        }
    }
    ceremonies.remove(orphaned).map_err(ceremony_failure)
}

pub(super) fn retire_approval(
    store: &EngramStore,
    ceremonies: &mut Ceremonies<'_>,
    id: [u8; 32],
) -> Result<(), Refusal> {
    store.retire_enrollment_intent(id).map_err(store_error)?;
    ceremonies
        .remove([CeremonyKey::Responder(id)])
        .map_err(ceremony_failure)
}

impl EngramState {
    pub(crate) fn reconcile_ceremony_vault(&self) -> Result<(), Refusal> {
        if let (Some(store), Some(kf)) = (&self.store, &self.keystore) {
            let guard = ceremony::lock();
            if !kf.erasure_pending().map_err(ceremony_failure)? {
                open(&guard, store, kf)?;
            }
        }
        Ok(())
    }
}
