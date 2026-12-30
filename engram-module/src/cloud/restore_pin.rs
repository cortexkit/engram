//! Ownership and renewal of cloud restore pins.

use super::*;

impl CloudRestorePin {
    pub fn acquire_generation(
        target: CloudTarget,
        account_id: [u8; 16],
        device: [u8; 16],
        rank: u64,
    ) -> Result<Self, CloudError> {
        let pin = Self::unset(target, account_id, device, rank);
        pin.set(false)?;
        Ok(pin)
    }

    /// A pin that ends at `expires_at`, as if the computer had slept since its
    /// last renewal.
    #[cfg(test)]
    pub(crate) fn acquire_until(
        target: CloudTarget,
        account_id: [u8; 16],
        device: [u8; 16],
        rank: u64,
        expires_at: u64,
    ) -> Result<Self, CloudError> {
        let pin = Self::unset(target.clone(), account_id, device, rank);
        target.restore_pin_set(account_id, pin.pin_id, device, rank, expires_at)?;
        Ok(pin)
    }

    pub(super) fn unset(
        target: CloudTarget,
        account_id: [u8; 16],
        device: [u8; 16],
        rank: u64,
    ) -> Self {
        let mut pin_id = [0u8; 16];
        getrandom::getrandom(&mut pin_id).expect("OS CSPRNG");
        Self::with_identity(target, account_id, device, rank, pin_id, false)
    }

    /// Reopen a run pin without assigning it a new identity or releasing it
    /// when the process exits. Its owner releases it on confirmed completion.
    pub(crate) fn from_run(
        target: CloudTarget,
        account_id: [u8; 16],
        device: [u8; 16],
        rank: u64,
        pin_id: [u8; 16],
    ) -> Self {
        Self::with_identity(target, account_id, device, rank, pin_id, true)
    }

    fn with_identity(
        target: CloudTarget,
        account_id: [u8; 16],
        device: [u8; 16],
        rank: u64,
        pin_id: [u8; 16],
        durable: bool,
    ) -> Self {
        Self {
            released: std::sync::Arc::new(RestorePinRelease {
                target: Some(target),
                account_id,
                pin_id,
                finished: std::sync::atomic::AtomicBool::new(false),
                on_drop: !durable,
            }),
            account_id,
            device,
            rank,
            pin_id,
            last_renewed: std::sync::Arc::new(std::sync::Mutex::new(None)),
        }
    }

    pub fn ensure_valid(&self) -> Result<(), CloudError> {
        if self
            .released
            .finished
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(CloudError::Http("restore pin was released".into()));
        }
        self.set(true)
    }

    pub(crate) fn renewal_due(&self) -> bool {
        let last = self.last_renewed.lock().expect("restore pin mutex");
        restore_pin_renew_due(*last, PinRenewal::now())
    }

    fn set(&self, renew: bool) -> Result<(), CloudError> {
        let mut last = self.last_renewed.lock().expect("restore pin mutex");
        // Read before the request: its answer may take a while, and the pin
        // ends counted from here.
        let now = PinRenewal::now();
        if renew && !restore_pin_renew_due(*last, now) {
            return Ok(());
        }
        let expires_at = now.wall_ms.saturating_add(RESTORE_PIN_TTL_MS);
        let target = self
            .released
            .target
            .as_ref()
            .expect("live restore pin target");
        let renewed = renew
            && match target.restore_pin_renew(self.account_id, self.pin_id, expires_at) {
                Ok(()) => true,
                // A restart or a clock adjustment can ask for the same or
                // earlier deadline. For a durable run, a definite answer
                // that the unexpired pin already holds is sufficient.
                Err(CloudError::Rejected(409, body))
                    if !self.released.on_drop
                        && typed_refusal_code(&body).as_deref()
                            == Some("pin_expiry_not_advanced") =>
                {
                    true
                }
                // It ran out while the computer slept. The cloud sets it again
                // unless the backup is gone. If only some entries of the backup
                // are kept there, it holds just those, so another entry can
                // turn out to be missing later, when its data is read.
                Err(error) if self.released.on_drop && restore_pin_ran_out(&error) => false,
                Err(error) => return Err(error),
            };
        if !renewed {
            target.restore_pin_set(
                self.account_id,
                self.pin_id,
                self.device,
                self.rank,
                expires_at,
            )?;
        }
        *last = Some(now);
        Ok(())
    }
}

impl Drop for RestorePinRelease {
    fn drop(&mut self) {
        // Arc drops its payload exactly once, including concurrent final drops.
        // HTTP runs on a detached thread because Drop may run on an async worker.
        self.finished
            .store(true, std::sync::atomic::Ordering::Release);
        if !self.on_drop {
            return;
        }
        let Some(target) = self.target.take() else {
            return;
        };
        let account_id = self.account_id;
        let pin_id = self.pin_id;
        if let Err(error) = std::thread::Builder::new()
            .name("engram-pin-release".into())
            .spawn(move || {
                crate::thread_protection::protect_current_thread("restore pin release");
                if let Err(error) = target.restore_pin_release_on_drop(account_id, pin_id) {
                    tracing::warn!(
                        error = ?error,
                        "could not end the hold on cloud data after a restore; the hold ends by \
                        itself"
                    );
                }
            })
        {
            tracing::warn!(
                error = %error,
                "could not end the hold on cloud data after a restore; the hold ends by itself"
            );
        }
    }
}
