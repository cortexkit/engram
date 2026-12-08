//! Local lease-state reducer used by the daemon's device-lease and container driver.
//!
//! Lease possession and publication permission are separate axes. The reducer
//! owns no cloud storage or wire format and has no clock or network side effects.
//! Its effects describe what the driver must persist before a network action.

/// Maximum server-issued session lease lifetime.
pub const LEASE_TTL_MS: u64 = 300_000;

/// Renewal cadence for a full device grant. Legacy Workers issue one-minute
/// grants; keep their original one-third cadence until a longer grant arrives.
pub const fn device_renewal_interval_ms(lifetime_ms: u64) -> u64 {
    if lifetime_ms >= LEASE_TTL_MS {
        120_000
    } else {
        lifetime_ms / 3
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseState {
    Inactive,
    Active,
    Uncertain,
    LocalOnly,
    Handoff,
    TakeoverVerify,
    Ambiguous,
    AcquireAmbiguous,
    Parked,
    Forked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PubOk {
    Ok,
    QuotaBlocked,
    EntitlementBlocked,
    CorruptParked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CasOutcome {
    Committed,
    NotCommitted,
    ForeignHead,
}

/// Observation returned by the signed session read after an acquire timeout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcquireObservation {
    pub current_term: u64,
    pub current_acquire_id: Option<[u8; 16]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcquireDecision {
    Landed { term: u64 },
    RetrySame,
    Superseded,
    ReadUnknown,
}

/// The four-way acquire reconciliation table.  The module feeds signed-read
/// observations into this function; it never infers an outcome from a
/// transport error or from its wall clock.
pub fn reconcile_acquire(
    expected_term: u64,
    acquire_id: [u8; 16],
    observation: Option<AcquireObservation>,
) -> AcquireDecision {
    let Some(observation) = observation else {
        return AcquireDecision::ReadUnknown;
    };
    if observation.current_acquire_id == Some(acquire_id)
        && observation.current_term > expected_term
    {
        return AcquireDecision::Landed {
            term: observation.current_term,
        };
    }
    if observation.current_term == expected_term {
        return AcquireDecision::RetrySame;
    }
    if observation.current_term > expected_term {
        return AcquireDecision::Superseded;
    }
    AcquireDecision::ReadUnknown
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseEvent {
    AcquireRequested,
    AcquireSucceeded {
        term: u64,
    },
    AcquireTimedOut,
    AcquireLanded {
        term: u64,
    },
    AcquireStillCurrent,
    AcquireSuperseded,
    RenewalHalfTtl,
    RenewalAcknowledged {
        term: u64,
        same_holder: bool,
        unexpired: bool,
    },
    RenewalTtlElapsed,
    ReleaseRequested,
    FinalCasSucceeded,
    FinalCasTimedOut,
    /// Signed readback after a failed release shows this device still holds
    /// the container at its term with a live lease: nothing was released, so
    /// the writer keeps the lease it already had.
    ReleaseNotLanded,
    ReleaseCouldNotLandBeforeExpiry,
    TokenCasTimedOut,
    CasReconciled {
        outcome: CasOutcome,
    },
    CasConflict,
    TakeoverVerified,
    TakeoverVerificationFailed,
    OperatorRepair,
    OperatorRetry,
    OperatorAbandon,
    ForkMaterialized,
    PublicationQuotaBlocked,
    PublicationEntitlementBlocked,
    PublicationCorruptParked,
    PublicationCleared,
}

/// Descriptive transition obligations, not execution acknowledgements: the
/// client driver performs the RPCs and persistence explicitly for each phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseEffect {
    Persist,
    BeginAcquire,
    ReconcileAcquire,
    BeginRenewal,
    BeginFinalCas,
    ReconcileTokenCas,
    StopHeartbeats,
    SurfaceFork,
    SurfaceCorruption,
    SurfaceTransient,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientState {
    pub lease: LeaseState,
    pub pub_ok: PubOk,
    pub term: u64,
    pub base_token_hash: [u8; 32],
    pub pending_before_ambiguous: Option<LeaseState>,
}

impl Default for ClientState {
    fn default() -> Self {
        Self {
            lease: LeaseState::Inactive,
            pub_ok: PubOk::Ok,
            term: 0,
            base_token_hash: [0; 32],
            pending_before_ambiguous: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transition {
    pub state: ClientState,
    pub effects: Vec<LeaseEffect>,
}

impl Transition {
    fn unchanged(state: ClientState) -> Self {
        Self {
            state,
            effects: Vec::new(),
        }
    }

    fn changed(mut state: ClientState, lease: LeaseState, effects: &[LeaseEffect]) -> Self {
        let changed = state.lease != lease;
        state.lease = lease;
        let mut output = Vec::with_capacity(effects.len() + 1);
        output.extend_from_slice(effects);
        if (changed || effects.contains(&LeaseEffect::Persist))
            && !output.contains(&LeaseEffect::Persist)
        {
            output.push(LeaseEffect::Persist);
        }
        Self {
            state,
            effects: output,
        }
    }
}

/// Apply one protocol event.  Every event and every durable state has an
/// explicit arm; unsupported combinations are safe no-ops rather than
/// implicit state changes.
#[allow(clippy::needless_return)]
pub fn transition(mut state: ClientState, event: LeaseEvent) -> Transition {
    match event {
        LeaseEvent::PublicationQuotaBlocked => {
            state.pub_ok = PubOk::QuotaBlocked;
            return Transition::changed(state, state.lease, &[LeaseEffect::Persist]);
        }
        LeaseEvent::PublicationEntitlementBlocked => {
            state.pub_ok = PubOk::EntitlementBlocked;
            return Transition::changed(state, state.lease, &[LeaseEffect::Persist]);
        }
        LeaseEvent::PublicationCorruptParked => {
            state.pub_ok = PubOk::CorruptParked;
            return Transition::changed(
                state,
                state.lease,
                &[LeaseEffect::SurfaceCorruption, LeaseEffect::Persist],
            );
        }
        LeaseEvent::PublicationCleared => {
            state.pub_ok = PubOk::Ok;
            return Transition::changed(state, state.lease, &[LeaseEffect::Persist]);
        }
        LeaseEvent::AcquireRequested => {
            let old = state.lease;
            return match old {
                LeaseState::Inactive | LeaseState::LocalOnly => {
                    state.pending_before_ambiguous = None;
                    Transition::changed(
                        state,
                        LeaseState::TakeoverVerify,
                        &[LeaseEffect::BeginAcquire],
                    )
                }
                LeaseState::Active
                | LeaseState::Uncertain
                | LeaseState::Handoff
                | LeaseState::TakeoverVerify
                | LeaseState::Ambiguous
                | LeaseState::AcquireAmbiguous
                | LeaseState::Parked
                | LeaseState::Forked => Transition::unchanged(state),
            };
        }
        LeaseEvent::AcquireSucceeded { term } | LeaseEvent::AcquireLanded { term } => {
            return match state.lease {
                LeaseState::AcquireAmbiguous => {
                    state.term = term;
                    Transition::changed(state, LeaseState::TakeoverVerify, &[LeaseEffect::Persist])
                }
                LeaseState::TakeoverVerify => {
                    state.term = term;
                    Transition::changed(state, LeaseState::TakeoverVerify, &[LeaseEffect::Persist])
                }
                LeaseState::Inactive
                | LeaseState::Active
                | LeaseState::Uncertain
                | LeaseState::LocalOnly
                | LeaseState::Handoff
                | LeaseState::Ambiguous
                | LeaseState::Parked
                | LeaseState::Forked => Transition::unchanged(state),
            };
        }
        LeaseEvent::AcquireTimedOut => {
            return match state.lease {
                LeaseState::AcquireAmbiguous => Transition::changed(
                    state,
                    LeaseState::AcquireAmbiguous,
                    &[LeaseEffect::ReconcileAcquire],
                ),
                LeaseState::TakeoverVerify => Transition::changed(
                    state,
                    LeaseState::AcquireAmbiguous,
                    &[LeaseEffect::ReconcileAcquire],
                ),
                LeaseState::Inactive
                | LeaseState::Active
                | LeaseState::Uncertain
                | LeaseState::LocalOnly
                | LeaseState::Handoff
                | LeaseState::Ambiguous
                | LeaseState::Parked
                | LeaseState::Forked => Transition::unchanged(state),
            };
        }
        LeaseEvent::AcquireStillCurrent => {
            return match state.lease {
                LeaseState::AcquireAmbiguous => {
                    Transition::changed(state, LeaseState::TakeoverVerify, &[LeaseEffect::Persist])
                }
                LeaseState::Inactive
                | LeaseState::Active
                | LeaseState::Uncertain
                | LeaseState::LocalOnly
                | LeaseState::Handoff
                | LeaseState::TakeoverVerify
                | LeaseState::Ambiguous
                | LeaseState::Parked
                | LeaseState::Forked => Transition::unchanged(state),
            };
        }
        LeaseEvent::AcquireSuperseded => {
            return match state.lease {
                LeaseState::AcquireAmbiguous | LeaseState::TakeoverVerify => {
                    // A competing acquire proves only that this lease was lost;
                    // no token CAS has supplied evidence of divergent history.
                    Transition::changed(state, LeaseState::LocalOnly, &[])
                }
                LeaseState::Inactive
                | LeaseState::Active
                | LeaseState::Uncertain
                | LeaseState::LocalOnly
                | LeaseState::Handoff
                | LeaseState::Ambiguous
                | LeaseState::Parked
                | LeaseState::Forked => Transition::unchanged(state),
            };
        }
        LeaseEvent::RenewalHalfTtl => {
            return match state.lease {
                LeaseState::Active => {
                    Transition::changed(state, LeaseState::Uncertain, &[LeaseEffect::BeginRenewal])
                }
                LeaseState::Inactive
                | LeaseState::Uncertain
                | LeaseState::LocalOnly
                | LeaseState::Handoff
                | LeaseState::TakeoverVerify
                | LeaseState::Ambiguous
                | LeaseState::AcquireAmbiguous
                | LeaseState::Parked
                | LeaseState::Forked => Transition::unchanged(state),
            };
        }
        LeaseEvent::RenewalAcknowledged {
            term,
            same_holder,
            unexpired,
        } => {
            return match state.lease {
                LeaseState::Uncertain if same_holder && unexpired && term == state.term => {
                    Transition::changed(state, LeaseState::Active, &[])
                }
                LeaseState::Inactive
                | LeaseState::Active
                | LeaseState::LocalOnly
                | LeaseState::Handoff
                | LeaseState::TakeoverVerify
                | LeaseState::Ambiguous
                | LeaseState::AcquireAmbiguous
                | LeaseState::Parked
                | LeaseState::Forked
                | LeaseState::Uncertain => Transition::unchanged(state),
            };
        }
        LeaseEvent::RenewalTtlElapsed => {
            return match state.lease {
                LeaseState::Uncertain => Transition::changed(state, LeaseState::LocalOnly, &[]),
                LeaseState::Inactive
                | LeaseState::Active
                | LeaseState::LocalOnly
                | LeaseState::Handoff
                | LeaseState::TakeoverVerify
                | LeaseState::Ambiguous
                | LeaseState::AcquireAmbiguous
                | LeaseState::Parked
                | LeaseState::Forked => Transition::unchanged(state),
            };
        }
        LeaseEvent::ReleaseRequested => {
            return match state.lease {
                LeaseState::Active => {
                    Transition::changed(state, LeaseState::Handoff, &[LeaseEffect::BeginFinalCas])
                }
                LeaseState::Inactive
                | LeaseState::Uncertain
                | LeaseState::LocalOnly
                | LeaseState::Handoff
                | LeaseState::TakeoverVerify
                | LeaseState::Ambiguous
                | LeaseState::AcquireAmbiguous
                | LeaseState::Parked
                | LeaseState::Forked => Transition::unchanged(state),
            };
        }
        LeaseEvent::FinalCasSucceeded => {
            return match state.lease {
                LeaseState::Handoff => Transition::changed(state, LeaseState::Inactive, &[]),
                LeaseState::Inactive
                | LeaseState::Active
                | LeaseState::Uncertain
                | LeaseState::LocalOnly
                | LeaseState::TakeoverVerify
                | LeaseState::Ambiguous
                | LeaseState::AcquireAmbiguous
                | LeaseState::Parked
                | LeaseState::Forked => Transition::unchanged(state),
            };
        }
        LeaseEvent::FinalCasTimedOut => {
            return match state.lease {
                LeaseState::Handoff => {
                    state.pending_before_ambiguous = Some(LeaseState::Handoff);
                    Transition::changed(
                        state,
                        LeaseState::Ambiguous,
                        &[LeaseEffect::ReconcileTokenCas],
                    )
                }
                LeaseState::Inactive
                | LeaseState::Active
                | LeaseState::Uncertain
                | LeaseState::LocalOnly
                | LeaseState::TakeoverVerify
                | LeaseState::Ambiguous
                | LeaseState::AcquireAmbiguous
                | LeaseState::Parked
                | LeaseState::Forked => Transition::unchanged(state),
            };
        }
        LeaseEvent::ReleaseNotLanded => {
            return match state.lease {
                LeaseState::Handoff => Transition::changed(state, LeaseState::Active, &[]),
                LeaseState::Inactive
                | LeaseState::Active
                | LeaseState::Uncertain
                | LeaseState::LocalOnly
                | LeaseState::TakeoverVerify
                | LeaseState::Ambiguous
                | LeaseState::AcquireAmbiguous
                | LeaseState::Parked
                | LeaseState::Forked => Transition::unchanged(state),
            };
        }
        LeaseEvent::ReleaseCouldNotLandBeforeExpiry => {
            return match state.lease {
                LeaseState::Handoff => Transition::changed(state, LeaseState::LocalOnly, &[]),
                LeaseState::Inactive
                | LeaseState::Active
                | LeaseState::Uncertain
                | LeaseState::LocalOnly
                | LeaseState::TakeoverVerify
                | LeaseState::Ambiguous
                | LeaseState::AcquireAmbiguous
                | LeaseState::Parked
                | LeaseState::Forked => Transition::unchanged(state),
            };
        }
        LeaseEvent::TokenCasTimedOut => {
            return match state.lease {
                LeaseState::Active
                | LeaseState::Uncertain
                | LeaseState::LocalOnly
                | LeaseState::Handoff
                | LeaseState::AcquireAmbiguous
                | LeaseState::TakeoverVerify => {
                    state.pending_before_ambiguous = Some(state.lease);
                    Transition::changed(
                        state,
                        LeaseState::Ambiguous,
                        &[LeaseEffect::ReconcileTokenCas],
                    )
                }
                LeaseState::Inactive
                | LeaseState::Ambiguous
                | LeaseState::Parked
                | LeaseState::Forked => Transition::unchanged(state),
            };
        }
        LeaseEvent::CasReconciled { outcome } => {
            return match state.lease {
                LeaseState::Ambiguous => match outcome {
                    CasOutcome::Committed | CasOutcome::NotCommitted => {
                        let prior = state
                            .pending_before_ambiguous
                            .unwrap_or(LeaseState::Inactive);
                        state.pending_before_ambiguous = None;
                        Transition::changed(state, prior, &[])
                    }
                    CasOutcome::ForeignHead => {
                        Transition::changed(state, LeaseState::Forked, &[LeaseEffect::SurfaceFork])
                    }
                },
                LeaseState::Inactive
                | LeaseState::Active
                | LeaseState::Uncertain
                | LeaseState::LocalOnly
                | LeaseState::Handoff
                | LeaseState::TakeoverVerify
                | LeaseState::AcquireAmbiguous
                | LeaseState::Parked
                | LeaseState::Forked => Transition::unchanged(state),
            };
        }
        LeaseEvent::CasConflict => {
            return match state.lease {
                LeaseState::Active
                | LeaseState::Uncertain
                | LeaseState::LocalOnly
                | LeaseState::Handoff
                | LeaseState::Ambiguous => {
                    Transition::changed(state, LeaseState::Forked, &[LeaseEffect::SurfaceFork])
                }
                LeaseState::Inactive
                | LeaseState::TakeoverVerify
                | LeaseState::AcquireAmbiguous
                | LeaseState::Parked
                | LeaseState::Forked => Transition::unchanged(state),
            };
        }
        LeaseEvent::TakeoverVerified => {
            return match state.lease {
                LeaseState::TakeoverVerify => Transition::changed(state, LeaseState::Active, &[]),
                LeaseState::Inactive
                | LeaseState::Active
                | LeaseState::Uncertain
                | LeaseState::LocalOnly
                | LeaseState::Handoff
                | LeaseState::Ambiguous
                | LeaseState::AcquireAmbiguous
                | LeaseState::Parked
                | LeaseState::Forked => Transition::unchanged(state),
            };
        }
        LeaseEvent::TakeoverVerificationFailed => {
            return match state.lease {
                LeaseState::TakeoverVerify => Transition::changed(
                    state,
                    LeaseState::Parked,
                    &[LeaseEffect::SurfaceCorruption, LeaseEffect::StopHeartbeats],
                ),
                LeaseState::Inactive
                | LeaseState::Active
                | LeaseState::Uncertain
                | LeaseState::LocalOnly
                | LeaseState::Handoff
                | LeaseState::Ambiguous
                | LeaseState::AcquireAmbiguous
                | LeaseState::Parked
                | LeaseState::Forked => Transition::unchanged(state),
            };
        }
        LeaseEvent::OperatorRepair | LeaseEvent::OperatorAbandon => {
            return match state.lease {
                LeaseState::Parked => Transition::changed(state, LeaseState::Inactive, &[]),
                LeaseState::Inactive
                | LeaseState::Active
                | LeaseState::Uncertain
                | LeaseState::LocalOnly
                | LeaseState::Handoff
                | LeaseState::TakeoverVerify
                | LeaseState::Ambiguous
                | LeaseState::AcquireAmbiguous
                | LeaseState::Forked => Transition::unchanged(state),
            };
        }
        LeaseEvent::OperatorRetry => {
            return match state.lease {
                LeaseState::Parked => Transition::changed(
                    state,
                    LeaseState::TakeoverVerify,
                    &[LeaseEffect::BeginAcquire],
                ),
                LeaseState::Inactive
                | LeaseState::Active
                | LeaseState::Uncertain
                | LeaseState::LocalOnly
                | LeaseState::Handoff
                | LeaseState::TakeoverVerify
                | LeaseState::Ambiguous
                | LeaseState::AcquireAmbiguous
                | LeaseState::Forked => Transition::unchanged(state),
            };
        }
        LeaseEvent::ForkMaterialized => {
            return match state.lease {
                LeaseState::Forked => Transition::changed(state, LeaseState::Inactive, &[]),
                LeaseState::Inactive
                | LeaseState::Active
                | LeaseState::Uncertain
                | LeaseState::LocalOnly
                | LeaseState::Handoff
                | LeaseState::TakeoverVerify
                | LeaseState::Ambiguous
                | LeaseState::AcquireAmbiguous
                | LeaseState::Parked => Transition::unchanged(state),
            };
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TurnClassification {
    pub term: u64,
    pub base_token_hash: [u8; 32],
    pub cloud_durable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnAdmission {
    Admit(TurnClassification),
    Refuse,
}

pub fn classify_turn(state: ClientState) -> TurnAdmission {
    match state.lease {
        LeaseState::Active => TurnAdmission::Admit(TurnClassification {
            term: state.term,
            base_token_hash: state.base_token_hash,
            cloud_durable: matches!(state.pub_ok, PubOk::Ok),
        }),
        LeaseState::Uncertain
        | LeaseState::LocalOnly
        | LeaseState::Ambiguous
        | LeaseState::AcquireAmbiguous
        | LeaseState::Forked => TurnAdmission::Admit(TurnClassification {
            term: state.term,
            base_token_hash: state.base_token_hash,
            cloud_durable: false,
        }),
        LeaseState::Inactive
        | LeaseState::Handoff
        | LeaseState::TakeoverVerify
        | LeaseState::Parked => TurnAdmission::Refuse,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acquiring_new_term_requests_persistence() {
        let result = transition(
            ClientState {
                lease: LeaseState::TakeoverVerify,
                ..ClientState::default()
            },
            LeaseEvent::AcquireSucceeded { term: 2 },
        );
        assert!(result.effects.contains(&LeaseEffect::Persist));
    }

    #[test]
    fn superseded_acquire_is_not_evidence_of_a_fork() {
        let state = ClientState {
            lease: LeaseState::AcquireAmbiguous,
            ..ClientState::default()
        };
        let transition = transition(state, LeaseEvent::AcquireSuperseded);
        assert_ne!(transition.state.lease, LeaseState::Forked);
        assert!(!transition.effects.contains(&LeaseEffect::SurfaceFork));
    }

    #[test]
    fn acquire_reconciliation_has_four_total_outcomes() {
        let id = [7; 16];
        assert_eq!(
            reconcile_acquire(
                3,
                id,
                Some(AcquireObservation {
                    current_term: 4,
                    current_acquire_id: Some(id)
                })
            ),
            AcquireDecision::Landed { term: 4 }
        );
        assert_eq!(
            reconcile_acquire(
                3,
                id,
                Some(AcquireObservation {
                    current_term: 3,
                    current_acquire_id: None
                })
            ),
            AcquireDecision::RetrySame
        );
        assert_eq!(
            reconcile_acquire(
                3,
                id,
                Some(AcquireObservation {
                    current_term: 5,
                    current_acquire_id: Some([8; 16])
                })
            ),
            AcquireDecision::Superseded
        );
        assert_eq!(reconcile_acquire(3, id, None), AcquireDecision::ReadUnknown);
    }

    #[test]
    fn every_admission_axis_is_independent() {
        let base = ClientState {
            lease: LeaseState::Active,
            term: 7,
            base_token_hash: [3; 32],
            ..ClientState::default()
        };
        assert!(matches!(
            classify_turn(base),
            TurnAdmission::Admit(TurnClassification {
                cloud_durable: true,
                ..
            })
        ));
        let blocked = transition(base, LeaseEvent::PublicationQuotaBlocked).state;
        assert!(matches!(
            classify_turn(blocked),
            TurnAdmission::Admit(TurnClassification {
                cloud_durable: false,
                ..
            })
        ));
        assert_eq!(blocked.lease, LeaseState::Active);
    }

    #[test]
    fn lost_acquire_cannot_fork_self() {
        let state = ClientState::default();
        let state = transition(state, LeaseEvent::AcquireRequested).state;
        assert_eq!(state.lease, LeaseState::TakeoverVerify);
        let state = transition(state, LeaseEvent::AcquireTimedOut).state;
        assert_eq!(state.lease, LeaseState::AcquireAmbiguous);
        let state = transition(state, LeaseEvent::AcquireLanded { term: 2 }).state;
        assert_eq!(state.lease, LeaseState::TakeoverVerify);
        assert_eq!(
            transition(state, LeaseEvent::TakeoverVerified).state.lease,
            LeaseState::Active
        );
    }
}
