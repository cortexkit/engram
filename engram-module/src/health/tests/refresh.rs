use crate::*;

#[cfg(test)]
mod health_refresh_race_tests {
    use super::*;
    #[test]
    fn health_refresh_keeps_publish_event_arriving_during_read() {
        let _kdf_slot = crate::test_support::kdf();
        let old = PublishHealth {
            in_flight: true,
            generation: Some(1),
            claimed_batches: 1,
            ..Default::default()
        };
        let newer = PublishHealth {
            claimed_batches: 2,
            ..old
        };
        let cache = std::sync::RwLock::new(HealthSnapshot {
            publish: newer,
            ..Default::default()
        });
        install_health_refresh(
            &cache,
            old,
            None,
            HealthSnapshot {
                publish: old,
                ..Default::default()
            },
        );
        assert_eq!(cache.read().unwrap().publish, newer);
    }
}
