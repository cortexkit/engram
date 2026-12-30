use crate::keystore::KeystoreFile;
use std::{collections::BTreeMap, path::PathBuf, sync::Mutex};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Stage {
    ResetRecorded,
    ResetLanded,
    LostComputers,
    BootstrapInstalled,
    AccountsPruned,
    OperationalKeyPrepared,
    RekeyRecorded,
    RekeyLanded,
    OperationalKeyInstalled,
    WitnessCleared,
}

static INTERRUPT: Mutex<BTreeMap<PathBuf, Stage>> = Mutex::new(BTreeMap::new());

pub(crate) fn at(kf: &KeystoreFile, stage: Stage) {
    assert!(INTERRUPT
        .lock()
        .unwrap()
        .insert(kf.data_dir(), stage)
        .is_none());
}

pub(crate) fn assert_reached(kf: &KeystoreFile) {
    assert!(
        !INTERRUPT.lock().unwrap().contains_key(&kf.data_dir()),
        "recovery did not reach the interrupted write"
    );
}

pub(in crate::enrollment) fn after(
    kf: &KeystoreFile,
    stage: Stage,
) -> Result<(), (String, String)> {
    let dir = kf.data_dir();
    let mut interrupt = INTERRUPT.lock().unwrap();
    if interrupt.get(&dir) == Some(&stage) {
        interrupt.remove(&dir);
        return Err((
            "test_recovery_interrupted".into(),
            "Recovery was interrupted at a durable write.".into(),
        ));
    }
    Ok(())
}
