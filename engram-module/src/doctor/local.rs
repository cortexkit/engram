use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

use cortexkit_doctor::{
    module::CheckError, EvidenceValue, Finding, FindingId, PathCategory, Severity,
};
use engram_core::{
    catalog::{self, CatalogError},
    catalog_placement::{self, FleetPlacement, MisplacedDescriptor, DESCRIPTOR_FILENAME},
};
use serde::de::IgnoredAny;
use zeroize::Zeroizing;

use super::{disk, evidence, path_evidence, report, summaries};

pub(super) const KEYSTORE: &str = "keystore.json";
const SETTINGS: &str = "engram.jsonc";
const SETTINGS_LIMIT: u64 = disk::MIB;
const CATALOG_LIMIT: u64 = 256 * 1024;
const KEYSTORE_LIMIT: u64 = 4 * disk::MIB;

pub(super) fn check_data(data: &Path, findings: &mut Vec<Finding>) -> Result<(), CheckError> {
    let keystore = data.join(KEYSTORE);
    if let Ok(Some(file)) = disk::open(&keystore) {
        // Only deserialize names from the top-level object. Neither the parser's
        // error nor bytes read from a value belong in a finding or in the logs.
        let mut bytes = Zeroizing::new(Vec::new());
        if disk::read_limited(file, &mut bytes, KEYSTORE_LIMIT).is_ok() {
            if let Ok(fields) =
                serde_json::from_slice::<std::collections::BTreeMap<String, IgnoredAny>>(&bytes)
            {
                let members = crate::keystore::SECRET_FIELDS
                    .into_iter()
                    .filter(|name| fields.contains_key(*name))
                    .map(|name| evidence(name, EvidenceValue::Code(name.into())))
                    .collect::<Result<Vec<_>, _>>()?;
                if !members.is_empty() {
                    findings.push(report(
                        "keys.on_disk",
                        Severity::Error,
                        summaries::KEYS_ON_DISK,
                        members,
                    )?);
                }
            }
        }
    }
    let erasure = crate::keystore::erasure_path(&keystore);
    if disk::exists(&erasure).map_err(|_| CheckError)? {
        findings.push(report(
            "unenroll.unfinished",
            Severity::Warning,
            summaries::UNENROLL_UNFINISHED,
            vec![path_evidence("marker_file", PathCategory::Data, &erasure)?],
        )?);
    }
    let mut leftovers = Vec::new();
    for (name, field) in [
        ("restore", "restore_dir"),
        ("restore-backups", "restore_backups_dir"),
    ] {
        let path = data.join(name);
        if disk::directory(&path)
            && fs::read_dir(&path)
                .map_err(|_| CheckError)?
                .next()
                .is_some()
        {
            leftovers.push(path_evidence(field, PathCategory::Data, &path)?);
        }
    }
    if !leftovers.is_empty() {
        findings.push(report(
            "restore.leftovers",
            Severity::Warning,
            summaries::RESTORE_INTERRUPTED,
            leftovers,
        )?);
    }
    Ok(())
}

pub(super) fn check_settings(config: &Path, findings: &mut Vec<Finding>) -> Result<(), CheckError> {
    let path = config.join(SETTINGS);
    let invalid = match disk::open(&path) {
        Ok(None) => return Ok(()),
        Ok(Some(file)) => {
            let mut bytes = Zeroizing::new(Vec::new());
            match disk::read_limited(file, &mut bytes, SETTINGS_LIMIT) {
                Ok(()) => {
                    crate::settings::doctor_validate_user_file(&bytes, &path.to_string_lossy())
                        .err()
                        .map(|setting| ("invalid_setting", setting))
                }
                Err(_) => Some(("unreadable_file", String::new())),
            }
        }
        Err(_) => Some(("unreadable_file", String::new())),
    };
    if let Some((reason, setting)) = invalid {
        let mut details = vec![
            path_evidence("settings_file", PathCategory::Config, &path)?,
            evidence("reason", EvidenceValue::Code(reason.into()))?,
        ];
        if !setting.is_empty() {
            let redacted = cortexkit_doctor::redact_secrets(&setting);
            let setting: String = redacted.chars().take(64).collect();
            details.push(evidence("setting", EvidenceValue::Ref(setting))?);
        }
        findings.push(report(
            "settings.invalid",
            Severity::Error,
            summaries::SETTINGS_INVALID,
            details,
        )?);
    }
    Ok(())
}

enum Catalog {
    Valid(String),
    Rejected(&'static str),
}

fn read_catalog(dir: &Path) -> Option<Catalog> {
    let file = match disk::open(&dir.join(DESCRIPTOR_FILENAME)) {
        Ok(Some(file)) => file,
        Ok(None) => return None,
        Err(_) => return Some(Catalog::Rejected("unreadable_descriptor")),
    };
    let mut bytes = Vec::new();
    if disk::read_limited(file, &mut bytes, CATALOG_LIMIT).is_err() {
        return Some(Catalog::Rejected("unreadable_descriptor"));
    }
    let Ok(json) = std::str::from_utf8(&bytes) else {
        return Some(Catalog::Rejected("malformed_descriptor"));
    };
    Some(match catalog::plan(json) {
        Ok(plan) => Catalog::Valid(plan.module_id),
        Err(error) => Catalog::Rejected(match error {
            CatalogError::UnsupportedSchema(_) => "unsupported_schema",
            CatalogError::Malformed(_) => "malformed_descriptor",
            CatalogError::InvalidEntryOwner { .. } => "invalid_entry_owner",
            CatalogError::ReservedModuleId(_) => "reserved_module_id",
            CatalogError::PathEscape(_) => "path_escapes_root",
            CatalogError::MissingExportContract(_) => "missing_export_contract",
            CatalogError::MissingMechanism(_) => "missing_mechanism",
            CatalogError::MissingExclusionReason(_) => "missing_exclusion_reason",
            CatalogError::InvalidPortableEntryId(_) => "invalid_portable_entry_id",
            CatalogError::PortableEntryIdCollision { .. } => "portable_entry_id_collision",
            CatalogError::InvalidExcludeTables { .. } => "invalid_exclude_tables",
            CatalogError::InvalidCapture { .. } => "invalid_capture",
        }),
    })
}

pub(super) fn check_catalogs(fleet: &Path, findings: &mut Vec<Finding>) -> Result<(), CheckError> {
    let started = std::time::Instant::now();
    let mut checked: Vec<(PathBuf, String, Catalog)> = Vec::new();
    for dir in disk::children(fleet, 256).map_err(|_| CheckError)? {
        if started.elapsed() > std::time::Duration::from_secs(8) {
            return Err(CheckError);
        }
        // Backups can discover modules through aliases. This offline scan
        // skips links because they may lead outside the configured data home.
        if disk::directory(&dir) {
            if let Some(outcome) = read_catalog(&dir) {
                let name = dir
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned();
                checked.push((dir, name, outcome));
            }
        }
    }
    let enrolled = checked
        .iter()
        .filter_map(|(_, name, catalog)| match catalog {
            Catalog::Valid(claimed) if claimed == name => Some(name.clone()),
            _ => None,
        })
        .collect();
    let mut ids = BTreeSet::new();
    for (dir, name, outcome) in checked {
        if name == crate::DEFAULT_MODULE_ID {
            continue;
        }
        let reason = match outcome {
            Catalog::Rejected(reason) => reason,
            Catalog::Valid(claimed_module_id) if claimed_module_id != name => {
                match catalog_placement::settle_over_fleet(
                    &MisplacedDescriptor {
                        directory: name.clone(),
                        claimed_module_id,
                    },
                    &enrolled,
                ) {
                    FleetPlacement::SkippedCopy { .. } => continue,
                    FleetPlacement::Fatal { .. } => "module_id_mismatch",
                }
            }
            Catalog::Valid(_) => continue,
        };
        let mut id = format!("catalog.rejected.{name}");
        if FindingId::new(&id).is_err() || ids.contains(&id) {
            let hash =
                blake3::hash(dir.file_name().unwrap_or_default().as_encoded_bytes()).to_hex();
            id = format!("catalog.rejected.{}", &hash[..12]);
        }
        if !ids.insert(id.clone()) {
            return Err(CheckError);
        }
        findings.push(report(
            &id,
            Severity::Warning,
            summaries::CATALOG_REJECTED,
            vec![
                path_evidence("module_dir", PathCategory::Data, &dir)?,
                evidence("reason", EvidenceValue::Code(reason.into()))?,
            ],
        )?);
    }
    Ok(())
}
