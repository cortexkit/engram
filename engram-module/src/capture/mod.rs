mod after_purge;
mod backup_source;
pub(crate) mod dedup;
pub(crate) mod manifest;
pub(crate) mod page_maps;
mod private_paths;
pub(crate) mod project;
pub(crate) mod published_base;
pub(crate) mod restored_base;
pub(crate) mod run;
pub(crate) mod scheduler;
pub(crate) mod set_aside;
pub(crate) mod space;

pub(crate) use dedup::*;
pub(crate) use manifest::*;
pub(crate) use page_maps::*;
pub(crate) use published_base::*;
#[cfg(test)]
pub(crate) use run::*;
pub(crate) use scheduler::*;

#[cfg(test)]
mod tests;

fn discover_for_backup(
    data_home: &std::path::Path,
    admission: &crate::restore_runtime::confirmed::BackupAdmission,
) -> crate::fleet::FleetDiscovery {
    crate::fleet::discover_except(data_home, |name| {
        !admission.half_placed.is_empty()
            && admission.half_placed.contains(
                &engram_core::path_identity::filesystem_path_comparison_key(name),
            )
    })
}
