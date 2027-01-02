//! Builds a damaged `store.db` anew from what can still be read.
//!
//! The library `cortexkit-store` reads the damaged file, says what is missing and puts
//! the new database in place. Only this program knows what a missing row means. That
//! is what this module holds:
//!
//! - [`tables`] gives every table a group.
//! - [`losses`] finds the chats that miss something.
//! - [`history`] computes again what follows exactly from what is left.
//! - [`chats`] and [`backups`] decide about the rest.
//! - [`guarded`] makes sure that nothing else has changed.
//!
//! Two things must never happen: two computers writing to one chat, and a chat that
//! loses a part without a word. So one doubt about a move, a deletion, a restore or a
//! key ends the repair, and the damaged database stays as it was.

mod backups;
mod chats;
mod guarded;
mod history;
mod indexes;
mod losses;
pub mod notices;
mod tables;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use cortexkit_store::{
    repair::{
        acknowledge_lost_commits, refusal, repair_sqlite, LostCommits, Missing, RepairEnd,
        RepairRefusal, RepairRules, RepairStep, Repaired, Settled, Steps, TableRule,
    },
    StoreError,
};
use cortexkit_store_types::StorageDescriptor;
use rusqlite::{Connection, Transaction};

pub use backups::NEWEST_BACKUP_UNKNOWN;
pub use chats::{CHAT_IS_BEING_MOVED, CLOUD_START_UNKNOWN};
pub(crate) use indexes::MIGRATION as INDEXES_MIGRATION;

/// The repair ended because a newer version of this program has changed the database.
/// Its tables may mean something that isn't known here.
pub const NEWER_DATABASE: &str = "newer_database";
/// The database is from a version whose chats this program can't judge.
pub const OLDER_DATABASE: &str = "older_database";
/// The repair ended because a rule couldn't be applied. That is a mistake of this
/// program or a value that can't be read, and never a decision about the loss.
pub const SETTLING_FAILED: &str = "settling_failed";

type Session = [u8; 16];

/// This computer in a backup account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnrolledComputer {
    pub account_id: [u8; 16],
    pub device: [u8; 16],
}

/// The newest uploaded backup, from the note that lies beside the database.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotedBackup {
    pub computer: EnrolledComputer,
    /// Its `device_seq`.
    pub number: u64,
}

/// What the rules have to know and the database doesn't say. When one of the two
/// can't be read, don't begin a repair.
#[derive(Clone, Copy, Debug, Default)]
pub struct Circumstances {
    /// `None` when this computer isn't in a backup account.
    pub enrolled: Option<EnrolledComputer>,
    /// `None` when there is no note.
    pub newest_backup: Option<NotedBackup>,
}

/// How many chats and backups a repair did something about. A chat is in one of the
/// first five, and possibly in `missing_earlier_part` as well.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Counts {
    /// Chats that missed something that followed exactly from what was left.
    pub restored: u64,
    /// Chats that only miss texts which the cloud has and the clean-up deletes as
    /// well.
    pub texts_in_cloud: u64,
    /// Chats with all their records, and nothing known about the cloud any more.
    /// They are compared with their copy there before somebody writes to them.
    pub compared_with_cloud: u64,
    /// Chats that now lie only in the cloud.
    pub only_in_cloud: u64,
    /// Chats without a copy in the cloud whose newest records are gone. The part that
    /// wrote them sends them again.
    pub sent_again: u64,
    /// Chats that miss an earlier part here, which was recorded for each.
    pub missing_earlier_part: u64,
    /// Backups that waited for their upload and were given up. The next one makes up
    /// for them.
    pub retired_backups: u64,
}

/// The names under which the library's report counts what was done. The report
/// outlives the process that made the repair, so the counts have to be in it. It
/// names no chat here.
type Field = fn(&mut Counts) -> &mut u64;
const KEPT: &[(&str, Field)] = &[
    ("chat restored exactly", |counts| &mut counts.restored),
    ("chat with texts in the cloud", |counts| {
        &mut counts.texts_in_cloud
    }),
    ("chat to compare with the cloud", |counts| {
        &mut counts.compared_with_cloud
    }),
    ("chat without an earlier part", |counts| {
        &mut counts.missing_earlier_part
    }),
];
const REMOVED: &[(&str, Field)] = &[
    ("chat only in the cloud", |counts| &mut counts.only_in_cloud),
    ("newest records of a chat", |counts| &mut counts.sent_again),
    ("waiting backup", |counts| &mut counts.retired_backups),
];

impl Counts {
    fn names(mut self, fields: &[(&str, Field)]) -> Vec<String> {
        let mut names = Vec::new();
        for (name, field) in fields {
            names.extend((0..*field(&mut self)).map(|_| (*name).to_owned()));
        }
        names
    }

    /// What the repair did about chats and backups, also from a report that a later
    /// start finds.
    pub fn of(report: &Repaired) -> Self {
        let mut counts = Self::default();
        let fields: BTreeMap<&str, Field> = KEPT.iter().chain(REMOVED).copied().collect();
        for name in report
            .settled
            .iter()
            .flat_map(|settled| settled.kept.iter().chain(&settled.removed))
        {
            if let Some(field) = fields.get(name.as_str()) {
                *field(&mut counts) += 1;
            }
        }
        counts
    }
}

/// How a repair ended.
#[derive(Debug)]
pub enum StoreRepair {
    /// The database is healthy.
    NotDamaged,
    /// The new database is in place.
    Repaired {
        counts: Counts,
        /// Whether rows of any table are gone that weren't computed or counted again.
        /// Backups in the list of uploaded ones are among them, and things that the
        /// program makes again.
        is_anything_missing: bool,
        /// The name of the kept damaged files, for `acknowledge_repair`.
        kept_copy: String,
    },
    /// Nobody can judge the loss. The damaged database is as it was.
    Ended(Ended),
    /// The disk is too full. The damaged database is as it was.
    NoSpace { needed_bytes: u64, free_bytes: u64 },
}

/// Why a repair ended without a change.
#[derive(Debug)]
pub struct Ended {
    /// A code of this module or one of `cortexkit_store::repair::refusal`.
    pub code: String,
    /// The table that it is about.
    pub table: Option<String>,
    /// Commits that the database's log has certainly lost. Any of them can be a
    /// promise.
    pub lost_commits: Option<Box<LostCommits>>,
}

impl From<RepairRefusal> for Ended {
    /// Leaves out the detail of the refusal, because the library can quote whole rows in
    /// it.
    fn from(refusal: RepairRefusal) -> Self {
        Self {
            code: refusal.code.into_owned(),
            table: refusal.table,
            lost_commits: refusal.lost_commits,
        }
    }
}

/// Repair the database at `descriptor`. The program must have closed it, and the
/// person must have agreed: a repair can lose what was written last.
///
/// When the log of the database may have lost its last commit, as after every power
/// cut, the repair goes on without it. When it certainly lost commits, the repair ends.
/// The caller acknowledges a finished repair once it has told the person.
pub fn repair_store(
    descriptor: &StorageDescriptor,
    circumstances: Circumstances,
    progress: &mut dyn FnMut(RepairStep),
) -> Result<StoreRepair, StoreError> {
    let rules = Rules(circumstances);
    let mut end = repair_sqlite(descriptor, &rules, progress)?;
    if let RepairEnd::NotRepairable(refusal) = &end {
        let doubt = refusal.lost_commits.as_ref().filter(|lost| !lost.certain);
        if let Some(name) = doubt.and_then(|lost| lost.name.as_deref()) {
            acknowledge_lost_commits(descriptor, name)?;
            end = repair_sqlite(descriptor, &rules, progress)?;
        }
    }
    Ok(match end {
        RepairEnd::NotDamaged => StoreRepair::NotDamaged,
        RepairEnd::Repaired(report) => StoreRepair::Repaired {
            counts: Counts::of(&report),
            is_anything_missing: is_anything_missing(&report),
            kept_copy: report.kept.name,
        },
        RepairEnd::NotRepairable(refusal) => StoreRepair::Ended(refusal.into()),
        RepairEnd::NoSpace {
            needed_bytes,
            free_bytes,
        } => StoreRepair::NoSpace {
            needed_bytes,
            free_bytes,
        },
        _ => {
            return Err(StoreError::Backend(
                "the repair ended in a way that this program doesn't know".into(),
            ))
        }
    })
}

/// The sums are counted again in every case, and of a chat only what couldn't be
/// computed again counts.
fn is_anything_missing(report: &Repaired) -> bool {
    use tables::{entry, Group};
    let counts = Counts::of(report);
    let of_chats = counts.texts_in_cloud
        + counts.compared_with_cloud
        + counts.only_in_cloud
        + counts.sent_again
        + counts.missing_earlier_part;
    of_chats > 0
        || report.missing.iter().any(|one| {
            !matches!(
                entry(&one.table),
                Some((_, Group::Sum | Group::History | Group::Upload))
            )
        })
}

/// The oldest database whose chats and backups `settle` can judge. An older one keeps
/// chats in other tables, and has to be repaired without a loss or not at all.
const OLDEST_JUDGED: u32 = 96;

const STEPS: &[Steps<'static>] = &[Steps {
    namespace: crate::NS,
    migrations: crate::MIGRATIONS,
}];

struct Rules(Circumstances);

impl RepairRules for Rules {
    /// Somebody who meets damage often updates first, and the steps of the new version
    /// can't run in the damaged database.
    fn steps(&self) -> &[Steps<'_>] {
        STEPS
    }

    fn tables(&self) -> &[TableRule] {
        tables::rules()
    }

    fn accept(&self, new: &Connection) -> Result<(), RepairRefusal> {
        let step = backups::schema_step(new).map_err(failed)?;
        let own = crate::MIGRATIONS.last().map_or(0, |last| last.version);
        if step > own {
            return Err(RepairRefusal::new(
                NEWER_DATABASE,
                None,
                format!("the database is at step {step}, and this program knows {own}"),
            ));
        }
        crate::open_check::check_startup_schema(new, crate::MIGRATIONS)
            .map_err(|error| RepairRefusal::new(refusal::SCHEMA_UNUSABLE, None, error.to_string()))
    }

    fn settle(&self, tx: &Transaction<'_>, missing: &[Missing]) -> Result<Settled, RepairRefusal> {
        let step = backups::schema_step(tx).map_err(failed)?;
        if step < OLDEST_JUDGED {
            return Err(RepairRefusal::new(
                OLDER_DATABASE,
                None,
                format!("the database is at step {step}, and something in it is lost"),
            ));
        }
        guarded::check_whole(missing)?;
        let before = guarded::Snapshot::take(tx).map_err(failed)?;
        let mut settling = guarded::Settling::default();
        let mut counts = Counts::default();
        backups::settle(tx, missing, &self.0, &mut settling, &mut counts)?;
        backups::settle_project_files(tx, missing).map_err(failed)?;
        let losses = losses::Losses::collect(tx, missing).map_err(failed)?;
        let is_enrolled = self.0.enrolled.is_some();
        chats::settle(tx, losses, is_enrolled, &mut settling, &mut counts)?;
        backups::count_sums(tx).map_err(failed)?;
        before.check(tx, &settling)?;
        Ok(Settled::new(counts.names(REMOVED), counts.names(KEPT)))
    }
}

fn failed(error: rusqlite::Error) -> RepairRefusal {
    RepairRefusal::new(SETTLING_FAILED, None, error.to_string())
}
