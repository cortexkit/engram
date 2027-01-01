use super::super::list::{Blocker, Generation, GenerationPage, GenerationState};
use super::{invalid, Cloud, Refusal};
use crate::enrollment::device_name::{in_words, known_in_words, ApprovalName};
use crate::{cloud, hex16, hex32};
use engram_core::control::DELETE_GENERATIONS_MAX;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub(super) enum Selector {
    Ranks(BTreeSet<u64>),
    OlderThan(u64),
}

pub(super) struct Query {
    pub device: [u8; 16],
    pub selector: Selector,
    pub dry_run: bool,
}

impl Query {
    pub fn parse(params: &Value) -> Result<Self, Refusal> {
        let device = params["computer"]
            .as_str()
            .and_then(cloud::hex_array)
            .ok_or_else(|| invalid("computer must be a 32-character hex pseudonym"))?;
        let selector = match (params.get("generations"), params.get("olderThan")) {
            (Some(ranks), None) => {
                let ranks = ranks
                    .as_array()
                    .filter(|ranks| (1..=DELETE_GENERATIONS_MAX).contains(&ranks.len()))
                    .ok_or_else(|| invalid("generations must contain 1 to 256 ranks"))?;
                let unique = ranks
                    .iter()
                    .map(|rank| {
                        rank.as_u64()
                            .filter(|rank| *rank > 0)
                            .ok_or_else(|| invalid("generation ranks must be positive integers"))
                    })
                    .collect::<Result<BTreeSet<_>, _>>()?;
                if unique.len() != ranks.len() {
                    return Err(invalid("generations must not contain duplicates"));
                }
                Selector::Ranks(unique)
            }
            (None, Some(before)) => Selector::OlderThan(
                before
                    .as_u64()
                    .ok_or_else(|| invalid("olderThan must be a timestamp in milliseconds"))?,
            ),
            _ => return Err(invalid("give exactly one of generations or olderThan")),
        };
        let dry_run = match params.get("dryRun") {
            None => false,
            Some(value) => value
                .as_bool()
                .ok_or_else(|| invalid("dryRun must be a boolean"))?,
        };
        Ok(Self {
            device,
            selector,
            dry_run,
        })
    }

    pub fn plan(&self, cloud: &Cloud) -> Result<Plan, Refusal> {
        let mut rows = read_rows(cloud, self.device, &self.selector)?;
        let all = if rows
            .values()
            .any(|row| matches!(row.blocked, Some(None | Some(Blocker::HoldsLastCopy))))
        {
            read_rows(cloud, self.device, &Selector::OlderThan(u64::MAX))?
        } else {
            BTreeMap::new()
        };
        allow_last_copies(&mut rows, &all);
        let mut plan = Plan::resolve(self, cloud.ks.account_generation, rows)?;
        // The Worker blocks the newest point of every computer on the account,
        // so a plan can only cover all points of a computer that was removed.
        plan.removes_last = !plan.is_empty() && plan.covers(&all);
        Ok(plan)
    }
}

fn read_rows(
    cloud: &Cloud,
    device: [u8; 16],
    selector: &Selector,
) -> Result<BTreeMap<u64, Generation>, Refusal> {
    let (first, last) = match selector {
        Selector::Ranks(ranks) => (
            *ranks.first().unwrap(),
            (*ranks.last().unwrap()).min(i64::MAX as u64),
        ),
        Selector::OlderThan(_) => (1, u64::MAX),
    };
    if first > last {
        // A rank beyond the Worker's integer range is absent, not a bad selector.
        return Ok(BTreeMap::new());
    }
    let mut after = (device, first - 1);
    let mut found = BTreeMap::new();
    loop {
        let page = GenerationPage::read_with(Some(after), |after| {
            cloud.target.authenticated_generation_page(&cloud.ks, after)
        })?;
        let next = page
            .continuation()
            .filter(|(d, rank)| *d == device && *rank < last);
        for row in page.rows.into_iter().filter(|row| row.device == device) {
            let selected = match selector {
                Selector::Ranks(ranks) => ranks.contains(&row.rank),
                Selector::OlderThan(before) => row.captured_at < *before,
            };
            if selected {
                found.insert(row.rank, row);
            }
        }
        let Some(next) = next else { return Ok(found) };
        after = next;
    }
}

/// What holds a last copy goes only together with everything that its computer
/// still has in the cloud, and then nothing keeps it. `all` is what the computer
/// has. The Worker decides by the same rule. It never applies to a computer that is
/// still in the backup, because the newest backup of that one can't be selected.
fn allow_last_copies(selected: &mut BTreeMap<u64, Generation>, all: &BTreeMap<u64, Generation>) {
    let can_go =
        |row: &&Generation| matches!(row.blocked, Some(None | Some(Blocker::HoldsLastCopy)));
    let going = selected.values().filter(can_go).count();
    let everything = all.values().all(|row| {
        row.state == GenerationState::Removing
            || selected.get(&row.rank).as_ref().is_some_and(can_go)
    });
    if everything && going <= DELETE_GENERATIONS_MAX {
        for row in selected.values_mut() {
            if row.blocked == Some(Some(Blocker::HoldsLastCopy)) {
                row.blocked = Some(None);
            }
        }
    }
}

#[derive(Deserialize, Serialize)]
struct Point {
    rank: u64,
    manifest: [u8; 16],
    new_bytes: Option<u64>,
    captured_at: u64,
}

#[derive(Deserialize, Serialize)]
pub(super) struct Kept {
    pub generation: u64,
    pub reason: Blocker,
}

#[derive(Deserialize, Serialize)]
pub(super) struct Plan {
    pub device: [u8; 16],
    pub account_generation: u32,
    points: Vec<Point>,
    pub keep: Vec<Kept>,
    remaining: usize,
    estimate: Option<u64>,
    /// Nothing of this computer stays in the cloud after the deletion. A
    /// journal from an older daemon doesn't say.
    #[serde(default)]
    pub removes_last: bool,
}

impl Plan {
    fn resolve(
        query: &Query,
        account_generation: u32,
        rows: BTreeMap<u64, Generation>,
    ) -> Result<Self, Refusal> {
        let mut points = Vec::new();
        let mut keep = Vec::new();
        if let Selector::Ranks(ranks) = &query.selector {
            keep.extend(
                ranks
                    .difference(&rows.keys().copied().collect())
                    .map(|&generation| Kept {
                        generation,
                        reason: Blocker::Changed,
                    }),
            );
        }
        for (generation, row) in rows {
            match blocked(&row)? {
                Some(reason) => keep.push(Kept { generation, reason }),
                None => points.push(Point {
                    rank: generation,
                    manifest: row.manifest_id,
                    new_bytes: row.new_bytes,
                    captured_at: row.captured_at,
                }),
            }
        }
        keep.sort_unstable_by_key(|row| row.generation);
        if matches!(query.selector, Selector::OlderThan(_)) {
            points.sort_unstable_by_key(|point| (point.captured_at, point.rank));
        }
        let remaining = points.len().saturating_sub(DELETE_GENERATIONS_MAX);
        points.truncate(DELETE_GENERATIONS_MAX);
        let estimate = if points.iter().any(|point| point.new_bytes.is_none()) {
            None
        } else {
            Some(
                points
                    .iter()
                    .try_fold(0u64, |sum, point| sum.checked_add(point.new_bytes.unwrap()))
                    .ok_or_else(|| {
                        Refusal::new(
                            "cloud_read_error",
                            "Restore point byte estimate overflowed.",
                        )
                    })?,
            )
        };
        Ok(Self {
            device: query.device,
            account_generation,
            points,
            keep,
            remaining,
            estimate,
            removes_last: false,
        })
    }

    /// Whether every point in `rows` is in this plan or already being deleted.
    fn covers(&self, rows: &BTreeMap<u64, Generation>) -> bool {
        rows.values().all(|row| {
            row.state == GenerationState::Removing || self.points.iter().any(|p| p.rank == row.rank)
        })
    }

    pub fn ranks(&self) -> Vec<(u64, [u8; 16])> {
        self.points.iter().map(|p| (p.rank, p.manifest)).collect()
    }

    pub fn is_empty(&self) -> bool {
        self.points.is_empty()
    }

    pub fn digest(&self, account: [u8; 16]) -> String {
        let mut hash = Sha256::new();
        hash.update(b"engram delete restore points view v1\0");
        hash.update(account);
        hash.update(self.account_generation.to_be_bytes());
        hash.update(self.device);
        let mut ranks = self.ranks();
        ranks.sort_unstable_by_key(|(rank, _)| *rank);
        for (rank, manifest) in ranks {
            hash.update(rank.to_be_bytes());
            hash.update(manifest);
        }
        hex32(&hash.finalize().into())
    }

    pub fn reply(&self, deleted: Option<bool>) -> Value {
        let mut reply = json!({
            "computer": hex16(&self.device),
            "delete": self.points.iter().map(|p| {
                let mut row = json!({"generation": p.rank, "manifestId": hex16(&p.manifest)});
                if let Some(bytes) = p.new_bytes { row["newBytes"] = json!(bytes); }
                row
            }).collect::<Vec<_>>(),
            "keep": self.keep,
            "remaining": self.remaining,
        });
        if let Some(deleted) = deleted {
            reply["deleted"] = json!(deleted);
        }
        if let Some(bytes) = self.estimate {
            reply["freesAboutBytes"] = json!(bytes);
        }
        reply
    }

    pub fn summary(
        &self,
        own: [u8; 16],
        own_name: Option<&str>,
        other_name: Option<&ApprovalName>,
    ) -> Result<String, Refusal> {
        if self.removes_last {
            let points = match self.points.len() {
                1 => "the last restore point".into(),
                all => format!("all {all} restore points"),
            };
            // An unknown name gives the bare start of the computer's ID.
            let name = other_name
                .map(|name| name.quoted_to_fit(80))
                .unwrap_or_else(|| in_words(&self.device, 80));
            let kind = if name.starts_with('"') {
                ""
            } else {
                "computer "
            };
            return crate::operator_confirm::summary(format!(
                "Delete {points} of {kind}{name}? Nothing of that computer stays in the cloud."
            ))
            .map_err(Into::into);
        }
        let device = hex16(&self.device);
        let who = if self.device == own {
            own_name
                .map(crate::operator_confirm::quoted)
                .filter(|name| name.chars().count() <= 38)
                .map_or_else(|| device.clone(), |name| format!("{name} ({device})"))
        } else {
            other_name
                .map(|name| name.quoted_to_fit(73))
                .or_else(|| known_in_words(&self.device, 73))
                .unwrap_or_else(|| device.clone())
        };
        let date = |ms| {
            i64::try_from(ms)
                .ok()
                .and_then(chrono::DateTime::from_timestamp_millis)
                .map_or_else(
                    || "unknown date".into(),
                    |d| d.format("%Y-%m-%d").to_string(),
                )
        };
        let first = date(self.points.iter().map(|p| p.captured_at).min().unwrap());
        let last = date(self.points.iter().map(|p| p.captured_at).max().unwrap());
        let frees = self.estimate.map_or_else(String::new, |bytes| {
            format!(", freeing up to {}", crate::approval::human_bytes(bytes))
        });
        crate::operator_confirm::summary(format!(
            "Delete {} restore points of {who} from {first} to {last}{frees}?",
            self.points.len()
        ))
        .map_err(Into::into)
    }

    pub fn recheck(&self, cloud: &Cloud) -> Result<(), Refusal> {
        let ranks = self.points.iter().map(|p| p.rank).collect();
        let mut rows = read_rows(cloud, self.device, &Selector::Ranks(ranks))?;
        if self.removes_last {
            let all = read_rows(cloud, self.device, &Selector::OlderThan(u64::MAX))?;
            allow_last_copies(&mut rows, &all);
        }
        let mut keep = Vec::new();
        for point in &self.points {
            let reason = match rows.get(&point.rank) {
                Some(row) if row.manifest_id == point.manifest => blocked(row)?,
                _ => Some(Blocker::Changed),
            };
            if let Some(reason) = reason {
                keep.push(Kept {
                    generation: point.rank,
                    reason,
                });
            }
        }
        rank_refusal(&keep).map_or(Ok(()), Err)
    }

    pub fn changed(&self) -> Refusal {
        Refusal::with_detail(
            Blocker::Changed.code(),
            json!({"ranks": self.points.iter().map(|p| Kept { generation: p.rank, reason: Blocker::Changed }).collect::<Vec<_>>() }),
        )
    }
}

fn blocked(row: &Generation) -> Result<Option<Blocker>, Refusal> {
    row.blocked.ok_or_else(|| {
        Refusal::new(
            "cloud_read_error",
            "The restore points page did not report deletion blockers.",
        )
    })
}

pub(super) fn rank_refusal(keep: &[Kept]) -> Option<Refusal> {
    let code = keep.iter().map(|k| k.reason).min()?.code();
    Some(Refusal::with_detail(code, json!({"ranks": keep})))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(rank: u64, captured_at: u64, blocker: Value, bytes: Value) -> Generation {
        serde_json::from_value(json!({
            "device": "11".repeat(16), "rank": rank, "manifest_id": "22".repeat(16),
            "captured_at": captured_at, "state": "retired", "new_bytes": bytes, "blocked": blocker,
        }))
        .unwrap()
    }

    #[test]
    fn selectors_are_exclusive_and_explicit_ranks_are_unique_and_bounded() {
        for invalid_selector in [
            json!({}),
            json!({"olderThan":10,"generations":[1]}),
            json!({"generations":[]}),
            json!({"generations":[1,1]}),
            json!({"generations":(1..=257).collect::<Vec<_>>()}),
            json!({"generations":null,"olderThan":10}),
        ] {
            let mut params = invalid_selector;
            params["computer"] = json!("11".repeat(16));
            assert_eq!(
                Query::parse(&params).err().unwrap().code,
                "invalid_request",
                "{params}"
            );
        }
    }

    #[test]
    fn older_than_plan_is_oldest_first_and_preserves_every_blocker() {
        let query = Query {
            device: [17; 16],
            selector: Selector::OlderThan(500),
            dry_run: true,
        };
        let mut rows = (1..=257)
            .map(|rank| (rank, row(rank, 258 - rank, Value::Null, json!(10))))
            .collect::<BTreeMap<_, _>>();
        for (rank, reason) in [
            (258, "newest"),
            (259, "removing"),
            (260, "in_use"),
            (261, "holds_last_copy"),
        ] {
            rows.insert(rank, row(rank, rank, json!(reason), json!(10)));
        }
        let plan = Plan::resolve(&query, 8, rows).unwrap();
        let reply = plan.reply(None);
        assert_eq!(reply["delete"].as_array().unwrap().len(), 256);
        assert_eq!(reply["delete"][0]["generation"], 257);
        assert_eq!(reply["delete"][255]["generation"], 2);
        assert_eq!(reply["remaining"], 1);
        assert_eq!(reply["freesAboutBytes"], 2560);
        assert_eq!(
            reply["keep"],
            json!([
                {"generation":258,"reason":"newest"}, {"generation":259,"reason":"removing"},
                {"generation":260,"reason":"in_use"}, {"generation":261,"reason":"holds_last_copy"},
            ])
        );
        let summary = plan.summary([0; 16], None, None).unwrap();
        assert!(summary.len() <= 200 && summary.contains("Delete 256 restore points"));
        assert!(summary.contains(&"11".repeat(16)) && summary.contains("freeing up to"));
    }

    #[test]
    fn a_question_names_another_computer_and_still_fits_with_a_long_name() {
        let device = [0xE5; 16];
        let record = |name: &str| {
            let ks = crate::enrollment::recovery_seal::vault_genesis(
                [1; 16],
                None,
                crate::enrollment::recovery_seal::RecoverySealKey {
                    id: [2; 16],
                    key: zeroize::Zeroizing::new([3; 32]),
                },
            )
            .unwrap();
            let key = ks.bmk_ref_for_epoch(0).unwrap();
            let sealed =
                engram_core::device_name::seal(key, &ks.keyset_id, &ks.account_id, device, 0, name);
            let reply = json!({"names": [sealed.unwrap()]});
            crate::enrollment::device_name::roster_names(&ks, &reply);
        };
        let query = Query {
            device,
            selector: Selector::OlderThan(u64::MAX),
            dry_run: true,
        };
        let rows = (1..=256)
            .map(|rank| (rank, row(rank, rank, Value::Null, json!(3_000_000_000_u64))))
            .collect();
        let plan = Plan::resolve(&query, 8, rows).unwrap();
        record("Hallway laptop");
        assert_eq!(
            plan.summary([0; 16], None, None).unwrap(),
            "Delete 256 restore points of \"Hallway laptop\" from 1970-01-01 to 1970-01-01, \
             freeing up to 768.0 GB?"
        );
        record(&format!("Hallway {}", "x".repeat(56)));
        let question = plan.summary([0; 16], None, None).unwrap();
        assert!(question.contains("of \"Hallway"), "{question}");
    }

    #[test]
    fn explicit_missing_rank_wins_refusal_and_unknown_bytes_omit_the_estimate() {
        let query = Query {
            device: [17; 16],
            selector: Selector::Ranks(BTreeSet::from([1, 2, 3])),
            dry_run: true,
        };
        let rows = BTreeMap::from([
            (1, row(1, 1, Value::Null, Value::Null)),
            (3, row(3, 3, json!("newest"), json!(10))),
        ]);
        let plan = Plan::resolve(&query, 8, rows).unwrap();
        let reply = plan.reply(None);
        assert!(reply.get("freesAboutBytes").is_none());
        assert!(reply["delete"][0].get("newBytes").is_none());
        let refusal = rank_refusal(&plan.keep).unwrap();
        assert_eq!(refusal.code, "restore_point_changed");
        assert_eq!(
            refusal.detail["ranks"],
            json!([
                {"generation":2,"reason":"changed"}, {"generation":3,"reason":"newest"},
            ])
        );
    }
    #[test]
    fn last_copies_go_only_with_everything_that_a_computer_has() {
        let held = json!("holds_last_copy");
        let rows = |rows: &[(u64, &Value)]| {
            rows.iter()
                .map(|(rank, blocker)| (*rank, row(*rank, *rank, (*blocker).clone(), json!(10))))
                .collect::<BTreeMap<_, _>>()
        };
        let (free, used) = (Value::Null, json!("in_use"));
        let all = rows(&[(1, &held), (2, &free), (3, &held)]);
        for (selected, all, lifted) in [
            (all.clone(), all.clone(), true),
            (rows(&[(1, &held), (2, &free)]), all.clone(), false),
            (rows(&[(1, &held), (3, &held)]), all.clone(), false),
            // The deletion can't have the one that a restore reads.
            (
                rows(&[(1, &held), (2, &used), (3, &held)]),
                rows(&[(1, &held), (2, &used), (3, &held)]),
                false,
            ),
            // The newest of a computer that is still in the backup.
            (
                rows(&[(1, &held), (3, &json!("newest"))]),
                rows(&[(1, &held), (3, &json!("newest"))]),
                false,
            ),
        ] {
            let blocked = |rows: &BTreeMap<u64, Generation>| {
                rows.values()
                    .filter(|row| row.blocked == Some(Some(Blocker::HoldsLastCopy)))
                    .count()
            };
            let (mut selected, before) = (selected.clone(), blocked(&selected));
            allow_last_copies(&mut selected, &all);
            assert_eq!(blocked(&selected), if lifted { 0 } else { before });
        }
        // One that is being removed is as good as gone.
        let mut left = all.clone();
        left.get_mut(&2).unwrap().state = GenerationState::Removing;
        left.get_mut(&2).unwrap().blocked = Some(Some(Blocker::Removing));
        let mut selected = rows(&[(1, &held), (3, &held)]);
        allow_last_copies(&mut selected, &left);
        assert!(selected.values().all(|row| row.blocked == Some(None)));

        // More than one deletion takes: what holds a last copy waits for the end.
        let mut many = (1..=257)
            .map(|rank| (rank, row(rank, rank, Value::Null, json!(10))))
            .collect::<BTreeMap<_, _>>();
        many.get_mut(&1).unwrap().blocked = Some(Some(Blocker::HoldsLastCopy));
        let mut selected = many.clone();
        allow_last_copies(&mut selected, &many);
        assert!(selected[&1].blocked == Some(Some(Blocker::HoldsLastCopy)));
    }

    #[test]
    fn removes_last_only_if_every_other_point_is_already_going() {
        let select = |ranks: &[u64]| Query {
            device: [17; 16],
            selector: Selector::Ranks(ranks.iter().copied().collect()),
            dry_run: true,
        };
        let mut all = BTreeMap::from([
            (1, row(1, 1, Value::Null, json!(10))),
            (2, row(2, 2, Value::Null, json!(10))),
        ]);
        let picked = |ranks: &[u64], all: &BTreeMap<u64, Generation>| {
            let rows = ranks
                .iter()
                .map(|rank| {
                    (
                        *rank,
                        row(*rank, all[rank].captured_at, Value::Null, json!(10)),
                    )
                })
                .collect();
            let mut plan = Plan::resolve(&select(ranks), 8, rows).unwrap();
            plan.removes_last = plan.covers(all);
            plan
        };
        let one_of_two = picked(&[2], &all).summary([0; 16], None, None).unwrap();
        assert!(
            one_of_two.starts_with("Delete 1 restore points of"),
            "{one_of_two}"
        );
        assert!(!one_of_two.contains("Nothing"), "{one_of_two}");
        assert_eq!(
            picked(&[1, 2], &all).summary([0; 16], None, None).unwrap(),
            "Delete all 2 restore points of computer 11111111? \
             Nothing of that computer stays in the cloud."
        );

        all.get_mut(&1).unwrap().state = GenerationState::Removing;
        assert_eq!(
            picked(&[2], &all).summary([0; 16], None, None).unwrap(),
            "Delete the last restore point of computer 11111111? \
             Nothing of that computer stays in the cloud."
        );
        // A journal written before this field existed still decodes.
        let mut old = serde_json::to_value(picked(&[2], &all)).unwrap();
        old.as_object_mut().unwrap().remove("removes_last");
        assert!(!serde_json::from_value::<Plan>(old).unwrap().removes_last);
    }
}
