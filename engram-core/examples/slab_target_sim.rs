//! Compare PageDb writer slab targets using a supplied staged generation as head.
//! Use `--help` for arguments. Upload bytes are estimates; no files are written.

use std::collections::{BTreeMap, BTreeSet};

use engram_core::capture_db::dead_page_slabs;
use engram_core::envelope::ObjectType;

#[path = "slab_target_sim/input.rs"]
mod input;
#[path = "slab_target_sim/model.rs"]
mod model;
#[allow(dead_code)]
#[path = "support/recovery.rs"]
mod recovery;
#[cfg(test)]
#[path = "slab_target_sim/tests.rs"]
mod tests;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn run(options: &input::Options) -> Result<()> {
    let keys = recovery::Keys::load_private(&options.keystore, &options.recovery_code)?;
    let journal = recovery::journal(&options.staging, &keys)?;
    let reader = input::Reader::new(&options.staging, &keys, options.page_map_cache.as_deref())?;
    let page_db_entries: BTreeSet<_> = journal
        .entries
        .iter()
        .filter(|(_, items)| {
            items.iter().any(|item| {
                item.is_db
                    && item
                        .chunks
                        .iter()
                        .any(|c| c.object_type == ObjectType::PageMap)
            })
        })
        .map(|(entry, _)| entry.clone())
        .collect();
    if let Some(entries) = &options.entries {
        for entry in entries {
            if !page_db_entries.contains(entry) {
                return Err(format!(
                    "--entries names an entry absent from the journal's PageDb entries: {entry}"
                )
                .into());
            }
        }
    }
    if options
        .copied
        .keys()
        .any(|entry| !page_db_entries.contains(entry))
    {
        return Err("--copied names an entry absent from the journal's PageDb entries".into());
    }
    let deaths = options
        .death_times
        .as_ref()
        .map(|p| input::read_deaths(p))
        .transpose()?
        .unwrap_or_default();
    let initial_age = options
        .initial_age_days
        .checked_mul(model::DAY_MS)
        .ok_or("initial age overflow")?;
    let initial_death = options
        .start_ms
        .checked_sub(initial_age)
        .ok_or("initial age predates Unix epoch")?;
    println!(
        "# supplied-head=complete-generation-journal staging={} (not asserted published)",
        options.staging.display()
    );
    println!(
        "# death-mode={} start_ms={} seed={} mean_range={} slab_wire/raw_ratio={}",
        options.death_times.as_ref().map_or_else(
            || format!("initial-dead-age-days:{}", options.initial_age_days),
            |p| format!("tsv:{}; missing slabs start at head time", p.display())
        ),
        options.start_ms,
        options.seed,
        options.mean,
        options.ratio
    );
    println!("entry\ttarget\teffective_pages\tnight\tdirty_pages\tobjects_emitted\tnew_slabs\tslabs_repacked\tage_slabs\tredundancy_slabs\tslab_raw_bytes\tslab_wire_bytes_est\tmap_wire_bytes_est\tupload_bytes_est\tbase\tclosure\toversized_slabs_est");
    let mut seen = BTreeSet::new();
    for (entry, items) in &journal.entries {
        if options
            .entries
            .as_ref()
            .is_some_and(|selected| !selected.contains(entry))
        {
            continue;
        }
        let Some(head) = reader.head(entry, items)? else {
            continue;
        };
        println!("# entry={entry} head-source={}", head.source);
        seen.insert(entry.clone());
        let copied = *options
            .copied
            .get(entry)
            .ok_or_else(|| format!("missing --copied {entry}=<count>"))?;
        if copied > head.map.header.page_count as usize {
            return Err(format!("{entry}: copied count exceeds page count").into());
        }
        let mut entry_deaths = BTreeMap::new();
        for slab in dead_page_slabs(&head.map) {
            let time = if options.death_times.is_some() {
                deaths
                    .get(entry)
                    .and_then(|d| d.get(&slab))
                    .copied()
                    .unwrap_or(options.start_ms)
            } else {
                initial_death
            };
            if time > options.start_ms {
                return Err(format!("{entry}: first-dead timestamp is after --start-ms").into());
            }
            entry_deaths.insert(slab, time);
        }
        let ends = model::layout(&head.map);
        let entry_seed =
            u64::from_le_bytes(blake3::hash(entry.as_bytes()).as_bytes()[..8].try_into()?);
        for target in [256, 1024] {
            let effective = target.min(4 * 1024 * 1024 / head.map.header.page_bytes as usize);
            if effective == 0 {
                return Err(format!("{entry}: page size exceeds slab raw cap").into());
            }
            let mut sim = model::Simulation::new(head.map.clone(), entry_deaths.clone());
            let mut rng = model::Rng(options.seed ^ entry_seed);
            let mut closures = Vec::new();
            for night in 1..=options.nights {
                let time = u64::try_from(night)?
                    .checked_mul(model::DAY_MS)
                    .and_then(|d| options.start_ms.checked_add(d))
                    .ok_or("night timestamp overflow")?;
                let dirty = model::churn(&ends, copied, options.mean, &mut rng);
                let digests = model::digests(&sim.head, &dirty, night as u64);
                let report = sim.step(&dirty, &digests, effective, options.ratio, time)?;
                println!("{}\t{target}\t{effective}\t{night}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    head.entry, dirty.len(), report.objects, report.new_slabs, report.repacked,
                    report.age_slabs, report.redundancy_slabs, report.slab_raw_bytes, report.slab_wire_bytes,
                    report.map_wire_bytes, report.slab_wire_bytes + report.map_wire_bytes,
                    report.is_base, report.closure, report.oversized_slabs);
                closures.push(report.closure);
            }
            let (first_min, min) = closures
                .iter()
                .enumerate()
                .min_by_key(|(i, c)| (**c, *i))
                .unwrap();
            let tail = &closures[closures.len().saturating_sub(14)..];
            println!("# entry={entry} target={target} first_min_closure_night={} min_closure={min} last_14_nights_closure={}..{} (observed band, not a convergence guarantee)", first_min + 1, tail.iter().min().unwrap(), tail.iter().max().unwrap());
        }
    }
    if seen.is_empty() {
        return Err("selection contains no PageDb entries".into());
    }
    Ok(())
}

#[path = "support/cli.rs"]
mod cli;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    cli::check_help(&args, input::USAGE);
    if let Err(error) = input::Options::parse(args.into_iter()).and_then(|options| run(&options)) {
        let message = error.to_string();
        eprintln!("slab_target_sim: {message}\n{}", input::USAGE);
        // An unknown option is refused by name with exit 2; every other
        // failure keeps exit 1.
        if message.starts_with("unknown option") {
            std::process::exit(2);
        }
        std::process::exit(1);
    }
}
