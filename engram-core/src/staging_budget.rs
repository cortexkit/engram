use super::{
    entry_closure, ClosureConsumer, GenerationClosureOverCap, PageDbClosureBudget,
    PageDbClosureCap, PageDbHeadMaps, StagedItem,
};
#[cfg(feature = "capture-db")]
use super::{HeadMapSource, PageDbAge};
use std::collections::{BTreeMap, HashSet};

/// Head maps plus the shared closure budget for the remaining capture passes.
pub struct BudgetedHeadMaps<'h> {
    pub head_maps: &'h mut dyn PageDbHeadMaps,
    pub budget: PageDbClosureBudget,
    charged: HashSet<[u8; 16]>,
    piece_groups: Option<[HashSet<String>; 2]>,
    page_db_slack: BTreeMap<String, u64>,
}

impl<'h> BudgetedHeadMaps<'h> {
    pub fn new(head_maps: &'h mut dyn PageDbHeadMaps, budget: PageDbClosureBudget) -> Self {
        Self {
            head_maps,
            budget,
            charged: HashSet::new(),
            piece_groups: None,
            page_db_slack: BTreeMap::new(),
        }
    }

    /// Remember the exact objects already charged as fixed in the budget.
    pub fn with_charged(mut self, charged: HashSet<[u8; 16]>) -> Self {
        self.charged = charged;
        self
    }

    /// Once the containing generation uses a pieced index, each nonempty
    /// packing group needs at least one piece. Charge it on first use.
    pub fn with_piece_groups<'a>(
        mut self,
        groups: impl IntoIterator<Item = (bool, &'a str)>,
    ) -> Self {
        let mut keys = [HashSet::new(), HashSet::new()];
        for (repo, name) in groups {
            keys[usize::from(repo)].insert(name.into());
        }
        self.piece_groups = Some(keys);
        self
    }

    /// Objects a full repack would have saved on the captured databases.
    pub fn fragmentation_slack(&self) -> u64 {
        self.page_db_slack
            .values()
            .copied()
            .fold(0, u64::saturating_add)
    }

    fn needs_piece(&self, entry_id: &str) -> bool {
        self.piece_groups.as_ref().is_some_and(|groups| {
            let (repo, name) = crate::commit::pieced_group_key(entry_id);
            !groups[usize::from(repo)].contains(name)
        })
    }
}

impl PageDbHeadMaps for BudgetedHeadMaps<'_> {
    #[cfg(feature = "capture-db")]
    fn page_version_age(
        &mut self,
        entry_id: &str,
    ) -> Result<PageDbAge, crate::capture_db::PageMapError> {
        self.head_maps.page_version_age(entry_id)
    }

    #[cfg(feature = "capture-db")]
    fn head_map(
        &mut self,
        entry_id: &str,
    ) -> Result<
        Option<(crate::capture_db::MaterializedPageMap, HeadMapSource)>,
        crate::capture_db::PageMapError,
    > {
        self.head_maps.head_map(entry_id)
    }

    fn closure_cap(&mut self, entry_id: &str) -> Option<PageDbClosureCap> {
        Some(self.budget.cap_for(entry_id))
    }

    fn nonempty_entry_cap(&mut self, entry_id: &str) -> Option<PageDbClosureCap> {
        let piece = u64::from(self.needs_piece(entry_id));
        let cap = self.budget.cap_for(entry_id);
        Some(PageDbClosureCap {
            target: cap.target.saturating_sub(piece),
            limit: cap.limit.saturating_sub(piece),
        })
    }

    fn charged_objects(&self) -> Option<&HashSet<[u8; 16]>> {
        Some(&self.charged)
    }

    fn record_closure(
        &mut self,
        entry_id: &str,
        items: &[StagedItem],
    ) -> Result<(), GenerationClosureOverCap> {
        let piece = !items.is_empty() && self.needs_piece(entry_id);
        let added = entry_closure(items)
            .filter(|reference| self.charged.insert(reference.object_id))
            .count() as u64;
        let used = added + u64::from(piece);
        let limit = self.budget.cap_for(entry_id).limit;
        if used > limit {
            return Err(GenerationClosureOverCap {
                used,
                limit,
                top_consumers: vec![ClosureConsumer {
                    entry_id: entry_id.into(),
                    objects: added.max(u64::from(piece)),
                }],
                detail: format!("entry {entry_id} needs {used} additional objects including any new index piece; only {limit} remain"),
            });
        }
        if let Some(groups) = self.piece_groups.as_mut().filter(|_| piece) {
            let (repo, name) = crate::commit::pieced_group_key(entry_id);
            groups[usize::from(repo)].insert(name.into());
        }
        self.budget.record(entry_id, used);
        Ok(())
    }

    #[cfg(feature = "capture-db")]
    fn record_page_db_minimum(&mut self, entry_id: &str, closure: u64, content_minimum: u64) {
        self.page_db_slack
            .insert(entry_id.into(), closure.saturating_sub(content_minimum));
    }
}
