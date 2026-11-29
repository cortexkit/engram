//! Back up a SQLite database with named tables emptied.
//!
//! Some modules keep rebuildable tables (logs, telemetry, caches) in the same
//! file as the data that must survive, because a transaction that spans two
//! attached WAL databases is not atomic across them. This module computes,
//! from one read snapshot of the database's pages, a replacement image in
//! which every b-tree of the excluded tables (the table itself and every index
//! on it) is reduced to an empty root page, every other page of those trees is
//! a free page, and the freelist is rebuilt to hold them. The result is a valid
//! database file: SQLite opens it with no repair step, `PRAGMA
//! integrity_check` passes, the excluded tables read as empty and accept new
//! rows, and every other table and index is byte-for-byte unchanged.
//!
//! PageDb capture (`crate::capture_db`) calls it for an entry that declares
//! `exclude_tables`, inside the read transaction its sweep reads, and backs up
//! the masked image. The design, the file-format facts it relies on, and
//! measurements on a production store are in
//! `.cortexkit/internal-docs/designs/pagedb-exclude-tables.md`.
//!
//! Page numbers in this module are SQLite's 1-based page numbers.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use rusqlite::Connection;

/// Header byte holding the number of reserved bytes at the end of each page.
const RESERVED_BYTES_OFFSET: usize = 20;
/// Header bytes 32-35: page number of the first freelist trunk page.
const FREELIST_TRUNK_OFFSET: usize = 32;
/// Header bytes 36-39: total number of freelist pages (trunks and leaves).
const FREELIST_COUNT_OFFSET: usize = 36;
/// Header bytes 52-55: largest root b-tree page, non-zero only when the
/// database uses auto_vacuum or incremental_vacuum (pointer-map pages exist).
const LARGEST_ROOT_OFFSET: usize = 52;

/// B-tree page type flags (first byte of the b-tree page header).
const INDEX_INTERIOR: u8 = 0x02;
const TABLE_INTERIOR: u8 = 0x05;
const INDEX_LEAF: u8 = 0x0A;
const TABLE_LEAF: u8 = 0x0D;

/// The deepest b-tree the walk follows before calling the tree corrupt. A
/// 512-byte-page index b-tree holds at least four keys per interior page, so a
/// real tree this deep would need more pages than a database can have.
const MAX_TREE_DEPTH: usize = 40;

/// Which of SQLite's two b-tree kinds stores a tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeKind {
    /// A table b-tree (rowid table): interior 0x05, leaf 0x0D.
    Table,
    /// An index b-tree (an index, or a WITHOUT ROWID table): interior 0x02,
    /// leaf 0x0A.
    Index,
}

impl TreeKind {
    fn leaf_flag(self) -> u8 {
        match self {
            TreeKind::Table => TABLE_LEAF,
            TreeKind::Index => INDEX_LEAF,
        }
    }

    fn interior_flag(self) -> u8 {
        match self {
            TreeKind::Table => TABLE_INTERIOR,
            TreeKind::Index => INDEX_INTERIOR,
        }
    }
}

/// One b-tree to empty: an excluded table or one of its indexes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExcludedTree {
    /// The schema object's name (the table, or the index).
    pub name: String,
    /// The table the tree belongs to (`tbl_name` in `sqlite_schema`).
    pub table: String,
    /// The tree's root page, which stays in place as an empty leaf.
    pub root: u32,
    pub kind: TreeKind,
}

/// Which side of the exclusion boundary a trigger crosses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerDirection {
    /// A trigger on a kept table writes into an excluded table, for example to
    /// maintain a projection. After a restore it keeps updating that table
    /// from an empty base, so the module must rebuild the table on boot.
    IncludedWritesExcluded,
    /// A trigger on an excluded table writes into a kept table. The kept rows
    /// it wrote survive the restore while the rows that caused them do not.
    ExcludedWritesIncluded,
}

/// A trigger that crosses the exclusion boundary. Triggers never make the
/// masked file invalid, so they are reported, not refused: what they mean
/// after a restore is the owning module's business.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriggerWarning {
    pub trigger: String,
    /// The table the trigger is defined on.
    pub table: String,
    /// Every table the trigger body writes (INSERT, REPLACE, UPDATE, DELETE),
    /// as written in its SQL, sorted and lowercased.
    pub writes: Vec<String>,
    pub direction: TriggerDirection,
}

/// One line naming the trigger, both sides of the boundary, and what the
/// crossing means after a restore. Used in capture logs and `backup.status`.
impl std::fmt::Display for TriggerWarning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let consequence = match self.direction {
            TriggerDirection::IncludedWritesExcluded => {
                "a kept table's trigger writes an excluded table, which restores empty; the \
                 module must rebuild it after a restore"
            }
            TriggerDirection::ExcludedWritesIncluded => {
                "an excluded table's trigger writes a kept table; the kept rows it wrote are \
                 restored while the rows that caused them are not"
            }
        };
        write!(
            f,
            "trigger {} on {} writes {}: {consequence}",
            self.trigger,
            self.table,
            self.writes.join(", ")
        )
    }
}

/// What to empty, resolved from the database's own schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExclusionPlan {
    /// Every b-tree of every excluded table, sorted by root page.
    pub trees: Vec<ExcludedTree>,
    pub warnings: Vec<TriggerWarning>,
}

/// A resolved exclusion and the masked image of the snapshot it was resolved
/// against, as [`mask_connection`] returns them.
pub type MaskedExclusion = (ExclusionPlan, MaskedImage);

/// Why a database, or a requested exclusion, cannot be masked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ExcludeRefusal {
    #[error("no table named {0:?} exists in the main database")]
    UnknownTable(String),
    #[error("{name:?} is an internal SQLite table and cannot be excluded: {reason}")]
    InternalTable { name: String, reason: &'static str },
    #[error("{0:?} is a view; it has no rows of its own to exclude")]
    View(String),
    #[error(
        "{0:?} is a virtual table; its rows live in shadow tables the virtual table's module \
         owns, and emptying those consistently needs that module's knowledge"
    )]
    VirtualTable(String),
    #[error(
        "{0:?} is a virtual table's shadow table; emptying it alone leaves the virtual table's \
         other shadow tables describing rows that no longer exist"
    )]
    ShadowTable(String),
    #[error(
        "the database uses auto_vacuum mode {0}; its pointer-map pages record the parent of every \
         page, and freeing tree pages would leave them stale"
    )]
    AutoVacuum(i64),
    #[error(
        "pages reserve {reserved} bytes at their end, and page {page} holds data there; an \
         extension (for example a checksum or encryption VFS) uses that space, and engram \
         cannot recompute it for the pages it rewrites"
    )]
    ReservedBytesInUse { reserved: u8, page: u32 },
    #[error(
        "table {child:?} has a foreign key into excluded table {parent:?}; after the restore its \
         rows would reference rows that no longer exist"
    )]
    ForeignKeyIntoExcluded { child: String, parent: String },
    #[error("schema read failed: {0}")]
    Schema(String),
    #[error("page read failed: {0}")]
    Read(String),
    #[error("the database's pages do not add up, so nothing is masked: {0}")]
    Corrupt(String),
}

/// A page's content in the masked image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MaskedPage {
    /// An all-zero page: a free leaf.
    Zero,
    /// Explicit bytes: page 1, an emptied root, or a freelist trunk.
    Bytes(Vec<u8>),
}

/// The pages of a snapshot that the masked image replaces. Every page not
/// named here is backed up exactly as the snapshot holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskedImage {
    /// Replacement content keyed by page number.
    pub pages: BTreeMap<u32, MaskedPage>,
    /// Pages the excluded trees held, roots included.
    pub tree_pages: u64,
    /// Freelist size before masking (trunks and leaves).
    pub free_before: u64,
    /// Freelist size after masking.
    pub free_after: u64,
    /// Trunk pages of the rebuilt freelist.
    pub trunks: u64,
}

/// The freelist of a snapshot, as page numbers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Freelist {
    pub trunks: BTreeSet<u32>,
    pub leaves: BTreeSet<u32>,
}

impl Freelist {
    pub fn all(&self) -> BTreeSet<u32> {
        self.trunks.union(&self.leaves).copied().collect()
    }
}

fn schema_error(error: rusqlite::Error) -> ExcludeRefusal {
    ExcludeRefusal::Schema(error.to_string())
}

/// Why each internal table cannot be excluded.
fn internal_table_reason(lower: &str) -> &'static str {
    match lower {
        "sqlite_schema" | "sqlite_master" | "sqlite_temp_schema" | "sqlite_temp_master" => {
            "it is the schema itself; emptying it would delete every table"
        }
        "sqlite_sequence" => {
            "it holds the AUTOINCREMENT high-water mark of every table, and emptying it would let \
             kept tables reuse rowids they already handed out"
        }
        _ => "engram only empties tables a module created",
    }
}

/// Resolve `excluded` table names against the database's schema: each
/// table's own b-tree and every index on it (explicit indexes and the
/// `sqlite_autoindex_*` indexes behind UNIQUE and PRIMARY KEY constraints),
/// found by `tbl_name`, so a caller can never forget one. Refuses every case
/// the masked file could not represent, and reports triggers that cross the
/// boundary as warnings.
///
/// `connection` must be inside the read transaction whose pages are masked,
/// so the root pages describe that snapshot. Names match the way SQLite
/// matches identifiers: ASCII case-insensitively.
pub fn plan_exclusion(
    connection: &Connection,
    excluded: &[&str],
) -> Result<ExclusionPlan, ExcludeRefusal> {
    let auto_vacuum: i64 = connection
        .query_row("PRAGMA main.auto_vacuum", [], |row| row.get(0))
        .map_err(schema_error)?;
    if auto_vacuum != 0 {
        return Err(ExcludeRefusal::AutoVacuum(auto_vacuum));
    }

    // Every object `PRAGMA table_list` knows in main: name -> (type, without rowid).
    let mut objects: BTreeMap<String, (String, String, bool)> = BTreeMap::new();
    {
        let mut statement = connection
            .prepare("SELECT name, type, wr FROM pragma_table_list WHERE schema = 'main'")
            .map_err(schema_error)?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)? != 0,
                ))
            })
            .map_err(schema_error)?;
        for row in rows {
            let (name, kind, without_rowid) = row.map_err(schema_error)?;
            objects.insert(name.to_ascii_lowercase(), (name, kind, without_rowid));
        }
    }

    let mut excluded_lower = BTreeSet::new();
    for &name in excluded {
        let lower = name.to_ascii_lowercase();
        if lower.starts_with("sqlite_") {
            return Err(ExcludeRefusal::InternalTable {
                name: name.to_string(),
                reason: internal_table_reason(&lower),
            });
        }
        match objects.get(&lower).map(|(_, kind, _)| kind.as_str()) {
            None => return Err(ExcludeRefusal::UnknownTable(name.to_string())),
            Some("table") => {}
            Some("view") => return Err(ExcludeRefusal::View(name.to_string())),
            Some("virtual") => return Err(ExcludeRefusal::VirtualTable(name.to_string())),
            Some("shadow") => return Err(ExcludeRefusal::ShadowTable(name.to_string())),
            Some(other) => {
                return Err(ExcludeRefusal::Schema(format!(
                    "{name:?} has table_list type {other:?}, which engram does not know"
                )))
            }
        }
        excluded_lower.insert(lower);
    }

    let mut trees = Vec::new();
    {
        let mut table_root = connection
            .prepare(
                "SELECT name, rootpage FROM main.sqlite_schema \
                 WHERE type = 'table' AND name = ?1 COLLATE NOCASE",
            )
            .map_err(schema_error)?;
        let mut indexes = connection
            .prepare(
                "SELECT name, rootpage FROM main.sqlite_schema \
                 WHERE type = 'index' AND tbl_name = ?1 COLLATE NOCASE ORDER BY name",
            )
            .map_err(schema_error)?;
        for lower in &excluded_lower {
            let (table, _, without_rowid) = &objects[lower];
            let (name, root): (String, i64) = table_root
                .query_row([table], |row| Ok((row.get(0)?, row.get(1)?)))
                .map_err(schema_error)?;
            trees.push(ExcludedTree {
                name,
                table: table.clone(),
                root: root_page(table, root)?,
                // A WITHOUT ROWID table is stored as an index b-tree keyed by
                // its primary key.
                kind: if *without_rowid {
                    TreeKind::Index
                } else {
                    TreeKind::Table
                },
            });
            let rows = indexes
                .query_map([table], |row| Ok((row.get::<_, String>(0)?, row.get(1)?)))
                .map_err(schema_error)?;
            for row in rows {
                let (name, root): (String, i64) = row.map_err(schema_error)?;
                trees.push(ExcludedTree {
                    root: root_page(&name, root)?,
                    name,
                    table: table.clone(),
                    kind: TreeKind::Index,
                });
            }
        }
    }
    trees.sort_by_key(|tree| tree.root);

    // A kept table whose foreign key points into an excluded table would
    // restore holding references to rows that are gone.
    {
        let mut foreign_keys = connection
            .prepare("SELECT \"table\" FROM pragma_foreign_key_list(?1, 'main')")
            .map_err(schema_error)?;
        for (lower, (table, kind, _)) in &objects {
            if excluded_lower.contains(lower) || lower.starts_with("sqlite_") || kind == "view" {
                continue;
            }
            let parents = foreign_keys
                .query_map([table], |row| row.get::<_, String>(0))
                .map_err(schema_error)?;
            for parent in parents {
                let parent = parent.map_err(schema_error)?;
                if excluded_lower.contains(&parent.to_ascii_lowercase()) {
                    return Err(ExcludeRefusal::ForeignKeyIntoExcluded {
                        child: table.clone(),
                        parent,
                    });
                }
            }
        }
    }

    let mut warnings = Vec::new();
    for TriggerInfo {
        trigger,
        table,
        writes,
    } in read_triggers(connection)?
    {
        let owner_excluded = excluded_lower.contains(&table.to_ascii_lowercase());
        let crosses = writes
            .iter()
            .any(|written| excluded_lower.contains(written) != owner_excluded);
        if crosses {
            warnings.push(TriggerWarning {
                trigger,
                table,
                writes,
                direction: if owner_excluded {
                    TriggerDirection::ExcludedWritesIncluded
                } else {
                    TriggerDirection::IncludedWritesExcluded
                },
            });
        }
    }

    Ok(ExclusionPlan { trees, warnings })
}

/// A trigger and the tables its body writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriggerInfo {
    pub trigger: String,
    /// The table the trigger is defined on.
    pub table: String,
    /// Every table the body writes, sorted and lowercased.
    pub writes: Vec<String>,
}

/// Every trigger in the main database with the tables it writes, sorted by
/// trigger name.
pub fn read_triggers(connection: &Connection) -> Result<Vec<TriggerInfo>, ExcludeRefusal> {
    let mut statement = connection
        .prepare(
            "SELECT name, tbl_name, sql FROM main.sqlite_schema \
             WHERE type = 'trigger' ORDER BY name",
        )
        .map_err(schema_error)?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?.unwrap_or_default(),
            ))
        })
        .map_err(schema_error)?;
    let mut triggers = Vec::new();
    for row in rows {
        let (trigger, table, sql) = row.map_err(schema_error)?;
        triggers.push(TriggerInfo {
            trigger,
            table,
            writes: trigger_writes(&sql).into_iter().collect(),
        });
    }
    Ok(triggers)
}

/// A schema root page as a page number engram may rewrite. Page 1 is the
/// root of `sqlite_schema` and carries the 100-byte file header, so no
/// excluded tree can legitimately sit there.
fn root_page(name: &str, root: i64) -> Result<u32, ExcludeRefusal> {
    match u32::try_from(root) {
        Ok(root) if root >= 2 => Ok(root),
        _ => Err(ExcludeRefusal::Corrupt(format!(
            "{name:?} names root page {root}, which is not a b-tree page engram can rewrite"
        ))),
    }
}

/// One SQL token of a trigger body, as far as finding written tables needs.
#[derive(Debug, PartialEq, Eq)]
enum Token {
    /// A bare word, lowercased.
    Word(String),
    /// A quoted identifier ("x", [x] or `x`), lowercased.
    Quoted(String),
    /// Any other character, or a string literal (kept as an apostrophe).
    Other(char),
}

fn tokenize(sql: &str) -> Vec<Token> {
    let chars: Vec<char> = sql.chars().collect();
    let mut tokens = Vec::new();
    let mut at = 0;
    while at < chars.len() {
        let c = chars[at];
        if c.is_whitespace() {
            at += 1;
        } else if c == '-' && chars.get(at + 1) == Some(&'-') {
            while at < chars.len() && chars[at] != '\n' {
                at += 1;
            }
        } else if c == '/' && chars.get(at + 1) == Some(&'*') {
            at += 2;
            while at < chars.len() && !(chars[at] == '*' && chars.get(at + 1) == Some(&'/')) {
                at += 1;
            }
            at += 2;
        } else if c == '\'' || c == '"' || c == '`' || c == '[' {
            let close = if c == '[' { ']' } else { c };
            let mut text = String::new();
            at += 1;
            while at < chars.len() {
                if chars[at] == close {
                    // A doubled quote character stands for itself.
                    if close != ']' && chars.get(at + 1) == Some(&close) {
                        text.push(close);
                        at += 2;
                        continue;
                    }
                    break;
                }
                text.push(chars[at]);
                at += 1;
            }
            at += 1;
            tokens.push(if c == '\'' {
                Token::Other('\'')
            } else {
                Token::Quoted(text.to_ascii_lowercase())
            });
        } else if c.is_alphanumeric() || c == '_' || c == '$' {
            let start = at;
            while at < chars.len()
                && (chars[at].is_alphanumeric() || chars[at] == '_' || chars[at] == '$')
            {
                at += 1;
            }
            tokens.push(Token::Word(
                chars[start..at]
                    .iter()
                    .collect::<String>()
                    .to_ascii_lowercase(),
            ));
        } else {
            tokens.push(Token::Other(c));
            at += 1;
        }
    }
    tokens
}

/// The tables a trigger's body writes, lowercased: the targets of INSERT
/// [OR ...] INTO, REPLACE INTO, UPDATE [OR ...] and DELETE FROM. Only the body
/// after BEGIN is read, so the trigger's own event (`AFTER UPDATE ON t`) is
/// not mistaken for a write. This is a token scan, not a parser; a write it
/// misses only loses a warning, never makes the masked file invalid.
fn trigger_writes(sql: &str) -> BTreeSet<String> {
    let tokens = tokenize(sql);
    let word = |at: usize| match tokens.get(at) {
        Some(Token::Word(word)) => Some(word.as_str()),
        _ => None,
    };
    // A table name, possibly schema-qualified, starting at `at`.
    let name = |at: usize| -> Option<String> {
        let first = match tokens.get(at)? {
            Token::Word(word) | Token::Quoted(word) => word.clone(),
            Token::Other(_) => return None,
        };
        if tokens.get(at + 1) == Some(&Token::Other('.')) {
            if let Some(Token::Word(second) | Token::Quoted(second)) = tokens.get(at + 2) {
                return Some(second.clone());
            }
        }
        Some(first)
    };
    // Skip "OR <conflict resolution>" after INSERT or UPDATE.
    let skip_or = |at: usize| if word(at) == Some("or") { at + 2 } else { at };
    let Some(body) = tokens
        .iter()
        .position(|token| *token == Token::Word("begin".into()))
    else {
        return BTreeSet::new();
    };
    let mut writes = BTreeSet::new();
    for at in body + 1..tokens.len() {
        let target = match word(at) {
            Some("insert") => {
                let into = skip_or(at + 1);
                (word(into) == Some("into")).then(|| into + 1)
            }
            Some("replace") => (word(at + 1) == Some("into")).then_some(at + 2),
            Some("delete") => (word(at + 1) == Some("from")).then_some(at + 2),
            // `ON CONFLICT DO UPDATE SET` updates the INSERT's own target.
            Some("update") => {
                let target = skip_or(at + 1);
                (word(target) != Some("set")).then_some(target)
            }
            _ => None,
        };
        if let Some(table) = target.and_then(name) {
            writes.insert(table);
        }
    }
    writes
}

fn be_u16(bytes: &[u8], offset: usize) -> usize {
    usize::from(u16::from_be_bytes([bytes[offset], bytes[offset + 1]]))
}

fn be_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

/// Decode a SQLite varint at `at`, which must end before `end`: one to nine
/// bytes, seven bits each from the high bit-clear byte down, except that a
/// ninth byte contributes all eight bits. Returns the value and its length.
fn varint(bytes: &[u8], at: usize, end: usize) -> Result<(u64, usize), String> {
    let mut value = 0u64;
    for length in 0..9 {
        let Some(&byte) = bytes.get(at + length).filter(|_| at + length < end) else {
            return Err(format!("varint at offset {at} runs past the cell"));
        };
        if length == 8 {
            return Ok(((value << 8) | u64::from(byte), 9));
        }
        value = (value << 7) | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            return Ok((value, length + 1));
        }
    }
    unreachable!("the ninth byte always returns")
}

/// How many payload bytes a cell keeps on its own page, out of a `payload`
/// of P bytes on a page with `usable` bytes U. The rest spills into an
/// overflow chain. Table leaf cells may keep up to X = U-35 bytes; index cells
/// up to X = ((U-12)*64/255)-23. A spilling cell keeps
/// K = M+((P-M) % (U-4)) bytes when K <= X, else M, where
/// M = ((U-12)*32/255)-23.
fn local_payload(payload: u64, usable: usize, table_leaf: bool) -> u64 {
    let u = usable as u64;
    let max_local = if table_leaf {
        u - 35
    } else {
        ((u - 12) * 64 / 255) - 23
    };
    if payload <= max_local {
        return payload;
    }
    let min_local = ((u - 12) * 32 / 255) - 23;
    let k = min_local + (payload - min_local) % (u - 4);
    if k <= max_local {
        k
    } else {
        min_local
    }
}

/// The geometry the walk checks every page number against.
struct Geometry {
    page_count: u32,
    usable: usize,
    /// The page that holds the file-locking bytes at offset 1 GiB; SQLite
    /// never stores anything on it, so it is in no tree and not free.
    lock_page: u64,
}

impl Geometry {
    fn check(&self, page: u32, what: &str) -> Result<(), String> {
        if page < 2 || page > self.page_count || u64::from(page) == self.lock_page {
            return Err(format!(
                "{what} page {page} is outside the database's pages 2..={} or is the lock-byte page",
                self.page_count
            ));
        }
        Ok(())
    }
}

/// Walk the freelist page 1 names, refusing loops, out-of-range pages, a
/// trunk that claims more leaves than fit, and a header count that disagrees
/// with the chain.
fn walk_freelist(
    first: &[u8],
    geometry: &Geometry,
    read: &mut dyn FnMut(u32) -> Result<Vec<u8>, ExcludeRefusal>,
) -> Result<Freelist, ExcludeRefusal> {
    let corrupt = ExcludeRefusal::Corrupt;
    let expected = u64::from(be_u32(first, FREELIST_COUNT_OFFSET));
    let max_leaves = geometry.usable / 4 - 2;
    let mut freelist = Freelist::default();
    let mut seen = 0u64;
    let mut trunk = be_u32(first, FREELIST_TRUNK_OFFSET);
    while trunk != 0 {
        geometry.check(trunk, "freelist trunk").map_err(corrupt)?;
        if !freelist.trunks.insert(trunk) || freelist.leaves.contains(&trunk) {
            return Err(corrupt(format!("freelist page {trunk} appears twice")));
        }
        seen += 1;
        let page = read(trunk)?;
        let count = be_u32(&page, 4) as usize;
        if count > max_leaves {
            return Err(corrupt(format!(
                "trunk page {trunk} claims {count} leaves, more than the {max_leaves} it can hold"
            )));
        }
        for slot in 0..count {
            let leaf = be_u32(&page, 8 + 4 * slot);
            geometry.check(leaf, "freelist leaf").map_err(corrupt)?;
            if freelist.trunks.contains(&leaf) || !freelist.leaves.insert(leaf) {
                return Err(corrupt(format!("freelist page {leaf} appears twice")));
            }
            seen += 1;
        }
        // Bound the walk by the header's count so a corrupt chain cannot run
        // through every page of a large database before being refused.
        if seen > expected {
            break;
        }
        trunk = be_u32(&page, 0);
    }
    if seen != expected {
        return Err(corrupt(format!(
            "page 1 counts {expected} free pages but the chain holds {seen} or more"
        )));
    }
    Ok(freelist)
}

/// Collect every page of the b-tree rooted at `tree.root`: interior pages,
/// leaf pages and the overflow chains of their cells. `claimed` holds every
/// page already accounted for (the freelist and earlier trees); finding one
/// of them again means two structures share a page, which is corruption.
fn walk_tree(
    tree: &ExcludedTree,
    geometry: &Geometry,
    claimed: &mut HashSet<u32>,
    read: &mut dyn FnMut(u32) -> Result<Vec<u8>, ExcludeRefusal>,
) -> Result<BTreeSet<u32>, ExcludeRefusal> {
    let name = &tree.name;
    let corrupt = |reason: String| ExcludeRefusal::Corrupt(format!("tree {name:?}: {reason}"));
    let usable = geometry.usable;
    let mut pages = BTreeSet::new();
    let mut claim = |page: u32, what: &str, pages: &mut BTreeSet<u32>| {
        geometry.check(page, what).map_err(corrupt)?;
        if !claimed.insert(page) {
            return Err(corrupt(format!(
                "{what} page {page} also belongs to another tree, the freelist, or this tree twice"
            )));
        }
        pages.insert(page);
        Ok(())
    };
    let mut stack = vec![(tree.root, 0usize)];
    claim(tree.root, "root", &mut pages)?;
    while let Some((number, depth)) = stack.pop() {
        if depth > MAX_TREE_DEPTH {
            return Err(corrupt(format!("deeper than {MAX_TREE_DEPTH} levels")));
        }
        let page = read(number)?;
        let flag = page[0];
        let interior = if flag == tree.kind.interior_flag() {
            true
        } else if flag == tree.kind.leaf_flag() {
            false
        } else {
            return Err(corrupt(format!(
                "page {number} has type {flag:#04x}, not a {:?} b-tree page",
                tree.kind
            )));
        };
        let header = if interior { 12 } else { 8 };
        let cells = be_u16(&page, 3);
        let pointers_end = header + 2 * cells;
        if pointers_end > usable {
            return Err(corrupt(format!(
                "page {number} claims {cells} cells, more than fit"
            )));
        }
        if interior {
            let right = be_u32(&page, 8);
            claim(right, "right-child", &mut pages)?;
            stack.push((right, depth + 1));
        }
        for cell in 0..cells {
            let at = be_u16(&page, header + 2 * cell);
            if at < pointers_end || at >= usable {
                return Err(corrupt(format!(
                    "page {number} cell {cell} starts at {at}, outside the content area"
                )));
            }
            let mut cursor = at;
            if interior {
                if cursor + 4 > usable {
                    return Err(corrupt(format!(
                        "page {number} cell {cell}'s child pointer lies outside the page"
                    )));
                }
                let child = be_u32(&page, cursor);
                claim(child, "child", &mut pages)?;
                stack.push((child, depth + 1));
                cursor += 4;
                // A table interior cell is a child pointer and a rowid key;
                // it carries no payload.
                if tree.kind == TreeKind::Table {
                    continue;
                }
            }
            let (payload, length) = varint(&page, cursor, usable).map_err(corrupt)?;
            cursor += length;
            let table_leaf = tree.kind == TreeKind::Table;
            if table_leaf {
                let (_, length) = varint(&page, cursor, usable).map_err(corrupt)?;
                cursor += length;
            }
            let local = local_payload(payload, usable, table_leaf);
            if local == payload {
                if cursor + local as usize > usable {
                    return Err(corrupt(format!(
                        "page {number} cell {cell}'s payload runs past the page"
                    )));
                }
                continue;
            }
            // A spilling cell ends its local payload with the first overflow
            // page's number; each overflow page starts with the next one's.
            let pointer = cursor + local as usize;
            if pointer + 4 > usable {
                return Err(corrupt(format!(
                    "page {number} cell {cell}'s overflow pointer lies outside the page"
                )));
            }
            let mut remaining = payload - local;
            let mut next = be_u32(&page, pointer);
            while remaining > 0 {
                claim(next, "overflow", &mut pages)?;
                let overflow = read(next)?;
                remaining = remaining.saturating_sub((usable - 4) as u64);
                next = be_u32(&overflow, 0);
                if remaining == 0 && next != 0 {
                    return Err(corrupt(format!(
                        "page {number} cell {cell}'s overflow chain is longer than its payload"
                    )));
                }
            }
        }
    }
    Ok(pages)
}

/// The parts of a masked image, before it is rendered: everything the walk
/// found. Kept separate from rendering so tests can break one fact (a freed
/// page left out) and show that the result is caught.
#[derive(Debug, Clone)]
struct MaskWork {
    page_size: usize,
    usable: usize,
    page1: Vec<u8>,
    /// Roots that stay in place as empty leaves.
    roots: Vec<(u32, TreeKind)>,
    /// Every page of the rebuilt freelist: the old freelist and the
    /// non-root pages of the excluded trees.
    free: BTreeSet<u32>,
    tree_pages: u64,
    free_before: u64,
}

/// Read page 1 and the freelist, check the database is one this can mask,
/// and walk every excluded tree.
fn collect(
    page_count: u32,
    page_size: usize,
    read_page: &mut dyn FnMut(u32) -> Result<Vec<u8>, String>,
    trees: &[ExcludedTree],
) -> Result<MaskWork, ExcludeRefusal> {
    if page_count == 0 || !(512..=65_536).contains(&page_size) {
        return Err(ExcludeRefusal::Corrupt(format!(
            "{page_count} pages of {page_size} bytes is not a database"
        )));
    }
    let page1 = read_page(1).map_err(ExcludeRefusal::Read)?;
    if page1.len() != page_size {
        return Err(ExcludeRefusal::Read(format!(
            "page 1 is {} bytes, expected {page_size}",
            page1.len()
        )));
    }
    let reserved = usize::from(page1[RESERVED_BYTES_OFFSET]);
    let usable = page_size - reserved;
    // SQLite refuses databases whose usable page size is below 480 bytes.
    if usable < 480 {
        return Err(ExcludeRefusal::Corrupt(format!(
            "usable page size {usable} is below SQLite's minimum"
        )));
    }
    // Every page this reads is one the masked image rewrites or frees. If an
    // extension keeps data in the reserved region (a checksum or an
    // encryption nonce), it is non-zero on every page it covers, and the
    // rewritten pages would need that extension to recompute it. A region
    // that is zero on every page read was reserved but never used, and the
    // rewritten pages keep it zero.
    let mut read = |number: u32| -> Result<Vec<u8>, ExcludeRefusal> {
        let page = if number == 1 {
            page1.clone()
        } else {
            read_page(number).map_err(ExcludeRefusal::Read)?
        };
        if page.len() != page_size {
            return Err(ExcludeRefusal::Read(format!(
                "page {number} is {} bytes, expected {page_size}",
                page.len()
            )));
        }
        if page[usable..].iter().any(|&byte| byte != 0) {
            return Err(ExcludeRefusal::ReservedBytesInUse {
                reserved: reserved as u8,
                page: number,
            });
        }
        Ok(page)
    };
    let page1 = read(1)?;
    // plan_exclusion already asked PRAGMA auto_vacuum; the header field is
    // checked again because a caller can hand this any tree list.
    let largest_root = be_u32(&page1, LARGEST_ROOT_OFFSET);
    if largest_root != 0 {
        return Err(ExcludeRefusal::AutoVacuum(
            1 + i64::from(be_u32(&page1, 64) != 0),
        ));
    }
    let geometry = Geometry {
        page_count,
        usable,
        lock_page: 0x4000_0000u64 / page_size as u64 + 1,
    };
    let freelist = walk_freelist(&page1, &geometry, &mut read)?;
    let mut claimed: HashSet<u32> = freelist.all().into_iter().collect();
    let mut free = freelist.all();
    let free_before = free.len() as u64;
    let mut roots = Vec::new();
    let mut tree_pages = 0u64;
    for tree in trees {
        let pages = walk_tree(tree, &geometry, &mut claimed, &mut read)?;
        tree_pages += pages.len() as u64;
        roots.push((tree.root, tree.kind));
        free.extend(pages.into_iter().filter(|&page| page != tree.root));
    }
    Ok(MaskWork {
        page_size,
        usable: geometry.usable,
        page1,
        roots,
        free,
        tree_pages,
        free_before,
    })
}

/// An empty b-tree leaf as SQLite writes one for a table with no rows: the
/// page type, no freeblock, no cells, the cell content area starting at the
/// end of the usable space (stored as 0 when that is 65536), and no
/// fragmented bytes. Never used for page 1, whose b-tree header follows the
/// 100-byte file header.
fn empty_leaf(kind: TreeKind, page_size: usize, usable: usize) -> Vec<u8> {
    let mut page = vec![0u8; page_size];
    page[0] = kind.leaf_flag();
    let content_start = (usable % 65_536) as u16;
    page[5..7].copy_from_slice(&content_start.to_be_bytes());
    page
}

/// Leaves engram puts on one freelist trunk. Readers accept up to
/// usable/4 - 2, but SQLite itself never fills the last six slots, because
/// versions before 3.6.0 called such a trunk corrupt; engram writes what
/// SQLite writes.
fn trunk_capacity(usable: usize) -> usize {
    usable / 4 - 8
}

/// Render the masked image. The freelist is laid out deterministically by
/// page number: page numbers are cut into fixed buckets of capacity+1
/// consecutive numbers, and each bucket that holds free pages gets one trunk
/// (its lowest free page) listing the rest as leaves. A night that frees or
/// reuses pages in one bucket then rewrites that bucket's trunk, plus the
/// previous trunk's next pointer if the bucket appears or empties, and leaves
/// every other trunk byte-identical.
fn render(work: &MaskWork) -> MaskedImage {
    let capacity = trunk_capacity(work.usable);
    let bucket_span = capacity as u32 + 1;
    let mut buckets: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for &page in &work.free {
        buckets.entry(page / bucket_span).or_default().push(page);
    }
    let mut pages = BTreeMap::new();
    let trunks: Vec<&Vec<u32>> = buckets.values().collect();
    for (at, members) in trunks.iter().enumerate() {
        let trunk = members[0];
        let next = trunks.get(at + 1).map_or(0, |members| members[0]);
        let mut page = vec![0u8; work.page_size];
        page[0..4].copy_from_slice(&next.to_be_bytes());
        page[4..8].copy_from_slice(&((members.len() - 1) as u32).to_be_bytes());
        for (slot, &leaf) in members[1..].iter().enumerate() {
            page[8 + 4 * slot..12 + 4 * slot].copy_from_slice(&leaf.to_be_bytes());
            pages.insert(leaf, MaskedPage::Zero);
        }
        pages.insert(trunk, MaskedPage::Bytes(page));
    }
    for &(root, kind) in &work.roots {
        pages.insert(
            root,
            MaskedPage::Bytes(empty_leaf(kind, work.page_size, work.usable)),
        );
    }
    let mut page1 = work.page1.clone();
    let first_trunk = trunks.first().map_or(0, |members| members[0]);
    page1[FREELIST_TRUNK_OFFSET..FREELIST_TRUNK_OFFSET + 4]
        .copy_from_slice(&first_trunk.to_be_bytes());
    page1[FREELIST_COUNT_OFFSET..FREELIST_COUNT_OFFSET + 4]
        .copy_from_slice(&(work.free.len() as u32).to_be_bytes());
    pages.insert(1, MaskedPage::Bytes(page1));
    MaskedImage {
        pages,
        tree_pages: work.tree_pages,
        free_before: work.free_before,
        free_after: work.free.len() as u64,
        trunks: trunks.len() as u64,
    }
}

/// Compute the masked image of one snapshot: every tree in `trees` emptied,
/// its other pages freed, and the freelist rebuilt to hold them.
///
/// `read_page` returns a page's bytes by page number and must read the same
/// snapshot that `page_count`, `page_size` and `trees` describe (in PageDb
/// capture: `sqlite_dbpage` inside the capture's read transaction). Pass the
/// trees from [`plan_exclusion`]; an index left out of `trees` while its
/// table is in it leaves the index describing rows that are gone.
pub fn mask_excluded_trees(
    page_count: u32,
    page_size: usize,
    read_page: &mut dyn FnMut(u32) -> Result<Vec<u8>, String>,
    trees: &[ExcludedTree],
) -> Result<MaskedImage, ExcludeRefusal> {
    Ok(render(&collect(page_count, page_size, read_page, trees)?))
}

/// The freelist of a snapshot, walked from page 1 with the same checks the
/// masking uses. PageDb capture today backs up the leaves as zeros and the
/// trunks as they are.
pub fn read_freelist(
    page_count: u32,
    page_size: usize,
    read_page: &mut dyn FnMut(u32) -> Result<Vec<u8>, String>,
) -> Result<Freelist, ExcludeRefusal> {
    let mut read = |number: u32| read_page(number).map_err(ExcludeRefusal::Read);
    let page1 = read(1)?;
    let geometry = Geometry {
        page_count,
        usable: page_size - usize::from(page1[RESERVED_BYTES_OFFSET]),
        lock_page: 0x4000_0000u64 / page_size as u64 + 1,
    };
    walk_freelist(&page1, &geometry, &mut read)
}

/// The page count and page size of `connection`'s main database, as its
/// current read transaction sees them.
pub fn dbpage_geometry(connection: &Connection) -> Result<(u32, usize), ExcludeRefusal> {
    let page_count: u32 = connection
        .query_row("PRAGMA main.page_count", [], |row| row.get(0))
        .map_err(schema_error)?;
    let page_size: usize = connection
        .query_row("PRAGMA main.page_size", [], |row| {
            let value = row.get::<_, i64>(0)?;
            usize::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(0, value))
        })
        .map_err(schema_error)?;
    Ok((page_count, page_size))
}

/// Plan and mask in one step against a connection whose current read
/// transaction is the snapshot, reading pages through `sqlite_dbpage`.
pub fn mask_connection(
    connection: &Connection,
    excluded: &[&str],
) -> Result<MaskedExclusion, ExcludeRefusal> {
    let plan = plan_exclusion(connection, excluded)?;
    let (page_count, page_size) = dbpage_geometry(connection)?;
    let mut statement = connection
        .prepare("SELECT data FROM sqlite_dbpage WHERE pgno = ?1")
        .map_err(schema_error)?;
    let mut read_page = |number: u32| -> Result<Vec<u8>, String> {
        statement
            .query_row([number], |row| row.get::<_, Vec<u8>>(0))
            .map_err(|error| format!("read page {number}: {error}"))
    };
    let image = mask_excluded_trees(page_count, page_size, &mut read_page, &plan.trees)?;
    Ok((plan, image))
}

/// Write the database `connection`'s current read transaction sees to a new
/// file at `dest`, page by page from `sqlite_dbpage`, with `image`'s pages in
/// place of the snapshot's. This is what a PageDb restore of a masked capture
/// would produce. Returns the number of pages written.
pub fn write_masked_file(
    connection: &Connection,
    image: &MaskedImage,
    dest: &std::path::Path,
) -> Result<u64, ExcludeRefusal> {
    use std::io::Write;
    let (_, page_size) = dbpage_geometry(connection)?;
    let io = |error: std::io::Error| ExcludeRefusal::Read(format!("write masked file: {error}"));
    // Windows protects the empty plaintext file before returning its writer.
    // Keep the established Unix output modes for the standalone masking tool.
    #[cfg(windows)]
    let file = crate::private_fs::open_options()
        .create_new(true)
        .open(dest);
    #[cfg(not(windows))]
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest);
    let file = file.map_err(io)?;
    let mut file = std::io::BufWriter::with_capacity(1024 * 1024, file);
    let zeros = vec![0u8; page_size];
    let mut statement = connection
        .prepare("SELECT pgno, data FROM sqlite_dbpage ORDER BY pgno")
        .map_err(schema_error)?;
    let mut rows = statement.query([]).map_err(schema_error)?;
    let mut written = 0u64;
    while let Some(row) = rows.next().map_err(schema_error)? {
        let number: u32 = row.get(0).map_err(schema_error)?;
        if u64::from(number) != written + 1 {
            return Err(ExcludeRefusal::Read(format!(
                "sqlite_dbpage returned page {number} after {written} pages"
            )));
        }
        match image.pages.get(&number) {
            Some(MaskedPage::Zero) => file.write_all(&zeros).map_err(io)?,
            Some(MaskedPage::Bytes(bytes)) => file.write_all(bytes).map_err(io)?,
            None => {
                let data = row
                    .get_ref(1)
                    .and_then(|value| value.as_blob().map_err(Into::into))
                    .map_err(schema_error)?;
                file.write_all(data).map_err(io)?;
            }
        }
        written += 1;
    }
    file.flush().map_err(io)?;
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::types::Value;
    use rusqlite::OpenFlags;
    use std::path::{Path, PathBuf};

    fn tempdir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "engram-exclude-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A WAL database built by `sql`, with automatic checkpoints off so the
    /// fixture's rows stay in the write-ahead log and the masking has to read
    /// them through the pager, as capture does. The returned writer keeps the
    /// log alive; drop it only after masking.
    fn fixture(dir: &Path, sql: &str) -> (PathBuf, Connection) {
        let path = dir.join("source.db");
        let writer = Connection::open(&path).unwrap();
        writer
            .execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;")
            .unwrap();
        writer.execute_batch(sql).unwrap();
        (path, writer)
    }

    fn reader(path: &Path) -> Connection {
        Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .unwrap()
    }

    /// Run `body` inside one read transaction of `path`, the snapshot.
    fn in_snapshot<R>(path: &Path, body: impl FnOnce(&Connection) -> R) -> R {
        let connection = reader(path);
        connection.execute_batch("BEGIN").unwrap();
        let result = body(&connection);
        connection.execute_batch("COMMIT").unwrap();
        result
    }

    /// Plan and mask `source` excluding `excluded`, and write the masked
    /// database to `dest`.
    fn mask_to(source: &Path, excluded: &[&str], dest: &Path) -> (ExclusionPlan, MaskedImage) {
        in_snapshot(source, |connection| {
            let (plan, image) = mask_connection(connection, excluded).unwrap();
            write_masked_file(connection, &image, dest).unwrap();
            (plan, image)
        })
    }

    /// Mask with a hand-edited [`MaskWork`], to show a broken fact is caught.
    fn mask_work_to(
        source: &Path,
        trees: &[ExcludedTree],
        edit: impl FnOnce(&mut MaskWork),
        dest: &Path,
    ) {
        in_snapshot(source, |connection| {
            let (page_count, page_size) = dbpage_geometry(connection).unwrap();
            let mut statement = connection
                .prepare("SELECT data FROM sqlite_dbpage WHERE pgno = ?1")
                .unwrap();
            let mut read_page = |number: u32| -> Result<Vec<u8>, String> {
                statement
                    .query_row([number], |row| row.get(0))
                    .map_err(|e| e.to_string())
            };
            let mut work = collect(page_count, page_size, &mut read_page, trees).unwrap();
            edit(&mut work);
            write_masked_file(connection, &render(&work), dest).unwrap();
        });
    }

    fn integrity(connection: &Connection) -> Vec<String> {
        let mut statement = connection.prepare("PRAGMA integrity_check").unwrap();
        let rows = statement.query_map([], |row| row.get(0)).unwrap();
        rows.map(Result::unwrap).collect()
    }

    fn rows(connection: &Connection, sql: &str) -> Vec<Vec<Value>> {
        let mut statement = connection.prepare(sql).unwrap();
        let columns = statement.column_count();
        let rows = statement
            .query_map([], |row| {
                (0..columns).map(|at| row.get::<_, Value>(at)).collect()
            })
            .unwrap();
        rows.map(Result::unwrap).collect()
    }

    fn quote(name: &str) -> String {
        format!("\"{}\"", name.replace('"', "\"\""))
    }

    /// Full ordered dumps of every kept table (in its own b-tree order, never
    /// through an index) and every kept index (in index order, through that
    /// index), keyed by object name.
    fn kept_dumps(connection: &Connection, excluded: &[&str]) -> BTreeMap<String, Vec<Vec<Value>>> {
        let excluded: BTreeSet<String> = excluded.iter().map(|n| n.to_ascii_lowercase()).collect();
        let objects = rows(
            connection,
            "SELECT type, name, tbl_name, sql IS NULL FROM sqlite_schema \
             WHERE type IN ('table', 'index') AND rootpage > 0 ORDER BY name",
        );
        let text = |value: &Value| match value {
            Value::Text(text) => text.clone(),
            other => panic!("expected text, got {other:?}"),
        };
        let mut dumps = BTreeMap::new();
        for object in objects {
            let (kind, name, table) = (text(&object[0]), text(&object[1]), text(&object[2]));
            if excluded.contains(&table.to_ascii_lowercase()) {
                continue;
            }
            let sql = if kind == "table" {
                format!("SELECT * FROM {} NOT INDEXED", quote(&name))
            } else {
                // Every column the index stores, ordered by its key columns,
                // read through the index itself.
                let info = rows(
                    connection,
                    &format!(
                        "SELECT cid, name, desc, key FROM pragma_index_xinfo('{}') ORDER BY seqno",
                        name.replace('\'', "''")
                    ),
                );
                let mut columns = Vec::new();
                let mut order = Vec::new();
                for column in info {
                    let Value::Integer(cid) = column[0] else {
                        panic!()
                    };
                    let expression = match (&column[1], cid) {
                        (Value::Text(name), _) => quote(name),
                        (_, -1) => "rowid".to_string(),
                        _ => panic!("expression indexes are not in these fixtures"),
                    };
                    // The index sorts on its key columns and then on the
                    // row's key (rowid or primary key), always ascending.
                    let direction =
                        if column[3] == Value::Integer(1) && column[2] == Value::Integer(1) {
                            "DESC"
                        } else {
                            "ASC"
                        };
                    order.push(format!("{expression} {direction}"));
                    columns.push(expression);
                }
                format!(
                    "SELECT {} FROM {} INDEXED BY {} ORDER BY {}",
                    columns.join(", "),
                    quote(&table),
                    quote(&name),
                    order.join(", ")
                )
            };
            dumps.insert(name, rows(connection, &sql));
        }
        dumps
    }

    /// Everything a masked file must satisfy: SQLite calls it sound, its
    /// foreign keys hold, the excluded tables are empty, and every kept table
    /// and index reads back exactly as the source's snapshot does. Then each
    /// excluded table takes a new row through `inserts` and stays sound.
    fn assert_masked(source: &Path, masked: &Path, excluded: &[&str], inserts: &[&str]) {
        let expected = in_snapshot(source, |connection| kept_dumps(connection, excluded));
        // Every fixture keeps at least one non-empty table and one more
        // object, so the comparison below can never pass by comparing nothing.
        assert!(
            expected.len() >= 2 && expected.values().any(|rows| !rows.is_empty()),
            "the fixture keeps nothing to compare"
        );
        let connection = Connection::open(masked).unwrap();
        assert_eq!(integrity(&connection), ["ok"]);
        assert!(rows(&connection, "PRAGMA foreign_key_check").is_empty());
        for table in excluded {
            let count: i64 = connection
                .query_row(&format!("SELECT count(*) FROM {}", quote(table)), [], |r| {
                    r.get(0)
                })
                .unwrap();
            assert_eq!(count, 0, "excluded table {table} still has rows");
        }
        let actual = kept_dumps(&connection, excluded);
        assert_eq!(
            actual.keys().collect::<Vec<_>>(),
            expected.keys().collect::<Vec<_>>()
        );
        for (name, rows) in &expected {
            assert!(
                actual[name] == *rows,
                "kept object {name} differs from the source"
            );
        }
        for insert in inserts {
            connection.execute_batch(insert).unwrap();
        }
        assert_eq!(integrity(&connection), ["ok"]);
        for table in excluded {
            let count: i64 = connection
                .query_row(&format!("SELECT count(*) FROM {}", quote(table)), [], |r| {
                    r.get(0)
                })
                .unwrap();
            assert!(count > 0, "excluded table {table} took no new row");
        }
    }

    fn tree_names(plan: &ExclusionPlan) -> Vec<(&str, TreeKind)> {
        let mut names: Vec<_> = plan
            .trees
            .iter()
            .map(|tree| (tree.name.as_str(), tree.kind))
            .collect();
        names.sort_by_key(|(name, _)| *name);
        names
    }

    const KEPT: &str = "
        CREATE TABLE keep (id INTEGER PRIMARY KEY, label TEXT NOT NULL, n INT);
        CREATE INDEX keep_label ON keep(label);
        WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < 3000)
        INSERT INTO keep SELECT i, printf('label-%08d', (i * 7919) % 3000), i % 17 FROM c;
    ";

    #[test]
    fn a_rowid_table_is_emptied_and_everything_else_survives() {
        let dir = tempdir("rowid");
        let (source, _writer) = fixture(
            &dir,
            &format!(
                "{KEPT}
                CREATE TABLE logs (id INTEGER PRIMARY KEY, at INT NOT NULL, msg TEXT NOT NULL);
                WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < 5000)
                INSERT INTO logs SELECT i, i * 10, printf('log line %d', i) FROM c;"
            ),
        );
        let masked = dir.join("masked.db");
        let (plan, image) = mask_to(&source, &["logs"], &masked);
        assert_eq!(tree_names(&plan), [("logs", TreeKind::Table)]);
        assert!(image.tree_pages > 10, "{image:?}");
        assert_masked(
            &source,
            &masked,
            &["logs"],
            &["INSERT INTO logs (at, msg) VALUES (1, 'after restore')"],
        );
    }

    #[test]
    fn a_without_rowid_table_is_emptied_as_an_index_tree() {
        let dir = tempdir("without-rowid");
        let (source, _writer) = fixture(
            &dir,
            &format!(
                "{KEPT}
                CREATE TABLE cache (k TEXT PRIMARY KEY, v BLOB NOT NULL, hits INT) WITHOUT ROWID;
                CREATE INDEX cache_hits ON cache(hits);
                WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < 4000)
                INSERT INTO cache SELECT printf('key-%06d', i), randomblob(200), i % 31 FROM c;"
            ),
        );
        let masked = dir.join("masked.db");
        let (plan, _) = mask_to(&source, &["CACHE"], &masked);
        assert_eq!(
            tree_names(&plan),
            [("cache", TreeKind::Index), ("cache_hits", TreeKind::Index)]
        );
        assert_masked(
            &source,
            &masked,
            &["cache"],
            &["INSERT INTO cache VALUES ('fresh', x'00', 1)"],
        );
    }

    #[test]
    fn every_index_and_autoindex_of_an_excluded_table_is_found_and_emptied() {
        let dir = tempdir("indexes");
        let (source, _writer) = fixture(
            &dir,
            &format!(
                "{KEPT}
                CREATE TABLE events (
                    id INTEGER PRIMARY KEY,
                    uid TEXT NOT NULL UNIQUE,
                    kind INT NOT NULL,
                    body TEXT NOT NULL,
                    UNIQUE (kind, body)
                );
                CREATE INDEX events_kind ON events(kind DESC);
                CREATE INDEX events_body ON events(body, kind);
                WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < 6000)
                INSERT INTO events SELECT i, printf('uid-%d', i), i % 13, printf('body %d', i) FROM c;"
            ),
        );
        let masked = dir.join("masked.db");
        let (plan, _) = mask_to(&source, &["events"], &masked);
        assert_eq!(
            tree_names(&plan),
            [
                ("events", TreeKind::Table),
                ("events_body", TreeKind::Index),
                ("events_kind", TreeKind::Index),
                ("sqlite_autoindex_events_1", TreeKind::Index),
                ("sqlite_autoindex_events_2", TreeKind::Index),
            ]
        );
        assert_masked(
            &source,
            &masked,
            &["events"],
            &["INSERT INTO events (uid, kind, body) VALUES ('uid-1', 1, 'body 1')"],
        );
    }

    #[test]
    fn overflow_chains_in_table_and_index_trees_are_freed_and_kept_ones_survive() {
        let dir = tempdir("overflow");
        // Values of several pages force overflow chains: blobs in the table
        // b-trees and long text in the index b-trees, both excluded and kept.
        let (source, _writer) = fixture(
            &dir,
            "CREATE TABLE blobs (id INTEGER PRIMARY KEY, name TEXT NOT NULL, data BLOB NOT NULL);
             CREATE INDEX blobs_name ON blobs(name);
             WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < 300)
             INSERT INTO blobs SELECT i, printf('%d-%s', i, hex(randomblob(3000))),
                 randomblob(4096 * (1 + i % 4) + i) FROM c;
             CREATE TABLE kept_blobs (id INTEGER PRIMARY KEY, name TEXT NOT NULL, data BLOB);
             CREATE INDEX kept_blobs_name ON kept_blobs(name);
             WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < 200)
             INSERT INTO kept_blobs SELECT i, printf('%d-%s', i, hex(randomblob(2500))),
                 randomblob(5000 + 37 * i) FROM c;",
        );
        let masked = dir.join("masked.db");
        let (_, image) = mask_to(&source, &["blobs"], &masked);
        // 300 rows of at least one full page each, plus index overflow.
        assert!(image.tree_pages > 600, "{image:?}");
        assert_masked(
            &source,
            &masked,
            &["blobs"],
            &["INSERT INTO blobs (name, data) VALUES (hex(randomblob(4000)), randomblob(20000))"],
        );
    }

    #[test]
    fn multi_level_trees_of_tens_of_thousands_of_rows_are_walked_whole() {
        let dir = tempdir("deep");
        let (source, _writer) = fixture(
            &dir,
            "CREATE TABLE telemetry (id INTEGER PRIMARY KEY, metric TEXT NOT NULL, value REAL);
             CREATE INDEX telemetry_metric ON telemetry(metric, value);
             WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < 60000)
             INSERT INTO telemetry SELECT i, printf('metric.%d.%s', i % 97, hex(randomblob(8))),
                 i * 0.5 FROM c;
             CREATE TABLE state (id INTEGER PRIMARY KEY, v TEXT NOT NULL);
             CREATE INDEX state_v ON state(v);
             WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < 40000)
             INSERT INTO state SELECT i, printf('state-%s', hex(randomblob(10))) FROM c;",
        );
        // Both excluded trees are at least three levels deep: the root is an
        // interior page whose children are interior pages too.
        in_snapshot(&source, |connection| {
            for name in ["telemetry", "telemetry_metric"] {
                let depth: i64 = connection
                    .query_row(
                        "SELECT count(DISTINCT length(path) - length(replace(path, '/', ''))) \
                         FROM dbstat WHERE name = ?1 AND pagetype = 'internal'",
                        [name],
                        |row| row.get(0),
                    )
                    .unwrap();
                assert!(depth >= 2, "{name} has {depth} interior levels");
            }
        });
        let masked = dir.join("masked.db");
        let (_, image) = mask_to(&source, &["telemetry"], &masked);
        assert!(image.tree_pages > 1000, "{image:?}");
        assert!(image.trunks >= 2, "{image:?}");
        assert_masked(
            &source,
            &masked,
            &["telemetry"],
            &["INSERT INTO telemetry (metric, value) VALUES ('m', 1)"],
        );
    }

    #[test]
    fn pre_existing_free_pages_join_the_rebuilt_freelist() {
        let dir = tempdir("free");
        let (source, writer) = fixture(
            &dir,
            &format!(
                "{KEPT}
                CREATE TABLE scratch (id INTEGER PRIMARY KEY, v BLOB);
                WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < 3000)
                INSERT INTO scratch SELECT i, randomblob(900) FROM c;
                CREATE TABLE audit (id INTEGER PRIMARY KEY, v TEXT NOT NULL);
                WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < 8000)
                INSERT INTO audit SELECT i, printf('audit %d %s', i, hex(randomblob(20))) FROM c;
                DROP TABLE scratch;
                DELETE FROM keep WHERE id % 3 = 0;"
            ),
        );
        let free_before: u32 = writer
            .query_row("PRAGMA freelist_count", [], |row| row.get(0))
            .unwrap();
        assert!(
            free_before > 500,
            "the fixture freed only {free_before} pages"
        );
        let masked = dir.join("masked.db");
        let (plan, image) = mask_to(&source, &["audit"], &masked);
        assert_eq!(image.free_before, u64::from(free_before));
        let roots = plan.trees.len() as u64;
        assert_eq!(
            image.free_after,
            image.free_before + image.tree_pages - roots
        );
        let freelist: i64 = Connection::open(&masked)
            .unwrap()
            .query_row("PRAGMA freelist_count", [], |row| row.get(0))
            .unwrap();
        assert_eq!(u64::try_from(freelist).unwrap(), image.free_after);
        assert_masked(
            &source,
            &masked,
            &["audit"],
            &["INSERT INTO audit (v) VALUES ('after restore')"],
        );
    }

    #[test]
    fn an_excluded_table_rooted_near_the_end_of_the_file_is_emptied() {
        let dir = tempdir("high-root");
        let (source, _writer) = fixture(
            &dir,
            &format!(
                "{KEPT}
                CREATE TABLE bulk (id INTEGER PRIMARY KEY, v BLOB NOT NULL);
                WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < 4000)
                INSERT INTO bulk SELECT i, randomblob(1000) FROM c;
                CREATE TABLE late (id INTEGER PRIMARY KEY, v TEXT NOT NULL);
                CREATE INDEX late_v ON late(v);
                WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < 2000)
                INSERT INTO late SELECT i, printf('late %d', i) FROM c;"
            ),
        );
        let masked = dir.join("masked.db");
        let (plan, _) = mask_to(&source, &["late"], &masked);
        let page_count = in_snapshot(&source, |c| dbpage_geometry(c).unwrap().0);
        for tree in &plan.trees {
            assert!(
                tree.root > page_count * 3 / 4,
                "{} is rooted at page {} of {page_count}",
                tree.name,
                tree.root
            );
        }
        assert_masked(
            &source,
            &masked,
            &["late"],
            &["INSERT INTO late (v) VALUES ('after restore')"],
        );
    }

    /// A kept table that maintains an excluded projection through a trigger,
    /// and an excluded table whose trigger writes a kept one.
    const TRIGGERS: &str = "
        CREATE TABLE orders (id INTEGER PRIMARY KEY, total INT NOT NULL);
        CREATE TABLE order_totals (bucket INT PRIMARY KEY, n INT NOT NULL, sum INT NOT NULL);
        CREATE TABLE order_log (id INTEGER PRIMARY KEY, order_id INT, note TEXT);
        CREATE TABLE alerts (id INTEGER PRIMARY KEY, msg TEXT);
        CREATE TRIGGER orders_project AFTER INSERT ON orders BEGIN
            INSERT INTO \"order_totals\" (bucket, n, sum) VALUES (new.total % 10, 1, new.total)
                ON CONFLICT (bucket) DO UPDATE SET n = n + 1, sum = sum + excluded.sum;
            INSERT OR IGNORE INTO order_log (order_id, note) VALUES (new.id, 'created');
        END;
        CREATE TRIGGER orders_forget AFTER DELETE ON orders BEGIN
            DELETE FROM order_log WHERE order_id = old.id;
            UPDATE OR REPLACE [order_totals] SET n = n - 1 WHERE bucket = old.total % 10;
        END;
        CREATE TRIGGER log_alert AFTER INSERT ON order_log WHEN new.note = 'alarm' BEGIN
            INSERT INTO alerts (msg) VALUES ('log said ' || replace(new.note, 'a', 'b'));
        END;
        CREATE TRIGGER alerts_inside AFTER INSERT ON alerts BEGIN
            SELECT 'no write here: UPDATE orders SET total = 0';
        END;
        WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < 3000)
        INSERT INTO orders SELECT i, i * 3 FROM c;
        INSERT INTO order_log (order_id, note) VALUES (1, 'alarm');
    ";

    #[test]
    fn triggers_across_the_boundary_are_warnings_and_the_masked_file_stays_sound() {
        let dir = tempdir("triggers");
        let (source, _writer) = fixture(&dir, TRIGGERS);
        let masked = dir.join("masked.db");
        let (plan, _) = mask_to(&source, &["order_totals", "order_log"], &masked);
        let warning = |trigger: &str, table: &str, writes: &[&str], direction| TriggerWarning {
            trigger: trigger.into(),
            table: table.into(),
            writes: writes.iter().map(|w| w.to_string()).collect(),
            direction,
        };
        assert_eq!(
            plan.warnings,
            [
                warning(
                    "log_alert",
                    "order_log",
                    &["alerts"],
                    TriggerDirection::ExcludedWritesIncluded
                ),
                warning(
                    "orders_forget",
                    "orders",
                    &["order_log", "order_totals"],
                    TriggerDirection::IncludedWritesExcluded
                ),
                warning(
                    "orders_project",
                    "orders",
                    &["order_log", "order_totals"],
                    TriggerDirection::IncludedWritesExcluded
                ),
            ]
        );
        // The triggers keep firing after the restore: a new order lands in the
        // emptied projection.
        assert_masked(
            &source,
            &masked,
            &["order_totals", "order_log"],
            &["INSERT INTO orders (total) VALUES (7)"],
        );
    }

    #[test]
    fn the_trigger_scan_reads_only_the_body_and_skips_upsert_and_functions() {
        assert_eq!(
            trigger_writes(
                "CREATE TRIGGER t AFTER UPDATE ON a BEGIN \
                 INSERT INTO b VALUES (replace('x', 'y', 'z')) ON CONFLICT DO UPDATE SET c = 1; \
                 -- DELETE FROM commented\n\
                 /* UPDATE hidden SET x = 1 */ \
                 REPLACE INTO \"Q\"\"uoted\" VALUES (1); \
                 UPDATE OR ABORT temp.d SET x = 1; \
                 DELETE FROM `e`; END"
            ),
            ["b", "d", "e", "q\"uoted"]
                .into_iter()
                .map(String::from)
                .collect()
        );
    }

    fn refusal(sql: &str, excluded: &[&str]) -> ExcludeRefusal {
        let dir = tempdir("refusal");
        let (source, _writer) = fixture(&dir, sql);
        in_snapshot(&source, |connection| {
            mask_connection(connection, excluded).expect_err("the exclusion must be refused")
        })
    }

    #[test]
    fn exclusions_the_masked_file_could_not_represent_are_refused_by_name() {
        let base = "CREATE TABLE keep (id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT);
                    INSERT INTO keep (v) VALUES ('a');
                    CREATE TABLE logs (id INTEGER PRIMARY KEY, v TEXT);
                    CREATE VIEW recent AS SELECT * FROM logs;
                    CREATE VIRTUAL TABLE search USING fts5(body);
                    INSERT INTO search VALUES ('hello');";
        assert_eq!(
            refusal(base, &["missing"]),
            ExcludeRefusal::UnknownTable("missing".into())
        );
        for internal in [
            "sqlite_schema",
            "sqlite_master",
            "sqlite_sequence",
            "SQLITE_STAT1",
        ] {
            assert!(
                matches!(refusal(base, &[internal]), ExcludeRefusal::InternalTable { ref name, .. } if name == internal),
                "{internal}"
            );
        }
        assert_eq!(
            refusal(base, &["recent"]),
            ExcludeRefusal::View("recent".into())
        );
        assert_eq!(
            refusal(base, &["search"]),
            ExcludeRefusal::VirtualTable("search".into())
        );
        assert_eq!(
            refusal(base, &["search_data"]),
            ExcludeRefusal::ShadowTable("search_data".into())
        );
        assert_eq!(
            refusal(
                &format!(
                    "{base}
                    CREATE TABLE child (id INTEGER PRIMARY KEY, log INT REFERENCES logs(id));"
                ),
                &["Logs"]
            ),
            ExcludeRefusal::ForeignKeyIntoExcluded {
                child: "child".into(),
                parent: "logs".into()
            }
        );
        // A foreign key from the excluded table into a kept one is fine: the
        // excluded side is empty after the restore.
        let dir = tempdir("fk-out");
        let (source, _writer) = fixture(
            &dir,
            &format!(
                "{base}
                CREATE TABLE notes (id INTEGER PRIMARY KEY, k INT REFERENCES keep(id));
                INSERT INTO notes (k) VALUES (1);"
            ),
        );
        assert_masked(
            &source,
            &mask_dest(&dir, &source, &["notes"]),
            &["notes"],
            &["INSERT INTO notes (k) VALUES (1)"],
        );
    }

    fn mask_dest(dir: &Path, source: &Path, excluded: &[&str]) -> PathBuf {
        let masked = dir.join("masked.db");
        mask_to(source, excluded, &masked);
        masked
    }

    #[test]
    fn an_unused_reserved_region_is_kept_zero_and_a_used_one_is_refused() {
        let dir = tempdir("reserved");
        let path = dir.join("source.db");
        let writer = Connection::open(&path).unwrap();
        // Reserve 12 bytes per page before the first page is written, as the
        // production store this was measured on does.
        let mut reserve: std::os::raw::c_int = 12;
        let status = unsafe {
            rusqlite::ffi::sqlite3_file_control(
                writer.handle(),
                c"main".as_ptr(),
                rusqlite::ffi::SQLITE_FCNTL_RESERVE_BYTES,
                (&mut reserve as *mut std::os::raw::c_int).cast(),
            )
        };
        assert_eq!(status, rusqlite::ffi::SQLITE_OK);
        writer
            .execute_batch(&format!(
                "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
                {KEPT}
                CREATE TABLE logs (id INTEGER PRIMARY KEY, msg TEXT NOT NULL, data BLOB);
                CREATE INDEX logs_msg ON logs(msg);
                WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < 20000)
                INSERT INTO logs SELECT i, printf('message %d', i),
                    CASE WHEN i % 50 = 0 THEN randomblob(9000) END FROM c;"
            ))
            .unwrap();
        let reserved = in_snapshot(&path, |c| {
            let page1: Vec<u8> = c
                .query_row("SELECT data FROM sqlite_dbpage WHERE pgno = 1", [], |r| {
                    r.get(0)
                })
                .unwrap();
            page1[RESERVED_BYTES_OFFSET]
        });
        assert_eq!(reserved, 12);
        let masked = dir.join("masked.db");
        let (_, image) = mask_to(&path, &["logs"], &masked);
        assert!(image.tree_pages > 300, "{image:?}");
        assert_masked(
            &path,
            &masked,
            &["logs"],
            &["INSERT INTO logs (msg, data) VALUES ('after restore', randomblob(10000))"],
        );

        // One non-zero byte in the reserved region of a page the masking
        // reads means an extension owns that space: refuse.
        let plan = in_snapshot(&path, |c| plan_exclusion(c, &["logs"]).unwrap());
        let victim = plan.trees[plan.trees.len() - 1].root;
        let error = in_snapshot(&path, |connection| {
            let (page_count, page_size) = dbpage_geometry(connection).unwrap();
            let mut statement = connection
                .prepare("SELECT data FROM sqlite_dbpage WHERE pgno = ?1")
                .unwrap();
            let mut read = |n: u32| -> Result<Vec<u8>, String> {
                let mut page: Vec<u8> = statement
                    .query_row([n], |row| row.get(0))
                    .map_err(|e| e.to_string())?;
                if n == victim {
                    *page.last_mut().unwrap() = 1;
                }
                Ok(page)
            };
            mask_excluded_trees(page_count, page_size, &mut read, &plan.trees).unwrap_err()
        });
        assert_eq!(
            error,
            ExcludeRefusal::ReservedBytesInUse {
                reserved: 12,
                page: victim
            }
        );
        drop(writer);
    }

    #[test]
    fn auto_vacuum_databases_are_refused() {
        for mode in ["FULL", "INCREMENTAL"] {
            let dir = tempdir("auto-vacuum");
            let path = dir.join("source.db");
            let writer = Connection::open(&path).unwrap();
            writer
                .execute_batch(&format!(
                    "PRAGMA auto_vacuum = {mode}; PRAGMA journal_mode = WAL;
                     CREATE TABLE logs (id INTEGER PRIMARY KEY, v TEXT);
                     INSERT INTO logs (v) VALUES ('x');"
                ))
                .unwrap();
            let error = in_snapshot(&path, |c| mask_connection(c, &["logs"]).unwrap_err());
            assert!(
                matches!(error, ExcludeRefusal::AutoVacuum(1 | 2)),
                "{error}"
            );
            // The header check refuses too, for a caller that skips the plan.
            let error = in_snapshot(&path, |connection| {
                let (page_count, page_size) = dbpage_geometry(connection).unwrap();
                let mut statement = connection
                    .prepare("SELECT data FROM sqlite_dbpage WHERE pgno = ?1")
                    .unwrap();
                let mut read = |n: u32| -> Result<Vec<u8>, String> {
                    statement
                        .query_row([n], |row| row.get(0))
                        .map_err(|e| e.to_string())
                };
                mask_excluded_trees(page_count, page_size, &mut read, &[]).unwrap_err()
            });
            assert!(matches!(error, ExcludeRefusal::AutoVacuum(_)), "{error}");
        }
    }

    /// The corruption tests share an excluded table with an
    /// index, big enough that freeing it touches many pages.
    fn break_fixture(dir: &Path) -> (PathBuf, Connection, Vec<ExcludedTree>) {
        let (source, writer) = fixture(
            dir,
            &format!(
                "{KEPT}
                CREATE TABLE logs (id INTEGER PRIMARY KEY, msg TEXT NOT NULL);
                CREATE INDEX logs_msg ON logs(msg);
                WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < 5000)
                INSERT INTO logs SELECT i, printf('message %d', i) FROM c;"
            ),
        );
        let plan = in_snapshot(&source, |c| plan_exclusion(c, &["logs"]).unwrap());
        assert_eq!(plan.trees.len(), 2);
        (source, writer, plan.trees)
    }

    fn masked_integrity(masked: &Path) -> String {
        integrity(&Connection::open(masked).unwrap()).join("\n")
    }

    #[test]
    fn the_unbroken_break_fixture_masks_cleanly() {
        let dir = tempdir("break-control");
        let (source, _writer, trees) = break_fixture(&dir);
        let masked = dir.join("masked.db");
        mask_work_to(&source, &trees, |_| {}, &masked);
        assert_eq!(masked_integrity(&masked), "ok");
    }

    #[test]
    fn a_freed_page_left_off_the_freelist_is_caught_by_integrity_check() {
        let dir = tempdir("break-freelist");
        let (source, _writer, trees) = break_fixture(&dir);
        let masked = dir.join("masked.db");
        let mut dropped = 0;
        mask_work_to(
            &source,
            &trees,
            |work| {
                dropped = *work.free.iter().nth(work.free.len() / 2).unwrap();
                work.free.remove(&dropped);
            },
            &masked,
        );
        let report = masked_integrity(&masked);
        assert!(
            report.contains(&format!("Page {dropped}: never used")),
            "{report}"
        );
    }

    #[test]
    fn an_index_left_out_of_the_exclusion_is_caught_by_integrity_check() {
        let dir = tempdir("break-index");
        let (source, _writer, trees) = break_fixture(&dir);
        let masked = dir.join("masked.db");
        let table_only: Vec<_> = trees
            .into_iter()
            .filter(|tree| tree.kind == TreeKind::Table)
            .collect();
        mask_work_to(&source, &table_only, |_| {}, &masked);
        let report = masked_integrity(&masked);
        assert!(
            report.contains("wrong # of entries in index logs_msg"),
            "{report}"
        );
    }

    #[test]
    fn a_wrong_header_free_count_is_caught_by_integrity_check() {
        let dir = tempdir("break-count");
        let (source, _writer, trees) = break_fixture(&dir);
        let masked = dir.join("masked.db");
        let mut image = in_snapshot(&source, |connection| {
            let (page_count, page_size) = dbpage_geometry(connection).unwrap();
            let mut statement = connection
                .prepare("SELECT data FROM sqlite_dbpage WHERE pgno = ?1")
                .unwrap();
            let mut read = |n: u32| -> Result<Vec<u8>, String> {
                statement
                    .query_row([n], |row| row.get(0))
                    .map_err(|e| e.to_string())
            };
            mask_excluded_trees(page_count, page_size, &mut read, &trees).unwrap()
        });
        let Some(MaskedPage::Bytes(page1)) = image.pages.get_mut(&1) else {
            panic!("page 1 is always rewritten")
        };
        let count = be_u32(page1, FREELIST_COUNT_OFFSET) + 1;
        page1[FREELIST_COUNT_OFFSET..FREELIST_COUNT_OFFSET + 4]
            .copy_from_slice(&count.to_be_bytes());
        in_snapshot(&source, |c| write_masked_file(c, &image, &masked).unwrap());
        let report = masked_integrity(&masked);
        assert!(
            report.contains(&format!(
                "Freelist: size is {} but should be {count}",
                count - 1
            )),
            "{report}"
        );
    }

    /// Every page of a masked image, as the restore would write it.
    fn image_pages(source: &Path, excluded: &[&str]) -> Vec<Vec<u8>> {
        in_snapshot(source, |connection| {
            let (_, image) = mask_connection(connection, excluded).unwrap();
            let (_, page_size) = dbpage_geometry(connection).unwrap();
            rows(
                connection,
                "SELECT pgno, data FROM sqlite_dbpage ORDER BY pgno",
            )
            .into_iter()
            .map(|row| {
                let Value::Integer(number) = row[0] else {
                    panic!()
                };
                match image.pages.get(&(number as u32)) {
                    Some(MaskedPage::Zero) => vec![0; page_size],
                    Some(MaskedPage::Bytes(bytes)) => bytes.clone(),
                    None => match &row[1] {
                        Value::Blob(bytes) => bytes.clone(),
                        other => panic!("{other:?}"),
                    },
                }
            })
            .collect()
        })
    }

    #[test]
    fn churn_inside_an_excluded_table_changes_no_page_of_the_masked_image() {
        let dir = tempdir("churn");
        let (source, writer) = fixture(
            &dir,
            &format!(
                "{KEPT}
                CREATE TABLE logs (id INTEGER PRIMARY KEY, tag TEXT NOT NULL, msg TEXT NOT NULL);
                CREATE INDEX logs_tag ON logs(tag);
                WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < 5000)
                INSERT INTO logs SELECT i, printf('tag %d', i % 7), printf('message %06d', i) FROM c;"
            ),
        );
        let raw = |path: &Path| {
            in_snapshot(path, |c| {
                rows(c, "SELECT data FROM sqlite_dbpage ORDER BY pgno")
            })
        };
        let before = image_pages(&source, &["logs"]);
        let raw_before = raw(&source);
        // Rewrite every excluded row in place (same length, so no page
        // splits) and change the kept table once.
        writer
            .execute_batch(
                "UPDATE logs SET msg = printf('MESSAGE %06d', id);
                 UPDATE keep SET n = n + 1 WHERE id = 1;",
            )
            .unwrap();
        let after = image_pages(&source, &["logs"]);
        let raw_after = raw(&source);
        assert_eq!(before.len(), after.len());
        assert_eq!(raw_before.len(), raw_after.len());
        let changed =
            |a: &[Vec<u8>], b: &[Vec<u8>]| (0..a.len()).filter(|&at| a[at] != b[at]).count();
        let changed_raw = (0..raw_before.len())
            .filter(|&at| raw_before[at] != raw_after[at])
            .count();
        // Unmasked, the rewrite touches every leaf of the excluded table;
        // masked, only the kept row's leaf page changed.
        assert!(changed_raw > 20, "only {changed_raw} raw pages changed");
        assert_eq!(changed(&before, &after), 1);
    }

    #[test]
    fn the_rebuilt_freelist_is_deterministic_and_local() {
        let free: BTreeSet<u32> = (2..5000).filter(|page| page % 3 != 0).collect();
        let work = |free: BTreeSet<u32>| MaskWork {
            page_size: 4096,
            usable: 4096,
            page1: vec![0; 4096],
            roots: vec![],
            free,
            tree_pages: 0,
            free_before: 0,
        };
        let first = render(&work(free.clone()));
        assert_eq!(first, render(&work(free.clone())));
        // Freeing one more page rewrites its bucket's trunk, the page itself
        // and page 1's count, and nothing else.
        let mut grown = free.clone();
        grown.insert(3000);
        let second = render(&work(grown));
        let changed: Vec<u32> = first
            .pages
            .keys()
            .chain(second.pages.keys())
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter(|page| first.pages.get(page) != second.pages.get(page))
            .collect();
        let capacity = trunk_capacity(4096) as u32;
        let trunk = free
            .iter()
            .find(|&&p| p / (capacity + 1) == 3000 / (capacity + 1))
            .unwrap();
        assert_eq!(changed, [1, *trunk, 3000]);
        // Every trunk respects SQLite's own fill limit.
        for page in first.pages.values() {
            if let MaskedPage::Bytes(bytes) = page {
                assert!(be_u32(bytes, 4) as usize <= capacity as usize);
            }
        }
    }
}
