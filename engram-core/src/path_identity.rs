//! Comparison-only identity for names stored on filesystems that fold Unicode.

use caseless::Caseless;
use unicode_normalization::UnicodeNormalization;

/// Fold a filesystem name for collision comparison without changing its spelling.
///
/// Canonical caseless matching is NFD → full default case fold → NFD. The
/// returned value must never be used to create or locate a path because durable
/// files and journal rows retain their original spelling.
pub fn filesystem_path_comparison_key(value: &str) -> String {
    value.nfd().default_case_fold().nfd().collect()
}
