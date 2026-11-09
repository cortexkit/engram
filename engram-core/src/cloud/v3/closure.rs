//! The session closure is computed here, not independently in either client.

use std::collections::BTreeSet;

use super::{idset, Digest, Id};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexKind {
    Leaf,
    Super,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Index {
    pub session_ref: Id,
    pub kind: IndexKind,
    pub finalized: bool,
    pub members: Vec<Id>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ClosureError {
    #[error("set_corrupt")]
    SetCorrupt,
    #[error("index_not_finalized")]
    NotFinalized,
    #[error("index_wrong_container")]
    WrongContainer,
    #[error("index_wrong_kind")]
    WrongKind,
}

/// A lookup must return metadata for unfinished indexes too: treating one as an
/// ordinary object would silently omit its eventual children from protection.
pub fn closure(
    session_ref: Id,
    set: &[Id],
    token: Id,
    mut index: impl FnMut(&Id) -> Option<Index>,
) -> Result<Vec<Id>, ClosureError> {
    if !idset::sorted(set) {
        return Err(ClosureError::SetCorrupt);
    }
    let mut out: BTreeSet<Id> = set.iter().copied().chain([token]).collect();
    let validate = |i: &Index| {
        if !i.finalized {
            Err(ClosureError::NotFinalized)
        } else if i.session_ref != session_ref {
            Err(ClosureError::WrongContainer)
        } else if !idset::sorted(&i.members) {
            Err(ClosureError::SetCorrupt)
        } else {
            Ok(())
        }
    };
    for id in set {
        let Some(i) = index(id) else { continue };
        validate(&i)?;
        out.extend(&i.members);
        match i.kind {
            IndexKind::Leaf => {
                for member in &i.members {
                    if index(member).is_some() {
                        return Err(ClosureError::WrongKind);
                    }
                }
            }
            IndexKind::Super => {
                for member in &i.members {
                    let leaf = index(member).ok_or(ClosureError::WrongKind)?;
                    validate(&leaf)?;
                    if leaf.kind != IndexKind::Leaf {
                        return Err(ClosureError::WrongKind);
                    }
                    for child in &leaf.members {
                        if index(child).is_some() {
                            return Err(ClosureError::WrongKind);
                        }
                    }
                    out.extend(leaf.members);
                }
            }
        }
    }
    Ok(out.into_iter().collect())
}

pub fn closure_digest(
    session_ref: Id,
    set: &[Id],
    token: Id,
    index: impl FnMut(&Id) -> Option<Index>,
) -> Result<Digest, ClosureError> {
    Ok(idset::content_digest(&closure(
        session_ref,
        set,
        token,
        index,
    )?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closure_expands_two_levels_and_token() {
        let lookup = |id: &Id| match id[0] {
            2 => Some(Index {
                session_ref: [0; 16],
                kind: IndexKind::Super,
                finalized: true,
                members: vec![[3; 16]],
            }),
            3 => Some(Index {
                session_ref: [0; 16],
                kind: IndexKind::Leaf,
                finalized: true,
                members: vec![[4; 16], [5; 16]],
            }),
            _ => None,
        };
        let want = vec![[1; 16], [2; 16], [3; 16], [4; 16], [5; 16], [6; 16]];
        assert_eq!(
            closure([0; 16], &[[1; 16], [2; 16], [4; 16]], [6; 16], lookup).unwrap(),
            want
        );
        assert_eq!(
            closure_digest([0; 16], &[[1; 16], [2; 16], [4; 16]], [6; 16], lookup).unwrap(),
            idset::content_digest(&want)
        );
    }

    #[test]
    fn closure_rejects_unfinished_foreign_and_deep_indexes() {
        for (finalized, session_ref, kind, expected) in [
            (false, [0; 16], IndexKind::Leaf, ClosureError::NotFinalized),
            (true, [1; 16], IndexKind::Leaf, ClosureError::WrongContainer),
        ] {
            let index = Index {
                session_ref,
                kind,
                finalized,
                members: vec![[3; 16]],
            };
            assert_eq!(
                closure([0; 16], &[[2; 16]], [4; 16], |id| (id == &[2; 16])
                    .then(|| index.clone())),
                Err(expected)
            );
        }
        for root_kind in [IndexKind::Leaf, IndexKind::Super] {
            let lookup = |id: &Id| match id[0] {
                2 => Some(Index {
                    session_ref: [0; 16],
                    kind: root_kind,
                    finalized: true,
                    members: vec![[3; 16]],
                }),
                3 => Some(Index {
                    session_ref: [0; 16],
                    kind: IndexKind::Super,
                    finalized: true,
                    members: vec![[4; 16]],
                }),
                _ => None,
            };
            assert_eq!(
                closure([0; 16], &[[2; 16]], [5; 16], lookup),
                Err(ClosureError::WrongKind)
            );
        }
        assert_eq!(
            closure([0; 16], &[[2; 16], [1; 16]], [4; 16], |_| None),
            Err(ClosureError::SetCorrupt)
        );
    }
}
