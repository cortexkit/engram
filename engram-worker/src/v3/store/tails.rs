//! Chat tails follow the physical container key, but remain independent sweep roots.

use super::*;
use engram_core::cloud::v3::{
    decide::tails,
    journal_wire::{JournalObject, TailView},
};

const COLUMNS: &str =
    "session_ref,copy_id,object_id,wire_len,wire_b3,key_epoch,encoding,last_seq,unread_bind_gen";
const PAGE: usize = 128;

#[derive(Deserialize)]
struct Row {
    #[serde(with = "serde_bytes")]
    session_ref: Vec<u8>,
    copy_id: Option<serde_bytes::ByteBuf>,
    object_id: Option<serde_bytes::ByteBuf>,
    wire_len: Option<u64>,
    wire_b3: Option<serde_bytes::ByteBuf>,
    key_epoch: Option<u32>,
    encoding: Option<u8>,
    last_seq: u64,
    unread_bind_gen: Option<u64>,
}

fn hex_bytes<const N: usize>(value: serde_bytes::ByteBuf) -> Result<Hex<N>> {
    value.into_vec().try_into().map(Hex).map_err(storage_error)
}

impl Row {
    fn decode(self) -> Result<ChatTail> {
        let copy_id = self.copy_id.map(hex_bytes).transpose()?;
        let object = match (
            self.object_id,
            self.wire_len,
            self.wire_b3,
            self.key_epoch,
            self.encoding,
        ) {
            (None, None, None, None, None)
                if self.last_seq == 0 && self.unread_bind_gen.is_none() =>
            {
                None
            }
            (Some(id), Some(wire_len), Some(hash), Some(key_epoch), Some(encoding))
                if self.last_seq > 0
                    && self.unread_bind_gen != Some(0)
                    && encoding == engram_core::envelope::Encoding::Zstd as u8 =>
            {
                let object = JournalObject {
                    object_id: hex_bytes(id)?,
                    wire_len,
                    wire_b3: hex_bytes(hash)?,
                    key_epoch,
                    encoding,
                };
                if !tails::valid_claims(&[object.binding()]) {
                    return Err(Refusal::SetCorrupt);
                }
                Some(object)
            }
            _ => return Err(Refusal::SetCorrupt),
        };
        Ok(ChatTail {
            view: TailView {
                copy_id,
                object,
                last_seq: self.last_seq,
            },
            unread_bind_gen: self.unread_bind_gen,
        })
    }
}

impl<B: SqlBackend> SqlStore<'_, B> {
    pub(super) fn check_chat_tail_schema(&self) -> Result<()> {
        self.query::<serde::de::IgnoredAny>(
            &format!("SELECT {COLUMNS} FROM v3_chat_tails LIMIT 0"),
            &[],
        )?;
        Ok(())
    }

    pub(in crate::v3) fn chat_tail_key(&self, key: &[u8]) -> Result<Option<ChatTail>> {
        self.query::<Row>(
            &format!("SELECT {COLUMNS} FROM v3_chat_tails WHERE session_ref=?"),
            &[blob(key)],
        )?
        .pop()
        .map(Row::decode)
        .transpose()
    }

    pub(in crate::v3) fn create_chat_tail(&self, session: Id) -> Result<()> {
        if self
            .chat_tail_key(&session)?
            .is_some_and(|tail| tail.view.object.is_some())
        {
            return Err(Refusal::SetCorrupt);
        }
        let mut copy_id = [0; 16];
        getrandom::getrandom(&mut copy_id).map_err(storage_error)?;
        self.put_chat_tail(&session, ChatTail::empty(Some(copy_id)))
    }

    pub(in crate::v3) fn put_chat_tail(&self, key: &[u8], tail: ChatTail) -> Result<()> {
        let (id, len, hash, epoch, encoding) = if let Some(object) = tail.view.object {
            (
                blob(object.object_id.0),
                number(object.wire_len)?,
                blob(object.wire_b3.0),
                number(u64::from(object.key_epoch))?,
                number(u64::from(object.encoding))?,
            )
        } else {
            (
                SqlParam::Null,
                SqlParam::Null,
                SqlParam::Null,
                SqlParam::Null,
                SqlParam::Null,
            )
        };
        self.exec(&format!("INSERT INTO v3_chat_tails({COLUMNS}) VALUES(?,?,?,?,?,?,?,?,?)
            ON CONFLICT(session_ref) DO UPDATE SET copy_id=excluded.copy_id,object_id=excluded.object_id,
            wire_len=excluded.wire_len,wire_b3=excluded.wire_b3,key_epoch=excluded.key_epoch,encoding=excluded.encoding,
            last_seq=excluded.last_seq,unread_bind_gen=excluded.unread_bind_gen"),
            &[blob(key), tail.view.copy_id.map_or(SqlParam::Null, |v| blob(v.0)), id, len, hash, epoch, encoding,
                number(tail.view.last_seq)?, tail.unread_bind_gen.map(number).transpose()?.unwrap_or(SqlParam::Null)])
    }

    pub(super) fn delete_chat_tail(&self, key: &[u8]) -> Result<()> {
        self.exec(
            "DELETE FROM v3_chat_tails WHERE session_ref=?",
            &[blob(key)],
        )
    }

    pub(super) fn move_chat_tail(&self, from: &[u8], to: &[u8]) -> Result<()> {
        self.exec(
            "UPDATE v3_chat_tails SET session_ref=? WHERE session_ref=?",
            &[blob(to), blob(from)],
        )
    }

    pub(super) fn visit_tails(&self, emit: &mut dyn FnMut(Id) -> Result<()>) -> Result<()> {
        let mut after = Vec::new();
        loop {
            let rows = self.query::<Row>(&format!("SELECT {COLUMNS} FROM v3_chat_tails WHERE session_ref>? ORDER BY session_ref LIMIT ?"),
                &[blob(&after), number(PAGE as u64)?])?;
            let count = rows.len();
            for row in rows {
                after.clone_from(&row.session_ref);
                if let Some(id) = row.decode()?.view.object_id() {
                    emit(id)?;
                }
            }
            if count < PAGE {
                return Ok(());
            }
        }
    }
}
