//! Length-frame opaque producer bytes and stream labels so a cloud reader
//! recovers admission boundaries without knowing any producer's data format.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub stream: String,
    pub offset: u64,
    pub bytes: Vec<u8>,
}

pub fn encode(record: &Record) -> Result<Vec<u8>, String> {
    if record.stream.is_empty() || record.stream.len() > 64 {
        return Err("stream must contain 1..64 UTF-8 bytes".into());
    }
    let len = u32::try_from(record.bytes.len()).map_err(|_| "record is too large")?;
    let mut out = b"ESR1".to_vec();
    out.push(record.stream.len() as u8);
    out.extend_from_slice(record.stream.as_bytes());
    out.extend_from_slice(&record.offset.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&record.bytes);
    Ok(out)
}

pub fn decode(mut bytes: &[u8]) -> Result<Vec<Record>, String> {
    let mut records = Vec::new();
    while !bytes.is_empty() {
        if bytes.len() < 5 || &bytes[..4] != b"ESR1" {
            return Err("session record framing is malformed".into());
        }
        let label_len = bytes[4] as usize;
        if label_len == 0 || label_len > 64 || bytes.len() < 5 + label_len + 12 {
            return Err("session stream label is malformed".into());
        }
        let stream = std::str::from_utf8(&bytes[5..5 + label_len])
            .map_err(|_| "session stream label is not UTF-8")?
            .to_owned();
        let at = 5 + label_len;
        let offset = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        let len = u32::from_le_bytes(bytes[at + 8..at + 12].try_into().unwrap()) as usize;
        let end = (at + 12)
            .checked_add(len)
            .ok_or("session record length overflow")?;
        if end > bytes.len() {
            return Err("session record is truncated".into());
        }
        records.push(Record {
            stream,
            offset,
            bytes: bytes[at + 12..end].to_vec(),
        });
        bytes = &bytes[end..];
    }
    Ok(records)
}

#[cfg(test)]
pub fn stream_ends(records: &[Record]) -> Result<std::collections::BTreeMap<String, u64>, String> {
    let mut ends = std::collections::BTreeMap::<String, u64>::new();
    for record in records {
        let expected = ends.entry(record.stream.clone()).or_default();
        if record.offset != *expected {
            return Err("session stream offset is discontinuous".into());
        }
        *expected = expected
            .checked_add(record.bytes.len() as u64)
            .ok_or("session stream offset overflow")?;
    }
    Ok(ends)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn opaque_stream_records_round_trip_and_reject_truncation() {
        let records = vec![
            Record {
                stream: "host".into(),
                offset: 0,
                bytes: vec![0, 255, 0],
            },
            Record {
                stream: "mc".into(),
                offset: 0,
                bytes: b"snapshot".to_vec(),
            },
            Record {
                stream: "host".into(),
                offset: 3,
                bytes: vec![],
            },
        ];
        let wire: Vec<u8> = records
            .iter()
            .flat_map(|record| encode(record).unwrap())
            .collect();
        assert_eq!(decode(&wire).unwrap(), records);
        assert!(decode(&wire[..wire.len() - 1]).is_err());
    }
}

#[cfg(test)]
mod cardinality_tests {
    use super::*;
    #[test]
    fn replay_preserves_exact_ends_for_512_full_length_labels() {
        let labels: Vec<_> = (0u64..512)
            .map(|i| blake3::hash(&i.to_le_bytes()).to_hex().to_string())
            .collect();
        let mut records = Vec::new();
        for label in &labels {
            records.push(Record {
                stream: label.clone(),
                offset: 0,
                bytes: vec![0; 31],
            });
        }
        for label in labels.iter().rev() {
            records.push(Record {
                stream: label.clone(),
                offset: 31,
                bytes: vec![1; 73],
            });
        }
        let wire: Vec<_> = records
            .iter()
            .flat_map(|record| encode(record).unwrap())
            .collect();
        let ends = stream_ends(&decode(&wire).unwrap()).unwrap();
        assert_eq!(ends.len(), 512);
        assert!(ends.values().all(|end| *end == 104));
        records[512].offset = 32;
        assert!(stream_ends(&records).is_err());
    }
}
