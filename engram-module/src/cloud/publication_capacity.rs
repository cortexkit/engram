use super::*;
use engram_core::cloud::v3::publish_wire::HEALTH_BACKUP_OBJECT_LIMIT;

/// The object limit on the first plane-3 Workers, before they advertised it.
pub(crate) const LEGACY_BACKUP_OBJECT_LIMIT: u64 = 65_536;

impl CloudTarget {
    pub(crate) fn backup_object_limit(&self) -> Result<u64, CloudError> {
        let reply = retrying("backup object limit read", || self.health_reply())?;
        backup_object_limit(&reply)
    }
}

fn backup_object_limit(reply: &HttpReply) -> Result<u64, CloudError> {
    let version = cloud_plane_version(reply)?;
    let body: serde_json::Value = serde_json::from_slice(&reply.body)
        .map_err(|error| CloudError::Http(format!("invalid health response: {error}")))?;
    if body["status"] != "ok" {
        return Err(CloudError::Http("invalid health status".into()));
    }
    match body.get(HEALTH_BACKUP_OBJECT_LIMIT) {
        None if version == 3 => Ok(LEGACY_BACKUP_OBJECT_LIMIT),
        Some(value) if version >= 3 => value
            .as_u64()
            .filter(|&count| count > 0)
            .ok_or_else(|| CloudError::Http("invalid health backup object limit".into())),
        _ => Err(CloudError::Http(
            "missing health backup object limit".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_limits_require_a_valid_plane_three_answer() {
        let read = |body: &str| {
            backup_object_limit(&HttpReply {
                status: 200,
                headers: Default::default(),
                body: body.as_bytes().to_vec(),
            })
        };
        assert_eq!(read(r#"{"status":"ok","version":3}"#).unwrap(), 65_536);
        let current = r#"{"status":"ok","version":3,"backup_object_limit":131072}"#;
        assert_eq!(read(current).unwrap(), 131_072);
        for invalid in [
            r#"{"status":"ok","version":2}"#,
            r#"{"status":"ok","version":3,"backup_object_limit":null}"#,
            r#"{"status":"ok","version":3,"backup_object_limit":0}"#,
            r#"{"status":"ok","version":3,"backup_object_limit":"131072"}"#,
            r#"{"status":"failed","version":3}"#,
            "",
        ] {
            assert!(read(invalid).is_err(), "{invalid}");
        }
    }
}
