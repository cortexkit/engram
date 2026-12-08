//! Device lease messages shared by the Worker and session writer.

use super::session::Hex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", deny_unknown_fields)]
pub enum DeviceLeaseRequest {
    #[serde(rename = "v3.device_lease")]
    Acquire { instance_id: Hex<16> },
    #[serde(rename = "v3.device_lease_renew")]
    Renew { term: u64, instance_id: Hex<16> },
    #[serde(rename = "v3.device_lease_release")]
    Release { term: u64, instance_id: Hex<16> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceLeaseReply {
    pub term: u64,
    pub instance_id: Hex<16>,
    pub previous_instance_id: Option<Hex<16>>,
    #[serde(with = "decimal")]
    pub expires_at: u64,
    #[serde(with = "decimal")]
    pub renewed_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", deny_unknown_fields)]
pub enum DeviceLeaseRefusal {
    #[serde(rename = "device_lease_other_instance")]
    OtherInstance { instance_id: Hex<16> },
}

mod decimal {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(n: &u64, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&n.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        let text = String::deserialize(d)?;
        let value: u64 = text.parse().map_err(serde::de::Error::custom)?;
        if value.to_string() != text {
            return Err(serde::de::Error::custom("noncanonical decimal time"));
        }
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_lease_wire_round_trips() {
        for text in [
            r#"{"operation":"v3.device_lease","instance_id":"01010101010101010101010101010101"}"#,
            r#"{"operation":"v3.device_lease_renew","term":4,"instance_id":"01010101010101010101010101010101"}"#,
            r#"{"operation":"v3.device_lease_release","term":4,"instance_id":"01010101010101010101010101010101"}"#,
        ] {
            let value: serde_json::Value = serde_json::from_str(text).unwrap();
            let request: DeviceLeaseRequest = serde_json::from_value(value.clone()).unwrap();
            assert_eq!(serde_json::to_value(request).unwrap(), value);
        }
        let value = serde_json::json!({
            "term":4, "instance_id":"01010101010101010101010101010101",
            "previous_instance_id":"02020202020202020202020202020202",
            "expires_at":"18446744073709551615", "renewed_at":"9007199254740993"
        });
        let reply: DeviceLeaseReply = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(reply).unwrap(), value);
        for invalid in [
            serde_json::json!(123),
            serde_json::json!("01"),
            serde_json::json!("+1"),
        ] {
            let mut bad = value.clone();
            bad["expires_at"] = invalid;
            assert!(serde_json::from_value::<DeviceLeaseReply>(bad).is_err());
        }
        let value = serde_json::json!({
            "code":"device_lease_other_instance", "instance_id":"01010101010101010101010101010101"
        });
        let reply: DeviceLeaseRefusal = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(reply).unwrap(), value);
    }
}
