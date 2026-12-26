use super::{exchange, hex, retrying, CloudError, CloudTarget};
use engram_core::device_name::DeviceNameRecord;
use serde::Deserialize;

/// What the cloud says about the last contact of a computer.
#[derive(Debug, Deserialize)]
pub(crate) struct LastContact {
    device: String,
    /// The cloud's clock.
    pub(crate) now_ms: u64,
    /// Null if the computer has never held a lease. Without this member the
    /// answer says nothing, so it counts as none.
    #[serde(deserialize_with = "Option::deserialize")]
    pub(crate) renewed_at_ms: Option<u64>,
}

impl CloudTarget {
    pub fn get_roster(&self, account_id: &[u8; 16]) -> Result<serde_json::Value, CloudError> {
        self.read_roster(account_id, "")
    }

    /// When the computer `device` of the account's list last renewed its lease or
    /// gave it back. An older cloud answers without that, which is an error here:
    /// it doesn't mean that nobody was there.
    pub(crate) fn last_contact(
        &self,
        account_id: &[u8; 16],
        device: &[u8; 16],
    ) -> Result<LastContact, CloudError> {
        let id = hex(device);
        let mut reply = self.read_roster(account_id, &format!("?contact={id}"))?;
        let contact = reply.get_mut("contact").map(serde_json::Value::take);
        contact
            .and_then(|contact| serde_json::from_value::<LastContact>(contact).ok())
            .filter(|contact| contact.device == id)
            .ok_or_else(|| {
                CloudError::Http("the cloud doesn't say when a computer was last there".into())
            })
    }

    fn read_roster(
        &self,
        account_id: &[u8; 16],
        query: &str,
    ) -> Result<serde_json::Value, CloudError> {
        let pseudonym = self
            .mint_creds
            .lock()
            .map_err(|_| CloudError::Http("worker mint credential cache poisoned".into()))?
            .as_ref()
            .map(|creds| creds.device_pseudonym)
            .ok_or_else(|| CloudError::Http("/roster requires minted credentials".into()))?;
        let url = format!("{}/a/{}/roster{query}", self.base_url, hex(account_id));
        let reply = retrying("roster read", || {
            let reply = exchange(
                self.client()
                    .get(&url)
                    .bearer_auth(self.bearer()?)
                    .header("x-engram-device-pseudonym", hex(&pseudonym)),
            )?;
            if reply.status != 200 {
                return Err(CloudError::Rejected(reply.status, reply.error_text()).into());
            }
            Ok(reply)
        })?;
        serde_json::from_slice(&reply.body)
            .map_err(|error| CloudError::Http(format!("bad roster response: {error}")))
    }

    pub(crate) fn put_device_name(
        &self,
        account_id: &[u8; 16],
        record: &DeviceNameRecord,
    ) -> Result<(), CloudError> {
        let url = format!("{}/a/{}/device-name", self.base_url, hex(account_id));
        let body = serde_json::to_vec(record).expect("sealed name record serializes");
        retrying("device name write", || {
            let reply = exchange(
                self.client()
                    .put(&url)
                    .bearer_auth(self.bearer()?)
                    .header("content-type", "application/json")
                    .body(body.clone()),
            )?;
            if reply.status != 204 {
                return Err(CloudError::Rejected(reply.status, String::new()).into());
            }
            Ok(())
        })
    }
}
