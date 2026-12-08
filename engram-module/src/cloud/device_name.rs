use super::{exchange, hex, retrying, CloudError, CloudTarget};
use engram_core::device_name::DeviceNameRecord;

impl CloudTarget {
    pub fn get_roster(&self, account_id: &[u8; 16]) -> Result<serde_json::Value, CloudError> {
        let pseudonym = self
            .mint_creds
            .lock()
            .map_err(|_| CloudError::Http("worker mint credential cache poisoned".into()))?
            .as_ref()
            .map(|creds| creds.device_pseudonym)
            .ok_or_else(|| CloudError::Http("/roster requires minted credentials".into()))?;
        let url = format!("{}/a/{}/roster", self.base_url, hex(account_id));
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
