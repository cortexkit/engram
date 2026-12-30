use crate::*;

pub(crate) const BACKUP_SERVICE_UPDATE_CODE: &str = "publish_backup_service_update_needed";
pub(crate) const BACKUP_SERVICE_UPDATE_SENTENCE: &str =
    "This backup is waiting for the backup service to be updated";

impl EngramState {
    pub(super) fn check_publication_capacity(
        &self,
        target: &cloud::CloudTarget,
        objects: u64,
    ) -> Result<(), (String, String)> {
        if objects <= cloud::LEGACY_BACKUP_OBJECT_LIMIT {
            return Ok(());
        }
        let limit = target
            .backup_object_limit()
            .map_err(|error| self.upload_request_failed("publish_cloud_health_failed", error))?;
        if objects > limit {
            return Err((
                BACKUP_SERVICE_UPDATE_CODE.into(),
                format!(
                    "{BACKUP_SERVICE_UPDATE_SENTENCE}. It accepts {limit} objects but this backup has {objects}."
                ),
            ));
        }
        Ok(())
    }
}

pub(super) fn could_be_a_size_refusal(error: &cloud::CloudError) -> bool {
    let cloud::CloudError::PublishRefusal(refusal) = error else {
        return false;
    };
    matches!(
        (
            refusal.status,
            cloud::typed_refusal_code(&refusal.detail).as_deref()
        ),
        (400, Some("invalid_input")) | (409, Some("too_many_open_claims"))
    )
}
