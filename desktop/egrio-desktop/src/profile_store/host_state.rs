use super::*;

impl ProfileStore {
    pub(crate) fn app_setting(&self, key: &str) -> Result<Option<String>, ProfileStoreError> {
        let _guard = STORE_WRITE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        Ok(self.load()?.app_settings.get(key).cloned())
    }
    pub(crate) fn set_app_setting(&self, key: &str, value: &str) -> Result<(), ProfileStoreError> {
        self.write(|doc| {
            doc.app_settings.insert(key.into(), value.into());
            Ok(())
        })
    }
}
