use super::*;
use crate::profile_source::{edit_dns, set_top_level_scalar, FieldChange};

pub(crate) struct PreparedSetting {
    yaml: String,
    pub(crate) source: Arc<ParsedSource>,
}

impl ProfileStore {
    /// A new profile around a document from elsewhere, a download or a file.
    ///
    /// Such a document does not get to open this machine's proxy to the
    /// network: where it says `allow-lan: true`, the copy kept says `false`.
    /// The listener then takes anyone on the network without a password, to
    /// the proxy's nodes and, through DIRECT, to what only this machine was
    /// meant to reach. Whoever uses the machine turns it on, in the
    /// settings or in the editor.
    pub fn import_profile(
        &self,
        name: String,
        raw: String,
    ) -> Result<SavedProfileSummary, ProfileStoreError> {
        let source = self.parse_new(&raw)?;
        if source.network.allow_lan {
            let raw = set_top_level_scalar(&raw, "allow-lan", "false").map_err(|error| {
                ProfileStoreError::Configuration(UserError::message(format!(
                    "the configuration opens the proxy to the local network (allow-lan: true), \
                     which an imported one may not, and it could not be rewritten: {error}"
                )))
            })?;
            self.create_profile(name, raw)
        } else {
            self.create_parsed_profile(name, raw, source)
        }
    }

    /// A new profile around a YAML document its user wrote here.
    pub fn create_profile(
        &self,
        name: String,
        raw: String,
    ) -> Result<SavedProfileSummary, ProfileStoreError> {
        let source = self.parse_new(&raw)?;
        self.create_parsed_profile(name, raw, source)
    }

    fn create_parsed_profile(
        &self,
        name: String,
        raw: String,
        source: Arc<ParsedSource>,
    ) -> Result<SavedProfileSummary, ProfileStoreError> {
        let mut record = StoredProfile {
            id: Uuid::new_v4().to_string(),
            name,
            revision: 1,
            source_content_hash: source.revision.clone(),
            traffic_mode: None,
            group_choices: BTreeMap::new(),
            global_outbound: None,
            provider_cache: Vec::new(),
            created_at_unix: now(),
            updated_at_unix: now(),
        };
        self.compose_source(&record, &source, false)?;
        let saved = self.write_source(|doc| {
            record.source_content_hash = self.put_source(&raw)?;
            let id = record.id.clone();
            doc.profiles.push(record);
            if doc.active_profile_id.is_none() {
                doc.active_profile_id = Some(id.clone());
            }
            Ok((
                Self::summary_from_facts(Self::record(doc, &id)?, &SourceFacts::of(&source)),
                source,
            ))
        })?;
        self.cleanup_unreferenced_blobs();
        Ok(saved)
    }
    pub fn get_profile_source(&self, id: &str) -> Result<ProfileSourceDocument, ProfileStoreError> {
        let _guard = STORE_WRITE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let doc = self.load()?;
        let record = Self::record(&doc, id)?;
        Ok(ProfileSourceDocument {
            profile_id: id.into(),
            yaml: self.raw(record)?,
            source_revision: record.source_content_hash.clone(),
        })
    }
    pub fn save_profile_source(
        &self,
        id: &str,
        raw: String,
        expected_source_revision: &str,
    ) -> Result<SavedProfileSummary, ProfileStoreError> {
        let saved = self.write_source(|doc| {
            let record = Self::record_mut(doc, id)?;
            check_source(record, expected_source_revision)?;
            let source = self.parse_new(&raw)?;
            self.replace_source(record, &raw, &source)?;
            Ok((
                Self::summary_from_facts(record, &SourceFacts::of(&source)),
                source,
            ))
        })?;
        self.cleanup_unreferenced_blobs();
        Ok(saved)
    }
    pub(crate) fn prepare_profile_setting(
        &self,
        id: &str,
        expected_source_revision: &str,
        key: &str,
        value: &str,
    ) -> Result<PreparedSetting, ProfileStoreError> {
        let _guard = STORE_WRITE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let doc = self.load()?;
        let record = Self::record(&doc, id)?;
        check_source(record, expected_source_revision)?;
        let yaml = set_top_level_scalar(&self.raw(record)?, key, value)
            .map_err(|error| ProfileStoreError::Configuration(UserError::message(error)))?;
        Ok(PreparedSetting {
            source: self.parse_new(&yaml)?,
            yaml,
        })
    }
    /// Writes the top-level `key` into the source, keeping the rest of the
    /// file as its author wrote it.
    pub fn set_profile_setting(
        &self,
        id: &str,
        expected_source_revision: &str,
        key: &str,
        value: &str,
    ) -> Result<(), ProfileStoreError> {
        let setting = self.prepare_profile_setting(id, expected_source_revision, key, value)?;
        self.save_prepared_setting(id, expected_source_revision, setting)
    }

    pub(crate) fn save_prepared_setting(
        &self,
        id: &str,
        expected_source_revision: &str,
        setting: PreparedSetting,
    ) -> Result<(), ProfileStoreError> {
        self.write_source(|doc| {
            let record = Self::record_mut(doc, id)?;
            check_source(record, expected_source_revision)?;
            self.replace_source(record, &setting.yaml, &setting.source)?;
            Ok(((), setting.source))
        })?;
        self.cleanup_unreferenced_blobs();
        Ok(())
    }
    /// Makes `changes` to the keys of the source's `dns` section, keeping
    /// the rest of the file as its author wrote it. A section the changes
    /// leave unreadable is refused and the source stays.
    pub fn edit_profile_dns(
        &self,
        id: &str,
        changes: &[FieldChange],
        expected_source_revision: &str,
    ) -> Result<(), ProfileStoreError> {
        self.write_source(|doc| {
            let record = Self::record_mut(doc, id)?;
            check_source(record, expected_source_revision)?;
            let raw =
                edit_dns(&self.raw(record)?, changes).map_err(ProfileStoreError::Configuration)?;
            let source = self.parse_new(&raw)?;
            self.replace_source(record, &raw, &source)?;
            Ok(((), source))
        })?;
        self.cleanup_unreferenced_blobs();
        Ok(())
    }
    pub fn edit_profile_tun(
        &self,
        id: &str,
        changes: &[FieldChange],
        expected_source_revision: &str,
    ) -> Result<(), ProfileStoreError> {
        self.write_source(|doc| {
            let record = Self::record_mut(doc, id)?;
            check_source(record, expected_source_revision)?;
            let raw = crate::profile_source::edit_tun(&self.raw(record)?, changes)
                .map_err(ProfileStoreError::Configuration)?;
            let source = self.parse_new(&raw)?;
            self.replace_source(record, &raw, &source)?;
            Ok(((), source))
        })?;
        self.cleanup_unreferenced_blobs();
        Ok(())
    }
    /// Makes `raw` the record's source once it composes with the record's
    /// choices. A source that writes another `mode` clears the picked one,
    /// and a group that is gone or no longer one to choose in takes its
    /// choice with it.
    pub(super) fn replace_source(
        &self,
        record: &mut StoredProfile,
        raw: &str,
        source: &ParsedSource,
    ) -> Result<(), ProfileStoreError> {
        if self.parsed(record)?.mode != source.mode {
            record.traffic_mode = None;
        }
        record.group_choices.retain(|id, _| {
            source.content.groups.iter().any(|group| {
                group.id == *id && matches!(group.kind, egrio_core::PolicyGroupKind::Select)
            })
        });
        self.compose_source(record, source, false)?;
        retain_source_provider_cache(record, source);
        record.source_content_hash = self.put_source(raw)?;
        record.updated_at_unix = now();
        bump(record);
        Ok(())
    }
}
