use super::*;

impl ProfileStore {
    /// Only the providers the rule list names need to block a start.
    pub fn missing_rule_provider_fetch_targets(
        &self,
        id: &str,
    ) -> Result<Vec<SavedRuleProvider>, ProfileStoreError> {
        let _guard = STORE_WRITE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let doc = self.load()?;
        let record = Self::record(&doc, id)?;
        Ok(self
            .missing_required_providers(record, &*self.parsed(record)?)?
            .iter()
            .map(|provider| saved(provider, None))
            .collect())
    }

    /// The providers the rules name whose content is not cached.
    pub(super) fn missing_required_providers(
        &self,
        record: &StoredProfile,
        source: &ParsedSource,
    ) -> Result<Vec<RuleProvider>, ProfileStoreError> {
        let mut required = required_provider_definitions(source)?;
        required.retain(|provider| self.lacks_content(record, provider));
        Ok(required)
    }

    /// Whether `provider` loads its content from elsewhere and the cache
    /// holds none of it as its entry reads now.
    pub(super) fn lacks_content(&self, record: &StoredProfile, provider: &RuleProvider) -> bool {
        if matches!(provider.source, Some(RuleProviderSource::Inline(_))) {
            return false;
        }
        let descriptor = provider_descriptor(provider);
        !record.provider_cache.iter().any(|cache| {
            cache.name == provider.name
                && cache.descriptor_hash == descriptor
                && cache.entry_count > 0
                && self
                    .provider_path(&descriptor, &cache.content_hash)
                    .metadata()
                    .is_ok_and(|metadata| metadata.is_file() && metadata.len() > 0)
        })
    }

    pub(super) fn load_required_provider_contents(
        &self,
        record: &StoredProfile,
        source: &ParsedSource,
    ) -> Result<Vec<RuleSetContent>, ProfileStoreError> {
        required_provider_definitions(source)?
            .into_iter()
            .map(|provider| {
                let behavior = provider
                    .behavior
                    .as_deref()
                    .and_then(RuleSetBehavior::from_clash_text)
                    .expect("required_provider_definitions checked the behavior");
                if let Some(RuleProviderSource::Inline(entries)) = provider.source {
                    return Ok(RuleSetContent {
                        name: provider.name,
                        behavior,
                        entries,
                    });
                }
                let descriptor = provider_descriptor(&provider);
                let cache = record
                    .provider_cache
                    .iter()
                    .find(|cache| {
                        cache.name == provider.name && cache.descriptor_hash == descriptor
                    })
                    .ok_or_else(|| {
                        ProfileStoreError::Configuration(UserError::message(format!(
                            "rule provider '{}' has no prepared content; prepare its dependencies before applying",
                            provider.name
                        )))
                    })?;
                let body =
                    fs::read_to_string(self.provider_path(&descriptor, &cache.content_hash))
                        .map_err(|error| {
                            ProfileStoreError::Configuration(UserError::message(format!(
                                "rule provider '{}' cache is unavailable: {error}",
                                provider.name
                            )))
                        })?;
                let entries = parse_rule_provider_entries(&body);
                if entries.is_empty() {
                    return Err(ProfileStoreError::Configuration(UserError::message(
                        format!("rule provider '{}' cache contains no entries", provider.name),
                    )));
                }
                Ok(RuleSetContent { name: provider.name, behavior, entries })
            })
            .collect()
    }

    pub fn rule_provider_fetch_targets(
        &self,
        id: &str,
    ) -> Result<Vec<SavedRuleProvider>, ProfileStoreError> {
        let _guard = STORE_WRITE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let doc = self.load()?;
        let record = Self::record(&doc, id)?;
        let facts = self
            .parsed
            .facts(&record.source_content_hash, || self.raw(record))?;
        Ok(providers_for_record(record, &facts.rule_providers))
    }
    pub fn rule_provider_fetch_target(
        &self,
        id: &str,
        name: &str,
    ) -> Result<SavedRuleProvider, ProfileStoreError> {
        self.rule_provider_fetch_targets(id)?
            .into_iter()
            .find(|p| p.name == name)
            .ok_or(ProfileStoreError::NotFound)
    }
    /// Caches `body` as the content of the profile's provider `target`;
    /// whether the cache held another. The content it replaces stays on
    /// disk until [`Self::cleanup_unreferenced_blobs`]: the caller runs it
    /// once for all the contents it saves.
    pub fn save_rule_provider_content(
        &self,
        id: &str,
        target: &SavedRuleProvider,
        body: &str,
        entry_count: i64,
    ) -> Result<bool, ProfileStoreError> {
        self.write(|doc| {
            let record = Self::record_mut(doc, id)?;
            let facts = self
                .parsed
                .facts(&record.source_content_hash, || self.raw(record))?;
            let provider = facts
                .rule_providers
                .iter()
                .find(|p| {
                    p.name == target.name
                        && p.source == target.source
                        && p.behavior == target.behavior
                })
                .ok_or(ProfileStoreError::StaleRefresh)?;
            let descriptor = provider_descriptor(provider);
            let hash = content_hash(body);
            let changed = !record.provider_cache.iter().any(|cache| {
                cache.name == target.name
                    && cache.descriptor_hash == descriptor
                    && cache.content_hash == hash
            });
            let path = self.provider_path(&descriptor, &hash);
            if !path.is_file() {
                write_text_file(&path, body)?;
            }
            record
                .provider_cache
                .retain(|cache| cache.name != target.name);
            record.provider_cache.push(ProviderCacheReference {
                name: target.name.clone(),
                descriptor_hash: descriptor,
                content_hash: hash,
                fetched_at_unix: now(),
                entry_count,
            });
            if changed {
                bump(record);
            }
            Ok(changed)
        })
    }
}

pub(super) fn providers_for_record(
    record: &StoredProfile,
    providers: &[RuleProvider],
) -> Vec<SavedRuleProvider> {
    providers
        .iter()
        .map(|provider| {
            let descriptor = provider_descriptor(provider);
            let cache = record
                .provider_cache
                .iter()
                .find(|cache| cache.name == provider.name && cache.descriptor_hash == descriptor);
            saved(provider, cache)
        })
        .collect()
}

/// `provider` with what `cache` (or an inline `payload`) holds of its content.
fn saved(provider: &RuleProvider, cache: Option<&ProviderCacheReference>) -> SavedRuleProvider {
    let inline_count = match &provider.source {
        Some(RuleProviderSource::Inline(entries)) => Some(entries.len() as i64),
        _ => None,
    };
    SavedRuleProvider {
        name: provider.name.clone(),
        source: provider.source.clone(),
        behavior: provider.behavior.clone(),
        interval: provider.interval,
        fetched_at_unix: cache.map(|cache| cache.fetched_at_unix),
        entry_count: inline_count.or_else(|| cache.map(|cache| cache.entry_count)),
    }
}

fn required_provider_definitions(
    source: &ParsedSource,
) -> Result<Vec<RuleProvider>, ProfileStoreError> {
    let mut seen = HashSet::new();
    let mut required = Vec::new();
    for rule in &source.content.rules {
        // Core explicitly rejects nested RULE-SET in logic expressions and
        // provider contents. Do not invent a second nested-reference grammar.
        if rule.kind != RuleKind::RuleSet {
            continue;
        }
        let name = rule
            .payload
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .ok_or(ProfileStoreError::Configuration(
                UserError::RuleProviderMissingName,
            ))?;
        if seen.insert(name) {
            required.push(declared_provider(source, name)?.clone());
        }
    }
    Ok(required)
}

/// The provider named `name`, which the profile must declare with content
/// that can be loaded and read.
pub(super) fn declared_provider<'s>(
    source: &'s ParsedSource,
    name: &str,
) -> Result<&'s RuleProvider, ProfileStoreError> {
    let provider = source
        .rule_providers
        .iter()
        .find(|provider| provider.name == name)
        .ok_or_else(|| {
            ProfileStoreError::Configuration(UserError::RuleProviderNotDeclared(name.to_string()))
        })?;
    if provider.source.is_none() {
        return Err(ProfileStoreError::Configuration(
            UserError::RuleProviderNoSource(name.to_string()),
        ));
    }
    if provider
        .behavior
        .as_deref()
        .and_then(RuleSetBehavior::from_clash_text)
        .is_none()
    {
        return Err(ProfileStoreError::Configuration(
            UserError::RuleProviderBadBehavior(name.to_string()),
        ));
    }
    Ok(provider)
}

pub(super) fn retain_source_provider_cache(record: &mut StoredProfile, source: &ParsedSource) {
    let descriptors: HashSet<_> = source
        .rule_providers
        .iter()
        .map(provider_descriptor)
        .collect();
    record
        .provider_cache
        .retain(|cache| descriptors.contains(&cache.descriptor_hash));
}
