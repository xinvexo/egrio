//! The rules page edits the source's `rules` list in place. A rule's id is
//! its position, valid for the source revision it was listed with.
use super::providers::declared_provider;
use super::*;
use crate::configuration::known_outbound;
use crate::profile_source::{
    declared_rule_provider_keys, edit_rules, remove_rule_providers, rule_index, write_rule_set,
    RuleSetDefinition, RulesEdit,
};

impl ProfileStore {
    /// A new rule goes first, ahead of the rules it should take precedence
    /// over. Returns the `RULE-SET` provider name when the written rule names
    /// a provider whose content is not yet cached.
    pub fn add_profile_rule(
        &self,
        id: &str,
        line: &str,
        rule_set: Option<&RuleSetDefinition>,
        expected_source_revision: &str,
    ) -> Result<Option<String>, ProfileStoreError> {
        self.edit_profile_rules(
            id,
            expected_source_revision,
            RulesEdit::Insert { at: 0, line },
            rule_set,
            Some(0),
        )
    }
    pub fn update_profile_rule(
        &self,
        id: &str,
        rule_id: &str,
        line: &str,
        rule_set: Option<&RuleSetDefinition>,
        expected_source_revision: &str,
    ) -> Result<Option<String>, ProfileStoreError> {
        let index = position(rule_id)?;
        self.edit_profile_rules(
            id,
            expected_source_revision,
            RulesEdit::Replace {
                rules: &[(index, line.to_string())],
            },
            rule_set,
            Some(index),
        )
    }
    pub fn delete_profile_rules(
        &self,
        id: &str,
        rule_ids: &[String],
        expected_source_revision: &str,
    ) -> Result<(), ProfileStoreError> {
        let indices = positions(rule_ids)?;
        self.edit_profile_rules(
            id,
            expected_source_revision,
            RulesEdit::Delete { indices: &indices },
            None,
            None,
        )
        .map(drop)
    }
    pub fn reorder_profile_rules(
        &self,
        id: &str,
        ordered_rule_ids: &[String],
        expected_source_revision: &str,
    ) -> Result<(), ProfileStoreError> {
        let order = positions(ordered_rule_ids)?;
        self.edit_profile_rules(
            id,
            expected_source_revision,
            RulesEdit::Reorder { order: &order },
            None,
            None,
        )
        .map(drop)
    }

    /// Applies `edit`, and the definition of the rule set a `RULE-SET` rule
    /// of the rule dialog names, to the source and stores the result; the
    /// providers no rule names after the edit go with it. The rule the edit
    /// writes, at position `written`, must name what the profile declares.
    /// Returns the name of the provider it names when the cache holds no
    /// content of it yet.
    fn edit_profile_rules(
        &self,
        id: &str,
        expected_source_revision: &str,
        edit: RulesEdit<'_>,
        rule_set: Option<&RuleSetDefinition>,
        written: Option<usize>,
    ) -> Result<Option<String>, ProfileStoreError> {
        let missing = self.write_source(|doc| {
            let record = Self::record_mut(doc, id)?;
            check_source(record, expected_source_revision)?;
            let before = self.parsed(record)?;
            let referenced_before = referenced_rule_sets(&before.content.rules);
            let mut raw =
                edit_rules(&self.raw(record)?, edit).map_err(ProfileStoreError::Configuration)?;
            if let Some(definition) = rule_set {
                raw = write_rule_set(&raw, definition, &before.rule_providers, &referenced_before)
                    .map_err(ProfileStoreError::Configuration)?;
            }
            let mut source = self.parse_new(&raw)?;
            let orphans = orphaned_providers(&referenced_before, &source.content.rules, &raw)?;
            if !orphans.is_empty() {
                raw = remove_rule_providers(&raw, &orphans)
                    .map_err(|error| ProfileStoreError::Configuration(UserError::message(error)))?;
                source = self.parse_new(&raw)?;
            }
            let named = match written {
                Some(index) => {
                    let rule = source
                        .content
                        .rules
                        .get(index)
                        .ok_or(ProfileStoreError::NotFound)?;
                    check_written_rule(&source, &rule)?
                }
                None => None,
            };
            if let Some(definition) = rule_set {
                if named.map(|provider| provider.name.as_str()) != Some(definition.name.as_str()) {
                    return Err(ProfileStoreError::Configuration(UserError::message(
                        format!("written rule does not name rule set '{}'", definition.name),
                    )));
                }
            }
            let replaced = rule_set
                .and_then(|definition| definition.replacing.as_deref())
                .and_then(|old| before.rule_providers.iter().find(|p| p.name == old));
            if let (Some(old), Some(new)) = (replaced, named) {
                self.carry_provider_cache(record, old, new)?;
            }
            self.replace_source(record, &raw, &source)?;
            let missing = named
                .filter(|provider| self.lacks_content(record, provider))
                .map(|provider| provider.name.clone());
            Ok((missing, source))
        })?;
        self.cleanup_unreferenced_blobs();
        Ok(missing)
    }

    /// Gives `new` the cached content of `old` when the edit wrote the entry
    /// to read that content under another name or spelling: a rule set
    /// renamed in the rule dialog loads nothing again.
    fn carry_provider_cache(
        &self,
        record: &mut StoredProfile,
        old: &RuleProvider,
        new: &RuleProvider,
    ) -> Result<(), ProfileStoreError> {
        let behavior = |provider: &RuleProvider| {
            provider
                .behavior
                .as_deref()
                .and_then(RuleSetBehavior::from_clash_text)
        };
        let (from, to) = (provider_descriptor(old), provider_descriptor(new));
        if from == to || old.source != new.source || behavior(old) != behavior(new) {
            return Ok(());
        }
        let Some(cache) = record
            .provider_cache
            .iter()
            .find(|cache| cache.name == old.name && cache.descriptor_hash == from)
            .cloned()
        else {
            return Ok(());
        };
        let Ok(body) = fs::read_to_string(self.provider_path(&from, &cache.content_hash)) else {
            return Ok(());
        };
        let path = self.provider_path(&to, &cache.content_hash);
        if !path.is_file() {
            write_text_file(&path, &body)?;
        }
        record.provider_cache.retain(|cache| cache.name != new.name);
        record.provider_cache.push(ProviderCacheReference {
            name: new.name.clone(),
            descriptor_hash: to,
            ..cache
        });
        Ok(())
    }
}

/// The providers the rules of `before` named that no rule of `after` names:
/// the edit took the last rule naming each (malformed entries included).
fn orphaned_providers(
    named_before: &HashSet<&str>,
    after: &RouteRules,
    raw: &str,
) -> Result<Vec<String>, ProfileStoreError> {
    let named_after = referenced_rule_sets(after);
    if named_before.is_subset(&named_after) {
        return Ok(Vec::new());
    }
    let keys = declared_rule_provider_keys(raw)
        .map_err(|error| ProfileStoreError::Configuration(UserError::message(error)))?;
    Ok(keys
        .into_iter()
        .filter(|name| named_before.contains(name.as_str()) && !named_after.contains(name.as_str()))
        .collect())
}

fn referenced_rule_sets(rules: &RouteRules) -> HashSet<&str> {
    rules
        .iter()
        .filter(|rule| rule.kind == RuleKind::RuleSet)
        .filter_map(|rule| rule.payload.map(str::trim).filter(|name| !name.is_empty()))
        .collect()
}

fn position(rule_id: &str) -> Result<usize, ProfileStoreError> {
    rule_index(rule_id).ok_or(ProfileStoreError::NotFound)
}

fn positions(rule_ids: &[String]) -> Result<Vec<usize>, ProfileStoreError> {
    rule_ids.iter().map(|rule_id| position(rule_id)).collect()
}

/// A rule the app writes routes only to an outbound and a rule provider the
/// profile declares with content that can be loaded and read; returns the
/// provider a `RULE-SET` rule names. Rules written by hand are their
/// author's to keep consistent: the Core reports a missing outbound when a
/// connection meets the rule.
fn check_written_rule<'s>(
    source: &'s ParsedSource,
    rule: &RouteRule<'_>,
) -> Result<Option<&'s RuleProvider>, ProfileStoreError> {
    if !known_outbound(&source.content, rule.outbound) {
        return Err(ProfileStoreError::Configuration(
            UserError::UnknownRuleOutbound(rule.outbound.to_string()),
        ));
    }
    if rule.kind != RuleKind::RuleSet {
        return Ok(None);
    }
    declared_provider(source, rule.payload.unwrap_or_default()).map(Some)
}
