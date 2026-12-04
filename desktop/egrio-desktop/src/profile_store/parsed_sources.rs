use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use egrio_core::TrafficPolicyMode;

use crate::profile_source::{parse_source, ParsedSource, RuleProvider};

use super::{Manifest, ProfileStoreError};

/// File identity stamp `(modified, len)` used to validate cached `manifest.json`.
pub(super) type ManifestStamp = (Option<SystemTime>, u64);

/// How many parsed sources stay in memory: the active profile and the few
/// others the UI lists next to it. A large rule set costs tens of megabytes.
const KEPT: usize = 4;

/// How many sources' facts stay: more than anyone keeps profiles, and a
/// source's facts are a few words.
const FACTS_KEPT: usize = 256;

/// Parsed profile sources by content hash. A source blob never changes, so an
/// entry stays valid until evicted, and a read composes from it instead of
/// parsing the YAML again.
///
/// The list of profiles reads none of them: it would pull every source
/// through the few kept here, so with a profile more than those each listing
/// parsed them all again and left the active profile's to be parsed by the
/// next read of it. The listing reads [`SourceFacts`] instead, keeping it
/// independent of the parsed-source cache's capacity.
#[derive(Debug, Default)]
pub(super) struct ParsedSources {
    /// Most recently used first.
    recent: Mutex<Recent>,
    /// What a summary reads, of every source parsed.
    facts: Mutex<HashMap<String, SourceFacts>>,
    /// Parsed `manifest.json` keyed by `(modified, len)` so read-only queries
    /// skip re-reading and deserializing the manifest when unchanged on disk.
    manifest: Mutex<Option<(ManifestStamp, Manifest)>>,
    #[cfg(test)]
    pub(super) parses: std::sync::atomic::AtomicUsize,
}

#[derive(Debug, Default)]
struct Recent {
    leases: usize,
    entries: VecDeque<(String, Arc<ParsedSource>)>,
}

/// A window or probe batch that can reuse full source parses.
#[derive(Debug)]
pub struct SourceCacheLease(Arc<ParsedSources>);

impl Drop for SourceCacheLease {
    fn drop(&mut self) {
        let mut recent = self.0.recent.lock().unwrap_or_else(|p| p.into_inner());
        recent.leases -= 1;
        if recent.leases == 0 {
            recent.entries = VecDeque::new();
        }
    }
}

/// What a profile's summary and scheduled rule-provider check read of its
/// source without retaining the full parsed profile in [`ParsedSources`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SourceFacts {
    /// The mode the source writes, if it writes one.
    pub(super) mode: Option<TrafficPolicyMode>,
    pub(super) proxies: usize,
    pub(super) groups: usize,
    pub(super) rules: usize,
    pub(super) rule_providers: Arc<[RuleProvider]>,
}

impl SourceFacts {
    pub(super) fn of(source: &ParsedSource) -> Self {
        Self {
            mode: source.mode,
            proxies: source.content.proxies.len(),
            groups: source.content.groups.len(),
            rules: source.content.rules.len(),
            // Inline providers need no external refresh; omitting them here
            // also ensures closed-window facts never retain inline entry blocks.
            rule_providers: source
                .rule_providers
                .iter()
                .filter(|provider| {
                    !matches!(
                        provider.source,
                        Some(crate::profile_source::RuleProviderSource::Inline(_))
                    )
                })
                .cloned()
                .collect(),
        }
    }
}

impl ParsedSources {
    pub(super) fn lease(self: &Arc<Self>) -> SourceCacheLease {
        self.recent.lock().unwrap_or_else(|p| p.into_inner()).leases += 1;
        SourceCacheLease(self.clone())
    }

    /// The parsed source, kept as the most recently used.
    pub(super) fn get_or_parse(
        &self,
        hash: &str,
        raw: impl FnOnce() -> Result<String, ProfileStoreError>,
    ) -> Result<Arc<ParsedSource>, ProfileStoreError> {
        if let Some(parsed) = self.get(hash) {
            return Ok(parsed);
        }
        let parsed = self.decode(&raw()?)?;
        self.publish(hash, parsed.clone());
        Ok(parsed)
    }

    pub(super) fn publish(&self, hash: &str, parsed: Arc<ParsedSource>) {
        self.note_facts(hash, SourceFacts::of(&parsed));
        let mut recent = self.recent.lock().unwrap_or_else(|p| p.into_inner());
        if recent.leases > 0 {
            recent.entries.retain(|(key, _)| key != hash);
            recent.entries.push_front((hash.to_string(), parsed));
            recent.entries.truncate(KEPT);
        }
    }

    /// The source's facts, from a parse made before if there was one. A
    /// source parsed for them is kept only in a place nothing else has, and
    /// behind the ones that were used: asking of every profile in turn puts
    /// out none of the sources in use.
    pub(super) fn facts(
        &self,
        hash: &str,
        raw: impl FnOnce() -> Result<String, ProfileStoreError>,
    ) -> Result<SourceFacts, ProfileStoreError> {
        if let Some(facts) = self.known_facts(hash) {
            return Ok(facts);
        }
        let parsed = self.decode(&raw()?)?;
        let facts = SourceFacts::of(&parsed);
        self.note_facts(hash, facts.clone());
        let mut recent = self.recent.lock().unwrap_or_else(|p| p.into_inner());
        if recent.leases > 0
            && recent.entries.len() < KEPT
            && !recent.entries.iter().any(|(key, _)| key == hash)
        {
            recent.entries.push_back((hash.to_string(), parsed));
        }
        Ok(facts)
    }

    fn known_facts(&self, hash: &str) -> Option<SourceFacts> {
        let mut facts = self.facts.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(known) = facts.get(hash) {
            return Some(known.clone());
        }
        // Forgotten with the rest when the facts filled up.
        let recent = self.recent.lock().unwrap_or_else(|p| p.into_inner());
        let (_, parsed) = recent.entries.iter().find(|(key, _)| key == hash)?;
        let known = SourceFacts::of(parsed);
        facts.insert(hash.to_string(), known.clone());
        Some(known)
    }

    pub(super) fn retain_sources(&self, live: &HashSet<&str>) {
        self.facts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|hash, _| live.contains(hash.as_str()));
        self.recent
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entries
            .retain(|(hash, _)| live.contains(hash.as_str()));
    }

    pub(super) fn decode(&self, raw: &str) -> Result<Arc<ParsedSource>, ProfileStoreError> {
        let parsed = parse_source(raw).map_err(ProfileStoreError::Configuration)?;
        #[cfg(test)]
        self.parses
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(Arc::new(parsed))
    }

    fn note_facts(&self, hash: &str, value: SourceFacts) {
        let mut facts = self.facts.lock().unwrap_or_else(|p| p.into_inner());
        if facts.len() >= FACTS_KEPT {
            facts.clear();
        }
        facts.insert(hash.to_string(), value);
    }

    pub(super) fn get(&self, hash: &str) -> Option<Arc<ParsedSource>> {
        let mut recent = self.recent.lock().unwrap_or_else(|p| p.into_inner());
        let index = recent.entries.iter().position(|(key, _)| key == hash)?;
        let entry = recent.entries.remove(index)?;
        let parsed = entry.1.clone();
        recent.entries.push_front(entry);
        Some(parsed)
    }

    pub(super) fn cached_manifest(&self, stamp: ManifestStamp) -> Option<Manifest> {
        let guard = self.manifest.lock().unwrap_or_else(|p| p.into_inner());
        guard
            .as_ref()
            .filter(|(cached_stamp, _)| cached_stamp.0.is_some() && *cached_stamp == stamp)
            .map(|(_, doc)| doc.clone())
    }

    pub(super) fn store_manifest(&self, stamp: ManifestStamp, doc: Manifest) {
        *self.manifest.lock().unwrap_or_else(|p| p.into_inner()) = Some((stamp, doc));
    }

    pub(super) fn clear_manifest(&self) {
        *self.manifest.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    #[test]
    fn keeps_only_the_most_recently_used_sources() {
        let sources = Arc::new(ParsedSources::default());
        let lease = sources.lease();
        let parse = |hash: &str| {
            sources
                .get_or_parse(hash, || Ok(format!("rules: ['MATCH,{hash}']\n")))
                .unwrap()
        };
        for hash in ["a", "b", "c", "d"] {
            parse(hash);
        }
        // Using "a" again makes "b" the least recent, so "e" evicts it.
        let a = parse("a");
        parse("e");
        assert_eq!(sources.parses.load(Ordering::Relaxed), 5);
        assert!(Arc::ptr_eq(&a, &parse("a")));
        parse("b");
        assert_eq!(sources.parses.load(Ordering::Relaxed), 6);
        let probe = sources.lease();
        drop(lease);
        assert!(Arc::ptr_eq(&a, &parse("a")));
        drop(probe);
        assert!(sources.get("a").is_none());
        parse("b");
        assert!(sources.get("b").is_none());
        assert!(sources.facts("b", || unreachable!()).is_ok());
    }

    /// Asking every source for its facts parses each once and puts out none
    /// of the sources in use.
    #[test]
    fn facts_come_from_one_parse_and_put_out_no_source_in_use() {
        let sources = Arc::new(ParsedSources::default());
        let _lease = sources.lease();
        let raw = |hash: &str| format!("mode: global\nrules: ['MATCH,{hash}']\n");
        let parses = || sources.parses.load(Ordering::Relaxed);
        let used = sources.get_or_parse("used", || Ok(raw("used"))).unwrap();
        for _ in 0..2 {
            for hash in ["a", "used", "b", "c", "d", "e"] {
                let facts = sources.facts(hash, || Ok(raw(hash))).unwrap();
                assert_eq!(
                    facts,
                    SourceFacts {
                        mode: Some(TrafficPolicyMode::Global),
                        proxies: 0,
                        groups: 0,
                        rules: 1,
                        rule_providers: Arc::from([]),
                    }
                );
            }
        }
        assert_eq!(parses(), 6, "the one in use and each of the others, once");
        // The places nothing had went to the first asked of, behind the one
        // in use.
        let kept = |sources: &ParsedSources| {
            let recent = sources.recent.lock().unwrap();
            recent
                .entries
                .iter()
                .map(|(key, _)| key.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(kept(&sources), ["used", "a", "b", "c"]);
        let again = sources.get_or_parse("used", || Ok(raw("used"))).unwrap();
        assert!(Arc::ptr_eq(&used, &again));
        // One of them is used without another parse; one that was not kept
        // is parsed when it is.
        sources.get_or_parse("b", || Ok(raw("b"))).unwrap();
        assert_eq!(parses(), 6);
        sources.get_or_parse("e", || Ok(raw("e"))).unwrap();
        assert_eq!(parses(), 7);
        assert_eq!(kept(&sources), ["e", "b", "used", "a"]);

        // Facts forgotten come back from a kept source without a parse.
        sources.facts.lock().unwrap().clear();
        assert!(sources.facts("used", || unreachable!()).is_ok());
        assert_eq!(parses(), 7);
        assert!(sources.facts("bad", || Ok("rules: 1\n".into())).is_err());
    }
}
