//! Display-only enrichment for attributed connection processes. Resolvers
//! use the actual executable path to obtain native application/file metadata;
//! explicitly supported platform identities can resolve without a path.
//! Unknown attribution remains unresolved. Never feeds routing or telemetry.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

const DEFAULT_CACHE_CAPACITY: usize = 256;
const RESOLVED_TTL: Duration = Duration::from_secs(300);
const UNRESOLVED_TTL: Duration = Duration::from_secs(30);

/// One resolved process identity for UI display. `display_name` /
/// `icon_png` stay `None` when the platform cannot resolve the
/// attributed executable or explicitly requested application identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessDisplayIdentity {
    pub identifier: String,
    pub display_name: Option<String>,
    pub icon_png: Option<Arc<[u8]>>,
}

impl ProcessDisplayIdentity {
    /// The neutral fallback every platform uses for identifiers it cannot
    /// resolve: echo the identifier, no name, no icon.
    pub fn unresolved(identifier: String) -> Self {
        Self {
            identifier,
            display_name: None,
            icon_png: None,
        }
    }
}

/// A connection process display query. `identifier` preserves the attributed
/// process identity (for example an executable filename); `path` is its
/// absolute executable path when known. Identity and path together distinguish
/// unrelated executables with equal names. Batch resolvers preserve query
/// order and echo each identifier; the result DTO intentionally has no path.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessDisplayQuery {
    pub identifier: String,
    pub path: Option<String>,
}

type CacheKey = (String, Option<String>);

struct CacheEntry {
    identity: ProcessDisplayIdentity,
    expires: Instant,
    accessed: u64,
}

#[derive(Default)]
struct CacheState {
    entries: HashMap<CacheKey, CacheEntry>,
    sequence: u64,
}

impl CacheState {
    fn get(&mut self, key: &CacheKey, now: Instant) -> Option<ProcessDisplayIdentity> {
        let expired = self.entries.get(key)?.expires <= now;
        if expired {
            self.entries.remove(key);
            return None;
        }
        self.sequence += 1;
        let entry = self.entries.get_mut(key)?;
        entry.accessed = self.sequence;
        Some(entry.identity.clone())
    }

    fn insert(
        &mut self,
        key: CacheKey,
        identity: ProcessDisplayIdentity,
        now: Instant,
        capacity: usize,
    ) {
        self.sequence += 1;
        let ttl = if identity.display_name.is_none() && identity.icon_png.is_none() {
            UNRESOLVED_TTL
        } else {
            RESOLVED_TTL
        };
        self.entries.insert(
            key,
            CacheEntry {
                identity,
                expires: now + ttl,
                accessed: self.sequence,
            },
        );
        while self.entries.len() > capacity {
            let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.accessed)
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            self.entries.remove(&oldest);
        }
    }
}

/// Thread-safe bounded LRU+TTL cache for platform process display resolvers.
/// Resolved entries live 5 minutes; unresolved entries live 30 seconds so newly
/// installed applications appear promptly without re-extracting icons on every
/// UI poll.
pub struct ProcessIdentityCache {
    capacity: usize,
    state: Mutex<Option<CacheState>>,
}

impl ProcessIdentityCache {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            capacity: DEFAULT_CACHE_CAPACITY,
            state: Mutex::new(None),
        }
    }

    pub fn get_or_resolve(
        &self,
        query: &ProcessDisplayQuery,
        resolve: impl FnOnce(&ProcessDisplayQuery) -> ProcessDisplayIdentity,
    ) -> ProcessDisplayIdentity {
        let key = (query.identifier.clone(), query.path.clone());
        let now = Instant::now();
        {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(hit) = guard.get_or_insert_with(CacheState::default).get(&key, now) {
                return hit;
            }
        }
        let identity = resolve(query);
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert_with(CacheState::default)
            .insert(key, identity.clone(), now, self.capacity);
        identity
    }
}

impl Default for ProcessIdentityCache {
    fn default() -> Self {
        Self::new()
    }
}
