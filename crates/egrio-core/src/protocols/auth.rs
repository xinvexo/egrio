//! Shared `(username, password)` credential table for plaintext-framed proxy
//! inbounds (`HTTP` Basic auth and `SOCKS5` RFC 1929 username/password auth).
//!
//! Credentials are validated up front at listener composition time (non-empty
//! unique usernames, protocol-specific wire bounds) and verified against
//! precomputed fixed-width `SHA-256` digests so authentication never leaks
//! password lengths or prefixes.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest::{digest, SHA256};
use tokio_util::sync::CancellationToken;

const DUMMY_SECRET: &[u8] = b"egrio-constant-time-dummy-secret";

struct UserEntry {
    user: Arc<str>,
    password_sha256: [u8; 32],
    password_len: usize,
    cancel: CancellationToken,
}

fn sha256_secret(secret: &[u8]) -> [u8; 32] {
    digest(&SHA256, secret)
        .as_ref()
        .try_into()
        .expect("SHA-256 digest is 32 bytes")
}

/// Pre-shared `(username, password)` user table shared by HTTP and SOCKS5
/// inbound acceptors.
pub(crate) struct ProxyUserTable {
    users: HashMap<String, UserEntry>,
    dummy_sha256: [u8; 32],
    auth_failures: Arc<AtomicU64>,
}

impl fmt::Debug for ProxyUserTable {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProxyUserTable")
            .field("users", &self.users.len())
            .finish_non_exhaustive()
    }
}

impl ProxyUserTable {
    /// Builds a credential table from `(username, password)` pairs, rejecting
    /// empty tables, empty usernames, and duplicate usernames.
    pub(crate) fn from_users(entries: &[(String, String)]) -> Result<Self, String> {
        Self::from_users_with_counter(entries, Arc::new(AtomicU64::new(0)))
    }

    /// Builds a credential table sharing `auth_failures` so live user-table
    /// reloads preserve monotonic failure accounting.
    pub(crate) fn from_users_with_counter(
        entries: &[(String, String)],
        auth_failures: Arc<AtomicU64>,
    ) -> Result<Self, String> {
        if entries.is_empty() {
            return Err("proxy user table requires at least one user".into());
        }
        let mut users = HashMap::with_capacity(entries.len());
        for (name, password) in entries {
            if name.is_empty() {
                return Err("proxy username must not be empty".into());
            }
            if name.chars().any(char::is_control) || password.chars().any(char::is_control) {
                return Err(format!(
                    "proxy credentials for '{name}' must not contain control characters"
                ));
            }
            let entry = UserEntry {
                user: Arc::<str>::from(name.as_str()),
                password_sha256: sha256_secret(password.as_bytes()),
                password_len: password.len(),
                cancel: CancellationToken::new(),
            };
            if users.insert(name.clone(), entry).is_some() {
                return Err(format!("duplicate proxy user '{name}'"));
            }
        }
        Ok(Self {
            users,
            dummy_sha256: sha256_secret(DUMMY_SECRET),
            auth_failures,
        })
    }

    /// The table that replaces `self` when the listener's users change to
    /// `entries`, counting failures where `self` did, and the tokens of the
    /// users it no longer has under the name and password they had, for the
    /// caller to cancel once it is in place.
    pub(crate) fn reload_from(
        &self,
        entries: &[(String, String)],
    ) -> Result<(Self, Vec<CancellationToken>), String> {
        let mut next = Self::from_users_with_counter(entries, Arc::clone(&self.auth_failures))?;
        let mut revoked = Vec::new();
        for (name, old) in &self.users {
            let kept = next.users.get_mut(name).filter(|kept| {
                kept.password_len == old.password_len
                    && verify_slices_are_equal(&kept.password_sha256, &old.password_sha256).is_ok()
            });
            match kept {
                // The sessions of a user that stays go on under its token.
                Some(kept) => kept.cancel = old.cancel.clone(),
                None => revoked.push(old.cancel.clone()),
            }
        }
        Ok((next, revoked))
    }

    /// Validates RFC 7617 HTTP Basic constraints: usernames cannot contain `:`
    /// because `userid:password` splits on the first colon.
    pub(crate) fn validate_http_basic(&self) -> Result<(), String> {
        for name in self.users.keys() {
            if name.contains(':') {
                return Err(format!(
                    "HTTP Basic auth username '{name}' cannot contain ':'"
                ));
            }
        }
        Ok(())
    }

    /// Validates RFC 1929 SOCKS5 username/password constraints: both `UNAME`
    /// and `PASSWD` use a 1-byte length field (`1..=255` for username,
    /// `0..=255` for password).
    pub(crate) fn validate_socks5(&self) -> Result<(), String> {
        for (name, entry) in &self.users {
            if name.len() > u8::MAX as usize {
                return Err(format!(
                    "SOCKS5 username '{name}' exceeds 255 bytes ({} bytes)",
                    name.len()
                ));
            }
            if entry.password_len > u8::MAX as usize {
                return Err(format!(
                    "SOCKS5 password for '{name}' exceeds 255 bytes ({} bytes)",
                    entry.password_len
                ));
            }
        }
        Ok(())
    }

    /// Returns the authenticated user identity when `(username, password)`
    /// matches an entry via fixed 32-byte `SHA-256` constant-time comparison,
    /// without mutating failure counters.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn authenticate(&self, username: &str, password: &[u8]) -> Option<Arc<str>> {
        self.authenticate_with_cancel(username, password)
            .map(|(user, _)| user)
    }

    pub(crate) fn authenticate_with_cancel(
        &self,
        username: &str,
        password: &[u8],
    ) -> Option<(Arc<str>, CancellationToken)> {
        let candidate = sha256_secret(password);
        if username.is_empty() {
            let _ = verify_slices_are_equal(&self.dummy_sha256, &candidate);
            return None;
        }
        match self.users.get(username) {
            Some(entry) => verify_slices_are_equal(&entry.password_sha256, &candidate)
                .ok()
                .map(|()| (Arc::clone(&entry.user), entry.cancel.clone())),
            None => {
                let _ = verify_slices_are_equal(&self.dummy_sha256, &candidate);
                None
            }
        }
    }

    /// Records one failed authentication attempt on this inbound's user table.
    pub(crate) fn record_failure(&self) {
        self.auth_failures.fetch_add(1, Ordering::Relaxed);
    }

    /// Shared handle to this user table's authentication-failure counter.
    pub(crate) fn auth_failures_handle(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.auth_failures)
    }

    #[cfg(test)]
    pub(crate) fn auth_failures(&self) -> u64 {
        self.auth_failures.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authenticates_matching_credentials_and_rejects_mismatches() {
        let long_secret = "L".repeat(512);
        let table = ProxyUserTable::from_users(&[
            ("alice".into(), "p@ss:with:colons".into()),
            ("bob".into(), "hunter2".into()),
            ("long".into(), long_secret.clone()),
        ])
        .expect("valid user table");
        table.validate_http_basic().expect("valid HTTP Basic table");

        assert_eq!(
            table.authenticate("alice", b"p@ss:with:colons").as_deref(),
            Some("alice")
        );
        assert_eq!(
            table.authenticate("bob", b"hunter2").as_deref(),
            Some("bob")
        );
        assert_eq!(
            table
                .authenticate("long", long_secret.as_bytes())
                .as_deref(),
            Some("long")
        );
        assert!(table.authenticate("alice", b"p@ss:with:colon").is_none());
        assert!(table
            .authenticate("alice", b"p@ss:with:colons:extra")
            .is_none());
        assert!(table.authenticate("alice", b"").is_none());
        assert!(table.authenticate("charlie", b"hunter2").is_none());
        assert!(table.authenticate("", b"hunter2").is_none());
    }

    #[test]
    fn a_reload_keeps_the_token_of_a_user_that_stays_and_returns_the_others() {
        let token = |table: &ProxyUserTable, name: &str, password: &str| {
            table
                .authenticate_with_cancel(name, password.as_bytes())
                .expect("the credentials are a user's")
                .1
        };
        let first = ProxyUserTable::from_users(&[
            ("stays".into(), "stays-password".into()),
            ("rotates".into(), "old-password".into()),
            ("leaves".into(), "leaves-password".into()),
        ])
        .unwrap();
        first.record_failure();
        let stays = token(&first, "stays", "stays-password");
        let gone = [
            token(&first, "rotates", "old-password"),
            token(&first, "leaves", "leaves-password"),
        ];

        let (second, revoked) = first
            .reload_from(&[
                ("stays".into(), "stays-password".into()),
                ("rotates".into(), "new-password".into()),
                ("new".into(), "new-user-password".into()),
            ])
            .unwrap();
        assert_eq!(second.auth_failures(), 1, "failures go on being counted");
        crate::test_support::assert_a_reload_kept_and_revoked(
            &stays,
            &gone,
            revoked,
            &token(&second, "stays", "stays-password"),
            &[
                token(&second, "rotates", "new-password"),
                token(&second, "new", "new-user-password"),
            ],
        );
    }

    #[test]
    fn rejects_empty_duplicate_control_colon_or_oversized_credentials() {
        assert!(ProxyUserTable::from_users(&[]).is_err());
        assert!(ProxyUserTable::from_users(&[("".into(), "secret".into())]).is_err());
        assert!(ProxyUserTable::from_users(&[("bad\0user".into(), "secret".into())]).is_err());
        assert!(ProxyUserTable::from_users(&[("alice".into(), "bad\r\npass".into())]).is_err());
        assert!(ProxyUserTable::from_users(&[
            ("alice".into(), "one".into()),
            ("alice".into(), "two".into()),
        ])
        .is_err());

        let colon_user =
            ProxyUserTable::from_users(&[("bad:user".into(), "secret".into())]).unwrap();
        assert!(colon_user.validate_http_basic().is_err());
        assert!(colon_user.validate_socks5().is_ok());

        let oversized_user =
            ProxyUserTable::from_users(&[("u".repeat(256), "secret".into())]).unwrap();
        assert!(oversized_user.validate_socks5().is_err());

        let oversized_pass =
            ProxyUserTable::from_users(&[("alice".into(), "x".repeat(256))]).unwrap();
        assert!(oversized_pass.validate_socks5().is_err());
    }
}
