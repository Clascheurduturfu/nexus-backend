//! A local account projection, not a TokenManager for login or provisioning.
use super::{map_store_error, read_marker, unhealthy_store_error, PortableBackend};
use nexus_portable_credentials::{DurableHealth, MutationGuard, PortableCredentialStore};
use std::sync::Arc;
use xodus::{models::secrets::{Token, User}, tokens::{backend::MemoryBackend, store::{TokenBackend, TokenStoreError}, AccountRole, TokenManager, UserTokenSnapshot}};

// Private to this one projection. The store guard covers the SDK's entire read,
// including the legacy lookup; the SDK's default process guard is not its only lock.
struct Observation {
    store: Arc<PortableCredentialStore>,
    _guard: MutationGuard,
}
impl TokenBackend for Observation {
    fn supports_saved_players(&self) -> bool { true }

    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, TokenStoreError> {
        self.store.get(key).map_err(map_store_error)
    }
    fn set(&self, _: &str, _: &[u8]) -> Result<(), TokenStoreError> { Err(unhealthy_store_error()) }
    fn remove(&self, _: &str) -> Result<(), TokenStoreError> { Err(unhealthy_store_error()) }
}

impl PortableBackend {
    fn observe<T>(selection: &super::ProviderSelection, root: std::path::PathBuf, read: impl FnOnce(&TokenManager) -> Result<T, TokenStoreError>) -> Result<Option<T>, TokenStoreError> {
        super::compose::inspect_profile_ancestry(&root, false).map_err(|_| unhealthy_store_error())?;
        let backend = Self::open(selection, root).map_err(|_| unhealthy_store_error())?;
        let Some(guard) = backend.store.observation_lock().map_err(map_store_error)? else {
            return Ok(None);
        };
        if read_marker(&backend.root).map_err(|_| unhealthy_store_error())?.as_deref() != Some(backend.store.profile())
            || !matches!(backend.store.durable_health(), DurableHealth::Healthy | DurableHealth::Unprovisioned) {
            return Err(unhealthy_store_error());
        }
        let observed = Observation { store: backend.store, _guard: guard };
        read(&TokenManager::new(Arc::new(observed), Arc::new(MemoryBackend::default()))).map(Some)
    }

    /// Inspect both local account roles without provisioning or writing.
    pub fn observed_users(selection: &super::ProviderSelection, root: std::path::PathBuf) -> Result<(Option<User>, Option<User>), TokenStoreError> {
        Ok(Self::observe(selection, root, TokenManager::account_users)?.unwrap_or_default())
    }

    /// Metadata-only view of the separate encrypted player vault.
    pub fn observed_saved_players(selection: &super::ProviderSelection, root: std::path::PathBuf) -> Result<xodus::tokens::SavedPlayerStatus, TokenStoreError> {
        Ok(Self::observe(selection, root, TokenManager::saved_player_status)?.unwrap_or_default())
    }

    /// Metadata-only view of saved Store accounts. A missing profile is the
    /// empty projection; this path never creates a key, marker or write probe.
    pub fn observed_saved_accounts(selection: &super::ProviderSelection, root: std::path::PathBuf)
        -> Result<(bool, Vec<String>, Option<String>), TokenStoreError> {
        Ok(Self::observe(selection, root, TokenManager::saved_account_status)?
            .unwrap_or((false, Vec::new(), None)))
    }

    /// Capture only the materialized Store session and existing device token.
    /// The observation guard is dropped before either token can be used on the
    /// network. A legacy session that needs migration cannot take this path.
    pub fn observe_store_session(selection: &super::ProviderSelection, root: std::path::PathBuf) -> Result<(UserTokenSnapshot, Option<Token>), TokenStoreError> {
        Self::observe(selection, root, |tokens| {
            let snapshot = tokens.user_token_snapshot_role(AccountRole::License)?;
            if snapshot.user().is_none() { return Err(TokenStoreError::NotFound); }
            let device = tokens.get_device_token_for(xodus::tokens::PASSPORT_STS)?;
            Ok((snapshot, device))
        })?.ok_or(TokenStoreError::NotFound)
    }

    pub fn validate_observed_store_session(selection: &super::ProviderSelection, root: std::path::PathBuf, snapshot: &UserTokenSnapshot) -> Result<(), TokenStoreError> {
        if snapshot.role() != AccountRole::License || snapshot.user().is_none() {
            return Err(TokenStoreError::SessionChanged);
        }
        Self::observe(selection, root, |tokens| tokens.validate_user_token_snapshot(snapshot))?
            .ok_or(TokenStoreError::SessionChanged)
    }
}
