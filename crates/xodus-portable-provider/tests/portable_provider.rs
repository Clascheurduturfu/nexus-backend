//! Synthetic integration tests for the portable provider.
//!
//! These prove the adapter is a REAL `TokenBackend` (it is accepted by the SDK's
//! `TokenManager::new`), that the cross-process guard and error mapping behave,
//! and that key loss never turns into `TokenStoreError::NotFound` (which would
//! make the SDK provision a new device over the network).
//!
//! No account, login, network, keyring, TPM or real credential is used.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use xodus::tokens::backend::MemoryBackend;
use xodus::tokens::manager::TokenManager;
use xodus::tokens::store::{TokenBackend, TokenStoreError};
use xodus_portable_provider::{ProviderMode, ProviderSelection, PortableBackend};

const MARKER: &[u8] = b"SYNTHETIC-SDK-MARKER-do-not-use";

struct Scratch(std::path::PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "portable-sdk-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        Self(p)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The single ciphertext record in a scratch profile.
fn only_record(scratch: &Scratch) -> std::path::PathBuf {
    let mut it = fs::read_dir(scratch.0.join("ciphertext"))
        .unwrap()
        .flatten()
        .map(|e| e.path());
    let first = it.next().expect("a record");
    assert!(it.next().is_none(), "expected exactly one record");
    first
}

/// Expose the crate's store-error mapping so the test asserts the real mapping
/// rather than a copy of it.
fn portable_map_public(error: &nexus_portable_credentials::Error) -> TokenStoreError {
    xodus_portable_provider::map_store_error_for_test(*error)
}

fn selection(profile: &str) -> ProviderSelection {
    ProviderSelection::parse(Some("portable"), Some(profile))
        .unwrap()
        .expect("explicit portable selection")
}

fn open(scratch: &Scratch, profile: &str) -> PortableBackend {
    PortableBackend::create(&selection(profile), scratch.0.clone()).expect("create portable provider")
}

// ---------------------------------------------------------------------------
// The adapter is a real TokenBackend: usable as the persistent backend of the
// actual SDK TokenManager, with the real key names the SDK uses.
// ---------------------------------------------------------------------------

#[test]
fn real_token_backend_round_trip_through_sdk_manager_shape() {
    let scratch = Scratch::new("roundtrip");
    let backend = open(&scratch, "acct-a");

    // Exactly how the CLI/service compose it: Arc<dyn TokenBackend>.
    let arc: Arc<dyn TokenBackend> = Arc::new(backend);
    let manager = TokenManager::new(arc.clone(), Arc::new(MemoryBackend::default()));
    // The manager only needs to be constructible with our backend; we drive the
    // backend directly to avoid any device/network path.
    drop(manager);

    // Opaque bytes must survive byte-exactly, including non-UTF-8.
    let mut value = MARKER.to_vec();
    value.extend_from_slice(&[0x00, 0xff, 0x80]);
    arc.set("dev_license", &value).expect("set through the trait");
    assert_eq!(arc.get("dev_license").unwrap().as_deref(), Some(value.as_slice()));

    // Absent key is a genuine None (the SDK itself maps this to NotFound).
    assert!(arc.get("never-written").unwrap().is_none());

    // Remove affects only the named entry.
    arc.remove("dev_license").unwrap();
    assert!(arc.get("dev_license").unwrap().is_none());
}

#[test]
fn read_only_open_never_claims_empty_or_symlinked_root() {
    use std::os::unix::fs::symlink;
    let scratch = Scratch::new("pure-open");
    let backend = PortableBackend::open(&selection("pure-open"), scratch.0.clone()).unwrap();
    assert_eq!(backend.status().as_str(), "ready");
    assert!(fs::read_dir(&scratch.0).unwrap().next().is_none());
    assert!(matches!(backend.get("dev_license"), Err(TokenStoreError::Io(_))));
    let link = scratch.0.join("linked-root");
    let target = Scratch::new("pure-open-target");
    symlink(&target.0, &link).unwrap();
    assert!(PortableBackend::open(&selection("pure-open"), link).is_err());
    assert!(fs::read_dir(&target.0).unwrap().next().is_none());
}

#[test]
fn normal_composition_initializes_fresh_nested_profile_and_reopens() {
    use xodus::models::secrets::Device;
    use xodus_portable_provider::compose::{compose, profile_root, Composition};
    let scratch = Scratch::new("fresh-normal");
    let root = profile_root(&scratch.0.join("new/state/xodus"), "fresh-normal").unwrap();
    let tokens = match compose(&selection("fresh-normal"), root.clone()).unwrap() {
        Composition::Portable { tokens, .. } => tokens,
        _ => panic!("portable selection changed provider"),
    };
    // No remote call: only actual local SDK serialization/guard/readback.
    let device = Device {
        puid: "SYNTHETIC-PUID".into(), hwid: "SYNTHETIC-HWID".into(),
        device_id: "SYNTHETIC-ID".into(), splicense: "SYNTHETIC-INVALID-LICENSE".into(),
        username: "SYNTHETIC-DEVICE-USERNAME".into(), password: "SYNTHETIC-DEVICE-PASSWORD".into(),
    };
    assert!(root.join("identity.key").is_file());
    assert_eq!(fs::read_to_string(root.join("profile.marker")).unwrap(), "fresh-normal");
    tokens.save_device_license(&device).unwrap();
    drop(tokens);
    let tokens = match compose(&selection("fresh-normal"), root).unwrap() {
        Composition::Portable { tokens, .. } => tokens,
        _ => panic!("portable selection changed provider"),
    };
    assert_eq!(tokens.get_device_license().unwrap().device_id, device.device_id);
}

#[test]
fn saved_xbox_players_are_encrypted_and_reopen_without_changing_the_store_account() {
    use xodus::models::{secrets::{LegacyToken, Token, User}, soap::Timestamp};
    use xodus::tokens::{PASSPORT_STS, SavedPlayerAction};
    use xodus_portable_provider::compose::{compose, profile_root, Composition};
    const PLAYER_TICKET: &str = "fixture-exclusive-player-ticket-do-not-use";
    let scratch = Scratch::new("saved-players");
    let selection = selection("players");
    let root = profile_root(&scratch.0, "players").unwrap();
    assert!(PortableBackend::observed_saved_players(&selection,root.clone()).unwrap().scope().is_none());
    assert!(!root.exists());
    let manager = || match compose(&selection,root.clone()).unwrap() {
        Composition::Portable { tokens, .. }=>tokens,
        _=>panic!("must never use keyring"),
    };
    let tokens=manager();
    let user=|name:&str| User {puid:format!("puid-{name}"),username:name.into()};
    let ticket=|value:&str| std::collections::HashMap::from([(PASSPORT_STS.into(),Token::Legacy(LegacyToken{
        key_name:None,token:value.into(),binary_secret:None,tpm_key:None,
        lifetime:Timestamp{id:None,created:"2000-01-01T00:00:00Z".into(),expires:"2099-01-01T00:00:00Z".into()},
    }))]);
    tokens.save_user_session(user("store"),ticket("fixture-store-ticket")).unwrap();
    let scope=tokens.saved_player_status().unwrap();
    tokens.manage_saved_player(SavedPlayerAction::Enable,scope.scope().unwrap()).unwrap();
    tokens.save_player_session(user("player-a"),ticket(PLAYER_TICKET)).unwrap();
    tokens.save_player_session(user("player-b"),ticket("fixture-second-ticket")).unwrap();
    drop(tokens);
    let observed=PortableBackend::observed_saved_players(&selection,root.clone()).unwrap();
    assert_eq!(observed.accounts(),["player-a","player-b"]);
    assert_eq!(observed.store(),Some("store"));
    assert_eq!(observed.active(),Some("player-b"));
    for entry in fs::read_dir(root.join("ciphertext")).unwrap() {
        let path=entry.unwrap().path();
        assert!(fs::read(path).unwrap().windows(PLAYER_TICKET.len()).all(|bytes| bytes!=PLAYER_TICKET.as_bytes()));
    }
    let tokens=manager();
    tokens.manage_saved_player(SavedPlayerAction::Use("player-a"),observed.scope().unwrap()).unwrap();
    assert_eq!(tokens.get_license_user().unwrap().username,"store");
    assert_eq!(tokens.account_users().unwrap().1.unwrap().username,"player-a");
}

#[test]
fn saved_store_accounts_observation_is_read_only_and_never_creates_a_profile() {
    use xodus::models::{secrets::{LegacyToken, Token, User}, soap::Timestamp};
    use xodus::tokens::PASSPORT_STS;
    use xodus_portable_provider::compose::{compose, profile_root, Composition};
    let scratch = Scratch::new("saved-accounts");
    let selection = selection("accounts");
    let root = profile_root(&scratch.0, "accounts").unwrap();
    assert_eq!(PortableBackend::observed_saved_accounts(&selection, root.clone()).unwrap(), (false, Vec::new(), None));
    assert!(!root.exists());
    let tokens = match compose(&selection, root.clone()).unwrap() {
        Composition::Portable { tokens, .. } => tokens,
        _ => panic!("must never use keyring"),
    };
    let user = User { puid: "puid-synthetic".into(), username: "synthetic@example.invalid".into() };
    let ticket = std::collections::HashMap::from([(PASSPORT_STS.into(), Token::Legacy(LegacyToken {
        key_name: None, token: "fixture-store-ticket".into(), binary_secret: None, tpm_key: None,
        lifetime: Timestamp { id: None, created: "2000-01-01T00:00:00Z".into(), expires: "2099-01-01T00:00:00Z".into() },
    }))]);
    tokens.save_user_session(user, ticket).unwrap();
    tokens.enable_saved_accounts().unwrap();
    drop(tokens);
    let (enabled, accounts, active) = PortableBackend::observed_saved_accounts(&selection, root).unwrap();
    assert!(enabled);
    assert_eq!(accounts, ["synthetic@example.invalid"]);
    assert_eq!(active.as_deref(), Some("synthetic@example.invalid"));
}

#[test]
fn marker_claim_waits_for_the_existing_global_guard() {
    let scratch = Scratch::new("marker-guard");
    let store = nexus_portable_credentials::PortableCredentialStore::open(
        nexus_portable_credentials::StoreOptions {
            root: scratch.0.clone(), profile: "marker-guard".into(),
            lock_wait: std::time::Duration::from_secs(2),
        },
    ).unwrap();
    let guard = store.mutation_lock().unwrap();
    let root = scratch.0.clone();
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        started_tx.send(()).unwrap();
        done_tx.send(PortableBackend::create(&selection("marker-guard"), root).is_ok()).unwrap();
    });
    started_rx.recv().unwrap();
    assert!(matches!(done_rx.recv_timeout(std::time::Duration::from_millis(100)),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout)));
    assert!(!scratch.0.join("profile.marker").exists());
    assert!(!scratch.0.join("identity.key").exists());
    drop(guard);
    assert!(done_rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap());
    worker.join().unwrap();
    assert_eq!(fs::read_to_string(scratch.0.join("profile.marker")).unwrap(), "marker-guard");
}

#[test]
fn marker_temp_link_is_refused_without_overwriting_target() {
    use std::os::unix::fs::symlink;
    let scratch = Scratch::new("marker-temp-link");
    let outside = Scratch::new("marker-temp-target");
    let sentinel = outside.0.join("sentinel");
    fs::write(&sentinel, MARKER).unwrap();
    symlink(&sentinel, scratch.0.join(".profile.marker.tmp")).unwrap();
    assert!(PortableBackend::create(&selection("marker-temp"), scratch.0.clone()).is_err());
    assert_eq!(fs::read(sentinel).unwrap(), MARKER);
    assert!(!scratch.0.join("profile.marker").exists());
    assert!(!scratch.0.join("identity.key").exists());
}

#[test]
fn actual_sdk_manager_saves_reopens_and_removes_synthetic_device() {
    use xodus::models::secrets::Device;

    fn assert_device(actual: Device, expected: &Device) {
        assert_eq!(
            (&actual.puid, &actual.hwid, &actual.device_id, &actual.splicense, &actual.username, &actual.password),
            (&expected.puid, &expected.hwid, &expected.device_id, &expected.splicense, &expected.username, &expected.password),
        );
    }

    let scratch = Scratch::new("actual-manager");
    // Device is six serialized strings. These are intentionally invalid for any
    // remote service; this test only calls the SDK's local persistence methods.
    let device = Device {
        puid: "SYNTHETIC-PUID".into(),
        hwid: "SYNTHETIC-HWID".into(),
        device_id: "SYNTHETIC-DEVICE-ID".into(),
        splicense: "SYNTHETIC-NOT-A-VALID-LICENSE".into(),
        username: "SYNTHETIC-GENERATED-DEVICE-USERNAME".into(),
        password: "SYNTHETIC-GENERATED-DEVICE-PASSWORD-NOT-MS-PASSWORD".into(),
    };
    {
        let backend = open(&scratch, "manager-local");
        let manager = TokenManager::new(Arc::new(backend), Arc::new(MemoryBackend::default()));
        manager.save_device_license(&device).unwrap();
        assert_device(manager.get_device_license().unwrap(), &device);
    }
    let backend = PortableBackend::create(&selection("manager-local"), scratch.0.clone()).unwrap();
    let manager = TokenManager::new(Arc::new(backend), Arc::new(MemoryBackend::default()));
    assert_device(manager.get_device_license().unwrap(), &device);
    manager.remove_device_license().unwrap();
    assert!(matches!(manager.get_device_license(), Err(TokenStoreError::NotFound)));
}

#[test]
fn reopen_after_close_reads_same_bytes() {
    let scratch = Scratch::new("reopen");
    {
        let backend = open(&scratch, "acct-b");
        backend.set("device-tokens", MARKER).unwrap();
    }
    let backend = PortableBackend::open(&selection("acct-b"), scratch.0.clone()).unwrap();
    assert_eq!(backend.get("device-tokens").unwrap().as_deref(), Some(MARKER));
}

// ---------------------------------------------------------------------------
// The guard is the store's cross-process guard and is boxed as the SDK trait.
// ---------------------------------------------------------------------------

#[test]
fn mutation_guard_is_returned_and_does_not_deadlock_operations() {
    let scratch = Scratch::new("guard");
    let backend = open(&scratch, "acct-c");
    // Boxing into the SDK's TokenMutationGuard must work.
    let guard: Box<dyn xodus::tokens::store::TokenMutationGuard + '_> = backend.mutation_lock().unwrap();
    // Holding the guard must not block get/set/remove (no re-acquisition).
    backend.set("k", MARKER).unwrap();
    assert!(backend.get("k").unwrap().is_some());
    backend.remove("k").unwrap();
    drop(guard);
}

// ---------------------------------------------------------------------------
// Error mapping: key loss must never become NotFound (which provisions a device).
// ---------------------------------------------------------------------------

/// Key loss is refused at CONSTRUCTION (fail-fast), not deferred to `get`.
///
/// Product source: `PortableCredentialStore::open` returns `KeyMissing` as soon as
/// it sees ciphertext without a key file, and `PortableBackend::open` propagates it
/// as `BackendOpenError::Store`. `get()` is therefore unreachable in this state.
/// These assertions pin the security invariants rather than just the stage:
/// refusal is non-NotFound, it is not a legacy-keychain fallback, no key is
/// regenerated, and existing ciphertext bytes are untouched.
#[test]
fn missing_key_refused_at_construction_and_never_notfound() {
    let scratch = Scratch::new("keyloss");
    let backend = open(&scratch, "acct-d");
    backend.set("dev_license", MARKER).unwrap();
    drop(backend);

    let record = only_record(&scratch);
    let bytes_before = fs::read(&record).unwrap();

    // Remove the identity: ciphertext exists but the key is gone.
    fs::remove_file(scratch.0.join("identity.key")).unwrap();

    let err = PortableBackend::open(&selection("acct-d"), scratch.0.clone())
        .expect_err("construction must refuse when the key is missing");
    // The constructor error is a store error, NOT a fallback to any other provider.
    let xodus_portable_provider::BackendOpenError::Store(store_error) = &err else {
        panic!("expected a store failure, got {err:?}");
    };
    assert!(
        !matches!(store_error.kind(), nexus_portable_credentials::ErrorKind::Unavailable),
        "a missing key is not 'store unavailable'"
    );
    // Mapped SDK error must be I/O-class, never NotFound (NotFound would make the
    // SDK provision a brand-new device over the network).
    let mapped = portable_map_public(store_error);
    assert!(!matches!(mapped, TokenStoreError::NotFound));
    assert!(matches!(mapped, TokenStoreError::Io(_)));

    // No key was regenerated, and the ciphertext is byte-identical.
    assert!(!scratch.0.join("identity.key").exists(), "no silent key regeneration");
    assert_eq!(fs::read(&record).unwrap(), bytes_before, "ciphertext untouched");

    // No stored bytes leak through the diagnostic surface.
    let shown = format!("{err:?} {} {}", err.code(), err);
    assert!(!shown.contains("SYNTHETIC-SDK-MARKER"));
}

#[test]
fn provider_status_is_non_secret_and_never_ready_after_key_loss() {
    let scratch = Scratch::new("status");
    let backend = open(&scratch, "acct-e");
    backend.set("dev_license", MARKER).unwrap();
    assert_eq!(backend.status(), xodus_portable_provider::ProviderStatus::Ready);
    assert_eq!(backend.status_code(), "credential-provider-ready");
    // The ready code is non-secret: no path and no stored value.
    assert!(!backend.status_code().contains('/'));
    assert!(!backend.status_code().contains("MARKER"));

    fs::remove_file(scratch.0.join("identity.key")).unwrap();

    // After key loss the provider must never present itself as ready. Product
    // fails fast at construction, so a successful `open` must not be granted the
    // Ready status either.
    match PortableBackend::open(&selection("acct-e"), scratch.0.clone()) {
        Err(err) => {
            let shown = format!("{} {}", err.code(), err);
            assert!(!shown.contains('/'), "diagnostic must not contain a path: {shown}");
            assert!(!shown.contains("MARKER"));
        }
        Ok(backend) => assert_eq!(
            backend.status(),
            xodus_portable_provider::ProviderStatus::Unavailable,
            "a keyless profile must not be reported ready"
        ),
    }
}

// ---------------------------------------------------------------------------
// Selection safety: non-portable selection cannot silently open the portable path.
// ---------------------------------------------------------------------------

#[test]
fn legacy_selection_cannot_open_the_portable_backend() {
    let scratch = Scratch::new("legacy");
    let legacy = ProviderSelection::parse(Some("legacy"), None).unwrap().unwrap();
    assert_eq!(legacy.mode, ProviderMode::LegacyKeychain);
    assert!(legacy.is_legacy());
    assert!(PortableBackend::open(&legacy, scratch.0.clone()).is_err());
}

#[test]
fn on_disk_records_are_not_plaintext() {
    let scratch = Scratch::new("noplaintext");
    let backend = open(&scratch, "acct-f");
    backend.set("user-session", MARKER).unwrap();
    drop(backend);

    let mut checked = 0;
    for entry in fs::read_dir(scratch.0.join("ciphertext")).unwrap().flatten() {
        let bytes = fs::read(entry.path()).unwrap();
        assert!(
            !bytes.windows(MARKER.len()).any(|w| w == MARKER),
            "plaintext marker found on disk"
        );
        checked += 1;
    }
    assert!(checked > 0, "expected at least one ciphertext record");
}

// ---------------------------------------------------------------------------
// S1: absence is authoritative ONLY when durable health vouches for it.
// The review's actual observation was that a corrupt key plus an unrelated
// record still produced state=ready and could reach device NotFound.
// ---------------------------------------------------------------------------

#[test]
fn corrupt_key_with_unrelated_record_is_never_ready_and_never_absent() {
    let scratch = Scratch::new("s1-corrupt");
    let backend = open(&scratch, "acct-s1");
    backend.set("dev_license", MARKER).unwrap();
    drop(backend);

    // Corrupt the identity in place, leaving a record behind.
    fs::write(scratch.0.join("identity.key"), b"not-an-age-identity").unwrap();

    let backend = PortableBackend::open(&selection("acct-s1"), scratch.0.clone()).unwrap();
    assert_eq!(
        backend.status(),
        xodus_portable_provider::ProviderStatus::Unavailable,
        "a corrupt key must never report Ready"
    );
    // get() maps to a non-NotFound error (the anti-auto-provision invariant).
    let err = |k: &str| backend.get(k).expect_err("must refuse");
    assert!(!matches!(err("definitely-absent-entry"), TokenStoreError::NotFound));
    assert!(!matches!(err("dev_license"), TokenStoreError::NotFound));
    assert!(matches!(err("definitely-absent-entry"), TokenStoreError::Io(_)));
}

#[test]
fn missing_key_with_unrelated_record_is_never_ready_and_never_absent() {
    let scratch = Scratch::new("s1-keyless");
    let backend = open(&scratch, "acct-s1b");
    backend.set("dev_license", MARKER).unwrap();
    drop(backend);
    fs::remove_file(scratch.0.join("identity.key")).unwrap();

    // Construction may refuse; if it does, that is the fail-closed outcome.
    match PortableBackend::open(&selection("acct-s1b"), scratch.0.clone()) {
        Err(_) => {}
        Ok(backend) => {
            assert_eq!(backend.status(), xodus_portable_provider::ProviderStatus::Unavailable);
            assert!(!matches!(
                backend.get("never-written").expect_err("must refuse"),
                TokenStoreError::NotFound
            ));
        }
    }
}

#[test]
fn healthy_profile_permits_genuine_absence() {
    let scratch = Scratch::new("s1-healthy");
    let backend = open(&scratch, "acct-s1c");
    backend.set("dev_license", MARKER).unwrap();

    assert_eq!(backend.status(), xodus_portable_provider::ProviderStatus::Ready);
    // A genuinely absent entry is a real absence once health vouches for it.
    assert!(backend.get("never-written").unwrap().is_none());
}

#[test]
fn fresh_empty_profile_is_ready_without_provisioning() {
    let scratch = Scratch::new("s1-fresh");
    let backend = PortableBackend::open(&selection("acct-s1d"), scratch.0.clone()).unwrap();
    // Availability, not credential presence.
    assert_eq!(backend.status(), xodus_portable_provider::ProviderStatus::Ready);
    // Availability is not permission to register a device. A read-only open has
    // not proved the actual encrypted write path, so absence fails closed.
    assert!(matches!(backend.get("dev_license"), Err(TokenStoreError::Io(_))));
    // A status query must not create anything.
    assert!(!scratch.0.join("credential-profiles").exists() || !scratch.0.join("identity.key").exists());
}

// ---------------------------------------------------------------------------
// S2: a foreign/ordinary label over an existing root must not become NotFound.
// ---------------------------------------------------------------------------

#[test]
fn wrong_profile_label_over_existing_root_never_yields_notfound() {
    let scratch = Scratch::new("s2-label");
    let backend = open(&scratch, "profile-a");
    backend.set("dev_license", MARKER).unwrap();
    drop(backend);

    // Same root, different ordinary label: the record hash differs, so lookups
    // find nothing. That must not reach device provisioning as NotFound.
    if let Ok(other) = PortableBackend::open(&selection("profile-b"), scratch.0.clone()) {
        match other.get("dev_license") {
            Ok(Some(_)) => panic!("a foreign record must never be returned"),
            Ok(None) => {
                // Acceptable only if health vouched for absence; the record exists
                // under another label, so health must have refused instead.
                panic!("a wrong profile label must not report authoritative absence");
            }
            Err(e) => assert!(!matches!(e, TokenStoreError::NotFound)),
        }
    }
}
