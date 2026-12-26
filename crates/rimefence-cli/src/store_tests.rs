use super::*;
use rimefence_core::Action;
use rimefence_core::seal::keypair_from_seed;

fn profile() -> Profile {
    let mut p = Profile::new(WorkloadKey::new("lab", "Deployment", "w", "sha256:aabbcc"));
    p.record(&Action::FileOpen {
        path: "/data/in/a".into(),
    });
    p.version = 1;
    p
}

fn frozen_dir() -> (tempfile::TempDir, PathBuf, String) {
    let kp = keypair_from_seed([3u8; 32]);
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write_frozen(dir.path(), &profile(), &kp.secret_hex).expect("write");
    (dir, path, kp.public_hex)
}

#[test]
fn frozen_profile_loads_with_trusted_key() {
    let (dir, _, public) = frozen_dir();
    let loaded = load_frozen(dir.path(), &public).expect("load");
    assert_eq!(loaded.values().next(), Some(&profile()));
}

#[test]
fn one_byte_change_is_rejected() {
    let (dir, path, public) = frozen_dir();
    let mut bytes = fs::read(&path).expect("read");
    let last = bytes.len() - 1;
    bytes[last] = b' ';
    fs::write(&path, bytes).expect("tamper");
    let err = load_frozen(dir.path(), &public).expect_err("tampered");
    assert!(format!("{err:#}").contains("signature does not match"));
}

#[test]
fn unsigned_profile_is_rejected() {
    let (dir, path, public) = frozen_dir();
    fs::remove_file(path.with_extension("sig")).expect("rm sig");
    assert!(load_frozen(dir.path(), &public).is_err());
}

#[test]
fn untrusted_key_is_rejected() {
    let (dir, _, _) = frozen_dir();
    let other = keypair_from_seed([4u8; 32]).public_hex;
    assert!(load_frozen(dir.path(), &other).is_err());
}

#[test]
fn drafts_round_trip() {
    let dir = tempfile::tempdir().expect("tempdir");
    write_draft(dir.path(), &profile()).expect("write");
    let drafts = read_drafts(dir.path()).expect("read");
    assert_eq!(drafts.values().next(), Some(&profile()));
}
