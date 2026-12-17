use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use yesko_auth::grants::*;

const RESOURCE: &str = "https://fixture.example/mcp";
const REDIRECT: &str = "https://client.fixture/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

fn config() -> Config {
    Config::new(RESOURCE, "yesko:tools", vec![REDIRECT.into()], None).unwrap()
}
fn client(id: &str) -> Client {
    Client {
        client_id: id.into(),
        client_secret: Some(format!("synthetic-{id}")),
        redirect_uris: vec![REDIRECT.into()],
        token_endpoint_auth_method: AuthMethod::ClientSecretPost,
        grant_types: vec!["authorization_code".into(), "refresh_token".into()],
        extra: Default::default(),
    }
}
fn login(o: &mut OAuth, id: &str, now: u64) -> Tokens {
    let c = o
        .authorize(id, REDIRECT, CHALLENGE, Some(RESOURCE), &[], now, |_| true)
        .unwrap();
    o.exchange_code(
        id,
        Some(&format!("synthetic-{id}")),
        &c,
        VERIFIER,
        REDIRECT,
        Some(RESOURCE),
        now,
    )
    .unwrap()
}
#[test]
fn pkce_and_owner_consent_code_replay_and_binding() {
    let mut o = OAuth::open(config(), None, vec![], 100).unwrap();
    o.register(client("a"), 100).unwrap();
    o.register(client("b"), 100).unwrap();
    assert_eq!(
        o.authorize("a", REDIRECT, CHALLENGE, None, &[], 100, |_| false),
        Err(Error::AccessDenied)
    );
    let code = o
        .authorize("a", REDIRECT, CHALLENGE, None, &[], 100, |_| true)
        .unwrap();
    assert_eq!(o.challenge_for_code("a", &code, 100).unwrap(), CHALLENGE);
    assert_eq!(
        o.exchange_code(
            "b",
            Some("synthetic-b"),
            &code,
            VERIFIER,
            REDIRECT,
            None,
            100
        )
        .err(),
        Some(Error::InvalidGrant)
    );
    assert_eq!(
        o.exchange_code("a", Some("bad"), &code, VERIFIER, REDIRECT, None, 100)
            .err(),
        Some(Error::InvalidClient)
    );
    assert_eq!(
        o.exchange_code(
            "a",
            Some("synthetic-a"),
            &code,
            &"x".repeat(43),
            REDIRECT,
            None,
            100
        )
        .err(),
        Some(Error::InvalidGrant)
    );
    assert_eq!(
        o.exchange_code(
            "a",
            Some("synthetic-a"),
            &code,
            VERIFIER,
            REDIRECT,
            Some("https://wrong.example/mcp"),
            100
        )
        .err(),
        Some(Error::InvalidGrant)
    );
    let t = o
        .exchange_code(
            "a",
            Some("synthetic-a"),
            &code,
            VERIFIER,
            REDIRECT,
            None,
            100,
        )
        .unwrap();
    assert_eq!(
        o.verify_access(&t.access_token, 399).unwrap().client_id,
        "a"
    );
    assert_eq!(
        o.verify_access(&t.access_token, 400).err(),
        Some(Error::InvalidToken)
    );
    assert_eq!(
        o.exchange_code(
            "a",
            Some("synthetic-a"),
            &code,
            VERIFIER,
            REDIRECT,
            None,
            101
        )
        .err(),
        Some(Error::InvalidGrant)
    );
}
#[test]
fn restart_refresh_family_revocation_and_no_raw_tokens() {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.path().join("state.json");
    let mut o = OAuth::open(config(), Some(path.clone()), vec![], 100).unwrap();
    o.register(client("a"), 100).unwrap();
    o.register(client("b"), 100).unwrap();
    let a = login(&mut o, "a", 100);
    let b = login(&mut o, "b", 100);
    let code = o
        .authorize("a", REDIRECT, CHALLENGE, None, &[], 100, |_| true)
        .unwrap();
    let disk = fs::read_to_string(&path).unwrap();
    for token in [
        &a.access_token,
        &a.refresh_token,
        &b.access_token,
        &b.refresh_token,
        &code,
    ] {
        assert!(!disk.contains(token));
    }
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    drop(o);
    let mut o = OAuth::open(config(), Some(path.clone()), vec![], 101).unwrap();
    assert_eq!(
        o.challenge_for_code("a", &code, 101),
        Err(Error::InvalidGrant)
    );
    assert!(o.verify_access(&a.access_token, 101).is_ok());
    assert!(o.verify_access(&b.access_token, 101).is_ok());
    assert_eq!(
        o.exchange_refresh("b", Some("synthetic-b"), &a.refresh_token, &[], None, 401)
            .err(),
        Some(Error::InvalidGrant)
    );
    assert_eq!(
        o.exchange_refresh(
            "a",
            Some("synthetic-a"),
            &a.refresh_token,
            &["fixture:other"],
            None,
            401
        )
        .err(),
        Some(Error::InvalidScope)
    );
    let ta = o
        .exchange_refresh("a", Some("synthetic-a"), &a.refresh_token, &[], None, 401)
        .unwrap();
    let tb = o
        .exchange_refresh("b", Some("synthetic-b"), &b.refresh_token, &[], None, 401)
        .unwrap();
    assert_eq!(ta.refresh_token, a.refresh_token);
    o.revoke("a", Some("synthetic-a"), &ta.access_token, 402)
        .unwrap();
    drop(o);
    let mut o = OAuth::open(config(), Some(path), vec![], 403).unwrap();
    assert_eq!(
        o.verify_access(&ta.access_token, 403).err(),
        Some(Error::InvalidToken)
    );
    assert_eq!(
        o.exchange_refresh("a", Some("synthetic-a"), &ta.refresh_token, &[], None, 403)
            .err(),
        Some(Error::InvalidGrant)
    );
    assert!(o.verify_access(&tb.access_token, 403).is_ok());
}
#[test]
fn state_rejects_binding_permissions_corruption_and_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let p = dir.path().join("state.json");
    drop(OAuth::open(config(), Some(p.clone()), vec![], 100).unwrap());
    let wrong = Config::new(RESOURCE, "fixture:other", vec![REDIRECT.into()], None).unwrap();
    assert_eq!(
        OAuth::open(wrong, Some(p.clone()), vec![], 100).err(),
        Some(Error::Storage)
    );
    fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        OAuth::open(config(), Some(p.clone()), vec![], 100).err(),
        Some(Error::Storage)
    );
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&p, "not json").unwrap();
    assert_eq!(
        OAuth::open(config(), Some(p.clone()), vec![], 100).err(),
        Some(Error::Storage)
    );
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&p, &link).unwrap();
    assert_eq!(
        OAuth::open(config(), Some(link), vec![], 100).err(),
        Some(Error::Storage)
    );
}
#[test]
fn refresh_expiry_and_code_expiry() {
    let mut o = OAuth::open(config(), None, vec![], 100).unwrap();
    o.register(client("a"), 100).unwrap();
    let a = login(&mut o, "a", 100);
    let code = o
        .authorize("a", REDIRECT, CHALLENGE, None, &[], 100, |_| true)
        .unwrap();
    assert_eq!(
        o.challenge_for_code("a", &code, 400),
        Err(Error::InvalidGrant)
    );
    assert_eq!(
        o.exchange_refresh(
            "a",
            Some("synthetic-a"),
            &a.refresh_token,
            &[],
            None,
            100 + 30 * 86400
        )
        .err(),
        Some(Error::InvalidGrant)
    );
}
#[test]
fn pairing_is_private_single_use_and_expires() {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let p = Pairing::open(dir.path().to_path_buf()).unwrap();
    let code = p.arm(100).unwrap();
    assert!(p.active(100).unwrap());
    assert!(!fs::read_to_string(dir.path().join("pairing.json"))
        .unwrap()
        .contains(&code));
    assert!(!p.consume("bad", 100).unwrap());
    assert!(p.consume(&code, 100).unwrap());
    assert!(!p.consume(&code, 100).unwrap());
    let code = p.arm(100).unwrap();
    assert!(!p.consume(&code, 700).unwrap());
    p.disarm().unwrap();
    assert!(!p.active(100).unwrap());
}
