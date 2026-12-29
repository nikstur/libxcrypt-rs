use hegel::{TestCase, generators as gs};

use xcrypt::{crypt, crypt_gensalt};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[test]
fn crypt_phrase() -> Result<()> {
    let hashed_phrase = crypt("hello", "$y$j9T$VlxJo/WDfFCOPzIIjNMDW.")?;
    assert_eq!(
        hashed_phrase,
        "$y$j9T$VlxJo/WDfFCOPzIIjNMDW.$dsfHohjtMq.tSGo8x8n9EZx9zqVomsGYSfWEyApH1k."
    );
    Ok(())
}

#[test]
fn crypt_phrase_invalid_setting() {
    assert!(crypt("hello", "$").is_err());
}

/// This tests a weird edge case where an errno is set by some other function.
#[test]
fn fail_then_succeed() {
    assert!(crypt("hello", "$").is_err());
    assert!(crypt_gensalt(Some("$7$"), 0, None).is_ok());
}

#[test]
fn gensalt_and_crypt() -> Result<()> {
    let strong_hashing_methods = ["$y$", "$gy$", "$7$", "$2b$", "$6$"];
    for hashing_method in strong_hashing_methods {
        let setting = crypt_gensalt(Some(hashing_method), 0, None)?;
        let hashed_phrase = crypt("hello", &setting)?;
        assert!(hashed_phrase.starts_with(hashing_method));
    }
    Ok(())
}

#[test]
fn crypt_gensalt_deterministic() -> Result<()> {
    let mut n = 0x1234_5678_9789_0123_5678_9012u128;
    let mut random_bytes: Vec<u8> = Vec::new();
    while n > 9 {
        let rest = n % 10;
        random_bytes.push(rest as u8);
        n /= 10;
    }
    random_bytes.push(n.try_into()?);

    let setting = crypt_gensalt(Some("$y$"), 0, Some(&random_bytes))?;
    assert_eq!(setting, "$y$j9T$6I..3I..6UE//2U/5EU..I./5MU/0...2AU/3.");
    Ok(())
}

#[test]
fn crypt_gensalt_random() -> Result<()> {
    let setting_1 = crypt_gensalt(Some("$gy$"), 0, None)?;
    let setting_2 = crypt_gensalt(Some("$gy$"), 0, None)?;
    assert_ne!(setting_1, setting_2);
    Ok(())
}

#[test]
fn crypt_never_returns_failure_token() {
    for setting in ["$", "", "!!", "*0", "*1", "$6$bad:salt$", "$y$"] {
        assert!(
            matches!(
                crypt("hello", setting),
                Err(xcrypt::Error::InvalidArgument(_))
            ),
            "setting {setting:?} was not rejected"
        );
    }
}

#[test]
fn crypt_phrase_too_long() {
    let setting = "$6$saltsaltsaltsalt$";
    assert!(crypt(&"a".repeat(511), setting).is_ok());
    assert!(matches!(
        crypt(&"a".repeat(512), setting),
        Err(xcrypt::Error::PhraseTooLong)
    ));
}

#[test]
fn crypt_setting_too_long() {
    let setting = format!("$y${}", "a".repeat(400));
    let ret = crypt("a", &setting);
    println!("{ret:?}");
    assert!(matches!(ret, Err(xcrypt::Error::InvalidArgument(_))));
}

#[test]
fn crypt_gensalt_reject_empty_slice() {
    assert!(matches!(
        crypt_gensalt(None, 0, Some(&[])),
        Err(xcrypt::Error::InvalidArgument(_))
    ));
}

#[test]
fn crypt_refuse_null_byte() {
    let setting = crypt_gensalt(None, 0, None).unwrap();
    let r = crypt("\0", &setting);
    assert!(r.is_err());
}

#[hegel::test]
fn crypt_arbitrary_string(tc: TestCase) {
    let setting = crypt_gensalt(None, 0, None).unwrap();
    // The max number of bytes accepted by libxcrypt is 512 including the final NULL byte.
    let phrase = tc.draw(gs::text().exclude_characters("\0").max_size(511 / 4));
    let r = crypt(&phrase, &setting);
    assert!(r.is_ok());
}
