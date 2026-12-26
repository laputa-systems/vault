use age::secrecy::{ExposeSecret, SecretString};
use age::{Decryptor, Encryptor};
use std::io::{Read, Write};
use std::str::FromStr;
use zeroize::{Zeroize, Zeroizing};

pub(crate) const MAX_SECRET_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_SECRET_CIPHERTEXT: usize = MAX_SECRET_BYTES + 1024 * 1024;
pub(crate) const MAX_IDENTITY_CIPHERTEXT: usize = 1024 * 1024;
pub(crate) const MAX_IDENTITY_PLAINTEXT: usize = 1024;
pub(crate) const MAX_RECIPIENT_BYTES: usize = 256;

pub(crate) fn encrypt_secret(
    recipient: &age::x25519::Recipient,
    value: &[u8],
) -> Result<Vec<u8>, String> {
    age::encrypt(recipient, value).map_err(|_| "age encryption failed".to_owned())
}

pub(crate) fn decrypt_secret(
    identity: &age::x25519::Identity,
    encrypted: &[u8],
) -> Result<Zeroizing<String>, String> {
    let decryptor = Decryptor::new_buffered(encrypted)
        .map_err(|_| "invalid age ciphertext".to_owned())?;
    let reader = decryptor
        .decrypt(std::iter::once(identity as &dyn age::Identity))
        .map_err(|_| "no matching recipient".to_owned())?;
    let mut plaintext = Zeroizing::new(Vec::new());
    reader
        .take(MAX_SECRET_BYTES as u64 + 1)
        .read_to_end(&mut plaintext)
        .map_err(|_| "age ciphertext authentication failed".to_owned())?;
    if plaintext.len() > MAX_SECRET_BYTES {
        return Err("decrypted secret exceeds the size limit".to_owned());
    }
    match String::from_utf8(std::mem::take(&mut *plaintext)) {
        Ok(value) => Ok(Zeroizing::new(value)),
        Err(error) => {
            let mut bytes = error.into_bytes();
            bytes.zeroize();
            Err("decrypted secret is not valid UTF-8".to_owned())
        }
    }
}

pub(crate) fn encrypt_identity(
    plaintext: &[u8],
    passphrase: SecretString,
) -> Result<Vec<u8>, String> {
    let recipient = passphrase_recipient(passphrase);
    let encryptor = Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
        .map_err(|source| format!("vault: encrypt private identity failed: {source}"))?;
    let mut ciphertext = Vec::new();
    let mut writer = encryptor
        .wrap_output(&mut ciphertext)
        .map_err(|source| format!("vault: encrypt private identity failed: {source}"))?;
    writer
        .write_all(plaintext)
        .map_err(|source| format!("vault: encrypt private identity failed: {source}"))?;
    writer
        .finish()
        .map_err(|source| format!("vault: finish encrypted identity failed: {source}"))?;
    Ok(ciphertext)
}

fn passphrase_recipient(passphrase: SecretString) -> age::scrypt::Recipient {
    #[cfg_attr(not(test), expect(unused_mut))]
    let mut recipient = age::scrypt::Recipient::new(passphrase);
    #[cfg(test)]
    recipient.set_work_factor(2);
    recipient
}

pub(crate) fn decrypt_identity(
    encrypted: &[u8],
    passphrase: SecretString,
) -> Result<age::x25519::Identity, String> {
    let decryptor = Decryptor::new_buffered(encrypted)
        .map_err(|_| "vault: encrypted identity is malformed".to_owned())?;
    let identity = age::scrypt::Identity::new(passphrase);
    let reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .map_err(|_| {
            "vault: passphrase is incorrect or the encrypted identity is damaged"
                .to_owned()
        })?;
    let mut plaintext = Zeroizing::new(Vec::new());
    reader
        .take(MAX_IDENTITY_PLAINTEXT as u64 + 1)
        .read_to_end(&mut plaintext)
        .map_err(|_| "vault: encrypted identity is damaged".to_owned())?;
    if plaintext.len() > MAX_IDENTITY_PLAINTEXT {
        return Err("vault: decrypted identity exceeds the maximum size".to_owned());
    }
    let identity_text = match String::from_utf8(std::mem::take(&mut *plaintext)) {
        Ok(text) => SecretString::from(text),
        Err(error) => {
            let mut bytes = error.into_bytes();
            bytes.zeroize();
            return Err("vault: decrypted identity is not valid UTF-8".to_owned());
        }
    };
    let line = identity_text
        .expose_secret()
        .strip_suffix('\n')
        .unwrap_or(identity_text.expose_secret());
    if line.contains('\n') || line.contains('\r') {
        return Err("vault: decrypted identity has an invalid format".to_owned());
    }
    age::x25519::Identity::from_str(line)
        .map_err(|_| "vault: decrypted identity is not a valid age X25519 identity".to_owned())
}

pub(crate) fn validate_encrypted_identity(encrypted: &[u8]) -> Result<(), String> {
    let decryptor = Decryptor::new_buffered(encrypted)
        .map_err(|_| "vault: encrypted identity is malformed".to_owned())?;
    if !decryptor.is_scrypt() {
        return Err("vault: encrypted identity is not passphrase-protected".to_owned());
    }
    Ok(())
}

pub(crate) fn parse_recipient(bytes: &[u8]) -> Result<age::x25519::Recipient, String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| "vault: public recipient is not valid UTF-8".to_owned())?;
    let address = text.strip_suffix('\n').unwrap_or(text);
    if address.is_empty() || address.contains('\n') || address.contains('\r') {
        return Err("vault: public recipient is malformed".to_owned());
    }
    let recipient = age::x25519::Recipient::from_str(address)
        .map_err(|_| "vault: public recipient is not a valid age X25519 recipient".to_owned())?;
    if recipient.to_string() != address {
        return Err("vault: public recipient is not in canonical form".to_owned());
    }
    Ok(recipient)
}

pub(crate) fn validate_identity_recipient(
    identity: &age::x25519::Identity,
    recipient: &age::x25519::Recipient,
) -> Result<(), String> {
    if identity.to_public().to_string() != recipient.to_string() {
        return Err("vault: recipient does not match the encrypted identity".to_owned());
    }
    Ok(())
}

/// A refused name for an error message. What follows a '=' was meant to be a value, and that has no place in a log.
pub(crate) fn shown_name(name: &str) -> String {
    match name.split_once('=') {
        Some((name, _)) => format!("\"{}=...\" (a literal has a name, exactly one '=' and a value)", name.escape_debug()),
        None => format!("{name:?}"),
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn validate_name(name: &str) -> Result<(), String> {
    let bytes = name.as_bytes();
    let Some(first) = bytes.first() else {
        return Err("vault: empty name not allowed".to_owned());
    };
    if !(first.is_ascii_alphabetic() || *first == b'_')
        || !bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
    {
        return Err(format!("vault: invalid secret name {}", shown_name(name)));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        decrypt_identity, decrypt_secret, encrypt_identity, encrypt_secret,
        validate_encrypted_identity, validate_identity_recipient,
    };
    use age::secrecy::{ExposeSecret, SecretString};

    #[test]
    fn encrypted_identity_and_secret_preserve_age_format() {
        let identity = age::x25519::Identity::generate();
        let recipient = identity.to_public();
        let secret = b"disposable test value";
        let encrypted_secret = encrypt_secret(&recipient, secret).unwrap();
        assert_eq!(decrypt_secret(&identity, &encrypted_secret).unwrap().as_bytes(), secret);

        let private_key = identity.to_string();
        let mut recovery_plaintext = zeroize::Zeroizing::new(private_key.expose_secret().as_bytes().to_vec());
        recovery_plaintext.push(b'\n');
        let recovery_passphrase = SecretString::from("disposable recovery passphrase".to_owned());
        let encrypted_identity = encrypt_identity(&recovery_plaintext, recovery_passphrase).unwrap();
        validate_encrypted_identity(&encrypted_identity).unwrap();
        let restored = decrypt_identity(
            &encrypted_identity,
            SecretString::from("disposable recovery passphrase".to_owned()),
        )
        .unwrap();
        validate_identity_recipient(&restored, &recipient).unwrap();
        assert_eq!(restored.to_public().to_string(), recipient.to_string());
    }

    #[test]
    fn encrypted_identity_validation_rejects_malformed_and_wrong_recipient_format() {
        assert!(validate_encrypted_identity(b"invalid").is_err());

        let identity = age::x25519::Identity::generate();
        let encrypted_secret = encrypt_secret(&identity.to_public(), b"not a recovery identity").unwrap();
        assert!(validate_encrypted_identity(&encrypted_secret).is_err());
    }

    #[test]
    fn encrypted_secret_rejects_tampering() {
        let identity = age::x25519::Identity::generate();
        let mut ciphertext = encrypt_secret(&identity.to_public(), b"disposable").unwrap();
        let last = ciphertext.len() - 1;
        ciphertext[last] ^= 1;
        assert!(decrypt_secret(&identity, &ciphertext).is_err());
    }
    #[test]
    fn recipient_and_identity_validation_rejects_mismatches_and_bad_lines() {
        use super::parse_recipient;
        let identity = age::x25519::Identity::generate();
        let recipient = identity.to_public();
        let other = age::x25519::Identity::generate().to_public();
        assert!(validate_identity_recipient(&identity, &recipient).is_ok());
        assert!(validate_identity_recipient(&identity, &other).is_err());
        let address = recipient.to_string();
        assert!(parse_recipient(address.as_bytes()).is_ok());
        for invalid in ["", "\n\n", "\r"] {
            assert_eq!(parse_recipient(invalid.as_bytes()).unwrap_err(), "vault: public recipient is malformed");
        }
        assert_eq!(parse_recipient(address.to_uppercase().as_bytes()).unwrap_err(), "vault: public recipient is not in canonical form");
        let passphrase = || SecretString::from("disposable test passphrase".to_owned());
        let encrypted = encrypt_identity(b"invalid\ridentity", passphrase()).unwrap();
        assert_eq!(decrypt_identity(&encrypted, passphrase()).err().unwrap(), "vault: decrypted identity has an invalid format");
        let encrypted = encrypt_identity(b"invalid\nidentity", passphrase()).unwrap();
        assert_eq!(decrypt_identity(&encrypted, passphrase()).err().unwrap(), "vault: decrypted identity has an invalid format");
    }


    #[test]
    fn decrypted_values_enforce_size_limits() {
        let identity = age::x25519::Identity::generate();
        let recipient = identity.to_public();
        let limit = 16 * 1024 * 1024;
        let exact = vec![b'a'; limit];
        let encrypted = encrypt_secret(&recipient, &exact).unwrap();
        assert_eq!(decrypt_secret(&identity, &encrypted).unwrap().len(), limit);
        let oversized = vec![b'a'; limit + 1];
        let encrypted = encrypt_secret(&recipient, &oversized).unwrap();
        assert_eq!(decrypt_secret(&identity, &encrypted).unwrap_err(), "decrypted secret exceeds the size limit");
        let passphrase = || SecretString::from("disposable test passphrase".to_owned());
        let encrypted = encrypt_identity(&vec![b'a'; 1024], passphrase()).unwrap();
        assert_eq!(decrypt_identity(&encrypted, passphrase()).err().unwrap(), "vault: decrypted identity is not a valid age X25519 identity");
        let encrypted = encrypt_identity(&vec![b'a'; 1025], passphrase()).unwrap();
        assert_eq!(decrypt_identity(&encrypted, passphrase()).err().unwrap(), "vault: decrypted identity exceeds the maximum size");
    }

}
