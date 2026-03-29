//! Credential storage and configuration directory management.

use crate::error::{Error, Result};
use crate::tokens::{OAuth1Token, OAuth2Token};
use std::fs;
use std::path::PathBuf;

const DIR_NAME: &str = "garmin";
const OAUTH1_FILE: &str = "oauth1_token.json";
const OAUTH2_FILE: &str = "oauth2_token.json";
const KEYRING_SERVICE: &str = "garmin-connect";

/// Manages credential storage for Garmin OAuth tokens.
///
/// Tokens are stored as JSON files in a platform-specific data directory
/// (e.g., `~/Library/Application Support/garmin/default/` on macOS).
pub struct CredentialStore {
    profile: String,
    base_dir: PathBuf,
}

impl CredentialStore {
    /// Create a credential store for the given profile (defaults to "default").
    pub fn new(profile: Option<String>) -> Result<Self> {
        let profile = profile.unwrap_or_else(|| "default".to_string());
        let base_dir = data_dir()?.join(&profile);
        ensure_dir(&base_dir)?;
        Ok(Self { profile, base_dir })
    }

    /// Create a credential store with a custom base directory.
    pub fn with_dir(profile: impl Into<String>, base_dir: PathBuf) -> Result<Self> {
        let profile = profile.into();
        let dir = base_dir.join(&profile);
        ensure_dir(&dir)?;
        Ok(Self {
            profile,
            base_dir: dir,
        })
    }

    pub fn profile(&self) -> &str {
        &self.profile
    }

    pub fn save_oauth1(&self, token: &OAuth1Token) -> Result<()> {
        write_secure(&self.base_dir.join(OAUTH1_FILE), token)
    }

    pub fn load_oauth1(&self) -> Result<Option<OAuth1Token>> {
        read_json(&self.base_dir.join(OAUTH1_FILE))
    }

    pub fn save_oauth2(&self, token: &OAuth2Token) -> Result<()> {
        write_secure(&self.base_dir.join(OAUTH2_FILE), token)
    }

    pub fn load_oauth2(&self) -> Result<Option<OAuth2Token>> {
        read_json(&self.base_dir.join(OAUTH2_FILE))
    }

    pub fn save_tokens(&self, oauth1: &OAuth1Token, oauth2: &OAuth2Token) -> Result<()> {
        self.save_oauth1(oauth1)?;
        self.save_oauth2(oauth2)
    }

    /// Load both tokens. Returns `None` if either is missing.
    pub fn load_tokens(&self) -> Result<Option<(OAuth1Token, OAuth2Token)>> {
        match (self.load_oauth1()?, self.load_oauth2()?) {
            (Some(o1), Some(o2)) => Ok(Some((o1, o2))),
            _ => Ok(None),
        }
    }

    pub fn has_credentials(&self) -> bool {
        self.base_dir.join(OAUTH1_FILE).exists() && self.base_dir.join(OAUTH2_FILE).exists()
    }

    pub fn clear(&self) -> Result<()> {
        for name in [OAUTH1_FILE, OAUTH2_FILE] {
            let path = self.base_dir.join(name);
            if path.exists() {
                fs::remove_file(path)?;
            }
        }
        Ok(())
    }

    /// Store a secret in the OS keyring.
    pub fn store_secret_in_keyring(&self, secret: &str) -> Result<()> {
        keyring::Entry::new(KEYRING_SERVICE, &self.profile)
            .and_then(|e| e.set_password(secret))
            .map_err(|e| Error::Keyring(e.to_string()))
    }

    /// Load a secret from the OS keyring.
    pub fn load_secret_from_keyring(&self) -> Result<Option<String>> {
        let entry = keyring::Entry::new(KEYRING_SERVICE, &self.profile)
            .map_err(|e| Error::Keyring(e.to_string()))?;
        match entry.get_password() {
            Ok(s) => Ok(Some(s)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(Error::Keyring(e.to_string())),
        }
    }
}

/// Platform-specific data directory for garmin tokens.
pub fn data_dir() -> Result<PathBuf> {
    dirs::data_dir()
        .map(|p| p.join(DIR_NAME))
        .ok_or_else(|| Error::config("Could not determine data directory"))
}

fn ensure_dir(path: &PathBuf) -> Result<()> {
    if !path.exists() {
        fs::create_dir_all(path)?;
    }
    Ok(())
}

fn write_secure<T: serde::Serialize>(path: &PathBuf, value: &T) -> Result<()> {
    let json = serde_json::to_string_pretty(value)?;
    fs::write(path, json)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn read_json<T: serde::de::DeserializeOwned>(path: &PathBuf) -> Result<Option<T>> {
    if !path.exists() {
        return Ok(None);
    }
    let json = fs::read_to_string(path)?;
    Ok(Some(serde_json::from_str(&json)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_roundtrip() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = CredentialStore::with_dir("test", dir.path().to_path_buf()).unwrap();

        let o1 = OAuth1Token::new("t".into(), "s".into());
        store.save_oauth1(&o1).unwrap();
        assert_eq!(store.load_oauth1().unwrap().unwrap(), o1);
    }

    #[test]
    fn test_missing_returns_none() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = CredentialStore::with_dir("test", dir.path().to_path_buf()).unwrap();
        assert!(store.load_tokens().unwrap().is_none());
    }
}
