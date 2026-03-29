use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// OAuth1 token obtained after initial SSO authentication.
/// Long-lived (~1 year), used to obtain fresh OAuth2 tokens.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OAuth1Token {
    pub oauth_token: String,
    pub oauth_token_secret: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mfa_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mfa_expiration_timestamp: Option<DateTime<Utc>>,
    #[serde(default = "default_domain")]
    pub domain: String,
}

fn default_domain() -> String {
    "garmin.com".to_string()
}

impl OAuth1Token {
    pub fn new(oauth_token: String, oauth_token_secret: String) -> Self {
        Self {
            oauth_token,
            oauth_token_secret,
            mfa_token: None,
            mfa_expiration_timestamp: None,
            domain: default_domain(),
        }
    }

    pub fn with_domain(mut self, domain: impl Into<String>) -> Self {
        self.domain = domain.into();
        self
    }

    pub fn with_mfa(mut self, mfa_token: String, expiration: Option<DateTime<Utc>>) -> Self {
        self.mfa_token = Some(mfa_token);
        self.mfa_expiration_timestamp = expiration;
        self
    }
}

/// OAuth2 Bearer token for API requests.
/// Short-lived (~1 hour), refreshed automatically using the OAuth1 token.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OAuth2Token {
    pub scope: String,
    pub jti: String,
    pub token_type: String,
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in: i64,
    #[serde(default)]
    pub expires_at: i64,
    pub refresh_token_expires_in: i64,
    #[serde(default)]
    pub refresh_token_expires_at: i64,
}

impl OAuth2Token {
    /// Check if the access token has expired.
    pub fn is_expired(&self) -> bool {
        Utc::now().timestamp() >= self.expires_at
    }

    /// Check if the refresh token has expired.
    pub fn is_refresh_expired(&self) -> bool {
        Utc::now().timestamp() >= self.refresh_token_expires_at
    }

    /// Returns the Authorization header value (e.g., "Bearer <token>").
    pub fn authorization_header(&self) -> String {
        format!("{} {}", self.token_type, self.access_token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_oauth1_roundtrip() {
        let token = OAuth1Token::new("tok".into(), "sec".into()).with_domain("garmin.cn");
        let json = serde_json::to_string(&token).unwrap();
        let rt: OAuth1Token = serde_json::from_str(&json).unwrap();
        assert_eq!(token, rt);
    }

    #[test]
    fn test_oauth2_expired() {
        let token = OAuth2Token {
            scope: String::new(),
            jti: String::new(),
            token_type: "Bearer".into(),
            access_token: "a".into(),
            refresh_token: "r".into(),
            expires_in: 3600,
            expires_at: 0,
            refresh_token_expires_in: 86400,
            refresh_token_expires_at: Utc::now().timestamp() + 86400,
        };
        assert!(token.is_expired());
        assert!(!token.is_refresh_expired());
    }

    #[test]
    fn test_oauth2_auth_header() {
        let token = OAuth2Token {
            scope: String::new(),
            jti: String::new(),
            token_type: "Bearer".into(),
            access_token: "my_token".into(),
            refresh_token: String::new(),
            expires_in: 0,
            expires_at: 0,
            refresh_token_expires_in: 0,
            refresh_token_expires_at: 0,
        };
        assert_eq!(token.authorization_header(), "Bearer my_token");
    }
}
