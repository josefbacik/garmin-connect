//! Rust client for the Garmin Connect API.
//!
//! Provides OAuth authentication (browser-based SSO + token refresh) and an
//! authenticated HTTP client for the Garmin Connect API.
//!
//! # Example
//!
//! ```no_run
//! use garmin_connect::{Client, CredentialStore};
//!
//! # async fn example() -> garmin_connect::Result<()> {
//! // Load or create credentials
//! let creds = CredentialStore::new(None)?;
//! let client = Client::from_credentials(&creds).await?;
//!
//! // Make API calls
//! let profile: serde_json::Value = client
//!     .get_json("/userprofile-service/socialProfile")
//!     .await?;
//! # Ok(())
//! # }
//! ```

mod auth;
mod config;
mod error;
mod oauth1;
mod tokens;

pub use auth::SsoClient;
pub use config::CredentialStore;
pub use error::{Error, Result};
pub use tokens::{OAuth1Token, OAuth2Token};

use bytes::Bytes;
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue, USER_AGENT};
use reqwest::{Response, StatusCode, multipart};
use serde::de::DeserializeOwned;
use std::path::Path;

/// User agent for Connect API requests
const API_USER_AGENT: &str = "GCM-iOS-5.7.2.1";

/// Authenticated Garmin Connect API client.
#[derive(Clone)]
pub struct Client {
    http: reqwest::Client,
    base_url: String,
    token: OAuth2Token,
}

impl Client {
    /// Create a client with the given OAuth2 token for the default garmin.com domain.
    pub fn new(token: OAuth2Token) -> Self {
        Self::with_domain("garmin.com", token)
    }

    /// Create a client for a specific Garmin domain (e.g., "garmin.cn").
    pub fn with_domain(domain: &str, token: OAuth2Token) -> Self {
        Self {
            http: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(30))
                .build()
                .expect("Failed to create HTTP client"),
            base_url: format!("https://connectapi.{}", domain),
            token,
        }
    }

    /// Create a client from stored credentials, refreshing the token if needed.
    pub async fn from_credentials(creds: &CredentialStore) -> Result<Self> {
        let (oauth1, oauth2) = creds
            .load_tokens()?
            .ok_or_else(|| Error::NotAuthenticated)?;

        if !oauth2.is_expired() {
            return Ok(Self::new(oauth2));
        }

        // Refresh
        let sso = SsoClient::new(None)?;
        let new_token = sso.refresh_oauth2(&oauth1).await?;
        creds.save_oauth2(&new_token)?;
        Ok(Self::new(new_token))
    }

    /// Make an authenticated GET request.
    pub async fn get(&self, path: &str) -> Result<Response> {
        let url = format!("{}{}", self.base_url, path);
        let response = self
            .http
            .get(&url)
            .headers(self.auth_headers())
            .send()
            .await?;
        Self::check_status(response).await
    }

    /// Make an authenticated GET request and deserialize the JSON response.
    pub async fn get_json<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        let response = self.get(path).await?;
        let body = response.text().await?;
        serde_json::from_str(&body).map_err(|e| {
            let preview = if body.len() > 200 {
                format!("{}...", &body[..200])
            } else {
                body
            };
            Error::InvalidResponse(format!("JSON parse error: {}. Body: {}", e, preview))
        })
    }

    /// Make an authenticated POST request with a JSON body.
    pub async fn post_json(
        &self,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value> {
        let url = format!("{}{}", self.base_url, path);
        let response = self
            .http
            .post(&url)
            .headers(self.auth_headers())
            .json(body)
            .send()
            .await?;
        let response = Self::check_status(response).await?;
        Ok(response.json().await?)
    }

    /// Download raw bytes from an API path.
    pub async fn download(&self, path: &str) -> Result<Bytes> {
        let response = self.get(path).await?;
        Ok(response.bytes().await?)
    }

    /// Upload a file via multipart form data.
    pub async fn upload(&self, path: &str, file_path: &Path) -> Result<serde_json::Value> {
        let url = format!("{}{}", self.base_url, path);
        let file_name = file_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file")
            .to_string();
        let file_bytes = tokio::fs::read(file_path).await?;
        let part = multipart::Part::bytes(file_bytes)
            .file_name(file_name)
            .mime_str("application/octet-stream")
            .map_err(|e| Error::InvalidResponse(format!("Invalid MIME type: {}", e)))?;
        let form = multipart::Form::new().part("file", part);

        let response = self
            .http
            .post(&url)
            .headers(self.auth_headers())
            .multipart(form)
            .send()
            .await?;
        let response = Self::check_status(response).await?;
        Ok(response.json().await?)
    }

    /// Get the current OAuth2 token.
    pub fn token(&self) -> &OAuth2Token {
        &self.token
    }

    fn auth_headers(&self) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(USER_AGENT, HeaderValue::from_static(API_USER_AGENT));
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&self.token.authorization_header()).unwrap(),
        );
        headers
    }

    async fn check_status(response: Response) -> Result<Response> {
        match response.status() {
            StatusCode::OK
            | StatusCode::CREATED
            | StatusCode::ACCEPTED
            | StatusCode::NO_CONTENT => Ok(response),
            StatusCode::UNAUTHORIZED => Err(Error::NotAuthenticated),
            StatusCode::TOO_MANY_REQUESTS => Err(Error::RateLimited),
            StatusCode::NOT_FOUND => Err(Error::NotFound(response.url().to_string())),
            status => {
                let body = response.text().await.unwrap_or_default();
                Err(Error::Api {
                    status: status.as_u16(),
                    message: body,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_client_base_url() {
        let token = OAuth2Token {
            scope: String::new(),
            jti: String::new(),
            token_type: "Bearer".into(),
            access_token: "test".into(),
            refresh_token: String::new(),
            expires_in: 3600,
            expires_at: chrono::Utc::now().timestamp() + 3600,
            refresh_token_expires_in: 86400,
            refresh_token_expires_at: chrono::Utc::now().timestamp() + 86400,
        };
        let client = Client::new(token);
        assert_eq!(client.base_url, "https://connectapi.garmin.com");
    }
}
