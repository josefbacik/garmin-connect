//! Garmin SSO authentication.
//!
//! Provides browser-based login (to bypass Cloudflare) and OAuth1→OAuth2 token exchange.

use crate::error::{Error, Result};
use crate::oauth1::{parse_oauth_response, OAuth1Signer, OAuthConsumer, OAuthToken};
use crate::tokens::{OAuth1Token, OAuth2Token};
use reqwest::header::{HeaderValue, CONTENT_TYPE, USER_AGENT};
use reqwest::Client;
use serde::Deserialize;
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_DOMAIN: &str = "garmin.com";
const MOBILE_USER_AGENT: &str = "com.garmin.android.apps.connectmobile";
const OAUTH_CONSUMER_URL: &str = "https://thegarth.s3.amazonaws.com/oauth_consumer.json";

#[derive(Debug, Deserialize)]
struct OAuthConsumerResponse {
    consumer_key: String,
    consumer_secret: String,
}

/// SSO client for Garmin authentication.
pub struct SsoClient {
    client: Client,
    domain: String,
}

impl SsoClient {
    /// Create a new SSO client. Defaults to "garmin.com".
    pub fn new(domain: Option<&str>) -> Result<Self> {
        let client = Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()?;
        Ok(Self {
            client,
            domain: domain.unwrap_or(DEFAULT_DOMAIN).to_string(),
        })
    }

    /// Authenticate via browser.
    ///
    /// Opens Garmin's SSO page in the default browser. After the user logs in,
    /// they paste the resulting URL (containing a service ticket) back into the
    /// terminal. The ticket is exchanged for OAuth1 + OAuth2 tokens.
    pub async fn login_browser(&self) -> Result<(OAuth1Token, OAuth2Token)> {
        let sso_url = format!(
            "https://sso.{}/sso/embed?clientId=GarminConnect&locale=en\
             &consumeServiceTicket=false",
            self.domain
        );

        eprintln!("Opening Garmin login in your browser...");
        eprintln!("If it doesn't open automatically, go to:");
        eprintln!("  {}", sso_url);
        eprintln!();
        eprintln!("After logging in, you will be redirected to a URL containing a ticket.");
        eprintln!("Paste the full URL or just the ticket value (ST-...) here:");

        open_url(&sso_url);

        let mut input = String::new();
        print!("> ");
        std::io::Write::flush(&mut std::io::stdout()).ok();
        std::io::stdin()
            .read_line(&mut input)
            .map_err(|e| Error::config(format!("Failed to read input: {}", e)))?;

        let ticket = extract_ticket_from_input(input.trim())?;
        eprintln!("Got ticket, exchanging for tokens...");

        let sso_embed = format!("https://sso.{}/sso/embed", self.domain);
        let oauth1 = self.get_oauth1_token(&ticket, &sso_embed).await?;
        let oauth2 = self.exchange_oauth1_for_oauth2(&oauth1, true).await?;

        Ok((oauth1, oauth2))
    }

    /// Refresh an OAuth2 token using a valid OAuth1 token.
    /// This does not hit the SSO login page — it goes directly to the token exchange endpoint.
    pub async fn refresh_oauth2(&self, oauth1: &OAuth1Token) -> Result<OAuth2Token> {
        self.exchange_oauth1_for_oauth2(oauth1, false).await
    }

    async fn get_oauth1_token(&self, ticket: &str, service_url: &str) -> Result<OAuth1Token> {
        let consumer = self.fetch_oauth_consumer().await?;
        let base = format!(
            "https://connectapi.{}/oauth-service/oauth/",
            self.domain
        );
        let url = format!(
            "{}preauthorized?ticket={}&login-url={}&accepts-mfa-tokens=true",
            base, ticket, service_url
        );

        let signer = OAuth1Signer::new(OAuthConsumer {
            key: consumer.consumer_key.clone(),
            secret: consumer.consumer_secret.clone(),
        });
        let auth_header = signer.sign("GET", &url, &[]);

        let response = self
            .client
            .get(&url)
            .header(USER_AGENT, MOBILE_USER_AGENT)
            .header("Authorization", auth_header)
            .send()
            .await?;

        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(Error::auth(format!(
                "Failed to get OAuth1 token: {} - {}",
                status, body
            )));
        }

        let body = response.text().await?;
        let params = parse_oauth_response(&body);

        let oauth_token = params
            .get("oauth_token")
            .ok_or_else(|| Error::invalid_response("Missing oauth_token"))?
            .clone();
        let oauth_token_secret = params
            .get("oauth_token_secret")
            .ok_or_else(|| Error::invalid_response("Missing oauth_token_secret"))?
            .clone();
        let mfa_token = params.get("mfa_token").cloned();

        let mut token =
            OAuth1Token::new(oauth_token, oauth_token_secret).with_domain(&self.domain);
        if let Some(mfa) = mfa_token {
            token = token.with_mfa(mfa, None);
        }
        Ok(token)
    }

    async fn exchange_oauth1_for_oauth2(
        &self,
        oauth1: &OAuth1Token,
        is_login: bool,
    ) -> Result<OAuth2Token> {
        let consumer = self.fetch_oauth_consumer().await?;
        let url = format!(
            "https://connectapi.{}/oauth-service/oauth/exchange/user/2.0",
            self.domain
        );

        let signer = OAuth1Signer::new(OAuthConsumer {
            key: consumer.consumer_key.clone(),
            secret: consumer.consumer_secret.clone(),
        })
        .with_token(OAuthToken {
            token: oauth1.oauth_token.clone(),
            secret: oauth1.oauth_token_secret.clone(),
        });

        let mut form_params: Vec<(String, String)> = Vec::new();
        if is_login {
            form_params.push((
                "audience".into(),
                "GARMIN_CONNECT_MOBILE_ANDROID_DI".into(),
            ));
        }
        if let Some(ref mfa) = oauth1.mfa_token {
            form_params.push(("mfa_token".into(), mfa.clone()));
        }

        let auth_header = signer.sign("POST", &url, &form_params);

        let response = self
            .client
            .post(&url)
            .header(USER_AGENT, MOBILE_USER_AGENT)
            .header("Authorization", auth_header)
            .header(CONTENT_TYPE, HeaderValue::from_static("application/x-www-form-urlencoded"))
            .form(&form_params)
            .send()
            .await?;

        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(Error::auth(format!(
                "Failed to exchange tokens: {} - {}",
                status, body
            )));
        }

        let mut token: OAuth2Token = response.json().await.map_err(|e| {
            Error::invalid_response(format!("Failed to parse OAuth2 token: {}", e))
        })?;

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        token.expires_at = now + token.expires_in;
        token.refresh_token_expires_at = now + token.refresh_token_expires_in;

        Ok(token)
    }

    async fn fetch_oauth_consumer(&self) -> Result<OAuthConsumerResponse> {
        self.client
            .get(OAUTH_CONSUMER_URL)
            .send()
            .await?
            .json()
            .await
            .map_err(|e| Error::invalid_response(format!("Failed to parse OAuth consumer: {}", e)))
    }
}

/// Extract a service ticket from user input (URL or raw ticket value).
fn extract_ticket_from_input(input: &str) -> Result<String> {
    if input.starts_with("ST-") {
        return Ok(input.to_string());
    }
    if let Some(query) = input.split('?').nth(1) {
        for param in query.split('&') {
            let mut parts = param.splitn(2, '=');
            if let (Some("ticket"), Some(value)) = (parts.next(), parts.next()) {
                return Ok(value.to_string());
            }
        }
    }
    Err(Error::auth(format!(
        "Could not find a service ticket in: {}",
        input
    )))
}

fn open_url(url: &str) {
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(url).spawn();
    }
    #[cfg(target_os = "linux")]
    {
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    }
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", url])
            .spawn();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_ticket_from_url() {
        let url = "https://sso.garmin.com/sso/embed?ticket=ST-12345-abc";
        assert_eq!(extract_ticket_from_input(url).unwrap(), "ST-12345-abc");
    }

    #[test]
    fn test_extract_ticket_raw() {
        assert_eq!(
            extract_ticket_from_input("ST-12345-abc").unwrap(),
            "ST-12345-abc"
        );
    }

    #[test]
    fn test_extract_ticket_invalid() {
        assert!(extract_ticket_from_input("not a ticket").is_err());
    }

    #[test]
    fn test_sso_client_creation() {
        assert!(SsoClient::new(None).is_ok());
    }
}
