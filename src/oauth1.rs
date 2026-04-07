//! OAuth1 request signing (HMAC-SHA1) for Garmin's token exchange endpoints.

use hmac::{Hmac, Mac};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use sha1::Sha1;
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;

const ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'$')
    .add(b'%')
    .add(b'&')
    .add(b'+')
    .add(b',')
    .add(b'/')
    .add(b':')
    .add(b';')
    .add(b'<')
    .add(b'=')
    .add(b'>')
    .add(b'?')
    .add(b'@')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

#[derive(Debug, Clone)]
pub(crate) struct OAuthConsumer {
    pub key: String,
    pub secret: String,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct OAuthToken {
    pub token: String,
    pub secret: String,
}

pub(crate) struct OAuth1Signer {
    consumer: OAuthConsumer,
    token: Option<OAuthToken>,
}

impl OAuth1Signer {
    pub fn new(consumer: OAuthConsumer) -> Self {
        Self {
            consumer,
            token: None,
        }
    }

    pub fn with_token(mut self, token: OAuthToken) -> Self {
        self.token = Some(token);
        self
    }

    pub fn sign(&self, method: &str, url: &str, extra_params: &[(String, String)]) -> String {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .to_string();
        let nonce = generate_nonce();

        let parsed = Url::parse(url).expect("Invalid URL");
        let base_url = format!(
            "{}://{}{}",
            parsed.scheme(),
            parsed.host_str().unwrap_or(""),
            parsed.path()
        );
        let url_params: Vec<(String, String)> = parsed
            .query_pairs()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();

        let mut oauth_params: BTreeMap<String, String> = BTreeMap::new();
        oauth_params.insert("oauth_consumer_key".into(), self.consumer.key.clone());
        oauth_params.insert("oauth_nonce".into(), nonce);
        oauth_params.insert("oauth_signature_method".into(), "HMAC-SHA1".into());
        oauth_params.insert("oauth_timestamp".into(), timestamp);
        oauth_params.insert("oauth_version".into(), "1.0".into());

        if let Some(ref token) = self.token {
            oauth_params.insert("oauth_token".into(), token.token.clone());
        }

        let signature =
            self.calculate_signature(method, &base_url, &url_params, extra_params, &oauth_params);
        oauth_params.insert("oauth_signature".into(), signature);

        let header: Vec<String> = oauth_params
            .iter()
            .map(|(k, v)| format!("{}=\"{}\"", k, pct_encode(v)))
            .collect();
        format!("OAuth {}", header.join(", "))
    }

    fn calculate_signature(
        &self,
        method: &str,
        base_url: &str,
        url_params: &[(String, String)],
        extra_params: &[(String, String)],
        oauth_params: &BTreeMap<String, String>,
    ) -> String {
        let mut all: BTreeMap<String, String> = oauth_params.clone();
        for (k, v) in url_params {
            all.insert(k.clone(), v.clone());
        }
        for (k, v) in extra_params {
            all.insert(k.clone(), v.clone());
        }

        let param_str: String = all
            .iter()
            .map(|(k, v)| format!("{}={}", pct_encode(k), pct_encode(v)))
            .collect::<Vec<_>>()
            .join("&");

        let base_string = format!(
            "{}&{}&{}",
            method.to_uppercase(),
            pct_encode(base_url),
            pct_encode(&param_str)
        );

        let token_secret = self.token.as_ref().map(|t| t.secret.as_str()).unwrap_or("");
        let signing_key = format!(
            "{}&{}",
            pct_encode(&self.consumer.secret),
            pct_encode(token_secret)
        );

        let mut mac = Hmac::<Sha1>::new_from_slice(signing_key.as_bytes())
            .expect("HMAC accepts any key size");
        mac.update(base_string.as_bytes());
        base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            mac.finalize().into_bytes(),
        )
    }
}

fn pct_encode(s: &str) -> String {
    utf8_percent_encode(s, ENCODE_SET).to_string()
}

fn generate_nonce() -> String {
    let bytes: [u8; 16] = rand::Rng::r#gen(&mut rand::thread_rng());
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

pub(crate) fn parse_oauth_response(response: &str) -> BTreeMap<String, String> {
    response
        .split('&')
        .filter_map(|pair| {
            let mut parts = pair.splitn(2, '=');
            match (parts.next(), parts.next()) {
                (Some(key), Some(value)) => Some((
                    urlencoding::decode(key).unwrap_or_default().into_owned(),
                    urlencoding::decode(value).unwrap_or_default().into_owned(),
                )),
                _ => None,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_oauth_response() {
        let resp = "oauth_token=abc&oauth_token_secret=xyz&mfa_token=mfa";
        let parsed = parse_oauth_response(resp);
        assert_eq!(parsed["oauth_token"], "abc");
        assert_eq!(parsed["oauth_token_secret"], "xyz");
        assert_eq!(parsed["mfa_token"], "mfa");
    }

    #[test]
    fn test_nonce_length() {
        assert_eq!(generate_nonce().len(), 32);
    }
}
