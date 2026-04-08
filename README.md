# garmin-connect

A Rust client for the [Garmin Connect](https://connect.garmin.com) API with browser-based OAuth authentication.

## Features

- Browser-based SSO authentication flow
- OAuth1 / OAuth2 token management with automatic refresh
- Credential storage via the system keyring
- Authenticated HTTP client with JSON, download, and multipart upload helpers
- Support for alternate Garmin domains (e.g. `garmin.cn`)

## Installation

Add to your `Cargo.toml`:

```toml
[dependencies]
garmin-connect = "0.1"
tokio = { version = "1", features = ["full"] }
```

## Usage

```rust
use garmin_connect::{Client, CredentialStore};

#[tokio::main]
async fn main() -> garmin_connect::Result<()> {
    // Load stored credentials (refreshing the OAuth2 token if expired)
    let creds = CredentialStore::new(None)?;
    let client = Client::from_credentials(&creds).await?;

    // Make an authenticated API call
    let profile: serde_json::Value = client
        .get_json("/userprofile-service/socialProfile")
        .await?;

    println!("{}", serde_json::to_string_pretty(&profile)?);
    Ok(())
}
```

### API methods

The `Client` exposes:

- `get` / `get_json` — authenticated GET requests
- `post_json` — POST a JSON body
- `download` — fetch raw bytes
- `upload` — multipart file upload

## License

Licensed under the [MIT License](LICENSE).
