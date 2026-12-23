use std::{
    net::SocketAddr,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use agentdesktop_core::{config::ControllerConnectionConfig, model::EnrollmentStatus};
use agentdesktop_proto::fleet::{
    AttachUserRequest, EnrollDeviceRequest, LoginConfiguration, LoginConfigurationRequest,
    enroll_device_request::Credential, fleet_agent_client::FleetAgentClient,
};
use anyhow::{Context, bail};
use axum::{
    Router,
    extract::{Query, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response},
    routing::get,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::Rng;
use rcgen::{
    CertificateParams, CertificateSigningRequest, ExtendedKeyUsagePurpose, KeyPair,
    KeyUsagePurpose, PublicKeyData as _,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, oneshot};
use tonic::transport::Channel;
use url::Url;

use crate::{
    enrollment::{EnrollmentState, LoginPrompt},
    gateway_oidc,
    identity::{Enrollment, Identity},
    llm_proxy::{constant_time_eq, host_is_loopback},
    remote,
    session::{OAuthCredentials, Session},
};

const CALLBACK_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// RFC 8628 section 3.2: clients poll every 5 seconds unless told otherwise.
pub(crate) const DEFAULT_DEVICE_POLL_INTERVAL: Duration = Duration::from_secs(5);
/// RFC 8628 section 3.5: `slow_down` increases the interval by 5 seconds.
const DEVICE_POLL_SLOW_DOWN: Duration = Duration::from_secs(5);
const DEVICE_CODE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:device_code";
/// Bound on a refresh-token request. The daemon refreshes in the background,
/// and a half-open connection (left behind when the computer sleeps) would
/// otherwise hold the refresh, and the controller session waiting on it,
/// forever.
const REFRESH_TIMEOUT: Duration = Duration::from_secs(30);
const BRAND_MARK_SVG: &str = include_str!("../../../images/mark.svg");

/// Opens `url` in the default browser if it is an `https` URL or an `http`
/// URL on a loopback host. Builds with the `dev-mode` feature, which only the
/// local examples use, also open `http` URLs on other hosts.
///
/// Authorization and verification URLs come from the controller or the
/// identity provider. Handing anything else to the operating system's URL
/// opener would let them launch `file:`, `ms-settings:`, or other protocol
/// handlers on the device.
pub fn open_in_browser(url: &str) -> std::io::Result<()> {
    if let Err(reason) = check_browser_url(url, crate::DEV_MODE) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing to open {url}: {reason}"),
        ));
    }
    open::that_detached(url)
}

/// Returns why `url` must not be handed to the browser, if it must not.
/// `dev_mode` additionally allows `http` to any host.
fn check_browser_url(url: &str, dev_mode: bool) -> Result<(), &'static str> {
    const ONLY_HTTPS: &str = "only https and loopback http URLs are opened";
    let Ok(url) = Url::parse(url) else {
        return Err(ONLY_HTTPS);
    };
    let Some(host) = url.host() else {
        return Err(ONLY_HTTPS);
    };
    match url.scheme() {
        "https" => Ok(()),
        "http" => {
            let loopback = match host {
                url::Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
                url::Host::Ipv4(address) => address.is_loopback(),
                url::Host::Ipv6(address) => address.is_loopback(),
            };
            if loopback || dev_mode {
                Ok(())
            } else {
                Err(
                    "plain-http sign-in pages on hosts other than loopback are only opened by \
                     builds with the dev-mode feature, meant for the local examples; serve the \
                     identity provider over https",
                )
            }
        }
        _ => Err(ONLY_HTTPS),
    }
}

pub(crate) struct BrowserPrompt {
    enabled: bool,
    opened: AtomicBool,
}

impl BrowserPrompt {
    pub(crate) fn new(enabled: bool) -> Self {
        Self {
            enabled,
            opened: AtomicBool::new(false),
        }
    }

    pub(crate) fn open_with(&self, url: &str, open: impl FnOnce(&str) -> std::io::Result<()>) {
        if self.enabled && !self.opened.swap(true, Ordering::AcqRel) {
            tracing::info!(%url, "opening agentdesktop authorization page");
            if let Err(error) = open(url) {
                self.opened.store(false, Ordering::Release);
                tracing::warn!(%error, "could not open the browser automatically");
            }
        } else {
            tracing::info!(%url, "automatic browser launch suppressed; use the authorization URL to sign in");
        }
    }

    pub(crate) fn reset(&self) {
        self.opened.store(false, Ordering::Release);
    }
}

pub(crate) fn page(title: &str, content: &str) -> String {
    format!(
        r##"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>{title} · Agentdesktop</title>
  <style>
        :root {{ color-scheme: light; font-family: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }}
        * {{ box-sizing: border-box; }}
        body {{ margin: 0; min-height: 100vh; display: grid; place-items: center; background: #fff; color: #18181b; }}
        main {{ width: min(100% - 40px, 380px); padding: 32px; }}
    .brand-mark {{ width: 48px; height: 48px; margin-bottom: 24px; overflow: hidden; background: #8023c3; border-radius: 8px; }}
    .brand-mark svg {{ display: block; width: 100%; height: 100%; }}
        h1 {{ margin: 0 0 8px; font-size: 20px; line-height: 1.35; font-weight: 600; letter-spacing: -.01em; }}
        p {{ margin: 0; color: #71717a; font-size: 14px; line-height: 1.55; }}
        .steps {{ display: grid; gap: 10px; margin: 24px 0; }}
        .step {{ display: grid; grid-template-columns: 22px 1fr; gap: 11px; padding: 14px; border: 1px solid #e4e4e7; border-radius: 8px; }}
        .check {{ position: relative; width: 20px; height: 20px; margin-top: 1px; border: 1.5px solid #d4d4d8; border-radius: 6px; background: linear-gradient(#fff, #fafafa); box-shadow: inset 0 0 0 1px rgba(255,255,255,.7), 0 1px 2px rgba(24,24,27,.06); }}
        .check.complete {{ border-color: #8023c3; background: linear-gradient(145deg, #9333d1, #7020ad); box-shadow: 0 2px 6px rgba(128,35,195,.24); }}
        .check.complete::after {{ content: ""; position: absolute; left: 6px; top: 3px; width: 5px; height: 9px; border: solid #fff; border-width: 0 2px 2px 0; transform: rotate(45deg); }}
        .check.skipped {{ border-color: #d4d4d8; background: #f4f4f5; }}
        .check.skipped::after {{ content: ""; position: absolute; left: 5px; right: 5px; top: 8px; height: 2px; border-radius: 2px; background: #a1a1aa; }}
        .step strong {{ display: block; margin-bottom: 3px; font-size: 14px; }}
        .step span {{ color: #71717a; font-size: 13px; line-height: 1.45; }}
        .tag {{ float: right; color: #71717a; font-size: 11px; font-weight: 500; text-transform: uppercase; letter-spacing: .04em; }}
        .actions {{ display: flex; align-items: center; gap: 16px; margin-top: 24px; }}
        .button {{ display: inline-block; padding: 10px 15px; border-radius: 7px; background: #8023c3; color: #fff; font-size: 14px; font-weight: 600; text-decoration: none; }}
        .skip {{ color: #52525b; font-size: 14px; text-decoration: none; }}
  </style>
</head>
<body>
  <main>
        <div class="brand-mark" role="img" aria-label="Agentdesktop">{brand_mark}</div>
        <h1>{title}</h1>
        {content}
  </main>
</body>
</html>"##,
        brand_mark = BRAND_MARK_SVG,
    )
}

fn callback_page(title: &str, message: &str) -> String {
    page(title, &format!("<p>{message}</p>"))
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum AuthorizationPage {
    Identity {
        subscription_available: bool,
        github_available: bool,
    },
    Subscription,
}

impl AuthorizationPage {
    /// The prompt page. `skip_token` authorizes the optional subscription's
    /// skip link, so another site cannot decline the step on the user's behalf.
    fn html(self, skip_token: &str) -> String {
        match self {
            Self::Identity {
                subscription_available,
                github_available,
            } => page(
                "Connect Agentdesktop",
                &format!(
                    r#"<p>Agentdesktop needs your identity before it can issue credentials to configured agents.</p>
{}{}
<div class="actions"><a class="button" href="/continue">Continue to sign in</a></div>"#,
                    checklist(false, subscription_available, SubscriptionState::Pending),
                    if github_available {
                        "<div class=\"steps\"><div class=\"step\"><span class=\"check\" aria-hidden=\"true\"></span><div><strong>GitHub Copilot</strong><span>Connect your GitHub account after organization sign-in.</span></div></div></div>"
                    } else {
                        ""
                    }
                ),
            ),
            Self::Subscription => page(
                "Connect Agentdesktop",
                &format!(
                    r#"<p>Your organization identity is connected. You can optionally add the model provider subscription configured for this agent.</p>
{}
<div class="actions"><a class="button" href="/continue">Connect subscription</a><a class="skip" href="/skip?token={skip_token}">Skip</a></div>"#,
                    checklist(true, true, SubscriptionState::Pending)
                ),
            ),
        }
    }

    fn success_html(self) -> String {
        match self {
            Self::Identity {
                github_available: true,
                subscription_available: false,
            } => page(
                "Connect GitHub",
                r#"<p>Organization sign-in is complete. Preparing GitHub authorization…</p>
<script>
async function advance() {
  try {
    const response = await fetch('/flow-ready', { cache: 'no-store' });
    if (response.ok) { location.replace('/'); return; }
  } catch (_) {}
  setTimeout(advance, 400);
}
setTimeout(advance, 400);
</script>"#,
            ),
            Self::Identity {
                subscription_available: true,
                ..
            } => page(
                "Connect Agentdesktop",
                &format!(
                    r#"<p>Organization sign-in is complete. Preparing the optional subscription step…</p>
{}
<script>
const advance = async () => {{
  try {{
    const response = await fetch('http://localhost:51327/flow-ready', {{ cache: 'no-store' }});
    if (response.ok) {{ location.replace('http://localhost:51327/'); return; }}
  }} catch (_) {{}}
  setTimeout(advance, 400);
}};
setTimeout(advance, 400);
</script>"#,
                    checklist(true, true, SubscriptionState::Pending)
                ),
            ),
            Self::Identity {
                subscription_available: false,
                ..
            } => page(
                "Agentdesktop connected",
                &format!(
                    "<p>Organization sign-in is complete. You can close this window.</p>{}",
                    checklist(true, false, SubscriptionState::Pending)
                ),
            ),
            Self::Subscription => page(
                "Agentdesktop connected",
                &format!(
                    "<p>All configured connections are complete. You can close this window.</p>{}",
                    checklist(true, true, SubscriptionState::Connected)
                ),
            ),
        }
    }

    fn skipped_html(self) -> String {
        page(
            "Agentdesktop connected",
            &format!(
                "<p>The optional subscription was skipped. You can close this window.</p>{}",
                checklist(true, true, SubscriptionState::Skipped)
            ),
        )
    }

    fn optional(self) -> bool {
        matches!(self, Self::Subscription)
    }
}

#[derive(Clone, Copy)]
enum SubscriptionState {
    Pending,
    Connected,
    Skipped,
}

fn checklist(
    identity_connected: bool,
    subscription_available: bool,
    subscription_state: SubscriptionState,
) -> String {
    let identity_state = if identity_connected { " complete" } else { "" };
    let subscription = if subscription_available {
        let (state, status, description) = match subscription_state {
            SubscriptionState::Pending => (
                "",
                "Optional",
                "Connect the model provider subscription configured for this agent.",
            ),
            SubscriptionState::Connected => (
                " complete",
                "Complete",
                "The configured model provider subscription is connected.",
            ),
            SubscriptionState::Skipped => (
                " skipped",
                "Skipped",
                "Agentdesktop will use your organization identity credential only.",
            ),
        };
        format!(
            r#"<div class="step"><span class="check{state}" aria-hidden="true"></span><div><span class="tag">{status}</span><strong>Model provider subscription</strong><span>{description}</span></div></div>"#
        )
    } else {
        String::new()
    };
    format!(
        r#"<div class="steps">
  <div class="step"><span class="check{identity_state}" aria-hidden="true"></span><div><span class="tag">Required</span><strong>Organization sign-in</strong><span>Authenticate with the configured identity provider.</span></div></div>
  {subscription}
</div>"#
    )
}

#[derive(Clone)]
struct CallbackState {
    expected_state: String,
    skip_token: String,
    authorization_url: String,
    page: AuthorizationPage,
    result: Arc<Mutex<Option<AuthorizationResultSender>>>,
}

type AuthorizationResultSender = oneshot::Sender<anyhow::Result<Option<String>>>;

#[derive(Clone)]
struct ContinuedPageState {
    html: String,
    viewed: Arc<Mutex<Option<oneshot::Sender<()>>>>,
}

#[derive(Deserialize)]
struct SkipQuery {
    token: Option<String>,
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct TokenResponse {
    pub(crate) access_token: String,
    pub(crate) id_token: Option<String>,
    pub(crate) refresh_token: Option<String>,
    pub(crate) expires_in: u64,
    pub(crate) token_type: String,
}

/// Enrolls the device by signing a user in, which starts the session of the
/// user the device then belongs to.
pub async fn enroll(
    controller: &ControllerConnectionConfig,
    enrollment: &EnrollmentState,
    callback_listen: Option<SocketAddr>,
    open_browser: bool,
) -> anyhow::Result<(Identity, Session)> {
    let prompt = BrowserPrompt::new(open_browser);
    enroll_with_prompt(controller, enrollment, callback_listen, &prompt).await
}

pub(crate) async fn enroll_with_prompt(
    controller: &ControllerConnectionConfig,
    enrollment: &EnrollmentState,
    callback_listen: Option<SocketAddr>,
    prompt: &BrowserPrompt,
) -> anyhow::Result<(Identity, Session)> {
    let client = remote::client(controller, None).await?;
    let config = client
        .clone()
        .get_login_configuration(LoginConfigurationRequest {})
        .await
        .context("get controller login configuration (controller and agent must support the same enrollment protocol)")?
        .into_inner();
    // The key exists only locally until sign-in completes.
    let (device_key, csr) = device_csr()?;
    let sign_in = sign_in(
        controller,
        &config,
        LoginPrompt::Enrollment(enrollment),
        callback_listen,
        prompt,
        &device_key,
    )
    .await?;
    enrollment.set(EnrollmentStatus::ENROLLING).await;
    complete_enrollment(&client, &device_key, &csr, sign_in).await
}

/// Enrolls with the operator-signed token at `token_path`; no user signs in.
pub async fn enroll_with_token(
    controller: &ControllerConnectionConfig,
    enrollment: &EnrollmentState,
    token_path: &Path,
) -> anyhow::Result<Identity> {
    #[cfg(unix)]
    warn_if_token_file_is_shared(token_path);
    let token = read_enrollment_token(token_path)?;
    let (device_key, csr) = device_csr()?;
    enrollment.set(EnrollmentStatus::ENROLLING).await;
    let mut request = tonic::Request::new(EnrollDeviceRequest {
        hostname: remote::hostname(),
        certificate_signing_request_der: csr.der().as_ref().to_vec(),
        credential: Some(Credential::EnrollmentToken(token.clone())),
    });
    request.set_timeout(Duration::from_secs(15));
    let response = remote::client(controller, None)
        .await?
        .enroll_device(request)
        .await
        .context("enroll device with enrollment token")?
        .into_inner();
    let client_certificate_pem = String::from_utf8(response.client_certificate_pem)
        .context("controller returned a non-UTF-8 device certificate")?;
    if client_certificate_pem.is_empty() {
        bail!("controller returned an empty device certificate");
    }
    Ok(Identity {
        device_id: response.device_id,
        client_certificate_pem,
        client_private_key_pem: device_key.serialize_pem(),
        client_certificate_expires_at_unix_seconds: response
            .client_certificate_expires_at_unix_seconds,
        enrollment: Enrollment::EnrollmentToken,
        enrollment_token_sha256: Some(enrollment_token_sha256(&token)),
    })
}

/// The enrollment token in `token_path`, without surrounding whitespace.
fn read_enrollment_token(token_path: &Path) -> anyhow::Result<String> {
    let token = std::fs::read_to_string(token_path)
        .with_context(|| format!("read enrollment token from {}", token_path.display()))?;
    Ok(token.trim().to_owned())
}

/// The SHA-256 of the enrollment token in `token_path`, to compare with the
/// one a device enrolled with.
pub fn enrollment_token_file_sha256(token_path: &Path) -> anyhow::Result<String> {
    read_enrollment_token(token_path).map(|token| enrollment_token_sha256(&token))
}

fn enrollment_token_sha256(token: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes()))
}

/// Warns when users other than the token file's owner can read it: anyone who
/// reads the token can enroll devices of their own.
#[cfg(unix)]
fn warn_if_token_file_is_shared(token_path: &Path) {
    use std::os::unix::fs::PermissionsExt;

    if let Ok(metadata) = std::fs::metadata(token_path)
        && token_file_is_shared(metadata.permissions().mode())
    {
        tracing::warn!(
            path = %token_path.display(),
            mode = format_args!("{:o}", metadata.permissions().mode() & 0o777),
            "enrollment token file is accessible to other users; restrict it to mode 0600"
        );
    }
}

#[cfg(unix)]
fn token_file_is_shared(mode: u32) -> bool {
    mode & 0o077 != 0
}

/// Signs a user in on `identity`'s device, which was enrolled with an
/// enrollment token, and tells the controller (`AttachUser`). The device keeps
/// its identity; the returned session is the user's.
pub async fn attach_user(
    controller: &ControllerConnectionConfig,
    identity: &Identity,
    enrollment: &EnrollmentState,
    callback_listen: Option<SocketAddr>,
    open_browser: bool,
) -> anyhow::Result<Session> {
    let client = remote::client(controller, Some(identity)).await?;
    let config = client
        .clone()
        .get_login_configuration(LoginConfigurationRequest {})
        .await
        .context("get controller login configuration")?
        .into_inner();
    let device_key = KeyPair::from_pem(&identity.client_private_key_pem)
        .context("parse device TLS private key")?;
    let browser_prompt = BrowserPrompt::new(open_browser);
    let sign_in = sign_in(
        controller,
        &config,
        LoginPrompt::User(enrollment),
        callback_listen,
        &browser_prompt,
        &device_key,
    )
    .await?;
    let body = AttachUserRequest {
        id_token: sign_in.id_token.clone(),
    };
    sign_in
        .call("user sign-in", body, |request| {
            let mut client = client.clone();
            async move { client.attach_user(request).await }
        })
        .await
        .context("sign in user on device")?;
    Ok(sign_in.session)
}

/// A sign-in the user completed, which the controller is told about next.
struct SignIn {
    /// The session the sign-in starts.
    session: Session,
    /// Tells the controller who signed in.
    id_token: String,
    authorization: tonic::metadata::MetadataValue<tonic::metadata::Ascii>,
}

/// Signs a user in with the controller's identity provider, either in the
/// browser or with device authorization, depending on the controller
/// configuration. For a browser sign-in the hash of `device_key` is the
/// nonce, which ties the sign-in to this device's key for the controller.
async fn sign_in(
    controller: &ControllerConnectionConfig,
    config: &LoginConfiguration,
    prompt: LoginPrompt<'_>,
    callback_listen: Option<SocketAddr>,
    browser_prompt: &BrowserPrompt,
    device_key: &KeyPair,
) -> anyhow::Result<SignIn> {
    let tokens = if controller.device_authorization {
        device_authorization_login(config, prompt).await?
    } else {
        let nonce = agentdesktop_proto::enrollment_nonce(&device_key.subject_public_key_info());
        browser_login(config, prompt, callback_listen, browser_prompt, &nonce).await?
    };
    let signed_in = unix_time_seconds();
    let id_token = tokens
        .id_token
        .context("OIDC token response did not contain an ID token")?;
    let refresh_token = tokens
        .refresh_token
        .context("OIDC token response did not contain a refresh token")?;
    Ok(SignIn {
        authorization: format!("Bearer {}", tokens.access_token)
            .parse()
            .context("encode OIDC access token")?,
        id_token,
        session: Session {
            id: random_secret(),
            oauth: OAuthCredentials {
                access_token: tokens.access_token,
                refresh_token,
                expires_at_unix_seconds: signed_in.saturating_add(tokens.expires_in),
            },
            token_endpoint: config.token_endpoint.clone(),
            client_id: config.client_id.clone(),
        },
    })
}

impl SignIn {
    /// Calls the controller with this sign-in's access token. The call is
    /// retried while the controller cannot answer and the access token is
    /// still valid, so an interruption does not send the user back to
    /// sign-in.
    async fn call<B, T, F, Fut>(&self, what: &str, body: B, mut send: F) -> Result<T, tonic::Status>
    where
        B: Clone,
        F: FnMut(tonic::Request<B>) -> Fut,
        Fut: Future<Output = Result<tonic::Response<T>, tonic::Status>>,
    {
        let mut delay = Duration::from_secs(1);
        loop {
            let mut request = tonic::Request::new(body.clone());
            request
                .metadata_mut()
                .insert("authorization", self.authorization.clone());
            request.set_timeout(Duration::from_secs(15));
            match send(request).await {
                Ok(response) => return Ok(response.into_inner()),
                Err(error)
                    if matches!(
                        error.code(),
                        tonic::Code::Unavailable
                            | tonic::Code::DeadlineExceeded
                            | tonic::Code::ResourceExhausted
                    ) && unix_time_seconds() < self.session.oauth.expires_at_unix_seconds =>
                {
                    tracing::warn!(%error, "{what} interrupted; retrying with the same sign-in");
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(Duration::from_secs(30));
                }
                Err(error) => return Err(error),
            }
        }
    }
}

async fn browser_login(
    config: &LoginConfiguration,
    prompt: LoginPrompt<'_>,
    callback_listen: Option<SocketAddr>,
    browser_prompt: &BrowserPrompt,
    nonce: &str,
) -> anyhow::Result<TokenResponse> {
    let (verifier, challenge) = pkce();
    let state = random_secret();
    let redirect_uri = Url::parse(&config.redirect_uri).context("parse OIDC redirect URI")?;
    let mut authorization_url = gateway_oidc::authorization_url(
        Url::parse(&config.authorization_endpoint).context("parse OIDC authorization endpoint")?,
        &config.client_id,
        &redirect_uri,
        &config.scopes,
        &state,
        &challenge,
    );
    authorization_url
        .query_pairs_mut()
        .append_pair("nonce", nonce);
    prompt.show(authorization_url.to_string(), None).await;
    let authorization_code = wait_for_authorization_code(
        authorization_url.as_str(),
        &redirect_uri,
        state,
        callback_listen,
        browser_prompt,
    )
    .await?;
    let tokens = exchange_authorization_code(
        &config.token_endpoint,
        &config.client_id,
        redirect_uri.as_str(),
        &authorization_code,
        &verifier,
    )
    .await?;
    validate_login_nonce(
        tokens
            .id_token
            .as_deref()
            .context("OIDC token response did not contain an ID token")?,
        nonce,
    )?;
    Ok(tokens)
}

async fn device_authorization_login(
    config: &LoginConfiguration,
    prompt: LoginPrompt<'_>,
) -> anyhow::Result<TokenResponse> {
    let endpoint = Url::parse(&config.device_authorization_endpoint)
        .context("controller's OIDC provider does not support device authorization")?;
    let device =
        gateway_oidc::request_device_authorization(endpoint, &config.client_id, &config.scopes)
            .await?;
    let verification_url = device
        .verification_uri_complete
        .clone()
        .unwrap_or_else(|| device.verification_uri.clone());
    tracing::info!(
        verification_uri = %device.verification_uri,
        user_code = %device.user_code,
        "approve the sign-in: open the verification URL on any device and confirm the code"
    );
    prompt
        .show(verification_url, Some(device.user_code.clone()))
        .await;

    let interval = device
        .interval
        .filter(|seconds| *seconds > 0)
        .map_or(DEFAULT_DEVICE_POLL_INTERVAL, Duration::from_secs);
    poll_device_token(
        &config.token_endpoint,
        &config.client_id,
        &device.device_code,
        interval,
        Duration::from_secs(device.expires_in),
    )
    .await
}

fn validate_login_nonce(id_token: &str, expected: &str) -> anyhow::Result<()> {
    // The controller verifies this same token's signature, issuer, audience and
    // nonce. Checking the nonce here too rejects a mismatched token response
    // before the agent sends it anywhere.
    #[derive(Deserialize)]
    struct Nonce {
        nonce: String,
    }
    let payload = id_token
        .split('.')
        .nth(1)
        .context("ID token has no payload")?;
    let claims: Nonce = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(payload)
            .context("decode ID token payload")?,
    )
    .context("decode ID token nonce")?;
    if claims.nonce != expected {
        bail!("OIDC nonce mismatch");
    }
    Ok(())
}

fn device_csr() -> anyhow::Result<(KeyPair, CertificateSigningRequest)> {
    let device_key = KeyPair::generate().context("generate device TLS private key")?;
    let mut certificate_params = CertificateParams::new(Vec::<String>::new())?;
    certificate_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    certificate_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let csr = certificate_params
        .serialize_request(&device_key)
        .context("create device certificate signing request")?;
    Ok((device_key, csr))
}

async fn complete_enrollment(
    client: &FleetAgentClient<Channel>,
    device_key: &KeyPair,
    csr: &CertificateSigningRequest,
    sign_in: SignIn,
) -> anyhow::Result<(Identity, Session)> {
    let body = EnrollDeviceRequest {
        hostname: remote::hostname(),
        certificate_signing_request_der: csr.der().as_ref().to_vec(),
        credential: Some(Credential::IdToken(sign_in.id_token.clone())),
    };
    // A retry also sends the same CSR, so the controller answers it with the
    // certificate it issued the first time.
    let response = sign_in
        .call("device enrollment", body, |request| {
            let mut client = client.clone();
            async move { client.enroll_device(request).await }
        })
        .await
        .context("enroll authenticated device")?;

    let client_certificate_pem = String::from_utf8(response.client_certificate_pem)
        .context("controller returned a non-UTF-8 device certificate")?;
    if client_certificate_pem.is_empty() {
        anyhow::bail!("controller returned an empty device certificate");
    }
    let identity = Identity {
        device_id: response.device_id,
        client_certificate_pem,
        client_private_key_pem: device_key.serialize_pem(),
        client_certificate_expires_at_unix_seconds: response
            .client_certificate_expires_at_unix_seconds,
        enrollment: Enrollment::UserSignIn,
        enrollment_token_sha256: None,
    };
    Ok((identity, sign_in.session))
}

/// HTTP client for requests that carry authorization codes, PKCE verifiers,
/// device codes, or refresh tokens. Redirects are not followed: a 307/308
/// would resend the form body, secrets included, to wherever it points.
pub(crate) fn token_client() -> anyhow::Result<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("build OAuth token HTTP client")
}

pub(crate) async fn exchange_authorization_code(
    token_endpoint: &str,
    client_id: &str,
    redirect_uri: &str,
    authorization_code: &str,
    code_verifier: &str,
) -> anyhow::Result<TokenResponse> {
    let response = token_client()?
        .post(token_endpoint)
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", authorization_code),
            ("redirect_uri", redirect_uri),
            ("client_id", client_id),
            ("code_verifier", code_verifier),
        ])
        .send()
        .await
        .context("exchange OIDC authorization code")?
        .error_for_status()
        .context("OIDC token endpoint rejected authorization code")?
        .json::<TokenResponse>()
        .await
        .context("decode OIDC token response")?;
    if !response.token_type.eq_ignore_ascii_case("Bearer") {
        bail!("OIDC token endpoint returned unsupported token type");
    }
    Ok(response)
}

#[derive(Deserialize)]
struct TokenErrorResponse {
    error: String,
    error_description: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
enum DevicePoll {
    Pending,
    SlowDown,
    Failed(String),
}

/// Classifies an RFC 8628 section 3.5 token endpoint error response.
fn classify_device_token_error(body: &[u8]) -> DevicePoll {
    let Ok(error) = serde_json::from_slice::<TokenErrorResponse>(body) else {
        return DevicePoll::Failed("OIDC token endpoint returned an unreadable error".to_owned());
    };
    match error.error.as_str() {
        "authorization_pending" => DevicePoll::Pending,
        "slow_down" => DevicePoll::SlowDown,
        "access_denied" => DevicePoll::Failed("device authorization was denied".to_owned()),
        "expired_token" => DevicePoll::Failed("device authorization code expired".to_owned()),
        other => DevicePoll::Failed(match error.error_description {
            Some(description) => format!("OIDC token endpoint returned {other}: {description}"),
            None => format!("OIDC token endpoint returned {other}"),
        }),
    }
}

pub(crate) async fn poll_device_token(
    token_endpoint: &str,
    client_id: &str,
    device_code: &str,
    mut interval: Duration,
    expires_in: Duration,
) -> anyhow::Result<TokenResponse> {
    let deadline = tokio::time::Instant::now() + expires_in;
    let client = token_client()?;
    loop {
        // Never sleep past the deadline. The interval is IdP-controlled and grows by
        // DEVICE_POLL_SLOW_DOWN on every slow_down, so it can exceed what's left of
        // expires_in; sleeping the full interval would then keep the task (and any
        // pending login it represents) alive long after the code expired.
        tokio::time::sleep_until((tokio::time::Instant::now() + interval).min(deadline)).await;
        let now = tokio::time::Instant::now();
        if now >= deadline {
            bail!("device authorization code expired before it was approved");
        }
        // Bound the request (connect through response body) by whatever's left of
        // expires_in, not just the pre-request deadline check above. Without this, a
        // token endpoint that accepts the connection and then stalls — never sending a
        // response at all — leaves the request outstanding indefinitely: the deadline
        // check only runs again once `send()` (or the subsequent `.json()`/`.bytes()`
        // body read) actually returns, which a stalled peer never does. Polling could
        // then hang past the advertised expires_in forever instead of failing at it.
        let remaining = deadline - now;
        let response = client
            .post(token_endpoint)
            .form(&[
                ("grant_type", DEVICE_CODE_GRANT_TYPE),
                ("device_code", device_code),
                ("client_id", client_id),
            ])
            .timeout(remaining)
            .send()
            .await
            .context("poll OIDC token endpoint for device authorization")?;
        if response.status().is_success() {
            let response = response
                .json::<TokenResponse>()
                .await
                .context("decode OIDC token response")?;
            if !response.token_type.eq_ignore_ascii_case("Bearer") {
                bail!("OIDC token endpoint returned unsupported token type");
            }
            return Ok(response);
        }
        let body = response
            .bytes()
            .await
            .context("read OIDC token endpoint error")?;
        match classify_device_token_error(&body) {
            DevicePoll::Pending => {}
            DevicePoll::SlowDown => interval += DEVICE_POLL_SLOW_DOWN,
            DevicePoll::Failed(message) => bail!(message),
        }
    }
}

pub(crate) async fn refresh_access_token(
    endpoint: &str,
    client_id: &str,
    refresh_token: &str,
) -> anyhow::Result<TokenResponse> {
    let response = token_client()?
        .post(endpoint)
        .timeout(REFRESH_TIMEOUT)
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", client_id),
        ])
        .send()
        .await
        .context("refresh OIDC access token")?
        .error_for_status()
        .context("OIDC token endpoint rejected refresh token")?
        .json::<TokenResponse>()
        .await
        .context("decode refreshed OIDC token response")?;
    if !response.token_type.eq_ignore_ascii_case("Bearer") {
        bail!("OIDC token endpoint returned unsupported token type");
    }
    Ok(response)
}

fn unix_time_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(crate) async fn wait_for_authorization_code(
    authorization_url: &str,
    redirect_uri: &Url,
    expected_state: String,
    callback_listen: Option<SocketAddr>,
    prompt: &BrowserPrompt,
) -> anyhow::Result<String> {
    wait_for_authorization_code_with_callback(
        authorization_url,
        redirect_uri,
        expected_state,
        callback_listen,
        AuthorizationPage::Identity {
            subscription_available: false,
            github_available: false,
        },
        prompt,
        None,
        crate::oidc::open_in_browser,
    )
    .await?
    .context("required authorization was skipped")
}

pub(crate) async fn wait_for_authorization_code_with_page(
    authorization_url: &str,
    redirect_uri: &Url,
    expected_state: String,
    callback_listen: Option<SocketAddr>,
    page: AuthorizationPage,
    open_browser: bool,
) -> anyhow::Result<Option<String>> {
    let prompt = BrowserPrompt::new(open_browser);
    wait_for_authorization_code_with_callback(
        authorization_url,
        redirect_uri,
        expected_state,
        callback_listen,
        page,
        &prompt,
        None,
        crate::oidc::open_in_browser,
    )
    .await
}

pub(crate) async fn wait_for_subscription_authorization_code(
    authorization_url: &str,
    provider_callback: &Url,
    expected_state: String,
    callback_listen: Option<SocketAddr>,
    open_browser: bool,
) -> anyhow::Result<Option<String>> {
    let prompt_uri =
        Url::parse("http://localhost:51327/callback").expect("valid subscription prompt URI");
    let prompt = BrowserPrompt::new(open_browser);
    wait_for_authorization_code_with_callback(
        authorization_url,
        &prompt_uri,
        expected_state,
        callback_listen,
        AuthorizationPage::Subscription,
        &prompt,
        Some(provider_callback),
        crate::oidc::open_in_browser,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn wait_for_authorization_code_with_callback(
    authorization_url: &str,
    redirect_uri: &Url,
    expected_state: String,
    callback_listen: Option<SocketAddr>,
    page: AuthorizationPage,
    prompt: &BrowserPrompt,
    provider_callback: Option<&Url>,
    open: impl FnOnce(&str) -> std::io::Result<()>,
) -> anyhow::Result<Option<String>> {
    let listener = bind_callback(redirect_uri, callback_listen).await?;
    let provider_listener = match provider_callback {
        Some(callback) => Some(bind_callback(callback, None).await?),
        None => None,
    };
    let (result_sender, result_receiver) = oneshot::channel();
    let state = CallbackState {
        expected_state,
        skip_token: random_secret(),
        authorization_url: authorization_url.to_owned(),
        page,
        result: Arc::new(Mutex::new(Some(result_sender))),
    };
    let callback_path = redirect_uri.path().to_owned();
    let mut app = Router::new()
        .route("/", get(authorization_prompt))
        .route("/continue", get(continue_authorization))
        .route("/skip", get(skip_authorization))
        .route("/flow-ready", get(flow_ready))
        .route(&callback_path, get(callback));
    if let Some(provider_callback) = provider_callback
        && provider_callback.path() != callback_path
    {
        app = app.route(provider_callback.path(), get(callback));
    }
    let app = app
        .layer(middleware::from_fn(require_loopback_host))
        .with_state(state);
    let provider_server = provider_listener.map(|listener| {
        let app = app.clone();
        let (shutdown, stopped) = oneshot::channel::<()>();
        (
            shutdown,
            tokio::spawn(async move {
                axum::serve(listener, app)
                    .with_graceful_shutdown(async move {
                        let _ = stopped.await;
                    })
                    .await
            }),
        )
    });
    let (shutdown_sender, shutdown_receiver) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = shutdown_receiver.await;
            })
            .await
            .context("serve OIDC callback")
    });

    let mut prompt_url = redirect_uri.clone();
    prompt_url.set_path("/");
    prompt_url.set_query(None);
    prompt_url.set_fragment(None);
    println!("Open this URL to connect Agentdesktop:\n{prompt_url}");
    // Detached: a stuck launcher must not block the callback server.
    prompt.open_with(prompt_url.as_str(), open);

    let authorization_code = async {
        let result = tokio::time::timeout(CALLBACK_TIMEOUT, result_receiver)
            .await
            .context("timed out waiting for OIDC callback")?
            .context("OIDC callback server stopped")?;
        prompt.reset();
        result
    }
    .await;
    let _ = shutdown_sender.send(());
    if let Some((shutdown, provider_server)) = provider_server {
        let _ = shutdown.send(());
        provider_server
            .await
            .context("join provider OAuth callback server")??;
    }
    server.await.context("join OIDC callback server")??;
    authorization_code
}

async fn authorization_prompt(State(state): State<CallbackState>) -> Html<String> {
    Html(state.page.html(&state.skip_token))
}

async fn continue_authorization(State(state): State<CallbackState>) -> Redirect {
    Redirect::temporary(&state.authorization_url)
}

async fn skip_authorization(
    State(state): State<CallbackState>,
    Query(query): Query<SkipQuery>,
) -> Response {
    if !state.page.optional() {
        return StatusCode::NOT_FOUND.into_response();
    }
    if !query
        .token
        .is_some_and(|token| constant_time_eq(token.as_bytes(), state.skip_token.as_bytes()))
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    if let Some(sender) = state.result.lock().await.take() {
        let _ = sender.send(Ok(None));
    }
    Html(state.page.skipped_html()).into_response()
}

async fn flow_ready(State(state): State<CallbackState>, headers: HeaderMap) -> Response {
    let status = if state.page == AuthorizationPage::Subscription {
        StatusCode::NO_CONTENT
    } else {
        StatusCode::NOT_FOUND
    };
    allow_loopback_origin(&headers, status.into_response())
}

/// Lets the identity success page (served on the configured redirect host,
/// `127.0.0.1` by default) poll `/flow-ready` on `localhost`: a different
/// origin. Only loopback origins are allowed, not arbitrary websites.
fn allow_loopback_origin(headers: &HeaderMap, mut response: Response) -> Response {
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| Url::parse(value).ok())
        .filter(|origin| {
            origin.scheme() == "http"
                && match origin.host() {
                    Some(url::Host::Domain(name)) => name.eq_ignore_ascii_case("localhost"),
                    Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
                    Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                    None => false,
                }
        });
    if let Some(value) =
        origin.and_then(|origin| HeaderValue::from_str(&origin.origin().ascii_serialization()).ok())
    {
        response
            .headers_mut()
            .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, value);
    }
    response
        .headers_mut()
        .insert(header::VARY, HeaderValue::from_static("origin"));
    response
}

/// Refuses requests whose `Host` is not loopback, so a website cannot reach
/// these local servers through DNS rebinding.
pub(crate) async fn require_loopback_host(request: Request, next: Next) -> Response {
    if !host_is_loopback(request.headers()) {
        return StatusCode::FORBIDDEN.into_response();
    }
    next.run(request).await
}

pub(crate) async fn continue_subscription_page(
    redirect_uri: &Url,
    callback_listen: Option<SocketAddr>,
    connected: bool,
) -> anyhow::Result<()> {
    let listener = bind_callback(redirect_uri, callback_listen).await?;
    let (viewed_sender, viewed_receiver) = oneshot::channel();
    let html = if connected {
        AuthorizationPage::Subscription.success_html()
    } else {
        AuthorizationPage::Subscription.skipped_html()
    };
    let state = ContinuedPageState {
        html,
        viewed: Arc::new(Mutex::new(Some(viewed_sender))),
    };
    let app = Router::new()
        .route("/", get(continued_page))
        .route("/flow-ready", get(continued_flow_ready))
        .layer(middleware::from_fn(require_loopback_host))
        .with_state(state);
    tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = tokio::time::timeout(CALLBACK_TIMEOUT, viewed_receiver).await;
            })
            .await
    })
    .await
    .context("join continued Agentdesktop authorization page")?
    .context("serve continued Agentdesktop authorization page")?;
    Ok(())
}

async fn continued_page(State(state): State<ContinuedPageState>) -> Html<String> {
    if let Some(sender) = state.viewed.lock().await.take() {
        let _ = sender.send(());
    }
    Html(state.html)
}

async fn continued_flow_ready(headers: HeaderMap) -> Response {
    allow_loopback_origin(&headers, StatusCode::NO_CONTENT.into_response())
}

pub(crate) async fn bind_callback(
    redirect_uri: &Url,
    callback_listen: Option<SocketAddr>,
) -> anyhow::Result<tokio::net::TcpListener> {
    if redirect_uri.scheme() != "http" {
        bail!("OIDC native callback must use HTTP on loopback");
    }
    let host = redirect_uri
        .host_str()
        .context("OIDC callback has no host")?;
    if !matches!(host, "127.0.0.1" | "localhost" | "[::1]" | "::1") {
        bail!("OIDC callback must use a loopback host");
    }
    let port = redirect_uri
        .port_or_known_default()
        .context("OIDC callback has no port")?;
    let advertised = format!("{host}:{port}");
    match callback_listen {
        Some(listen) => {
            if !listen.ip().is_loopback() {
                tracing::warn!(
                    %listen,
                    %advertised,
                    "OIDC callback server is listening beyond loopback; restrict access at the container or host boundary"
                );
            } else {
                tracing::info!(%listen, %advertised, "binding OIDC callback server");
            }
            tokio::net::TcpListener::bind(listen)
                .await
                .with_context(|| format!("bind OIDC callback at {listen}"))
        }
        None => {
            tracing::info!(listen = %advertised, %advertised, "binding OIDC callback server");
            tokio::net::TcpListener::bind((host, port))
                .await
                .with_context(|| format!("bind OIDC callback at {advertised}"))
        }
    }
}

async fn callback(
    State(state): State<CallbackState>,
    Query(query): Query<CallbackQuery>,
) -> Response {
    // Check state before anything else, and leave the flow waiting when it
    // does not match: any website can make the browser request this loopback
    // URL, and must not be able to end the sign-in with a forged error.
    if !query.state.is_some_and(|received| {
        constant_time_eq(received.as_bytes(), state.expected_state.as_bytes())
    }) {
        tracing::warn!("ignored OIDC callback without the expected state");
        return (
            StatusCode::BAD_REQUEST,
            Html(callback_page(
                "Sign-in failed",
                "This sign-in link is not valid. Return to Agentdesktop and try again.",
            )),
        )
            .into_response();
    }
    let result = if let Some(error) = query.error {
        Err(anyhow::anyhow!(
            "identity provider returned {error}: {}",
            query.error_description.unwrap_or_default()
        ))
    } else {
        query
            .code
            .context("OIDC callback has no authorization code")
            .map(Some)
    };
    let succeeded = result.is_ok();
    if let Some(sender) = state.result.lock().await.take() {
        let _ = sender.send(result);
    }

    if succeeded {
        Html(state.page.success_html()).into_response()
    } else {
        (
            StatusCode::BAD_REQUEST,
            Html(callback_page(
                "Sign-in failed",
                "Return to Agentdesktop and try again. Details are available in the daemon logs.",
            )),
        )
            .into_response()
    }
}

pub(crate) fn random_secret() -> String {
    let mut bytes = [0_u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub(crate) fn pkce() -> (String, String) {
    let verifier = random_secret();
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{
        AuthorizationPage, DevicePoll, classify_device_token_error, continue_subscription_page,
        poll_device_token,
    };

    const BROWSER_URLS_ALWAYS_OPENED: [&str; 4] = [
        "https://idp.example/authorize?x=1",
        "http://localhost:51327/callback",
        "http://127.0.0.1:8080/",
        "http://[::1]/",
    ];
    const BROWSER_URLS_NEVER_OPENED: [&str; 7] = [
        "file:///C:/Windows/System32/calc.exe",
        "file://attacker/share/payload.exe",
        "ms-settings:privacy",
        "javascript:alert(1)",
        "\\\\attacker\\share\\payload.exe",
        "C:\\Windows\\System32\\calc.exe",
        "not a url",
    ];
    const REMOTE_HTTP: &str = "http://dex.agentdesktop.svc.cluster.local:5556/dex/auth";

    #[test]
    fn browser_opens_only_https_and_loopback_http() {
        for allowed in BROWSER_URLS_ALWAYS_OPENED {
            assert_eq!(
                super::check_browser_url(allowed, false),
                Ok(()),
                "{allowed}"
            );
        }
        for refused in BROWSER_URLS_NEVER_OPENED {
            assert!(
                super::check_browser_url(refused, false).is_err(),
                "{refused}"
            );
            assert!(super::open_in_browser(refused).is_err(), "{refused}");
        }
        let reason = super::check_browser_url(REMOTE_HTTP, false).unwrap_err();
        assert!(reason.contains("dev-mode"), "{reason}");
        assert!(reason.contains("https"), "{reason}");
    }

    #[test]
    fn browser_in_dev_mode_also_opens_http_on_any_host() {
        for allowed in BROWSER_URLS_ALWAYS_OPENED.into_iter().chain([REMOTE_HTTP]) {
            assert_eq!(super::check_browser_url(allowed, true), Ok(()), "{allowed}");
        }
        for refused in BROWSER_URLS_NEVER_OPENED {
            assert!(
                super::check_browser_url(refused, true).is_err(),
                "{refused}"
            );
        }
    }

    #[cfg(not(feature = "dev-mode"))]
    #[test]
    fn browser_in_release_build_refuses_remote_http() {
        assert_eq!(crate::display_version(), agentdesktop_core::VERSION);
        let error = super::open_in_browser(REMOTE_HTTP).unwrap_err();
        assert!(error.to_string().contains("dev-mode"), "{error}");
    }

    #[cfg(feature = "dev-mode")]
    #[test]
    fn browser_in_dev_mode_build_still_refuses_other_schemes() {
        assert!(crate::display_version().ends_with(" (dev-mode)"));
        for refused in BROWSER_URLS_NEVER_OPENED {
            assert!(super::open_in_browser(refused).is_err(), "{refused}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn failed_browser_launch_can_be_retried() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let redirect = url::Url::parse(&format!("http://{address}/callback")).unwrap();
        let prompt = super::BrowserPrompt::new(true);
        let opens = AtomicUsize::new(0);

        for _ in 0..3 {
            let result = super::wait_for_authorization_code_with_callback(
                "https://idp.example/authorize",
                &redirect,
                "state".to_owned(),
                None,
                AuthorizationPage::Identity {
                    subscription_available: false,
                    github_available: false,
                },
                &prompt,
                None,
                |_| {
                    if opens.fetch_add(1, Ordering::SeqCst) == 0 {
                        Err(std::io::Error::other("browser unavailable"))
                    } else {
                        Ok(())
                    }
                },
            )
            .await;
            assert!(result.is_err());
        }

        assert_eq!(opens.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn existing_prompt_uses_current_authorization_after_timeout() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let redirect = url::Url::parse(&format!("http://{address}/callback")).unwrap();
        let prompt = super::BrowserPrompt::new(true);
        let opens = AtomicUsize::new(0);
        let page = AuthorizationPage::Identity {
            subscription_available: false,
            github_available: false,
        };
        for authorization_url in ["https://idp.example/old", "https://idp.example/retry"] {
            let result = super::wait_for_authorization_code_with_callback(
                authorization_url,
                &redirect,
                "old-state".to_owned(),
                None,
                page,
                &prompt,
                None,
                |_| {
                    opens.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
            )
            .await;
            assert!(format!("{:#}", result.unwrap_err()).contains("timed out"));
        }

        tokio::time::resume();
        let flow = super::wait_for_authorization_code_with_callback(
            "https://idp.example/latest",
            &redirect,
            "new-state".to_owned(),
            None,
            page,
            &prompt,
            None,
            |_| {
                opens.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
        );
        let browser = async {
            let client = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();
            let response = loop {
                if let Ok(response) = client
                    .get(format!("http://{address}/continue"))
                    .send()
                    .await
                {
                    break response;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            };
            assert_eq!(response.headers()["location"], "https://idp.example/latest");
            let response = client
                .get(format!(
                    "http://{address}/callback?code=approved&state=new-state"
                ))
                .send()
                .await
                .unwrap();
            assert!(response.status().is_success());
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(flow, browser)
        })
        .await
        .unwrap();
        assert_eq!(result.unwrap().as_deref(), Some("approved"));
        assert_eq!(opens.load(Ordering::SeqCst), 1);

        prompt.open_with("http://localhost/", |_| {
            opens.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
        assert_eq!(opens.load(Ordering::SeqCst), 2);
    }

    #[derive(Clone)]
    struct EnrollmentController {
        config: agentdesktop_proto::fleet::LoginConfiguration,
        authenticated: std::sync::Arc<std::sync::atomic::AtomicBool>,
        requests:
            std::sync::Arc<tokio::sync::Mutex<Vec<agentdesktop_proto::fleet::EnrollDeviceRequest>>>,
    }

    #[tonic::async_trait]
    impl agentdesktop_proto::fleet::fleet_agent_server::FleetAgent for EnrollmentController {
        type ConnectStream = tokio_stream::wrappers::ReceiverStream<
            Result<agentdesktop_proto::fleet::ControllerMessage, tonic::Status>,
        >;

        async fn get_login_configuration(
            &self,
            _: tonic::Request<agentdesktop_proto::fleet::LoginConfigurationRequest>,
        ) -> Result<tonic::Response<agentdesktop_proto::fleet::LoginConfiguration>, tonic::Status>
        {
            Ok(tonic::Response::new(self.config.clone()))
        }

        async fn enroll_device(
            &self,
            request: tonic::Request<agentdesktop_proto::fleet::EnrollDeviceRequest>,
        ) -> Result<tonic::Response<agentdesktop_proto::fleet::EnrollResponse>, tonic::Status>
        {
            if let Some(super::Credential::EnrollmentToken(token)) = &request.get_ref().credential {
                assert_eq!(token, "signed-token");
                assert!(request.metadata().get("authorization").is_none());
                return Ok(tonic::Response::new(
                    agentdesktop_proto::fleet::EnrollResponse {
                        device_id: "token-device".to_owned(),
                        client_certificate_pem: b"mock-certificate".to_vec(),
                        client_certificate_expires_at_unix_seconds: 12345,
                    },
                ));
            }
            assert!(
                self.authenticated.load(std::sync::atomic::Ordering::SeqCst),
                "enrollment must not be called before user authentication"
            );
            assert_eq!(
                request.metadata().get("authorization").unwrap(),
                "Bearer access-token"
            );
            let request = request.into_inner();
            rcgen::CertificateSigningRequestParams::from_der(
                &request.certificate_signing_request_der.as_slice().into(),
            )
            .unwrap();
            let mut requests = self.requests.lock().await;
            requests.push(request);
            if requests.len() == 1 {
                return Err(tonic::Status::unavailable(
                    "simulated lost enrollment response",
                ));
            }
            assert_eq!(
                requests[0], requests[1],
                "retries must reuse the CSR and user credentials"
            );
            Ok(tonic::Response::new(
                agentdesktop_proto::fleet::EnrollResponse {
                    device_id: "device-1".to_owned(),
                    client_certificate_pem: b"mock-certificate".to_vec(),
                    client_certificate_expires_at_unix_seconds: 12345,
                },
            ))
        }

        async fn renew_device_certificate(
            &self,
            _: tonic::Request<agentdesktop_proto::fleet::RenewDeviceCertificateRequest>,
        ) -> Result<
            tonic::Response<agentdesktop_proto::fleet::DeviceCertificateResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented("not used"))
        }
        async fn get_llm_gateway_credential(
            &self,
            _: tonic::Request<agentdesktop_proto::fleet::LlmGatewayCredentialRequest>,
        ) -> Result<
            tonic::Response<agentdesktop_proto::fleet::LlmGatewayCredentialResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented("not used"))
        }
        async fn get_device_usage(
            &self,
            _: tonic::Request<agentdesktop_proto::fleet::DeviceUsageRequest>,
        ) -> Result<tonic::Response<agentdesktop_proto::fleet::DeviceUsageResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("not used"))
        }
        async fn attach_user(
            &self,
            _: tonic::Request<agentdesktop_proto::fleet::AttachUserRequest>,
        ) -> Result<tonic::Response<agentdesktop_proto::fleet::AttachUserResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("not used"))
        }
        async fn detach_user(
            &self,
            _: tonic::Request<agentdesktop_proto::fleet::DetachUserRequest>,
        ) -> Result<tonic::Response<agentdesktop_proto::fleet::DetachUserResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("not used"))
        }
        async fn connect(
            &self,
            _: tonic::Request<tonic::Streaming<agentdesktop_proto::fleet::AgentMessage>>,
        ) -> Result<tonic::Response<Self::ConnectStream>, tonic::Status> {
            Err(tonic::Status::unimplemented("not used"))
        }
    }

    #[tokio::test]
    async fn automatic_browser_and_headless_login_precede_enrollment_and_retries_reuse_key() {
        use agentdesktop_proto::fleet::{LoginConfiguration, fleet_agent_server::FleetAgentServer};
        use axum::{Json, Router, response::IntoResponse, routing::post};
        use base64::Engine as _;
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        use tokio::sync::{Mutex, Notify};

        for (headless, approved) in [(false, true), (true, true), (false, false), (true, false)] {
            let authenticated = Arc::new(AtomicBool::new(false));
            let release = Arc::new(Notify::new());
            let token_claims = Arc::new(Mutex::new(serde_json::json!({"sub": "user-1"})));
            let idp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let idp_address = idp_listener.local_addr().unwrap();
            let app = Router::new()
                .route(
                    "/device",
                    post(|| async {
                        Json(serde_json::json!({
                            "device_code": "device-code", "user_code": "CODE",
                            "verification_uri": "https://idp.example/activate",
                            "expires_in": 600, "interval": 1,
                        }))
                    }),
                )
                .route(
                    "/token",
                    post({
                        let authenticated = authenticated.clone();
                        let release = release.clone();
                        let token_claims = token_claims.clone();
                        move |axum::Form(form): axum::Form<
                            std::collections::HashMap<String, String>,
                        >| {
                            let authenticated = authenticated.clone();
                            let release = release.clone();
                            let token_claims = token_claims.clone();
                            async move {
                                assert_eq!(form["client_id"], "client");
                                if headless {
                                    assert_eq!(form["device_code"], "device-code");
                                } else {
                                    assert_eq!(form["code"], "authorization-code");
                                    assert!(!form["code_verifier"].is_empty());
                                }
                                release.notified().await;
                                if !approved {
                                    return (
                                        axum::http::StatusCode::BAD_REQUEST,
                                        Json(serde_json::json!({"error": "access_denied"})),
                                    )
                                        .into_response();
                                }
                                authenticated.store(true, Ordering::SeqCst);
                                let payload = super::URL_SAFE_NO_PAD.encode(
                                    serde_json::to_vec(&*token_claims.lock().await).unwrap(),
                                );
                                Json(serde_json::json!({
                                "access_token": "access-token", "refresh_token": "refresh-token",
                                "id_token": format!("header.{payload}.signature"),
                                "expires_in": 600, "token_type": "Bearer",
                            })).into_response()
                            }
                        }
                    }),
                );
            let idp = tokio::spawn(async move { axum::serve(idp_listener, app).await.unwrap() });
            let callback_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let callback_address = callback_listener.local_addr().unwrap();
            drop(callback_listener);
            let config = LoginConfiguration {
                issuer: "https://idp.example".to_owned(),
                authorization_endpoint: format!("http://{idp_address}/authorize"),
                token_endpoint: format!("http://{idp_address}/token"),
                client_id: "client".to_owned(),
                redirect_uri: format!("http://{callback_address}/callback"),
                device_authorization_endpoint: format!("http://{idp_address}/device"),
                scopes: vec!["openid".to_owned(), "offline_access".to_owned()],
            };
            let mock = EnrollmentController {
                config,
                authenticated: authenticated.clone(),
                requests: Arc::default(),
            };
            let requests = mock.requests.clone();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                tonic::transport::Server::builder()
                    .add_service(FleetAgentServer::new(mock))
                    .serve_with_incoming(tonic::transport::server::TcpIncoming::from(listener))
                    .await
                    .unwrap();
            });
            let directory = tempfile::tempdir().unwrap();
            let ca_certificate_path = directory.path().join("ca.pem");
            let ca = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
            std::fs::write(&ca_certificate_path, ca.cert.pem()).unwrap();
            let controller = agentdesktop_core::config::ControllerConnectionConfig {
                address: format!("http://{address}"),
                ca_certificate_path,
                heartbeat_interval: Duration::from_secs(30),
                device_authorization: headless,
                enrollment_token_path: None,
                labels: Default::default(),
            };
            let enrollment = crate::enrollment::EnrollmentState::new(true);
            let mut pending = Box::pin(super::enroll(&controller, &enrollment, None, false));
            let status = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::select! {
                    result = &mut pending => panic!("enrollment finished before login: {result:?}"),
                    status = async {
                        loop {
                            let status = enrollment.get().await;
                            if status.status == "awaitingAuthentication" {
                                break status;
                            }
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    } => status,
                }
            })
            .await
            .expect("login must become ready");
            assert_eq!(status.status, "awaitingAuthentication");
            assert!(requests.lock().await.is_empty());
            assert!(!authenticated.load(Ordering::SeqCst));
            if headless {
                assert_eq!(status.user_code.as_deref(), Some("CODE"));
                assert_eq!(
                    status.authorization_url.as_deref(),
                    Some("https://idp.example/activate")
                );
            } else {
                let url = url::Url::parse(status.authorization_url.as_deref().unwrap()).unwrap();
                let query: std::collections::HashMap<_, _> = url.query_pairs().collect();
                assert_eq!(query["code_challenge_method"], "S256");
                assert!(!query["code_challenge"].is_empty());
                token_claims.lock().await["nonce"] = serde_json::json!(query["nonce"]);
                let callback = format!(
                    "http://{callback_address}/callback?code=authorization-code&state={}",
                    query["state"],
                );
                reqwest::get(callback)
                    .await
                    .unwrap()
                    .error_for_status()
                    .unwrap();
            }
            release.notify_one();
            let result = tokio::time::timeout(Duration::from_secs(5), pending)
                .await
                .unwrap();
            if approved {
                let (identity, session) = result.unwrap();
                assert_eq!(identity.device_id, "device-1");
                assert_eq!(identity.enrollment, super::Enrollment::UserSignIn);
                assert_eq!(session.oauth.access_token, "access-token");
                assert_eq!(requests.lock().await.len(), 2);
                assert_eq!(enrollment.get().await.status, "enrolling");
                let request = requests.lock().await[0].clone();
                let csr = rcgen::CertificateSigningRequestParams::from_der(
                    &request.certificate_signing_request_der.as_slice().into(),
                )
                .unwrap();
                let Some(super::Credential::IdToken(id_token)) = &request.credential else {
                    panic!("enrollment did not send an ID token");
                };
                let claims: serde_json::Value = serde_json::from_slice(
                    &super::URL_SAFE_NO_PAD
                        .decode(id_token.split('.').nth(1).unwrap())
                        .unwrap(),
                )
                .unwrap();
                let key_nonce = agentdesktop_proto::enrollment_nonce(
                    &rcgen::PublicKeyData::subject_public_key_info(&csr.public_key),
                );
                assert_eq!(
                    claims["nonce"].as_str(),
                    (!headless).then_some(key_nonce.as_str()),
                    "a browser sign-in must be bound to the enrolled device key"
                );
            } else {
                assert!(result.is_err());
                assert!(requests.lock().await.is_empty());
                assert!(!authenticated.load(Ordering::SeqCst));
            }
            server.abort();
            idp.abort();
        }
    }

    #[tokio::test]
    async fn token_enrollment_needs_no_user_sign_in() {
        use agentdesktop_proto::fleet::fleet_agent_server::FleetAgentServer;

        let mock = EnrollmentController {
            config: Default::default(),
            authenticated: Default::default(),
            requests: Default::default(),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(FleetAgentServer::new(mock))
                .serve_with_incoming(tonic::transport::server::TcpIncoming::from(listener)),
        );
        let directory = tempfile::tempdir().unwrap();
        let ca_certificate_path = directory.path().join("ca.pem");
        let ca = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        std::fs::write(&ca_certificate_path, ca.cert.pem()).unwrap();
        let token_path = directory.path().join("enrollment-token");
        std::fs::write(&token_path, "signed-token\n").unwrap();
        let controller = agentdesktop_core::config::ControllerConnectionConfig {
            address: format!("http://{address}"),
            ca_certificate_path,
            heartbeat_interval: Duration::from_secs(30),
            device_authorization: false,
            enrollment_token_path: Some(token_path.clone()),
            labels: Default::default(),
        };
        let enrollment = crate::enrollment::EnrollmentState::new(true);

        let identity = super::enroll_with_token(&controller, &enrollment, &token_path)
            .await
            .unwrap();
        assert_eq!(identity.device_id, "token-device");
        assert_eq!(identity.enrollment, super::Enrollment::EnrollmentToken);
        assert!(identity.client_private_key_pem.contains("PRIVATE KEY"));
        server.abort();
    }

    #[cfg(unix)]
    #[test]
    fn token_file_shared_with_other_users_is_detected() {
        assert!(!super::token_file_is_shared(0o100600));
        assert!(!super::token_file_is_shared(0o100400));
        assert!(super::token_file_is_shared(0o100640));
        assert!(super::token_file_is_shared(0o100644));
        assert!(super::token_file_is_shared(0o100604));
    }

    #[test]
    fn browser_nonce_must_match_before_device_enrollment() {
        use base64::Engine as _;
        let token = |value| {
            format!(
                "header.{}.signature",
                super::URL_SAFE_NO_PAD.encode(serde_json::to_vec(&value).unwrap()),
            )
        };
        assert!(
            super::validate_login_nonce(
                &token(serde_json::json!({"nonce": "expected"})),
                "expected"
            )
            .is_ok()
        );
        for token in [
            "invalid".to_owned(),
            "header.invalid.signature".to_owned(),
            token(serde_json::json!({})),
            token(serde_json::json!({"nonce": "other"})),
        ] {
            assert!(super::validate_login_nonce(&token, "expected").is_err());
        }
    }

    // The poll interval is provider-controlled and grows on every slow_down, so it can
    // exceed what is left of expires_in. Sleeping the whole interval kept the task, and
    // the pending login it stands for, alive long after the code had expired.
    #[tokio::test(start_paused = true)]
    async fn poll_device_token_does_not_sleep_past_the_deadline() {
        let started = tokio::time::Instant::now();
        let result = poll_device_token(
            "http://127.0.0.1:1/token",
            "client",
            "device-code",
            Duration::from_secs(3600),
            Duration::from_secs(5),
        )
        .await;
        assert!(result.is_err());
        assert!(
            started.elapsed() <= Duration::from_secs(6),
            "slept {:?} against a 5s expires_in",
            started.elapsed()
        );
    }

    // Regression test for the actual bug this fix targets. The pre-request deadline
    // check only runs again once a request RETURNS, so a peer that accepts the
    // connection and then never answers at all previously left polling stuck past
    // expires_in indefinitely — the per-request .timeout() is what actually bounds it.
    //
    // A real elapsed-time wait, not tokio::time::pause: poll_device_token's HTTP calls
    // go through a real reqwest::Client over real sockets, which doesn't observe
    // tokio's virtual clock.
    #[tokio::test]
    async fn poll_device_token_times_out_against_a_stalling_peer() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stalling listener");
        let addr = listener.local_addr().expect("stalling listener local addr");
        let server = tokio::spawn(async move {
            // Accept and hold every connection open, writing nothing back, for as
            // long as the test might run — simulating a token endpoint that accepts
            // the connection and then never answers.
            loop {
                if let Ok((socket, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let _socket = socket;
                        tokio::time::sleep(Duration::from_secs(30)).await;
                    });
                }
            }
        });

        let token_endpoint = format!("http://{addr}/token");
        let expires_in = Duration::from_secs(2);
        let started = Instant::now();
        let result = poll_device_token(
            &token_endpoint,
            "client",
            "device-code",
            Duration::from_millis(50),
            expires_in,
        )
        .await;
        let elapsed = started.elapsed();

        server.abort();
        assert!(
            result.is_err(),
            "a stalling peer must fail the poll, not hang forever"
        );
        // Generous slack over the 2s expires_in: proves the request itself was bounded
        // rather than left outstanding — a regression here would hang for the full 30s
        // the mock connection holds itself open for (or until the test harness's own
        // timeout), not fail anywhere near expires_in.
        assert!(
            elapsed < Duration::from_secs(10),
            "poll_device_token took {elapsed:?} against a 2s expires_in — the per-request \
             timeout did not bound the stalled connection"
        );
    }

    #[test]
    fn classifies_device_token_errors() {
        assert_eq!(
            classify_device_token_error(br#"{"error":"authorization_pending"}"#),
            DevicePoll::Pending
        );
        assert_eq!(
            classify_device_token_error(br#"{"error":"slow_down"}"#),
            DevicePoll::SlowDown
        );
        assert_eq!(
            classify_device_token_error(br#"{"error":"expired_token"}"#),
            DevicePoll::Failed("device authorization code expired".to_owned())
        );
        assert_eq!(
            classify_device_token_error(br#"{"error":"access_denied"}"#),
            DevicePoll::Failed("device authorization was denied".to_owned())
        );
        assert_eq!(
            classify_device_token_error(
                br#"{"error":"invalid_client","error_description":"grant not allowed"}"#
            ),
            DevicePoll::Failed(
                "OIDC token endpoint returned invalid_client: grant not allowed".to_owned()
            )
        );
        assert!(matches!(
            classify_device_token_error(b"<html>bad gateway</html>"),
            DevicePoll::Failed(_)
        ));
    }

    #[tokio::test]
    async fn subscription_prompt_accepts_a_separate_registered_provider_callback() {
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            let prompt_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let prompt_address = prompt_listener.local_addr().unwrap();
            let provider_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let provider_address = provider_listener.local_addr().unwrap();
            drop((prompt_listener, provider_listener));
            let prompt = url::Url::parse(&format!("http://{prompt_address}/callback")).unwrap();
            let mut provider =
                url::Url::parse(&format!("http://{provider_address}/auth/callback")).unwrap();
            let callback = provider.clone();
            let task = tokio::spawn(async move {
                let browser = super::BrowserPrompt::new(false);
                super::wait_for_authorization_code_with_callback(
                    "https://provider.example/authorize",
                    &prompt,
                    "expected-state".to_owned(),
                    None,
                    super::AuthorizationPage::Subscription,
                    &browser,
                    Some(&callback),
                    crate::oidc::open_in_browser,
                )
                .await
            });
            let client = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();
            loop {
                if let Ok(response) = client
                    .get(format!("http://{prompt_address}/flow-ready"))
                    .send()
                    .await
                    && response.status().is_success()
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            let response = client
                .get(format!("http://{prompt_address}/continue"))
                .send()
                .await
                .unwrap();
            assert_eq!(
                response.headers()["location"],
                "https://provider.example/authorize"
            );
            provider
                .query_pairs_mut()
                .extend_pairs([("state", "expected-state"), ("code", "provider-code")]);
            let response = client.get(provider).send().await.unwrap();
            assert!(response.status().is_success());
            assert!(
                response
                    .text()
                    .await
                    .unwrap()
                    .contains("Agentdesktop connected")
            );
            assert_eq!(
                task.await.unwrap().unwrap().as_deref(),
                Some("provider-code")
            );
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn token_requests_do_not_follow_redirects() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let stolen = Arc::new(AtomicUsize::new(0));
        let app = axum::Router::new()
            .route(
                "/token",
                axum::routing::post(|| async { axum::response::Redirect::temporary("/elsewhere") }),
            )
            .route(
                "/elsewhere",
                axum::routing::post({
                    let stolen = stolen.clone();
                    move || async move {
                        stolen.fetch_add(1, Ordering::SeqCst);
                        axum::http::StatusCode::OK
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/token", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });

        assert!(
            super::exchange_authorization_code(
                &endpoint,
                "client",
                "http://127.0.0.1/callback",
                "code",
                "verifier"
            )
            .await
            .is_err()
        );
        assert!(
            super::refresh_access_token(&endpoint, "client", "refresh")
                .await
                .is_err()
        );
        assert!(
            poll_device_token(
                &endpoint,
                "client",
                "device",
                Duration::ZERO,
                Duration::from_secs(5)
            )
            .await
            .is_err()
        );
        assert_eq!(stolen.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn callback_server_ignores_forged_requests_from_other_sites() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            drop(listener);
            let redirect = url::Url::parse(&format!("http://{address}/callback")).unwrap();
            let task = tokio::spawn(async move {
                let browser = super::BrowserPrompt::new(false);
                super::wait_for_authorization_code_with_callback(
                    "https://provider.example/authorize",
                    &redirect,
                    "expected-state".to_owned(),
                    None,
                    AuthorizationPage::Subscription,
                    &browser,
                    None,
                    |url| open::that_detached(url),
                )
                .await
            });
            let client = reqwest::Client::new();
            let base = format!("http://{address}");
            loop {
                if let Ok(response) = client.get(format!("{base}/flow-ready")).send().await
                    && response.status().is_success()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let status = |path: &'static str| {
                let request = client.get(format!("{base}{path}"));
                async move { request.send().await.unwrap().status() }
            };

            // Forged errors, wrong state, and a skip without the page's token
            // are refused and leave the flow waiting.
            assert_eq!(status("/callback?error=access_denied").await, 400);
            assert_eq!(
                status("/callback?state=wrong&error=access_denied").await,
                400
            );
            assert_eq!(status("/callback?state=wrong&code=forged").await, 400);
            assert_eq!(status("/skip").await, 403);
            assert_eq!(status("/skip?token=guess").await, 403);
            // DNS rebinding: a non-loopback Host is refused.
            let rebound = client
                .get(format!("{base}/"))
                .header("host", format!("attacker.example:{}", address.port()))
                .send()
                .await
                .unwrap();
            assert_eq!(rebound.status(), 403);
            // Only loopback origins may read /flow-ready across origins.
            let ready = |origin: &'static str| {
                let request = client
                    .get(format!("{base}/flow-ready"))
                    .header("origin", origin);
                async move {
                    request
                        .send()
                        .await
                        .unwrap()
                        .headers()
                        .get("access-control-allow-origin")
                        .map(|value| value.to_str().unwrap().to_owned())
                }
            };
            assert_eq!(ready("https://attacker.example").await, None);
            assert_eq!(
                ready("http://127.0.0.1:51327").await.as_deref(),
                Some("http://127.0.0.1:51327")
            );
            assert!(!task.is_finished());

            let page = client
                .get(format!("{base}/"))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            let token = page
                .split("/skip?token=")
                .nth(1)
                .and_then(|rest| rest.split('"').next())
                .unwrap()
                .to_owned();
            let response = client
                .get(format!("{base}/skip?token={token}"))
                .send()
                .await
                .unwrap();
            assert!(response.status().is_success());
            assert_eq!(task.await.unwrap().unwrap(), None);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn callback_with_the_expected_state_reports_the_provider_error() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            drop(listener);
            let redirect = url::Url::parse(&format!("http://{address}/callback")).unwrap();
            let task = tokio::spawn(async move {
                let browser = super::BrowserPrompt::new(false);
                super::wait_for_authorization_code_with_callback(
                    "https://provider.example/authorize",
                    &redirect,
                    "expected-state".to_owned(),
                    None,
                    AuthorizationPage::Subscription,
                    &browser,
                    None,
                    |url| open::that_detached(url),
                )
                .await
            });
            let client = reqwest::Client::new();
            let url = format!("http://{address}/callback?state=expected-state&error=access_denied");
            let response = loop {
                if let Ok(response) = client.get(&url).send().await {
                    break response;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            };
            assert_eq!(response.status(), 400);
            let error = task.await.unwrap().unwrap_err();
            assert!(error.to_string().contains("access_denied"), "{error}");
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn continued_subscription_page_waits_for_view_and_then_stops() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            drop(listener);
            let redirect = url::Url::parse("http://localhost:51327/callback").unwrap();
            let server = tokio::spawn(async move {
                continue_subscription_page(&redirect, Some(address), true).await
            });
            let client = reqwest::Client::new();
            loop {
                if let Ok(response) = client
                    .get(format!("http://{address}/flow-ready"))
                    .send()
                    .await
                    && response.status().is_success()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert!(
                !server.is_finished(),
                "listener must remain owned until page visit"
            );
            let response = client
                .get(format!("http://{address}/"))
                .send()
                .await
                .unwrap();
            assert!(
                response
                    .text()
                    .await
                    .unwrap()
                    .contains("Agentdesktop connected")
            );
            server.await.unwrap().unwrap();
            assert!(
                client
                    .get(format!("http://{address}/"))
                    .send()
                    .await
                    .is_err()
            );
        })
        .await
        .unwrap();
    }

    #[test]
    fn identity_page_only_mentions_subscription_when_configured() {
        let without_subscription = AuthorizationPage::Identity {
            subscription_available: false,
            github_available: false,
        }
        .html("skip-token");
        assert!(without_subscription.contains("Organization sign-in"));
        assert!(!without_subscription.contains("Model provider subscription"));

        let with_subscription = AuthorizationPage::Identity {
            subscription_available: true,
            github_available: false,
        }
        .html("skip-token");
        assert!(with_subscription.contains("Organization sign-in"));
        assert!(with_subscription.contains("Model provider subscription"));
        assert!(with_subscription.contains("Optional"));

        let with_github = AuthorizationPage::Identity {
            subscription_available: false,
            github_available: true,
        };
        assert!(with_github.html("skip-token").contains("GitHub Copilot"));
        assert!(!without_subscription.contains("GitHub Copilot"));
        assert!(with_github.success_html().contains("location.replace('/')"));
    }

    #[test]
    fn subscription_page_can_be_skipped() {
        let html = AuthorizationPage::Subscription.html("skip-token");
        assert!(html.contains("You can optionally add"));
        assert!(html.contains("href=\"/skip?token=skip-token\""));
        assert!(html.contains("Organization sign-in"));
        assert!(html.contains("class=\"check complete\""));
    }

    #[test]
    fn completed_subscription_page_checks_both_steps() {
        let html = AuthorizationPage::Subscription.success_html();
        assert_eq!(html.matches("class=\"check complete\"").count(), 2);
        assert!(html.contains("All configured connections are complete"));
    }

    #[test]
    fn identity_completion_advances_same_tab_and_skip_preserves_checklist() {
        let identity_complete = AuthorizationPage::Identity {
            subscription_available: true,
            github_available: false,
        }
        .success_html();
        assert_eq!(
            identity_complete
                .matches("class=\"check complete\"")
                .count(),
            1
        );
        assert!(identity_complete.contains("location.replace('http://localhost:51327/')"));

        let skipped = AuthorizationPage::Subscription.skipped_html();
        assert_eq!(skipped.matches("class=\"check complete\"").count(), 1);
        assert!(skipped.contains("class=\"check skipped\""));
        assert!(skipped.contains("Skipped"));
    }
}
