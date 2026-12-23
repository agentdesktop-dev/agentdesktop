# Device identity and enrollment

This document describes how a workstation becomes a trusted, user-bound
device in controller-managed mode, and how that identity is used afterwards.
It covers the interactions between:

- **User**: the person signing in on the workstation.
- **Browser**: the user's browser, usually on the same workstation.
- **Daemon**: the Agentdesktop daemon running on the workstation
  (`crates/agent`).
- **AI tool**: a managed developer tool (Claude Code, Codex, and so on) that
  asks the daemon for gateway credentials.
- **Controller**: the fleet controller (`crates/controller`), reached over
  the gRPC `FleetAgent` service defined in
  [`fleet.proto`](../crates/proto/proto/fleet.proto).
- **IdP**: the organization's OpenID Connect provider.

To run both enrollment flows locally with the desktop app and the headless
daemon, see the [enrollment lab](../examples/enrollment/README.md).

## Identity model

A device's identity has two parts, and the controller requires both on every
protected call:

| Part | Held by the daemon | Proves |
| --- | --- | --- |
| Device certificate | Private key generated on the device, certificate signed by the controller's device CA. Used as the TLS client certificate (mTLS). | Which device is calling. The device ID is the UUID in the certificate's DNS SAN `DEVICE_ID.device.agentdesktop.invalid`. |
| OIDC access token | Access and refresh tokens obtained directly from the IdP. Sent as `authorization: Bearer ...` gRPC metadata. | Which user is calling. |

At enrollment the controller records the IdP issuer and subject (`iss`,
`sub`) of the user who enrolled the device. Afterwards, a call is accepted only
when the access token's subject, as reported by the IdP's UserInfo endpoint,
matches the subject recorded for the device named in the certificate. A device
certificate alone, or a valid user token presented with another user's
device certificate, is rejected.

A device enrolled with an [enrollment token](#enrollment-token) has no user:
its certificate alone authenticates it.

Key properties:

- The device private key never leaves the workstation. The daemon sends only a
  certificate signing request (CSR).
- The daemon is an OIDC public client. It talks to the IdP's token endpoint
  directly. The controller never sees the PKCE verifier or the authorization
  code, and never holds the user's refresh token.
- The user signs in before the device is enrolled. The controller keeps no
  state for a sign-in in progress: it publishes read-only login settings, and
  creates a device only when it is given valid tokens for a user. The daemon
  generates `state`, `nonce`, and the PKCE values, builds the authorization
  URL, and checks the callback; the controller validates the tokens.
- A browser sign-in is bound to the device key: the `nonce` is a hash of the
  key's public key, and the controller requires the ID token to carry the
  hash of the key in the CSR. Tokens from another sign-in, or from a refresh
  grant, cannot enroll a device.

## Sequence

```mermaid
sequenceDiagram
    actor User
    box Workstation
        participant App as Desktop app
        participant Browser
        participant Daemon
        participant Tool as AI tool
    end
    participant Controller
    participant IdP as OIDC provider

    Note over Daemon: Startup. Load identity.json and secrets from the OS secret store. If none exist, start enrolling at once, without waiting for a user.

    rect rgba(128, 35, 195, 0.08)
    Note over User,IdP: Enrollment
    Daemon->>Controller: GetLoginConfiguration over server-auth TLS
    Controller-->>Daemon: issuer, endpoints, client_id, redirect_uri, scopes
    Note over Controller: Read-only. No enrollment state is stored.
    Daemon->>Daemon: Generate device key pair and CSR (kept local until sign-in completes)
    alt Browser flow (default)
        Daemon->>Daemon: Generate PKCE verifier and S256 challenge, state. nonce = SHA-256 of device public key. Build authorization_url
        Daemon->>Daemon: Listen on loopback redirect_uri (default 127.0.0.1:51327)
        Daemon->>Daemon: Publish authorization_url on GET /v1/enrollment and wait up to 10 min
        alt Daemon runs in system mode (normal install)
            Note over Daemon: Does not open a browser. It runs as root, outside the user's session.
            User->>App: Sign in
            App->>Daemon: GET /v1/enrollment
            Daemon-->>App: authorization_url
            App->>Browser: Open authorization_url
        else Daemon runs in user mode (--user, development)
            Daemon->>Browser: Open the local sign-in page
            User->>Browser: Continue to sign in
        end
        Browser->>IdP: Authorization request (scope openid profile email offline_access, state, nonce, PKCE challenge)
        User->>IdP: Authenticate
        IdP-->>Browser: Redirect to loopback callback with code and state
        Browser->>Daemon: GET /callback?code=...&state=...
        Daemon->>Daemon: Check state matches
        Daemon->>IdP: Token request (authorization_code, code_verifier, client_id)
        IdP-->>Daemon: access_token, id_token, refresh_token
        Daemon->>Daemon: Check ID token nonce matches
    else Device authorization flow (deviceAuthorization true)
        Daemon->>IdP: Device authorization request (client_id, scope)
        IdP-->>Daemon: device_code, user_code, verification_uri, interval, expires_in
        Daemon-->>User: Show verification URL and user code (app, CLI, logs)
        loop Every interval until approved or expired
            Daemon->>IdP: Token request (device_code grant)
            IdP-->>Daemon: authorization_pending or slow_down
        end
        User->>IdP: Open verification URL on any device, enter code, authenticate
        Daemon->>IdP: Token request (device_code grant)
        IdP-->>Daemon: access_token, id_token, refresh_token
    end
    Daemon->>Controller: EnrollDevice(hostname, CSR, id_token) with Bearer access_token
    Controller->>Controller: Verify CSR signature
    Controller->>IdP: Fetch JWKS if the ID token key ID is unknown
    Controller->>Controller: Verify ID token signature, iss, aud, exp, and sub
    Controller->>Controller: Require nonce equal to the hash of the CSR public key (no nonce only if the IdP offers device authorization)
    Controller->>IdP: UserInfo with access_token
    IdP-->>Controller: sub
    Controller->>Controller: Require UserInfo sub equal to ID token sub
    Controller->>Controller: device_id from issuer, subject, and CSR. Return the stored result if it exists
    Controller->>Controller: Otherwise sign CSR with device CA (30 days, client auth)
    Controller->>Controller: Store device and enrollment receipt with hostname, issuer, subject, IdP claims
    Controller-->>Daemon: device_id, certificate chain, expiry
    Daemon->>Daemon: Save certificate to identity.json and the session to session.json. Save private key and tokens to the secret store
    end

    rect rgba(36, 120, 200, 0.08)
    Note over Daemon,IdP: Each controller session
    opt Access token expires within 2 min
        Daemon->>IdP: Token request (refresh_token grant)
        IdP-->>Daemon: New access_token (and rotated refresh_token)
    end
    opt Device certificate expires within 24 h
        Daemon->>Controller: RenewDeviceCertificate(CSR from the same key) over mTLS with Bearer token
        Controller->>IdP: UserInfo with access_token
        Controller-->>Daemon: New certificate (30 days)
    end
    Daemon->>Controller: Connect stream over mTLS with Bearer access_token
    Controller->>Controller: Read device_id from client certificate SAN
    Controller->>IdP: UserInfo with access_token
    IdP-->>Controller: sub
    Controller->>Controller: Require issuer and sub equal to the enrolled user
    Controller-->>Daemon: DaemonConfig (current revision)
    Daemon->>Controller: Hello (device_id must match the certificate)
    Daemon->>Controller: Inventory
    Daemon->>Daemon: Apply configuration to managed tools
    Daemon->>Controller: ConfigStatus
    par Stream traffic
        loop Every heartbeat interval
            Daemon->>Controller: Heartbeat
        end
    and Controller revalidation
        loop Every 5 min
            Controller->>IdP: UserInfo with the stream's access_token
            alt Token rejected or subject changed
                Controller-->>Daemon: Close stream (Unauthenticated or PermissionDenied)
            else IdP unavailable
                Controller->>Controller: Keep stream open
            end
        end
    and Policy updates
        Controller-->>Daemon: DaemonConfig (new revision)
        Daemon->>Controller: ConfigStatus
    end
    Daemon->>Daemon: 60 s before access token expiry, close stream and start a new session
    end

    rect rgba(30, 150, 90, 0.08)
    Note over Tool,Controller: Gateway credential (llmGateway.authentication controllerJwt)
    Tool->>Daemon: Credential helper or LLM proxy asks for a credential for client_id
    alt Cached credential (at most 60 s, not within 30 s of expiry)
        Daemon-->>Tool: Cached JWT
    else
        Daemon->>Daemon: Refresh OIDC access token if needed
        Daemon->>Controller: GetLlmGatewayCredential(client_id) over mTLS with Bearer token
        Controller->>IdP: UserInfo with access_token
        Controller->>Controller: Check client_id is in allowedClientIds
        Controller->>Controller: Sign JWT (sub user, act.sub device_id, client_id, aud, email, IdP claims)
        Controller-->>Daemon: JWT and expiry (default lifetime 5 min)
        Daemon-->>Tool: JWT
    end
    Note over Tool,Controller: The tool sends the JWT to the LLM gateway, which verifies it with the controller JWKS at /.well-known/jwks.json
    end

    rect rgba(200, 80, 40, 0.08)
    Note over User,App: Logout
    User->>App: Log out
    App->>Daemon: POST /v1/logout
    Daemon->>Daemon: Delete identity.json, session.json, device key, and OIDC tokens. Stop enforcing the controller configuration
    Daemon->>Daemon: Return to enrollment
    end
```

## Enrollment

The daemon enrolls when it starts without a stored identity, or after it has
discarded one (see [Failure handling](#failure-handling)). It starts sign-in at
once, without waiting for a user to ask, but the controller records nothing
until the user has signed in: an attempt that nobody completes times out
after 10 minutes, and the daemon starts a new one after a retry delay of up to
60 seconds, with a new URL each time. While enrollment is
in progress, the daemon publishes its state on the local API at
`GET /v1/enrollment` (`notConfigured`, `starting`, `awaitingAuthentication`,
`enrolling`, `enrolled`, `failed`), together with the sign-in URL and, for
device authorization, the user code. The desktop app and
`agentdesktop enrollment` read this endpoint.

### Browser flow

The default flow is the OAuth 2.0 authorization code grant with PKCE for a
native app (RFC 8252):

1. `GetLoginConfiguration` returns the IdP issuer, authorization and token
   endpoints, client ID, `redirect_uri`, and scopes
   (`openid profile email offline_access`), taken from the IdP's discovery
   document. The daemon has no client certificate yet, so this call uses
   server-authenticated TLS only. The call is read-only: the controller stores
   nothing.
2. The daemon generates the device key pair and a CSR for it. The key stays
   on the workstation, and nothing is sent to the controller yet. The daemon
   also generates a PKCE verifier and challenge and `state`, sets `nonce` to
   the base64url SHA-256 of the key's DER SubjectPublicKeyInfo, and builds the
   authorization URL.
3. The daemon serves a small HTTP server on the loopback `redirect_uri`
   (default `http://127.0.0.1:51327/callback`) and publishes the
   authorization URL on `/v1/enrollment`. How the browser gets there depends
   on how the daemon runs:
   - **In system mode** (the normal install: LaunchDaemon, Windows service,
     systemd; also `sudo agentdesktop daemon` from a terminal), the daemon
     runs as root and does not open a browser. Such an attempt would not
     simply fail: on macOS, `open` run by root starts Safari on the daemon's
     landing page instead of the user's browser. The user clicks sign-in in
     the desktop app, which reads the URL from `/v1/enrollment` and opens it
     in the user's browser. The browser goes straight to the IdP.
   - **In user mode** (`--user`, development), the daemon opens the browser
     on its own landing page, and **Continue to sign in** redirects to the
     IdP. If sign-in times out, enrollment retries without opening another
     tab. The landing page's button uses the current sign-in URL when a retry
     is ready; the desktop app can also open the current URL. A failure before
     the browser opens does not prevent a later attempt from opening it.

   `agentdesktop enrollment` prints the same URL.
4. After the user authenticates, the IdP redirects to the loopback callback.
   The daemon rejects the callback unless `state` matches, then exchanges the
   code and PKCE verifier at the IdP token endpoint, and requires the ID
   token's `nonce` to match the one it sent. The callback times out after 10
   minutes.
5. `EnrollDevice` sends the hostname, the CSR, and the ID token, with the
   access token as a bearer credential.

### Device authorization flow

For hosts without a local browser, set `deviceAuthorization: true` in the
daemon's controller connection. The IdP must advertise a
`device_authorization_endpoint`. This follows RFC 8628:

1. After `GetLoginConfiguration`, the daemon requests a device grant from the
   IdP's `device_authorization_endpoint` itself and receives the
   `device_code`, `user_code`, and verification URL. The daemon must be able
   to reach this endpoint as well as the token endpoint.
2. The daemon logs the verification URL and user code and publishes them on
   `/v1/enrollment`. The user approves the request from any device.
3. The daemon polls the IdP token endpoint at the returned interval, adding
   5 seconds on each `slow_down`, until it receives tokens or the code
   expires.
4. The daemon calls `EnrollDevice` as in the browser flow. RFC 8628 has no
   nonce, so these tokens are not bound to the device key. The controller
   accepts tokens without a nonce only when the IdP advertises a device
   authorization endpoint.

### Enrollment token

A device management system can enroll devices with no user involved. The
operator signs a token once, the controller trusts the operator's public key,
and every device receives the same token file. Token enrollment works
alongside sign-in, not instead of it: the controller still requires its
`oidc` section.

The token is a JWT signed with an algorithm of the issuer's key type: ES256
or ES384 for an ECDSA P-256 or P-384 key, EdDSA for an Ed25519 key, and
RS256, RS384, RS512, PS256, PS384, or PS512 for an RSA key of at least 2048
bits. Its claims are:

| Claim | Meaning |
| --- | --- |
| `iss` | The issuer's `name` in the controller configuration. |
| `aud` | The controller's `enrollmentTokens.audience`. |
| `jti` | The token's ID, used to revoke it. |
| `iat` | When the token was issued. |
| `exp`, `nbf` | Optional. Checked when present. |

The token can carry any other claims, for example a team or a department:

```json
{
  "iss": "mdm",
  "aud": "agentdesktop-fleet",
  "jti": "engineering-2026-12",
  "iat": 1797465600,
  "department": "Engineering"
}
```

The controller stores every claim of the verified token with the device and
shows them in the device view. They describe every device that enrolls with
the token, so a token with its own claims is needed for each group of
devices. The claims are stored once, at enrollment: signing a new token or
revoking the old one does not change the claims of devices that already
enrolled. To give a device other claims, enroll it again with another token.
Devices enrolled before the controller kept the claims have none stored.

The controller lists the issuers it trusts:

```yaml
enrollmentTokens:
  audience: agentdesktop-fleet
  issuers:
    - name: mdm
      publicKeyPath: enrollment/mdm.pub.pem
      revokedIds: []
```

An issuer can have several keys instead, for example while rotating its
signing key. List them in `publicKeys` in place of `publicKeyPath`:

```yaml
    - name: mdm
      publicKeys:
        - path: enrollment/mdm-2026.pub.pem
        - path: enrollment/mdm-2027.pub.pem
```

A token is accepted when any of the keys verifies it. To require tokens to
name their key, give every key an `id`; each token must then carry that ID in
its `kid` header, and only that key is tried. To rotate a key, add the new
key, switch the device management system to tokens signed with it, and then
remove the old key. Devices that already enrolled are not affected, because
after enrollment a device authenticates with its certificate, not the token.

The daemon reads the token from a file that only it can read:

```yaml
controller:
  address: https://controller.example.com
  caCertificatePath: /etc/agentdesktop/ca.pem
  enrollmentTokenPath: /etc/agentdesktop/enrollment-token
```

Anyone who can read the token can enroll devices, so restrict the file to the
daemon's user: mode `0600` on macOS and Linux, SYSTEM and Administrators on
Windows. On macOS and Linux the daemon logs a warning when other users can
access it.

With `enrollmentTokenPath` set, the daemon skips `GetLoginConfiguration` and
sign-in. It generates the device key and calls `EnrollDevice` with the token
instead of an ID token, and sends no access token. The controller verifies the
CSR and the token, derives the device UUID from the token's issuer, its ID,
and the CSR, and stores the issuer, ID and claims with the device. One token enrolls
any number of devices.

Afterwards the device calls `Connect`, `RenewDeviceCertificate`, and
`GetDeviceUsage` with its certificate alone. `GetLlmGatewayCredential` fails
with `FAILED_PRECONDITION`, because the credential carries a user's identity
and no user has signed in. See
[Signing in on a token-enrolled device](#signing-in-on-a-token-enrolled-device).

To revoke a token, add its `jti` to the issuer's `revokedIds` and restart the
controller. The token no longer enrolls devices, and the devices it enrolled
are rejected as `PermissionDenied`. Because the controller still knows these
devices, they keep their identity and retry, so taking the `jti` out of
`revokedIds` again brings them back under the same device IDs. Removing the
issuer, or `enrollmentTokens` altogether, does the same to every device the
issuer enrolled. To move devices to a new token instead, replace their token
file: a daemon whose token is rejected enrolls again when the file no longer
holds the token it enrolled with. The daemon stores only a SHA-256 of that
token, never the token itself.

`exp` and `revokedIds` do different things:

| | New enrollments | Devices already enrolled |
| --- | --- | --- |
| Token past its `exp` | Rejected | Keep working |
| Token's `jti` in `revokedIds` | Rejected | Rejected as `PermissionDenied` |

Give tokens an `exp` and mint a replacement before it passes. That limits how
long a copied token is useful without touching the devices it enrolled. Use
`revokedIds` when a token leaked and the devices it enrolled cannot be trusted
either.

Until it expires or is revoked, anyone holding a leaked token can enroll
devices. Such a device receives the fleet's daemon configuration and can
report inventory, telemetry, and usage. It gets no LLM gateway credential,
which needs a signed-in user. To see which devices a token enrolled, search
the controller's device list for its ID.

Deleting a token-enrolled device in the controller UI removes its record but
does not keep the device out. The controller rejects the device's next
`Connect` as an unknown device, so the daemon discards its identity and
enrolls again with the same token, under a new device ID. To remove one device,
first delete the token file on the device (or uninstall the daemon), then
delete the device in the controller UI. Revoking the token's `jti` cuts off
every device it enrolled.

### Signing in on a token-enrolled device

A user can sign in on a device after it enrolled with a token. This gives the
device a user, which is what `GetLlmGatewayCredential` needs. The device keeps
its identity: signing in does not enroll it again, and its device ID and
certificate do not change.

`POST /v1/login` on the local API starts the sign-in and returns the URL
where the user signs in. The desktop app's status page has a "Sign in" action
for it, and `agentdesktop sign-in` does the same from a terminal. The daemon uses the same flow as
for enrollment, the browser flow or, with `deviceAuthorization: true`, the
device authorization flow. `GET /v1/enrollment` keeps reporting `enrolled`
and adds a `user` field: `signedOut`, `awaitingAuthentication` (with the
sign-in URL and, for device authorization, the user code), or `signedIn`.

After the user has signed in, the daemon calls `AttachUser` with the ID token,
over mTLS with the access token as Bearer. The controller:

1. Requires the device to be enrolled with a token that it still accepts.
2. Validates the ID token and the access token as it does for `EnrollDevice`.
   The nonce of a browser sign-in must be the base64url SHA-256 of the
   SubjectPublicKeyInfo in the device's certificate, which ties the sign-in to
   this device.
3. Stores the IdP issuer, the subject, and the ID token's claims with the
   device, replacing a user who signed in before. Shared devices have one
   device record and the user who signed in last.

The daemon stores the user's session as it does on any device (see
[Local storage](#local-storage)), apart from the device identity. It sends
the access token only on
`GetLlmGatewayCredential`, which the controller checks against the signed-in
user: `PERMISSION_DENIED` for another user, and `UNAUTHENTICATED` when the
IdP rejects the token. `Connect`, `RenewDeviceCertificate`, and
`GetDeviceUsage` still take the certificate alone, so the device keeps
reporting when the user's session ends.

`POST /v1/logout` (`agentdesktop sign-out`) on a token-enrolled device signs
the user out and keeps the device enrolled. The daemon deletes the user's
session and calls `DetachUser`, which clears the user at the controller. If the
controller cannot be reached, it keeps naming the user on the device until the
next sign-in or sign-out, but it issues no gateway credential, because that
takes the user's access token.

When the IdP rejects the user's refresh token, the session ends the same way:
the daemon deletes it and calls `DetachUser`, and gateway credential requests
fail until the user signs in again. `DetachUser` takes the device certificate
alone, because the device is the principal and clearing its user only removes
access; after a rejected refresh there is no access token left to send.

### Controller validation

On `EnrollDevice` the controller:

1. Verifies the CSR signature, which proves the caller holds the device key.
2. Verifies the ID token signature against the IdP's JWKS. An unknown key ID
   triggers one JWKS refresh, rate limited to once every 30 seconds.
3. Validates `iss`, `aud` (the configured client ID), `exp`, and `sub`, and
   requires `nonce` to equal the base64url SHA-256 of the CSR's
   SubjectPublicKeyInfo. This ties the sign-in to the key without the
   controller storing anything: a token from a refresh grant (which should
   carry no nonce, or else the original one) or from a sign-in for another
   key is rejected. A token without a nonce is accepted only when the IdP
   advertises device authorization, because that grant cannot carry one.
4. Calls the IdP's UserInfo endpoint with the access token and requires its
   `sub` to equal the ID token's `sub`. This binds the access token, which the
   daemon will present on every later call, to the validated ID token.
5. Derives the device UUID from the issuer, subject, and CSR. If a device
   with that ID was already enrolled, it returns the stored result, so a
   daemon that lost the response and retries with the same CSR gets the same
   device and certificate, including after a controller restart.
6. Otherwise signs the CSR with the device CA. The certificate is valid for
   30 days, allows only client authentication, and carries the device ID in
   its SAN.
7. Stores the device with its hostname, the IdP issuer and subject, and the
   ID token's claims, together with an enrollment receipt (the response, with
   the public certificate only) in one transaction. The receipt is deleted
   with the device. The claims are later copied into gateway credentials.

When the IdP cannot be reached or fails (a UserInfo or JWKS request that does
not end in 401 or 403, or a JWKS refresh held back by the rate limit), the
controller returns `UNAVAILABLE`. The daemon retries with the same CSR and
tokens until the access token expires, so the user does not sign in again.

### Local storage

The daemon keeps the device identity and the session of the user signed in
on the device apart, in its state directory:

- `identity.json` holds the device ID, the certificate and its expiry, and
  how the device enrolled (a user's sign-in or an enrollment token, with the
  token's SHA-256).
- `session.json` holds the session's ID, token endpoint, and client ID, and
  the local account that owns the session (see
  [Local API access](#local-api-access)).

The device private key and the OIDC tokens are kept in the platform secret
store, keyed by device ID. If the stored identity cannot be read, for example
after the app's code signature changed, the daemon discards it and enrolls
again. A session that cannot be read ends like one whose refresh token the
IdP rejects.

Every device goes through the same session lifecycle: sign-in, refresh, and
sign-out. How the device enrolled decides only what the session is for. On a
device a user enrolled, every controller call carries the session's access
token, and the device's enrollment ends with the session. On a device enrolled
with an enrollment token, only `GetLlmGatewayCredential` carries it, and the
device stays enrolled when the session ends.

An `identity.json` written by an earlier version, which held the session's
token endpoint and client ID itself, is rewritten on first load, and the
session moves to `session.json`. An earlier version cannot read the new
`identity.json`; after a downgrade the device enrolls again.

### Local API access

Agent Desktop targets single-user devices: the device has one user, whose
session every local tool uses. The local API (a Unix socket, or a named
pipe on Windows) is open to the device's local users: the system daemon's
socket to the `agentdesktop` group or the `sudo` user, its pipe to
interactive users. Using one device from several local accounts is not
supported. On a computer that has them anyway, the daemon keeps one account
from using or ending another's session, so the setup fails loudly rather
than silently mixing accounts:

- The daemon identifies the local account behind each connection: the
  peer's user ID on a Unix socket, on Windows the account the client opened
  the pipe with. A connection whose account cannot be identified is
  refused.
- The account that started the sign-in (`POST /v1/login`) that completed
  owns the session, and `session.json` records it. While a user is signed
  in, only the owner or an administrator may sign in, sign out
  (`/v1/logout`), get gateway credentials (`/v1/llm-gateway/credential`,
  `/v1/llm-gateway/login`), send telemetry, or change the program choice.
  Other accounts get HTTP 403, and `GET /v1/enrollment` tells them that
  another account is signed in (`anotherLocalAccount`). The desktop app
  then offers neither sign-in nor sign-out.
- Administrators are root on macOS and Linux (membership in an admin group
  is not enough), and SYSTEM or an elevated administrator on Windows (a
  non-elevated administrator is not). They pass every check, but signing
  in does not make them the owner.
- A session without a recorded owner, from an earlier version, from a user
  who signed in to enroll the device (the daemon starts that sign-in
  itself), or from an administrator's sign-in, belongs to the first account
  other than an administrator to use one of these endpoints.
- While nobody is signed in, every account may use the local API, as
  before. A pending sign-in's URL and user code are shown only to the
  account that started it, so no one else can complete it for that
  account.
- Clients check that the daemon serves the endpoint: the socket's peer
  must be root or the client's own account, and the pipe must be owned by
  SYSTEM or the client's own account. Users may read and write the system
  daemon's pipe, but not create instances of it. A user-mode daemon on
  Windows serves the same pipe, open only to its own account, so a second
  account's user-mode daemon does not start.
- Any account can create the pipe `\\.\pipe\agentdesktop` while the daemon
  is not running, for example during an upgrade or a service restart. The
  daemon then does not start, and its error names the pipe's owner when it
  can; clients refuse the pipe. The device is unmanaged until the process
  holding the pipe stops.

Reading, discovery, usage, and configuration endpoints stay open to every
account that can reach the local API. The checks keep accounts apart; they
do not protect an account from programs running as that same account, and
they do not cover the gateway's own OIDC sign-in (`authentication.type:
oidc`), which belongs to whoever is using the device.

## Controller sessions

After enrollment, the daemon runs a loop of controller sessions. Before each
session it:

- Refreshes the OIDC access token with the refresh token when it expires
  within 2 minutes. The refresh goes straight to the IdP, and a rotated
  refresh token is saved immediately. Refreshes are serialized, so the session
  and concurrent credential requests do not race on a rotating refresh token.
- Renews the device certificate when it expires within 24 hours.
  `RenewDeviceCertificate` is an authenticated call with a CSR for the same
  key, and returns a new 30-day certificate. A failed renewal is logged and
  the current certificate is kept.

The session itself is the bidirectional `Connect` stream:

- The controller authenticates the stream as described in
  [Identity model](#identity-model). It then pushes the current
  `DaemonConfig` and pushes every later revision.
- The daemon sends `Hello`, which must name the same device as the
  certificate, then `Inventory`, periodic `Heartbeat` messages,
  `ConfigStatus` after each apply, and opt-in `TelemetryEvent` messages.
- The bearer token is fixed for the life of the stream, so the controller
  re-checks it with UserInfo every 5 minutes. It closes the stream if the IdP
  rejects the token or reports a different subject, for example after the
  user is disabled or their session is revoked at the IdP. If the IdP is
  unreachable, the stream is kept.
- The daemon ends the stream 60 seconds before the access token expires and
  starts a new session with a refreshed token. Every reconnect re-applies the
  controller's configuration.

Every other authenticated RPC (`RenewDeviceCertificate`,
`GetLlmGatewayCredential`, `GetDeviceUsage`) performs the same certificate
plus UserInfo check, so the IdP sees one UserInfo call per protected request.

### What the controller knows about a device

Some of what the controller stores about a device it checks itself, and some
the device reports:

| Attribute | Source | As trustworthy as |
| --- | --- | --- |
| Device ID | The device certificate, signed by the controller's device CA | The device key, which stays on the device |
| Enrolled user (user-enrolled device) | The IdP, checked at enrollment and on every authenticated call | The IdP |
| Signed-in user (token-enrolled device) | The IdP at `AttachUser`; rechecked for `GetLlmGatewayCredential`, not for `Connect`, certificate renewal or usage | The IdP at sign-in; the stored association does not prove a currently valid session |
| Enrollment token issuer, ID and claims | The token, checked against `enrollmentTokens` at enrollment | Whoever can sign tokens for that issuer, and whoever can read a token: anyone who can read one can enroll a device with its claims |
| Hostname | `Hello` | The device's hostname: anyone who can rename the device can change it |
| Labels | `Hello`, from `controller.labels` in the local configuration file | The local configuration file |
| OS, architecture, agent version | `Hello` | The daemon binary |

The daemon reads `controller.labels` at startup and sends them in every
`Hello`, so a change takes effect when the daemon restarts. The controller
checks only that they are within the limits documented in the
[daemon configuration reference](../schema/daemon-config.md); a device that
sends labels outside them has its stream closed with `InvalidArgument`. A
daemon that predates labels sends none.

Labels and hostnames are only as trustworthy as the people who can change
them. With a system-mode daemon whose configuration file is owned by a device
management system, and users without administrator rights, labels are as
trustworthy as the device management system. If users have administrator
rights, or the daemon runs in user mode with a configuration file the user
owns, the user can set any label and hostname. On such devices, do not rely
on labels or hostnames for anything that relaxes policy or grants access; use
what the controller checks itself: the device ID, the user, or the enrollment
token.

## Gateway credentials

When the gateway is configured with `authentication.type: controllerJwt`,
managed tools obtain short-lived gateway credentials through the daemon:

1. A tool runs its configured credential helper (`agentdesktop credential
   --client-id ...`) or sends its request through the daemon's local LLM
   proxy. Either way, the daemon's local API receives the request. The local
   API authenticates the local account (see
   [Local API access](#local-api-access)), not the calling process, so
   `client_id` is an assertion used for policy and attribution.
2. The daemon refreshes the OIDC access token if needed and calls
   `GetLlmGatewayCredential`.
3. The controller authenticates the device and user, checks that `client_id`
   is in `allowedClientIds`, and signs a JWT with:
   - `iss`: the controller's configured issuer
   - `sub`: the enrolled user's IdP subject
   - `aud`: the configured audience
   - `act.sub`: the device ID
   - `client_id`, `email`, `email_verified`, and the stored IdP claims
   - `billing: subscription` when the request is billed to a model provider
     subscription
4. The daemon caches the JWT for at most 60 seconds per client ID, never
   within 30 seconds of its expiry, and never across logout or re-enrollment.
5. The gateway verifies the JWT with the controller's public keys, served at
   `/.well-known/jwks.json` only by the gateway listener (`gatewayListener`;
   plain HTTP, or HTTPS with the controller certificate). The fleet and
   management listeners do not serve them.

With `authentication.type: oidc`, the controller is not involved. The daemon
signs the user in to the gateway's own OIDC client, using the browser or
device authorization flow, and stores those tokens separately from the
device identity.

For gateway browser sign-in, an unanswered callback times out after ten
minutes, but later credential requests do not automatically open more tabs.
The daemon prints the sign-in URL on each attempt; users can open it manually
if they closed the original tab. Browser prompts are tracked separately per
credential store and gateway issuer/client. A completed sign-in or a daemon
restart permits another automatic prompt.

Gateway token refresh failures only trigger sign-in when the token endpoint
rejects the credentials (HTTP 400, 401, or 403). Network failures, timeouts,
server errors, and malformed responses fail the credential request without
opening a browser or replacing the stored tokens, allowing refresh to
succeed when the provider recovers.

## Failure handling

| Condition | Daemon behavior |
| --- | --- |
| Enrollment fails (IdP error, state mismatch, timeout, controller rejects) | Retry with backoff. Status returns to `starting`. A daemon with an enrollment token never falls back to sign-in. |
| IdP rejects the refresh token | Delete the local identity and enroll again. The app reports the session as expired. |
| Token refresh fails because of the network or an IdP outage | Keep the identity and retry with backoff. |
| Controller returns `Unauthenticated` on the `Connect` stream, at open or later (unknown device certificate, or the IdP rejects the access token) | Delete the local identity and enroll again. A daemon with an enrollment token enrolls again with the token file. |
| Controller returns `PermissionDenied` to a token-enrolled device (its token was revoked or its issuer removed) | Keep the identity and reconnect with backoff. The app reports the token as no longer accepted. If the token file has changed since the device enrolled, delete the identity and enroll again with the new token. |
| Controller returns another error, such as `PermissionDenied` (subject mismatch) or `Unavailable` (IdP unreachable at open), or the stream closes | Keep the identity and reconnect with backoff. |
| Certificate renewal fails | Keep the current certificate and try again before the next session. |
| On a token-enrolled device, the IdP rejects the signed-in user's refresh token | Sign the user out, tell the controller (`DetachUser`, best effort), and keep the identity. Gateway credential requests fail until the user signs in again. |

## Logout and revocation

Logging out from the desktop app (`POST /v1/logout` on the local API) is
local only. The daemon deletes `identity.json`, the device private key, and
the OIDC tokens, stops enforcing the controller's configuration, and returns
to enrollment. Files it already wrote for managed tools stay until the next
configuration is applied.

Logout does not notify the controller, and the device record is kept. Gateway
JWTs that were already issued remain valid at the gateway until they expire
(5 minutes by default).

On a device that enrolled with a token, logging out signs out the user and
keeps the device enrolled (see
[Signing in on a token-enrolled device](#signing-in-on-a-token-enrolled-device)).

To cut off a user centrally, disable the user or revoke their session at the
IdP. The controller rejects the next authenticated call and closes open
streams within 5 minutes. A daemon whose stream is closed as
`Unauthenticated`, or whose refresh token is rejected, discards its identity
and must enroll again.
