# Controller Configuration Schema

|Field|Type|Description|
|-|-|-|
|`adminListener`|object|Listener for the controller management UI and API.|
|`adminListener.access`|object|Management authentication, separate from device enrollment. Defaults to local-only access.|
|`adminListener.access.mode`|enum|Unauthenticated access restricted to an IPv4 or IPv6 loopback listener.<br>Possible values: `local`.|
|`adminListener.access.mode`|enum|Possible values: `authenticated`.|
|`adminListener.access.provider`|object|Settings owned and validated by the compiled-in authentication extension.<br>Relative paths inside it are resolved from the controller configuration directory.|
|`adminListener.access.publicUrl`|string|Exact external HTTPS origin, without a path other than `/`.|
|`adminListener.access.transport`|object|How HTTPS reaches the management listener.|
|`adminListener.access.transport.mode`|enum|HTTPS terminates at a trusted proxy; the plaintext listener must not be public.<br>Possible values: `proxy`.|
|`adminListener.access.transport.certificate`|string|PEM certificate chain. Relative paths are resolved from the configuration directory.|
|`adminListener.access.transport.key`|string|PEM private key. Relative paths are resolved from the configuration directory.|
|`adminListener.access.transport.mode`|enum|Possible values: `tls`.|
|`adminListener.limits`|object|Connection limits on the management listener.|
|`adminListener.limits.connectionsPerAddress`|integer|Open management connections allowed from one client address: an IPv4 address, or an IPv6 /64. At the limit, that address's connection idle the longest is closed to admit a new one. Defaults to `256`, the same as `maxConnections`, because behind a proxy or on loopback every connection has the same address.|
|`adminListener.limits.maxConnections`|integer|Open management connections allowed in total. At the limit, the connection idle the longest is closed to admit a new one. Defaults to `256`.|
|`adminListener.listen`|string|Address on which the management listener accepts connections. Defaults to `127.0.0.1:8080`. Local access requires a loopback address.|
|`allowInsecureDev`|boolean|Permit a non-HTTPS OIDC issuer for isolated local development.<br><br>This escape hatch is only appropriate for isolated local development.|
|`audit`|object|Audit log of management actions, permission denials, device enrollment and certificate renewal.|
|`audit.stream`|enum|Where audit records are also written for a SIEM. Defaults to `stdout`.<br><br>`stdout` writes one JSON line per record for a log shipper to forward, and refuses a mutation with `audit_unavailable` when its line cannot be written. `none` writes no stream, so neither the stream nor its limits can refuse a request (a change still rolls back if its completion cannot be stored); a SIEM then gets nothing, and `action.attempted` is not recorded.<br>Possible values: `stdout`, `none`.|
|`daemonConfig`|object|Daemon configuration distributed to enrolled devices.|
|`daemonConfig.assignmentsPath`|string|Path to a watched YAML file that assigns other daemon configurations<br>to devices, by CEL selectors over the device and its user. A device<br>that matches no assignment gets the configuration at `path`.<br><br>Applies to file mode only. Relative paths are resolved from the<br>controller configuration directory; the configuration paths inside<br>the file are resolved from the file's own directory.|
|`daemonConfig.database`|object|Store the fleet configuration in the controller database.|
|`daemonConfig.database.seedPath`|string|YAML file imported once when the revision table is empty.<br><br>Relative paths are resolved from the controller configuration directory.|
|`daemonConfig.path`|string|Path to the watched YAML configuration distributed to enrolled devices.<br><br>Relative paths are resolved from the controller configuration directory.<br>Valid file changes are published to connected devices automatically.|
|`daemonConfig.revision`|integer|Monotonically increasing revision assigned to the daemon configuration.<br><br>Applies to file mode only. Older configurations that omit it start at 1.|
|`databaseUrl`|string|SQLite or PostgreSQL URL used for controller state.|
|`enrollmentTokens`|object|Unattended device enrollment with operator-signed tokens. Disabled when unset.|
|`enrollmentTokens.audience`|string|Audience (`aud`) every enrollment token must carry.|
|`enrollmentTokens.issuers`|[]object|Token issuers the controller trusts.|
|`enrollmentTokens.issuers[].name`|string|Issuer (`iss`) of the tokens this issuer's keys verify.|
|`enrollmentTokens.issuers[].publicKeyPath`|string|Path to the PEM-encoded public key: ECDSA P-256 or P-384, Ed25519, or<br>RSA of at least 2048 bits. Tokens must be signed with an algorithm of<br>the key's type. Set this or `publicKeys`, not both.<br><br>Relative paths are resolved from the controller configuration directory.|
|`enrollmentTokens.issuers[].publicKeys`|[]object|Several public keys, for example an old and a new one while rotating<br>keys. Set this or `publicKeyPath`, not both.<br><br>Give every key an `id` to require tokens to name their key in the<br>`kid` header, or give none to accept a token that any key verifies.|
|`enrollmentTokens.issuers[].publicKeys[].id`|string|Key ID that tokens signed with this key carry in their `kid` header.|
|`enrollmentTokens.issuers[].publicKeys[].path`|string|Path to the PEM-encoded public key, of the same types as<br>`publicKeyPath`.<br><br>Relative paths are resolved from the controller configuration directory.|
|`enrollmentTokens.issuers[].revokedIds`|[]string|Token IDs (`jti`) that are no longer accepted. Devices enrolled with<br>one of them are rejected as well.|
|`fleetListener`|object|Listener for the device-facing gRPC fleet API.|
|`fleetListener.limits`|object|Limits on the fleet API that depend on the deployment.|
|`fleetListener.limits.connectionsPerAddress`|integer|Open fleet connections allowed from one client address: an IPv4<br>address, or an IPv6 /64. At the limit, that address's idle connection<br>with the oldest activity is closed to admit a new one; when none is<br>idle, the new one is closed. Raise it when more devices share an address, such as behind a<br>NAT or a load balancer that does not preserve client addresses. Defaults<br>to `4096`.|
|`fleetListener.limits.deviceMessageBurst`|integer|Messages one device may send in a burst on its `Connect` stream, after<br>which it may send one more every `deviceMessageRefill`. Once a device<br>has sent its burst, the controller reads its messages no faster than<br>that, and the device waits to send more. Defaults to `600`.|
|`fleetListener.limits.deviceMessageRefill`|string|Time for a device to get back one message. Defaults to `50ms`.|
|`fleetListener.limits.enrollmentBurst`|integer|Enrollment requests one client address may make in a burst, after which<br>it may make one more every `enrollmentRefill`. Each device sign-in makes<br>at least two: one to read the login configuration and one to enroll.<br>Defaults to `60`.|
|`fleetListener.limits.enrollmentInFlight`|integer|Enrollment requests in progress at once across all clients. Enrollment<br>calls the identity provider. Defaults to `64`.|
|`fleetListener.limits.enrollmentRefill`|string|Time for a client address to get back one enrollment request. Defaults<br>to `1s`.|
|`fleetListener.limits.maxConnections`|integer|Open fleet connections allowed in total. At the limit, the idle<br>connection with the oldest activity (its last request starting or<br>ending, or else its being accepted) is closed to admit a new one; when<br>none is idle, the new one is closed. A connection is idle unless a<br>client with a device certificate has a request or `Connect` stream open<br>on it. Defaults to `50000`.|
|`fleetListener.limits.maxMessageBytes`|integer|Largest message, in bytes, that a device and the controller may send<br>each other. Requests from clients without a device certificate, such as<br>enrollment, stay limited to 64 KiB. Devices accept at most 4 MiB, so<br>raising this only raises what devices may send. Defaults to `4194304`<br>(4 MiB).|
|`fleetListener.listen`|string|Address on which the fleet listener accepts connections. Defaults to `127.0.0.1:8443`; devices on other hosts need a non-loopback address.|
|`gatewayJwt`|object|LLM gateway JWT signing settings.|
|`gatewayJwt.issuer`|string|Issuer claim placed in generated JWTs.|
|`gatewayJwt.keyId`|string|Key identifier placed in generated JWT headers.|
|`gatewayJwt.lifetime`|string|Lifetime of generated JWTs. Defaults to `5m`.|
|`gatewayJwt.privateKey`|string|Path to the PEM-encoded RSA private signing key.<br><br>Relative paths are resolved from the controller configuration directory.|
|`gatewayListener`|object|Listener that LLM gateways use, started when `gatewayJwt` is set. It serves only `/.well-known/jwks.json`, the keys gateways use to verify controller-issued JWTs.<br><br>No other listener serves the keys, so a NetworkPolicy or firewall can allow gateways this port and block the management API, which can read the device inventory and delete devices. Gateways that export usage also need the fleet port.|
|`gatewayListener.limits`|object|Connection limits on the gateway listener.|
|`gatewayListener.limits.connectionsPerAddress`|integer|Open gateway connections allowed from one client address: an IPv4 address, or an IPv6 /64. At the limit, that address's connection idle the longest is closed to admit a new one. Raise it when many gateway replicas share an address. Defaults to `64`.|
|`gatewayListener.limits.maxConnections`|integer|Open gateway connections allowed in total. At the limit, the connection idle the longest is closed to admit a new one. Defaults to `1024`.|
|`gatewayListener.listen`|string|Address on which the gateway listener accepts connections. Defaults to `127.0.0.1:8444`.|
|`gatewayListener.tls`|boolean|Serve HTTPS with the controller certificate from `tls` instead of plain HTTP. Use HTTPS unless gateways reach the listener over loopback or a trusted network: whoever can change the keys a gateway fetches can forge credentials it accepts.|
|`metricsListener`|object|Listener that serves the controller's metrics in the Prometheus text format at `GET /metrics`, over plain HTTP. Not started unless set.<br><br>The metrics count each time a listener's limits refuse, close or slow something (`agentdesktop_limit_hits_total`), and the connections open on each listener (`agentdesktop_connections`). They name no client address or device.|
|`metricsListener.limits`|object|Connection limits on the metrics listener.|
|`metricsListener.limits.connectionsPerAddress`|integer|Open metrics connections allowed from one client address: an IPv4 address, or an IPv6 /64. At the limit, that address's connection idle the longest is closed to admit a new one. Defaults to `64`, the same as `maxConnections`, because behind a proxy every connection has the same address.|
|`metricsListener.limits.maxConnections`|integer|Open metrics connections allowed in total. At the limit, the connection idle the longest is closed to admit a new one. Defaults to `64`.|
|`metricsListener.listen`|string|Address on which the metrics listener accepts connections, such as `0.0.0.0:9464` for a scraper in another pod. The metrics are served over plain HTTP, so bind an address that only the scraper can reach.|
|`oidc`|object|OpenID Connect settings used for device enrollment and authorization.|
|`oidc.clientId`|string|Public OpenID Connect client identifier.|
|`oidc.deviceAuthorization`|boolean|Whether devices may sign in with the OAuth device authorization grant<br>(RFC 8628), when the identity provider offers it.<br><br>That grant cannot carry the `nonce` that binds a browser sign-in to the<br>device key, so while it is allowed the controller also accepts ID tokens<br>without a nonce, such as one obtained with a refresh token. Set to<br>`false` to require every enrollment and sign-in to be bound to the<br>device key; devices then sign in with the browser flow only.<br><br>Recommended: `false`. Leave it `true` only if some devices cannot open<br>a browser, such as servers reached over SSH, and sign in with the<br>daemon's `controller.deviceAuthorization`. It defaults to `true` only<br>so that existing deployments keep working.|
|`oidc.issuer`|string|Exact OpenID Connect issuer URL.|
|`oidc.redirectUri`|string|Redirect URI registered for the native enrollment client.|
|`telemetry`|object|How the controller stores the telemetry events devices send (`telemetry.events` in the daemon configuration).<br><br>With both `deviceRateLimit` and `retention` unset (the default), an enrolled device can store events as fast as its `Connect` stream allows (`fleetListener.limits.deviceMessageBurst` and `deviceMessageRefill`), and they are kept forever, so a device can grow the telemetry table without bound.|
|`telemetry.deviceRateLimit`|object|Telemetry events the controller stores from one device: up to `burst` at once, then one more every `refill`. Events over the limit are dropped, and a warning says how many. Not limited when unset (the default).<br><br>Only events the controller would otherwise store count: those the configuration it sent the device collects. A device's budget survives reconnects, but each controller replica keeps its own: with several replicas, a device that reconnects to another one can store up to that many times the limit.|
|`telemetry.deviceRateLimit.burst`|integer|Telemetry events one device may send in a burst, after which it may send one more every `refill`.|
|`telemetry.deviceRateLimit.refill`|string|Time for a device to get back one telemetry event, such as `1s`.|
|`telemetry.retention`|string|How long the controller keeps a telemetry event after storing it, such as `90days`. An hourly task deletes older events. Kept forever when unset (the default).<br><br>Age counts from when the controller stored the event, not the time the device reported. Events stored before the controller recorded that time count as stored when the controller was upgraded.|
|`tls`|string|TLS identities used by the device-facing fleet API.<br><br>A string selects a directory containing `controller.pem`,<br>`controller-key.pem`, `device-ca.pem`, and `device-ca-key.pem`.|
|`tls.certificate`|string|Path to the PEM-encoded TLS certificate chain.<br><br>Relative paths are resolved from the controller configuration directory.|
|`tls.clientCaCertificate`|string|PEM CA roots used to verify issued device client certificates.|
|`tls.clientCaKey`|string|PEM private key used to issue device certificates from `clientCaCertificate`.<br><br>Enrolled daemons generate their own private key and send a CSR.|
|`tls.key`|string|Path to the PEM-encoded TLS private key.<br><br>Relative paths are resolved from the controller configuration directory.|
|`usage`|object|Token and cost collection from agentgateway access logs.|
|`usage.tokenFile`|string|Path to a file containing the bearer token agentgateway sends with each export. The token must be at least 32 characters.<br><br>Relative paths are resolved from the controller configuration directory.|
