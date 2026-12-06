# xo-server-auth-proxy

A Passport authentication plugin for Xen Orchestra (XO) behind an authenticating
reverse proxy. It accepts a proxy-asserted stable identity, registers the XO
user on first sign-in if XO permits it, and uses XO's normal login and token
flow. It does not validate OIDC tokens and does not provide authorization or
group synchronization.

**Status:** This plugin targets the XO upstream Passport and `registerUser2`
interfaces. It has not been tested with a specific XOA release. Test it on a
non-production instance before deployment, and verify it after XO updates.
Its factory, configuration schema, Passport registration, cleanup and user
registration follow the upstream XO authentication plugins; like the upstream
OIDC plugin, it uses CommonJS without a separate build step.

## Security requirements and limitations

The proxy is the identity authority: anyone able to reach XO from the trusted
peer address can impersonate any user by setting the identity header. An IP
check is defense in depth, **not** proof that a request was authenticated.

- Prevent direct access to every XO HTTP and WebSocket endpoint from users and
  untrusted networks. Only Apache should be able to reach the XO listener.
  Protect the backend connection from interception or modification. On a shared
  host, loopback does not isolate Apache from other local processes; use a
  dedicated network boundary or equivalent isolation.
- Require Apache authentication on all paths, including `/signin/proxy`,
  APIs, downloads, consoles and WebSocket upgrades. Only exclude the OIDC
  callback or other paths when required for the OIDC flow and verified safe.
  Do not expose a bypass around Apache for emergency access.
- Ensure Apache strips client-supplied identity and claim headers before
  injecting authenticated values. Current upstream mod_auth_openidc scrubs the
  configured `OIDCAuthNHeader` and its claim prefix on protected paths; verify
  the behavior of your installed version and complete proxy chain. Avoid an
  empty claim prefix.
- Set XO's `authentication.mergeProvidersUsers = false`. The plugin refuses
  to load or authenticate if it is not explicitly false. A conflicting username
  then fails instead of attaching a proxy identity to an existing account.
  Migrate accounts deliberately; preserve a separately managed administrative
  recovery procedure.
- The header identity must uniquely and permanently identify a person within
  this deployment. Never reassign it. The default mod_auth_openidc `sub@`
  uses the OIDC subject with the issuer appended. For a single IdP, keep its
  issuer, client and subject mapping stable; changing any may produce different
  users. XO user names must also be unique.

**XO and Apache maintain separate sessions.** After sign-in XO issues its own
bearer token. The plugin runs when XO invokes `/signin/proxy`, not on every
request or WebSocket message. XO does not compare an existing token's user to
Apache's current identity. A browser that changes IdP accounts while retaining
an XO token, or an authenticated person possessing someone else's XO token,
may therefore act as the token's XO user. Do not use shared browser profiles
and treat XO tokens as secrets.

On XO 6, this plugin handles XO's `/signout` route: it revokes the current XO
token, clears the token cookie and redirects to the configured Apache logout
URL. This ends the Apache session. Whether the identity-provider session also
ends depends on mod_auth_openidc's and the IdP's logout configuration. On XO 5,
the web client performs logout locally by deleting its cookie, without making
a request to the server. A plugin cannot reliably detect that action or end the
proxy session, so use XO 6 if logout must end the Apache session.

Apache blocks new requests after its session ends, but already authenticated
WebSockets can remain open until disconnected. Configure short XO and proxy
session lifetimes, revoke XO tokens on account removal or compromise, and
terminate active connections as part of incident response.

XO may require its own OTP if it is enabled on the account; this plugin does
not bypass it. To avoid a second prompt, rely on MFA at the IdP and do not
enable XO OTP for those accounts. Confirm that this satisfies your policy.

## Installation

Node.js 18 or later is required. Install from this private repository with
credentials authorized to read it, on the host where XO loads plugins:

```sh
npm install --global 'git+https://github.com/ixs/xo-server-auth-proxy.git'
```

Compare `npm root --global` with XO's `plugins.lookupPaths` and add the
directory if needed. Restart XO. Appliance-managed XOA installations may
overwrite manual changes on upgrade; verify the supported installation and
upgrade procedure for your XOA version.

In XO's configuration file, set the following, merging with any existing
`[authentication]` section:

```toml
[authentication]
mergeProvidersUsers = false
```

Restart XO. Configure and enable `auth-proxy` in XO's plugin settings. Set
`trustedProxyAddress` to the **immediate TCP peer address seen by XO**, not a
browser IP or an `X-Forwarded-For` value. Only a single literal IPv4 or IPv6
address is supported; IPv4-mapped IPv6 connections are matched. Multiple
proxies require a single trusted final hop. Set `proxyLogoutUrl` to the local
mod_auth_openidc logout URL, including an encoded post-logout return URL, for
example `/redirect_uri?logout=https%3A%2F%2Fxo.example.com%2F`. The return URL
must be allowed by your IdP/mod_auth_openidc configuration. The plugin accepts
only a local path to avoid turning the XO logout endpoint into an open
redirect.

Keep the XO default sign-in page while testing. With the proxy protecting the
route, visit `/signin/proxy` and verify the resulting XO user and permissions.
Only after confirming that it works, add:

```toml
[authentication]
mergeProvidersUsers = false
defaultSignInPage = '/signin/proxy'
```

Restart XO. Unauthenticated users are then sent through the strategy without
an XO username/password prompt. Preserve an administrator-accessible recovery
method before changing the default, so a failed plugin does not lock you out.

## Apache mod_auth_openidc

These are fragments, not a complete virtual host. Configure TLS, the OIDC
provider/client, callback, cookies and proxy modules for your installation.
In particular, ensure WebSocket upgrades are proxied on your Apache version.

```apache
OIDCRemoteUserClaim sub@
OIDCAuthNHeader X-Remote-User
OIDCPassClaimsAs headers
OIDCPassAccessToken Off
OIDCPassRefreshToken Off
OIDCRedirectURI https://xo.example.com/redirect_uri

<Location />
    AuthType openid-connect
    Require valid-user
</Location>

ProxyPreserveHost On
ProxyPass        / http://127.0.0.1:8080/ upgrade=websocket
ProxyPassReverse / http://127.0.0.1:8080/
```

`upgrade=websocket` requires a compatible `mod_proxy_http` (Apache 2.4.47 or
later); older installations need an appropriate WebSocket proxy configuration.
The address and port are examples. Configure `OIDCRedirectURI` to match the
logout route used by your installed mod_auth_openidc version; the example
`proxyLogoutUrl` assumes that URI is `/redirect_uri`. Verify
`OIDCAuthNHeader` and request-header scrubbing support on your mod_auth_openidc
version.

`REMOTE_USER` is an Apache request variable, not an automatically forwarded
HTTP header. `OIDCAuthNHeader` explicitly adds `X-Remote-User`, the default
identity header in the plugin. Do not set it from a client-supplied header.
Confirm the protected endpoint receives exactly one authentic identity header
and rejects spoofed variants, without logging tokens or sensitive claims.

By default the XO username is the stable identity itself. To use a friendly
unique claim instead, configure `usernameHeader`, for example
`OIDC_CLAIM_preferred_username`. The claim must exist on every login and must
not be reused across people. If Apache uses `OIDCPassClaimsAs headers
base64url`, set `usernameEncoding` to `base64url`; it applies to the claim
header, not `X-Remote-User`. In plain mode, mod_auth_openidc's default Latin-1
conversion may lose characters outside Latin-1. Claims must be single-valued;
duplicate header fields and comma-containing identity values are rejected.
Do not use a groups header as the username.

XO's `createUserOnFirstSignin` controls provisioning; users created by external
authentication start without permissions. Assign XO permissions explicitly.
This plugin does not sync groups or deactivate users. Disabling an IdP account
must also trigger the session/token and connection revocation described above.

## Development

```sh
npm ci --ignore-scripts
npm test
npm pack --dry-run
```

Tests exercise the strategy through Passport with an HTTP server and a mocked
XO. They do not replace an integration test against Apache and your XO version.

## License

AGPL-3.0-or-later.
