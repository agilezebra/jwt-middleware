# Dynamic JWT Validation Middleware

[![Build](https://github.com/agilezebra/jwt-middleware/actions/workflows/build.yml/badge.svg)](https://github.com/agilezebra/jwt-middleware/actions/workflows/build.yml)
[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=agilezebra_jwt-middleware&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=agilezebra_jwt-middleware)
[![Coverage](https://sonarcloud.io/api/project_badges/measure?project=agilezebra_jwt-middleware&metric=coverage)](https://sonarcloud.io/summary/new_code?id=agilezebra_jwt-middleware)

This is a middleware plugin for [Traefik](https://github.com/traefik/traefik) with the following features:

* Validation of JSON Web Tokens in cookies, headers, and/or query string parameters for access control.
* Dynamic lookup of public keys from the well-known OpenID configuration/jwks of whitelisted issuers.
* Flexible claim checks, including optional wildcards and Go template interpolation.
* Configurable HTTP redirects for unauthorized and forbidden calls for interactive requests.
* gRPC compatibility.

If you find this plugin useful, please consider giving it a star on [GitHub](https://github.com/agilezebra/jwt-middleware).

## Configuration

### Add

1a. Add the plugin to traefik, either in your static traefik config file:

```yaml
experimental:
  plugins:
    jwt:
      moduleName: github.com/agilezebra/jwt-middleware
      version: v1.10.0
```

1b. or with command-line options:

```yaml
command:
  ...
  - "--experimental.plugins.jwt.modulename=github.com/agilezebra/jwt-middleware"
  - "--experimental.plugins.jwt.version=v1.10.0"
```

### Configure

2a. Configure and activate the plugin as a middleware, either in your dynamic traefik config:

```yaml
http:
  middlewares:
    secure-api:
      plugin:
        jwt:
          issuers:
            - https://auth.example.com
          require:
            aud: test.example.com
```

2b. or via Traefik's Kubernetes Middleware CRD:

```yaml
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: secure-api
spec:
  plugin:
    jwt:
      issuers:
        - https://auth.example.com
      require:
        aud: test.example.com
```

Notes:

* If you use the Kubernetes Middleware CRD, you should not use the `@file` suffix in the middleware references below.
* A drawback of using the Kubernetes Middleware CRD is that you cannot use YAML aliases and anchors to keep shared config DRY across middleware definitions, as shown in the [example below](#configuring-api-and-interactive-endpoints-together-effectively).

### Use

3a. Use the middleware in services via docker compose labels:

```yaml
  labels:
    - "traefik.http.routers.my-service.middlewares=secure-api@file"
```

3b. or via Kubernetes Ingress annotations

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: my-service
  annotations:
    traefik.ingress.kubernetes.io/router.middlewares: secure-api@file
...
```

3c. or via Traefik's Kubernetes IngressRoute CRD

```yaml
apiVersion: traefik.io/v1alpha1
kind: IngressRoute
metadata:
  name: my-service
spec:
  routes:
  - middlewares:
    - name: secure-api@file
    ...
```

### Options

The plugin supports the following configuration options.

Name | Description
---- | ----
`issuers` | A list of trusted issuers to fetch keys (JWKS) from. Keys will be prefetched from these issuers on startup (unless `skipPrefetch` is set). If an inbound request presents a token signed with a key (`kid`) that is not known and its `iss` claim matches one of the `issuers`, the plugin will refresh the keys for that issuer. Concurrent requests that trigger a refresh of the same issuer share a single fetch. Set `refetchCooldown` to limit how often an unknown `kid` can trigger a refresh. On each fetch, any keys previously fetched from the issuer that are no longer retrieved will be removed from the issuer's cache. If no key from the token's own issuer matches, the token may still be verified by a key already fetched from any of the middleware's trusted issuers, matched by `kid`, whatever its `iss`. This lets one internal key sign tokens that name several issuers. Set `strictIssuer` if each issuer's keys should only verify tokens that name that issuer. Fetched keys are cached in stores shared within the traefik process between middlewares with the same fetch configuration (the issuer, its `jwks` source, and the `insecureSkipVerify`, `rootCAs` and `fetchTimeout` settings). Middlewares with different fetch configurations don't share keys, so a key the issuer has dropped remains in each one's cache until that cache is refreshed. Sharing means a busy dynamic configuration (e.g. a Kubernetes cluster with frequent changes), which rebuilds middlewares on every update, does not cause the keys to be re-fetched: prefetch is skipped for issuers whose keys are already cached. Keys provided in `secrets` (below) are always per-middleware and take precedence over any fetched keys. fnmatch-style wildcards are supported for `issuers` to accommodate some multitenancy scenarios (e.g. `https://*.example.com`). It is not recommended to use wildcard `issuers` unless you understand the implication that any webserver on your domain could be used to spoof a JWK endpoint and you have full confidence in what is running on all servers within the domain in question. Wildcard issuers are matched against the token's `iss` as text, with `*` and `?` matching any character except `/`. To match a wildcard, the `iss` must not contain `?`, `#`, `@`, a backslash, whitespace or a control character (which rules out a query, fragment or userinfo). An `iss` containing `://` must also parse as a URL with no `:` in its hostname, except within an IPv6 literal, and no IPv6 zone (`%25…`). These rules stop a wildcard from matching an `iss` whose real host differs from the host the pattern appears to trust. An `iss` containing `*` is never trusted, even when it is exactly the text of a configured wildcard issuer. Keys are fetched for any other `iss` only if it exactly equals a configured issuer, but its token can still be validated by a key from `secrets` or `secret`, or (unless `strictIssuer` is set) by a key already fetched from a trusted issuer store. Any issuer's entry may alternatively be a map with `issuer` (the issuer URL, matched against the token's `iss` claim) and `jwks`, containing either a hard-coded JWKS endpoint URL or a raw JWKS JSON document. Both forms skip OpenID Connect discovery and use the normal per-issuer-config shared cache. The first form is required for providers that publish their JWKS at a fixed URL that is different from the issuer URL and do not host an OpenID configuration document (e.g. Firebase App Check). Inline JSON, identified by a leading `{` and validated when the configuration is loaded, is for issuers that distribute their public JWKS out-of-band and have no reachable JWKS URL.
`secret` | A shared HMAC secret or a fixed public key to use for signature validation. A fixed secret may be used in conjunction with `issuers` to combine static and dynamic keys. This can be useful when transitioning from earlier systems or for machine-to-machine tokens signed with internal keys. Note that if a dynamic key is not matched for a presented token's key, but a static secret is configured, the static secret will be tried as a fallback key. If this secret is not of the correct type for the presented key, an error such as `token signature is invalid: key is of invalid type` will be returned to the caller, which may be confusing. The fixed secret is used without reference to the token's `iss` claim, and regardless of `strictIssuer`, so a token it verifies may have any `iss`, or none; the `iss` of such tokens can easily be restricted with a `require` rule.
`secrets` | A map of kid -> secret. As `secret` above, these may be used in combination with `issuers`. Any secrets provided here will be preloaded into the plugin's cache. Any presented tokens with matching `kid`s will therefore not need to have the key fetched from the issuer. This mechanism is preferred over a single anonymous `secret` when a `kid` is used, as it avoids the fallback invalid type message described above. As with `secret`, these keys are matched by `kid` alone, without reference to the token's `iss` claim.
`secretBase64Encoded` | The value(s) in `secret` and/or `secrets` are base64-encoded (URL-safe alphabet, with padding) and should be decoded before use. If this is specified, all values in `secret` and/or `secrets` are decoded; there is no mechanism to specify that only one is encoded.
`strictIssuer` | When `true`, keys fetched from `issuers` are only used to verify tokens whose `iss` claim matches the issuer they were fetched from. A token with no `iss` claim, a non-string `iss`, or an `iss` that doesn't match an entry in `issuers` is then never verified by a fetched key. Fixed `secret` and `secrets` keys are unaffected. Default: `false`.
`skipPrefetch` | Don't prefetch keys from `issuers`. This is useful if all the expected secrets are provided in `secrets`, especially in situations where traefik or its services are frequently restarted, to avoid hitting the issuer JWKS endpoint unnecessarily.
`delayPrefetch` | Delay prefetching keys from `issuers` by the given duration (expressed in `time.ParseDuration` format - e.g. "300ms", "5s"). This is particularly useful if your openid server is behind the very traefik service that is loading the plugin and you need to give it time to be ready for your request. This has no effect if `skipPrefetch` is set.
`refreshKeysInterval` | Arbitrarily refresh an issuer's keys in the background whenever they have not been fetched for any other reason within the given duration. Refresh runs once per key cache, which is shared between middlewares with the same fetch configuration: if several such middlewares configure different intervals, the shortest wins. Refresh for a cache stops (after a grace period) once no middleware in the current dynamic configuration uses it, and resumes if a later configuration uses it again. A configuration change discards any cache that the previous configuration did not use; if a later change needs it again, its keys are fetched again. A wildcard issuer's cache is only used by requests, so it is discarded by the second configuration change after its last request.
`fetchTimeout` | Limit each OpenID configuration and JWKS fetch from `issuers` to the given duration (expressed in `time.ParseDuration` format - e.g. "500ms", "10s"). A fetch that takes longer fails as if the issuer were unreachable. By default there is no limit, so an issuer that never responds holds up the request that triggered the fetch, and any other fetch of the same issuer's keys made with the same configuration, indefinitely. We recommend setting it if you use `issuers`. Must not be negative.
`refetchCooldown` | The shortest time between fetches of an issuer's keys triggered by an unknown `kid` (expressed in `time.ParseDuration` format - e.g. "10s"). Within that time of the last fetch, successful or not, a token with an unknown `kid` is rejected without contacting the issuer, which stops tokens with made-up `kid`s from flooding the issuer with requests. A key rotated in during the cooldown is picked up once it has passed, or by a scheduled refresh. Scheduled refreshes (`refreshKeysInterval`) and the prefetch are never held back. By default there is no cooldown, for backward compatibility. Must not be negative. If you use `issuers` and are concerned about denial-of-service attacks, we recommend enabling it with a value such as "10s".
`require` | A map of zero or more claims that must all be present and match against one or more values. If no claims are specified in `require`, all tokens that are validly signed by the trusted issuers or secrets will pass. If more than one claim is specified, each is required (i.e. an AND relationship exists for all the specified claims). For each claim, multiple values may be specified and the claim will be valid if any matches (i.e. a default OR relationship exists for required values within a claim). It is possible to specify alternate logic using `$and` and `$or` operators (see Claim Matching examples below). By default, fnmatch-style wildcards are supported for claims in issued JWTs: the names and values of the token's claims are treated as patterns (see `wildcardClaims` below to turn this off, and the `$wildcard` and `$literal` operators in [Wildcard Claim](#wildcard-claim) to choose per claim). We recommend turning this off and enabling wildcards per claim (see [Recommended Secure Configuration](#recommended-secure-configuration)). See below for examples and the variables available with template interpolation.
`wildcardClaims` | Boolean indicating whether the names and values of the claims in a presented token are treated as fnmatch-style patterns when they are checked against `require`. Default: `true`. When `true`, a token whose `aud` is `*.example.com` satisfies `require: {aud: customer.example.com}`, and `[`, `?` and `\` in a claim are also read as pattern syntax. Set this to `false` whenever a required claim can contain user-chosen text (an email address, username, display name or tenant name, for example): otherwise a user who can get `*@example.com` into their own `email` claim satisfies `require: {email: boss@example.com}`. When `false`, claim names and values only match a requirement that is the identical string. The `$wildcard` and `$literal` operators in `require` override the default setting on a per-requirement basis (see [Wildcard Claim](#wildcard-claim)). This option does not affect wildcards in `issuers`.
`requireExpiry` | Boolean indicating whether a token must carry an `exp` claim. Default: `false`. A token with an `exp` in the past is always rejected, but by default a token with no `exp` at all is accepted and so never expires. When `true`, a token without `exp` is rejected with a 401.
`leeway` | Clock skew to tolerate when checking a token's `exp` and `nbf` claims (expressed in `time.ParseDuration` format - e.g. "30s"). A token is accepted for up to this long after its `exp` and from this long before its `nbf`, which allows for the issuer's clock and traefik's clock being slightly apart. Default: none, so both claims are checked against the exact current time. Must not be negative. A value that can't be parsed stops the middleware from loading. Keep it small: it extends the life of every token by the same amount.
`headerMap` | A map in the form of header -> claim. Headers will be added (or overwritten if already present) to the forwarded HTTP request from the claim values in the token. If the claim is not present (and `removeMissingHeaders` is not set - see below) no action for that value is taken (and any provided header will be passed through unchanged). It's essential to set `removeMissingHeaders` if any of these headers are treated in a security related context to prevent headers being spoofed if the token cannot always be relied upon to contain the expected claim.
`removeMissingHeaders` | When set to `true`, remove any headers provided in the request that are named in the `headerMap` but are not present in the token as claims. This may be an important security consideration for some uses of headers if your JWT provider cannot be relied upon to provide an expected claim in all situations. Default: `false`.
`cookieName` | Name of the cookie to retrieve the token from if present. Default: `Authorization`. If token retrieval from cookies must be disabled for some reason, set to an empty string. If `forwardToken` is `false`, the cookie will be removed before forwarding to the backend.
`headerName` | Name of the Header to retrieve the token from if present. Default: `Authorization`. If token retrieval from headers must be disabled for some reason, set to an empty string. Tokens are supported either with or without a `Bearer` prefix. If `forwardToken` is `false`, the header will be removed before forwarding to the backend.
`parameterName` | Name of the query string parameter to retrieve the token from if present. Default: disabled. If `forwardToken` is `false`, the query string parameter will be removed before forwarding to the backend.
`redirectUnauthorized` | URL to redirect Unauthorized (401) claims to instead of returning a 401 status code. This is intended for interactive requests where the user should be redirected to login and then returned to the page that access was attempted from. Go template interpolation may be used to construct a `return_to`, or similar, parameter for the redirection. See examples and template variables below.
`redirectForbidden` | URL to redirect Forbidden (403) claims to instead of returning a 403 status code. As above, this is intended for interactive requests and the same template interpolation applies. This is most useful to redirect a user to explain that they do not have access to the resource, even though they are authenticated. Such pages may, for example, offer explanations of how access may be obtained or may offer to allow the user to try using a different identity. If `redirectUnauthorized` is given but not `redirectForbidden` the URL for `redirectUnauthorized` will be used, rather than returning an HTTP status to an interactive session.
`freshness` | Integer value in seconds to consider a token as "fresh" based on its `iat` claim, if present. If a token is not within this freshness window, the plugin allows that a user may have recently had new permissions and thus new claims granted since last logging in, and will issue a 401 in place of a 403 (as well as redirecting interactive sessions as if Unauthorized). Once a user has logged in again, their token will be within the freshness window and a definitive 403 can be returned or not on subsequent attempts. Default 3600 = 1 hour. Set freshness = 0 to disable.
`forwardToken` | Boolean indicating whether the token should be forwarded to the backend. Default true. If multiple tokens are present in different locations (e.g. cookie and header) and forwarding is false, only the token used will be removed.
`optional` | Validate tokens according to the normal rules but don't require that a token be present. If specific claim requirements are specified in `require` but with `optional` set to `true` and a token is not present, access will be permitted even though the requirements are obviously not met, which may not be what you want or expect. In this case, no headers will be set from claims (as there aren't any) and all headers specified in `headerMap` are removed if present in the request (regardless of `removeMissingHeaders`). This is quite a niche case but is intended for use on endpoints that support both authorized and anonymous access and you want JWTs verified if present.
`unauthenticatedMethods` | A list of HTTP methods that should be allowed to pass without requiring authentication. Default: empty, meaning no methods are exempt. If specified, any requests with a method in this list will not require a valid token. Methods are matched case-insensitively. **Security note:** requests using one of these methods bypass authentication entirely (no token is validated and no claims are read) so any headers named in `headerMap` are neither populated nor removed and are forwarded to the backend exactly as the client supplied them (`removeMissingHeaders` has no effect here, as there are no claims to compare against). By their very nature these requests carry no verified identity, so the backend must not rely on any `headerMap` header (or any other client-supplied header) for such methods.
`insecureSkipVerify` | A list of issuers' domains for which TLS certificates should not be verified (i.e. use `InsecureSkipVerify: true`). Only the hostname/domain should be specified (i.e. no scheme or trailing slash). Applies to both the openid-configuration and jwks calls.
`rootCAs` | One or more additional root certificate authorities, each expressed either inline in PEM format, or as a path to a file, to be combined with the system cert pool when verifying server certificates.
`logUnauthorized` | Log level (`DEBUG`, `INFO`, `WARN` or `ERROR`, case-insensitive) at which to log the details of each claim requirement that a token fails to satisfy (i.e. the required and presented values). Default: unset, meaning no such logging. Useful when diagnosing 403 responses.
`validMethods` | A list of signing algorithms that the plugin will accept. Default: `["RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "HS256", "HS384", "HS512", "EdDSA"]`. This option can be used to explicitly disable undesirable algorithms, such as removing all HMAC algorithms (`HS256`, `HS384`, `HS512`) when only asymmetric signatures should be accepted from trusted issuers. See [Algorithm Confusion Protection](#algorithm-confusion-protection) below for security considerations.

### Recommended Secure Configuration

Several options that tighten security are off by default. Their defaults are set to the original behaviour so that upgrading the plugin doesn't break an existing deployment. We recommend that new deployments turn all of them on, and that existing deployments do so once they have checked that nothing relies on the older behaviour.

Example secure configuration:

```yaml
http:
  middlewares:
    secure-api:
      plugin:
        jwt:
          issuers:
            - https://auth.example.com
          strictIssuer: true
          fetchTimeout: 10s
          refetchCooldown: 10s
          validMethods:
            - RS256
          wildcardClaims: false
          require:
            aud:
              $wildcard: test.example.com
          headerMap:
            X-User-Email: email
          removeMissingHeaders: true
```

Option | Default | Recommended | Why
------ | ------- | ----------- | ---
`wildcardClaims` | `true` | `false` | By default, the names and values of every claim in a token are read as fnmatch-style patterns. That is only safe for claims whose content the user cannot influence. If a claim you require can contain user-chosen text (an email address, username, display name, etc), a user who gets `*@example.com` into their own `email` claim satisfies `require: {email: boss@example.com}`. Turn wildcards off globally and turn them back on with `$wildcard` only for the individual claims that need them and that the user cannot control, such as `aud` (see [Wildcard Claim](#wildcard-claim)). A claim added to `require` later is then matched literally unless you decide otherwise.
`strictIssuer` | `false` | `true` | By default, a key fetched from any trusted issuer can verify a token whatever its `iss`, so with several `issuers` one issuer can sign tokens that name another, and a `require.iss` rule doesn't tell you who signed the token. With `strictIssuer`, a fetched key only verifies tokens that name the issuer it was fetched from. Leave it off only if you depend on one key signing tokens for several issuers.
`fetchTimeout` | no limit | `10s` | Without a limit, an issuer that never responds holds up the request that triggered the fetch, and every other fetch of that issuer's keys, until resolved.
`refetchCooldown` | no cooldown | `10s` | Without a cooldown, every token with an unknown `kid` triggers a key fetch, so someone could flood your issuer with requests through the middleware by sending tokens with made-up `kid`s.
`validMethods` | all supported algorithms | only the algorithms your issuers sign with | Accepting only the algorithms you expect reduces the attack surface. In particular, if you only verify tokens with public keys, leave out the HMAC algorithms (`HS256`, `HS384`, `HS512`) as defense in depth against [algorithm confusion](#algorithm-confusion-protection).
`removeMissingHeaders` | `false` | `true` if you use `headerMap` in sensitive scenarios | By default, a header named in `headerMap` is passed through as the client sent it when the token lacks the corresponding claim, so a client can spoof it. Turn this on whenever a backend trusts those headers.

### Template Interpolation

The following per-request variables and functions are available for Go template interpolation:

Name | Description
---- | ----
`{{.URL}}` | Full request URL including scheme and any query string parameters.
`{{.Method}}` | HTTP method of request (uppercase).
`{{.Scheme}}` | https or http.
`{{.Host}}` | Host name only, without scheme, including port if any.
`{{.Path}}` | Path and any query string parameters.
`{{URLQueryEscape}}` | Function: escape a variable suitable for use in a URL query (uses `url.QueryEscape`), such as `{{.URL}}` for use as a `return_to` parameter in an HTTP redirect.
`{{HTMLEscape}}` | Function: escape a variable using HTML escapes (uses `html.EscapeString`).

These variables are useful with dynamic claim requirements, particularly in multitenancy scenarios. However, if interpolating `Host` as a requirement, care must be taken to ensure that the service can only be reached through that hostname and not directly by some public IP. I.e. routing should be well-controlled, such as behind an API gateway, proxy or other ingress selecting on `Host`, or where all traefik rules are guaranteed to match using `Host`. Otherwise, it would be easy to spoof a different `Host` by fabricating a DNS record for that IP externally; a static requirement should be used instead in such an architecture.

Additionally, all environment variables are accessible with template interpolation, which makes programmatically setting a static value in the traefik dynamic config file easier.
Note that the per-request variables will overwrite traefik's view of an environment variable with the same name, so any shadowed environment variables need to be renamed appropriately.

### Claim Matching

The following config snippet / JWT example pairs illustrate requirements and claims that satisfy them:

#### Simple

```yaml
require:
  aud: "customer.example.com"
```

```json
{
  "iss": "auth.example.com",
  "aud": "customer.example.com"
}
```

#### Accepted Issuers

```yaml
require:
  iss: ["https://auth.example.com", "https://login.example.org"]
```

```json
{
  "iss": "https://login.example.org",
  "aud": "customer.example.com"
}
```

Note that `require` only checks a claim's value, not which key signed the token. By default, a key fetched from any of the `issuers` can verify a token whatever its `iss`, so the issuer that `require.iss` accepts isn't necessarily the one that signed the token. Setting `strictIssuer` prevents this, because a fetched key can then only verify a token whose `iss` is the issuer the key was fetched from.

Keys in `secret` and `secrets` aren't tied to any issuer, so a token they verify can carry any `iss`, including a trusted issuer's. For these tokens, `require.iss` can be used to restrict `iss`.

#### Dynamic Requirement

E.g. for requiring that a token's audience matches the domain being accessed (see notes in [Template Interpolation](#template-interpolation) above for caution on how and when this is safe to use dynamically like this)

Will succeed when called on <https://customer.example.com/example> but fail on <https://other.example.com/example>
Note that it is necessary to escape the Go template to prevent traefik from attempting to interpret it.

```yaml
require:
  aud: "{{`{{.Host}}`}}"
```

```json
{
  "iss": "auth.example.com",
  "aud": "customer.example.com"
}
```

#### Wildcard Claim

```yaml
wildcardClaims: false
require:
  aud:
    $wildcard: "customer.example.com"
```

```json
{
  "iss": "auth.example.com",
  "aud": "*.example.com"
}

```

Note that the wildcard claim is granted to the _user_ in their JWT, not asked for in the requirements. I.e. you are granting a key that can open multiple locks rather than creating a lock that accepts multiple keys. The same applies to claim names: a claim named `*` in the token satisfies a required claim that the token doesn't otherwise have.

This is the recommended way to use wildcard claims: set `wildcardClaims: false`, so that claims only match a requirement that is the identical string, and wrap only the requirements that need patterns in `$wildcard`. Only do that for claims whose content the user cannot control, such as `aud`. Never do it for a claim that can contain user-chosen text, such as an email address or username; otherwise a user who can put a pattern into their own claim can match values that aren't theirs.

`$wildcard` applies to everything it wraps: a single value, a list of values, a template or a nested map. Other claims keep the global setting:

```yaml
wildcardClaims: false
require:
  aud:
    $wildcard: "customer.example.com"
  email: "boss@example.com"
```

Here a token's `aud` of `*.example.com` is accepted, but its `email` must be exactly `boss@example.com`.

For backward compatibility, `wildcardClaims` defaults to `true`, which treats every claim in the token as a pattern. A deployment that keeps the default can use `$literal` to do the reverse and turn wildcards off for individual claims, although anything not wrapped stays open to patterns:

```yaml
require:
  aud: "customer.example.com"
  email:
    $literal: "boss@example.com"
```

An operator applied directly to a claim, as above, also decides whether a wildcard claim name in the token can stand in for that claim when it is absent. An operator deeper in the requirement (inside a list or a `$and`/`$or`, for example) only affects the values it wraps, and the claim's name follows the surrounding setting. The operators can be nested, and the innermost one wins.

#### Custom Nested Claims

```yaml
require:
  authority:
    app1.example.com: ["admin", "superuser"]
```

```json
{
  "iss": "auth.example.com",
  "authority": {
    "app1.example.com": ["user", "admin"],
    "app2.example.com": ["user"]
  }
}
```

#### And logic

```yaml
require:
  role:
    $and: ["hr", "power"] # both are required
```

Note that, similar to MongoDB, the `$and` and `$or` operators are a single-value object with operator as the key and the choices as an array value.

```json
{
  "role": ["hr", "power"]
}
```

#### Complex nested logic

```yaml
require:
  role:
    $or:
      - $and: ["hr", "power"] # both are required
      - "admin" # this alone will pass
```

Note that mixing yaml array styles here is arbitrary and both are used to enhance clarity of the structure.

```json
{
  "role": ["hr", "power"]
}
```

```json
{
  "role": ["admin"]
}
```

### Algorithm Confusion Protection

The plugin is protected against [JWT Algorithm Confusion attacks](https://medium.com/@instatunnel/jwt-algorithm-confusion-turning-rs256-tokens-into-hs256-disasters-db1923774873), where an attacker attempts to use an asymmetric public key (RSA/EC) as a symmetric HMAC secret. The protection is inherent in how the plugin stores and uses keys:

1. **Strongly Typed Keys**: When a public key is configured (via `secrets` or fetched from an issuer's JWKS), it is parsed into its appropriate Go type (`*rsa.PublicKey` or `*ecdsa.PublicKey`), not stored as raw bytes.

2. **Type-Safe Verification**: When the JWT library verifies a token signature, it receives the key in its typed form. If a token specifies `alg: HS256` (HMAC) but the key retrieved is an RSA public key, the JWT library will reject it with `key is of invalid type: HMAC verify expects []byte` because it cannot use an RSA key structure as an HMAC secret.

#### Using `validMethods` for Additional Protection

While the plugin is inherently protected against algorithm confusion due to strong typing, you can use the `validMethods` configuration option to explicitly limit which algorithms are acceptable. This is a defense-in-depth measure that is particularly useful when:

* You only use RSA or EC signatures from trusted issuers and want to reject all HMAC tokens
* You want to ensure only specific algorithms (e.g., only `ES384`) are used

### Examples

#### Only accept RSA signatures from issuers (rejecting all HMAC tokens etc)

```yaml
http:
  middlewares:
    secure-api:
      plugin:
        jwt:
          issuers:
            - https://auth.example.com
          validMethods:
            - RS256
            - RS384
            - RS512
          require:
            aud: test.example.com
```

#### Interactive webserver with redirection to login and error pages

```yaml
http:
  middlewares:
    secure-web:
      plugin:
        jwt:
          issuers:
            - https://auth.example.com
          require:
            aud: test.example.com
          redirectUnauthorized: "https://example.com/login?return_to={{`{{URLQueryEscape .URL}}`}}"
          redirectForbidden: "https://example.com/unauthorized"
```

#### Configuring API and interactive endpoints together effectively

```yaml
http:
  middlewares:
    secure-api:
      plugin:
        jwt:
          &secure-api
          issuers:
            - https://auth.example.com
          require:
            aud: test.example.com

    secure-web:
      plugin:
        jwt:
          <<: *secure-api
          redirectUnauthorized: "https://example.com/login?return_to={{`{{URLQueryEscape .URL}}`}}"
          redirectForbidden: "https://example.com/unauthorized"
```

#### Specifying a fixed ECDSA public key

```yaml
http:
  middlewares:
    secure-web:
      plugin:
        jwt:
          secret: |
            -----BEGIN EC PUBLIC KEY-----
            MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEE7gFCo/g2PQmC3i5kIqVgCCzr2D1
            nbCeipqfvK1rkqmKfhb7rlVehfC7ITUAy8NIvQ/AsXClvgHDv55BfOoL6w==
            -----END EC PUBLIC KEY-----
          require:
            aud: test.example.com
```

#### Specifying some known public keys upfront without prefetching them

```yaml
http:
  middlewares:
    secure-web:
      plugin:
        jwt:
          issuers:
            - https://auth.example.com
          skipPrefetch: true
          secrets:
            b5c252d9c851331f41ae99d90e0847f7da9b6568: |
              -----BEGIN EC PUBLIC KEY-----
              MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEE7gFCo/g2PQmC3i5kIqVgCCzr2D1
              nbCeipqfvK1rkqmKfhb7rlVehfC7ITUAy8NIvQ/AsXClvgHDv55BfOoL6w==
              -----END EC PUBLIC KEY-----
            b6a5717df9dc13c9b15aab32dc811fd38144d43c: |
              -----BEGIN RSA PUBLIC KEY-----
              MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAzAOwEhcoj+yqyJK0Czvu
              COVoUdpaCYGeoeMB2gpclh5bHTqdfjrbko/tLpvkLKXliuWGwMMT5YC/WbhsWeAS
              ak3FMXUNGhuMoM3SebygwFNpF/kBQLayPcrlP0JtwIDEEkpWpE8b0D1GwzwbU73T
              Zedw0xrHMtH0YDbY5Q/G5/FW6wnZYOzLZdogOX0eSTlRy5T+DlYL6oDpdvqKKHGe
              gdP4r2ZVZ3CjWBcx4mERJTriGwlDkoHs/Zpvv2T+uBRSWmRnxaI62r2Nr9DJIh47
              DG7dq6bMdUOWOBRc9yBmgTF+K8/3JwDJo5JjCP9WfqAV8qtxA9g99mpbvAAqMGqa
              0QIDAQAB
              -----END RSA PUBLIC KEY-----
          require:
            aud: test.example.com
```

#### Don't verify TLS for auth.example.com

```yaml
http:
  middlewares:
    secure-web:
      plugin:
        jwt:
          issuers:
            - https://auth.example.com
          insecureSkipVerify:
            - auth.example.com
          require:
            aud: test.example.com
          redirectUnauthorized: "https://example.com/login?return_to={{`{{URLQueryEscape .URL}}`}}"
          redirectForbidden: "https://example.com/unauthorized"
```

#### Non-standard JWKS endpoint

Firebase App Check is an example of a provider that does not provide an OpenID configuration document or a JWKS endpoint at the issuer base URL. Instead, it has a fixed JWKS endpoint.
Use the alternate `issuer`/`jwks` map notation to specify the JWKS endpoint directly:

```yaml
http:
  middlewares:
    secure-app:
      plugin:
        jwt:
          issuers:
            - issuer: https://firebaseappcheck.googleapis.com/123456789
              jwks: https://firebaseappcheck.googleapis.com/v1/jwks
          require:
            aud: projects/123456789
```

#### Inline JWKS

For issuers that distribute their public JWKS out-of-band and have no reachable JWKS URL, provide the raw document with `jwks`:

```yaml
http:
  middlewares:
    secure-app:
      plugin:
        jwt:
          issuers:
            - issuer: https://internal.example.com
              jwks: '{"keys":[{"kty":"RSA","kid":"732cfcf2ef933de7c...","use":"sig","alg":"RS256","n":"3kAkRYpdQoKlMMbc1...","e":"AQAB"}]}'
          require:
            aud: internal.example.com
```

## Philosophy

This plugin is designed to be simple and focused on a single responsibility: validating JWT tokens.

It upholds the self-contained design of JWTs: that a user's privileges can be encoded directly in the token and cryptographically signed by the issuer, so validation is local and requires no lookup. There is therefore a deliberate design decision not to support the lookup of permissions from external databases or policy engines. The advantages of this approach are that it adds no latency to the critical path of every request and requires no external dependency at runtime. The trade-off is that if a user's privileges change, a new token must be issued to reflect this (i.e. the user must log in again — see `freshness`, which makes this largely automatic for interactive sessions).

Nothing prevents downstream backends from performing more dynamic or granular access control lookups (e.g. against an ACL database) once a request has been authenticated by this middleware. However, that is intentionally out of scope here. If you require a JWT middleware with integration to a policy engine (such as Open Policy Agent), alternatives exist: for example [traefik-jwt-plugin](https://github.com/traefik-plugins/traefik-jwt-plugin).

## Enhancements and Contributing

If you require some different behaviour, please raise an issue in the first instance and we'll try to accommodate it promptly.

If contributing, please see [CONTRIBUTING.md](CONTRIBUTING.md) for how to run the tests, including under Traefik's yaegi interpreter, and for the code style.

## Acknowledgements

Inspired by code from <https://github.com/legege/jwt-validation-middleware>, <https://github.com/23deg/jwt-middleware> and <https://github.com/team-carepay/traefik-jwt-plugin>
