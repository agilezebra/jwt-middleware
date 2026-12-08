package jwt_middleware

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/agilezebra/jwt-middleware/logger"
	"github.com/danwakefield/fnmatch"
	"github.com/golang-jwt/jwt/v5"
)

// Config is the configuration for the plugin.
// A field may only be tagged omitempty if its default in CreateConfig is its zero value. Otherwise
// an explicit zero value (wildcardClaims: false, for example) would be dropped when the Config is
// serialized, and loading the result over the defaults would silently restore the default.
// validMethods is the exception: a nil list would turn off the algorithm check, so it is omitted
// to keep the default.
type Config struct {
	ValidMethods           []string          `json:"validMethods,omitempty"`
	Issuers                []any             `json:"issuers,omitempty"`
	StrictIssuer           bool              `json:"strictIssuer,omitempty"`
	RequireExpiry          bool              `json:"requireExpiry,omitempty"`
	Leeway                 string            `json:"leeway,omitempty"`
	SkipPrefetch           bool              `json:"skipPrefetch,omitempty"`
	DelayPrefetch          string            `json:"delayPrefetch,omitempty"`
	RefreshKeysInterval    string            `json:"refreshKeysInterval,omitempty"`
	FetchTimeout           string            `json:"fetchTimeout,omitempty"`
	RefetchCooldown        string            `json:"refetchCooldown,omitempty"`
	InsecureSkipVerify     []string          `json:"insecureSkipVerify,omitempty"`
	RootCAs                []string          `json:"rootCAs,omitempty"`
	Secret                 string            `json:"secret,omitempty"`
	Secrets                map[string]string `json:"secrets,omitempty"`
	SecretBase64Encoded    bool              `json:"secretBase64Encoded,omitempty"`
	Require                map[string]any    `json:"require,omitempty"`
	WildcardClaims         bool              `json:"wildcardClaims"`
	Optional               bool              `json:"optional,omitempty"`
	UnauthenticatedMethods []string          `json:"unauthenticatedMethods,omitempty"`
	RedirectUnauthorized   string            `json:"redirectUnauthorized,omitempty"`
	RedirectForbidden      string            `json:"redirectForbidden,omitempty"`
	CookieName             string            `json:"cookieName"`
	HeaderName             string            `json:"headerName"`
	ParameterName          string            `json:"parameterName,omitempty"`
	HeaderMap              map[string]string `json:"headerMap,omitempty"`
	RemoveMissingHeaders   bool              `json:"removeMissingHeaders,omitempty"`
	ForwardToken           bool              `json:"forwardToken"`
	Freshness              int64             `json:"freshness"`
	LogUnauthorized        string            `json:"logUnauthorized,omitempty"`
}

// CaseInsensitiveSet is a set of strings that can be checked for membership in a case-insensitive manner.
type CaseInsensitiveSet map[string]struct{}

// JWTPlugin is a traefik middleware plugin that authorizes access based on JWT tokens.
type JWTPlugin struct {
	next                   http.Handler            // The next http.Handler in the chain
	name                   string                  // The name of the plugin
	parser                 *jwt.Parser             // A JWT parser instance, which we use for all token parsing
	secret                 any                     // A single anonymous fixed public key or HMAC secret, or nil
	issuers                []string                // A list of valid issuers that we trust to fetch keys from
	issuerJWKS             map[string]string       // A map of issuer URLs to hard-coded JWKS endpoints or data (for non-standard issuers)
	clients                map[string]*http.Client // A map of clients for specific issuers that skip certificate verification
	defaultClient          *http.Client            // A default client for fetching keys with certificate verification, optionally with custom root CAs
	fingerprint            string                  // A digest of the TLS configuration (insecureSkipVerify and rootCAs) used to fetch keys
	fetchTimeout           time.Duration           // The limit on each key-fetching request, or zero for none
	refetchCooldown        time.Duration           // The shortest time between fetches of an issuer's keys triggered by unknown kids, or zero for none
	strictIssuer           bool                    // If true, fetched keys only verify tokens whose iss is the issuer they were fetched from
	refreshKeysInterval    time.Duration           // The background refresh cadence this middleware requests for its issuers' shared stores
	require                Requirement             // A map of requirements for each claim (which we treat simply as a Requirement to be validated)
	keys                   map[string]any          // A map of key IDs to fixed public keys or shared HMAC secrets from the configuration
	optional               bool                    // If true, requests without a token are allowed but any token provided must still be valid
	unauthenticatedMethods CaseInsensitiveSet      // A set of HTTP methods that bypass authentication entirely
	redirectUnauthorized   *template.Template      // A template for redirecting unauthorized requests
	redirectForbidden      *template.Template      // A template for redirecting forbidden requests
	cookieName             string                  // The name of the cookie to extract the token from
	headerName             string                  // The name of the header to extract the token from
	parameterName          string                  // The name of the query parameter to extract the token from
	headerMap              map[string]string       // A map of claim names to header names to forward to the backend
	removeMissingHeaders   bool                    // If true, remove missing headers from the request
	forwardToken           bool                    // If true, the token is forwarded to the backend
	freshness              int64                   // The maximum age of a token in seconds
	environment            map[string]string       // Map of environment variables
	logUnauthorized        string                  // If set, log the details of the failed requirements to the level specified
}

// TemplateVariables are the per-request variables passed to Go templates for interpolation, such as the require and redirect templates.
// This has become a map rather than a struct now because we add the environment variables to it.
type TemplateVariables map[string]string

// CreateConfig creates the default plugin configuration.
func CreateConfig() *Config {
	return &Config{
		ValidMethods:   []string{"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "HS256", "HS384", "HS512", "EdDSA"},
		WildcardClaims: true,
		CookieName:     "Authorization",
		HeaderName:     "Authorization",
		ForwardToken:   true,
		Freshness:      3600,
	}
}

// setupKey parses `raw` and returns either the appropriate public key, if it's a PEM, or treats it as a shared HMAC secret.
// Note that we could also use pemContent in here and allow paths to PEMs, as we do for rootCAs,
// but there is no way to know a bad path from an HMAC secret.
func setupKey(raw string, base64Encoded bool) (any, error) {
	// If raw is empty, we don't have a fixed key/secret
	if raw == "" {
		return nil, nil
	}

	if base64Encoded {
		decoded, err := base64.URLEncoding.DecodeString(raw)
		if err != nil {
			return nil, err
		}
		raw = string(decoded)
	}

	// If raw is a PEM-encoded public key, return the public key
	if strings.HasPrefix(raw, "-----BEGIN EC PUBLIC KEY") || strings.HasPrefix(raw, "-----BEGIN PUBLIC KEY") {
		public, err := jwt.ParseECPublicKeyFromPEM([]byte(raw))
		if err == nil || strings.HasPrefix(raw, "-----BEGIN EC PUBLIC KEY") {
			return public, err
		}
		// If it's only marked "BEGIN PUBLIC KEY" and we failed, we fall through to try the RSA key
	}
	if strings.HasPrefix(raw, "-----BEGIN RSA PUBLIC KEY") || strings.HasPrefix(raw, "-----BEGIN PUBLIC KEY") {
		// yaegi drops the error if the call's results are returned directly, as they convert to (any, error)
		public, err := jwt.ParseRSAPublicKeyFromPEM([]byte(raw))
		if err != nil {
			return nil, err
		}
		return public, nil
	}

	// Otherwise, we assume it's a shared HMAC secret
	return []byte(raw), nil
}

// environment returns the environment variables as a map
func environment() map[string]string {
	environment := os.Environ()
	variables := make(map[string]string, len(environment))
	for _, variable := range environment {
		key, value, _ := strings.Cut(variable, "=")
		variables[key] = value
	}
	return variables
}

// New creates a new JWTPlugin.
func New(_ context.Context, next http.Handler, config *Config, name string) (http.Handler, error) {
	log.SetFlags(0)

	key, err := setupKey(config.Secret, config.SecretBase64Encoded)
	if err != nil {
		return nil, err
	}

	for index, pem := range config.RootCAs {
		pem, err := pemContent(pem)
		if err != nil {
			return nil, fmt.Errorf("failed to load root CA: %v", err)
		}
		config.RootCAs[index] = pem
	}

	issuers, issuerJWKS, err := parseIssuers(config.Issuers)
	if err != nil {
		return nil, err
	}

	fetchTimeout, err := parseDuration(config.FetchTimeout)
	if err != nil {
		return nil, fmt.Errorf("invalid fetchTimeout: %v", err)
	}
	if fetchTimeout < 0 {
		return nil, fmt.Errorf("invalid fetchTimeout: must not be negative")
	}

	refetchCooldown, err := parseDuration(config.RefetchCooldown)
	if err != nil {
		return nil, fmt.Errorf("invalid refetchCooldown: %v", err)
	}
	if refetchCooldown < 0 {
		return nil, fmt.Errorf("invalid refetchCooldown: must not be negative")
	}

	leeway, err := parseDuration(config.Leeway)
	if err != nil {
		return nil, fmt.Errorf("invalid leeway: %v", err)
	}
	if leeway < 0 {
		return nil, fmt.Errorf("invalid leeway: must not be negative")
	}

	options := []jwt.ParserOption{jwt.WithValidMethods(config.ValidMethods), jwt.WithJSONNumber()}
	if config.RequireExpiry {
		options = append(options, jwt.WithExpirationRequired())
	}
	if leeway != 0 {
		options = append(options, jwt.WithLeeway(leeway))
	}

	plugin := JWTPlugin{
		next:                   next,
		name:                   name,
		parser:                 jwt.NewParser(options...),
		secret:                 key,
		issuers:                issuers,
		issuerJWKS:             issuerJWKS,
		clients:                NewClients(config.InsecureSkipVerify, fetchTimeout),
		defaultClient:          NewDefaultClient(config.RootCAs, true, fetchTimeout),
		fingerprint:            fingerprint(config.InsecureSkipVerify, config.RootCAs),
		fetchTimeout:           fetchTimeout,
		refetchCooldown:        refetchCooldown,
		require:                NewRequirement(config.Require, andOperator, config.WildcardClaims),
		keys:                   make(map[string]any, len(config.Secrets)),
		strictIssuer:           config.StrictIssuer,
		optional:               config.Optional,
		unauthenticatedMethods: NewCaseInsensitiveSet(config.UnauthenticatedMethods),
		redirectUnauthorized:   NewTemplate(config.RedirectUnauthorized),
		redirectForbidden:      NewTemplate(config.RedirectForbidden),
		cookieName:             config.CookieName,
		headerName:             config.HeaderName,
		parameterName:          config.ParameterName,
		headerMap:              config.HeaderMap,
		removeMissingHeaders:   config.RemoveMissingHeaders,
		forwardToken:           config.ForwardToken,
		freshness:              config.Freshness,
		logUnauthorized:        strings.ToUpper(config.LogUnauthorized),
		environment:            environment(),
	}

	// If we have keys/secrets, add them to the plugin's fixed keys
	for kid, raw := range config.Secrets {
		key, err := setupKey(raw, config.SecretBase64Encoded)
		if err != nil {
			return nil, fmt.Errorf("kid %s: %v", kid, err)
		}
		if key == nil {
			return nil, fmt.Errorf("kid %s: invalid key: Key is empty", kid)
		}
		plugin.keys[kid] = key
	}

	// Register the known issuers' stores with the keystore and record the rebuild. The refresh
	// cadence is scheduled either directly or via the prefetch routine.
	plugin.refreshKeysInterval, err = parseDuration(config.RefreshKeysInterval)
	if err != nil {
		return nil, fmt.Errorf("invalid refreshKeysInterval: %v", err)
	}
	var delayPrefetch time.Duration
	if !config.SkipPrefetch {
		delayPrefetch, err = parseDuration(config.DelayPrefetch)
		if err != nil {
			return nil, fmt.Errorf("invalid delayPrefetch: %v", err)
		}
	}
	// Record the rebuild before registering, so stale stores are discarded,
	// and before prefetching, which may be delayed
	keystore.rebuilt()
	for _, issuer := range plugin.issuers {
		if strings.Contains(issuer, "*") {
			continue
		}
		store := plugin.store(issuer)
		if config.SkipPrefetch {
			store.schedule(plugin.refreshKeysInterval)
		}
	}
	if !config.SkipPrefetch {
		// There is a prefetch, so it will schedule the refreshes after it completes the prefetch
		go plugin.prefetch(delayPrefetch)
	}

	return &plugin, nil
}

// parseDuration parses a duration string or returns 0 if the string is empty.
func parseDuration(duration string) (time.Duration, error) {
	if duration == "" {
		return 0, nil
	}
	return time.ParseDuration(duration)
}

// ServeHTTP is the middleware entry point.
func (plugin *JWTPlugin) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	variables := plugin.NewTemplateVariables(request)
	status, err := plugin.validate(request, variables)
	if err == nil { // if NO error
		// Request is valid, pass to the next handler and we're done
		plugin.next.ServeHTTP(response, request)
	} else {
		// Request is invalid, handle the error appropriately for the configuration and request type
		if plugin.redirectUnauthorized != nil {
			// Interactive clients should be redirected to the login page or unauthorized page.
			var redirectTemplate *template.Template
			if status == http.StatusUnauthorized || plugin.redirectForbidden == nil {
				redirectTemplate = plugin.redirectUnauthorized
			} else {
				redirectTemplate = plugin.redirectForbidden
			}
			url, err := expandTemplate(redirectTemplate, variables)
			if err != nil {
				log.Printf("failed to get redirect URL: %v", err)
				http.Error(response, err.Error(), http.StatusInternalServerError)
				return
			}
			http.Redirect(response, request, url, http.StatusFound)
		} else if hasToken(request.Header.Get("Content-Type"), "application/grpc") {
			// If the request is a GRPC request, we return a GRPC compatible response.
			header := response.Header()
			header.Set("Content-Type", "application/grpc")
			switch status {
			case http.StatusUnauthorized:
				header.Set("grpc-status", "16")
				header.Set("grpc-message", "UNAUTHENTICATED")
			case http.StatusForbidden:
				header.Set("grpc-status", "7")
				header.Set("grpc-message", "PERMISSION_DENIED")
			}
		} else {
			// Non-interactive (i.e. API) clients should get a 401 or 403 response.
			http.Error(response, err.Error(), status)
		}
	}
}

// validate is the entry point for the validation process.
// It validates the request and returns the HTTP status code and an error if the request is not valid (i.e. if not http.StatusOK).
// It also sets any headers that should be forwarded to the backend, as this is where we have the claims at hand.
func (plugin *JWTPlugin) validate(request *http.Request, variables *TemplateVariables) (int, error) {
	if plugin.unauthenticatedMethods.Contains(request.Method) {
		return http.StatusOK, nil
	}

	token := plugin.extractToken(request)
	if token == "" {
		// No token provided
		if !plugin.optional {
			return http.StatusUnauthorized, fmt.Errorf("no token provided")
		}

		plugin.removeMappedHeaders(request)
	} else {
		// Token provided
		token, err := plugin.parser.Parse(token, plugin.getKey)
		if err != nil {
			return http.StatusUnauthorized, err
		}

		claims := token.Claims.(jwt.MapClaims)
		err = plugin.require.Validate(map[string]any(claims), variables)
		if err != nil {
			if plugin.allowRefresh(claims) {
				return http.StatusUnauthorized, err
			} else {
				return http.StatusForbidden, err
			}
		}

		plugin.mapClaimsToHeaders(claims, request)
	}

	return http.StatusOK, nil
}

// Contains returns true if the set contains the given value, ignoring case.
func (set CaseInsensitiveSet) Contains(value string) bool {
	if len(set) == 0 {
		return false
	}
	_, found := set[strings.ToUpper(value)]
	return found
}

// allowRefresh returns true if freshness window is configured and the token has an iat claim that is older than the freshness window.
func (plugin *JWTPlugin) allowRefresh(claims jwt.MapClaims) bool {
	if plugin.freshness == 0 {
		return false
	}
	iat, ok := claims["iat"]
	if !ok {
		return false
	}

	// iat is only a json.Number when the token carries a numeric iat; a malformed
	// token can present any type here, so we must not assert unconditionally.
	number, ok := iat.(json.Number)
	if !ok {
		return false
	}

	value, err := number.Int64()
	return err == nil && time.Now().Unix()-value > plugin.freshness
}

// mapClaimsToHeaders maps any claims to headers as specified in the headerMap configuration.
func (plugin *JWTPlugin) mapClaimsToHeaders(claims jwt.MapClaims, request *http.Request) {
	for header, claim := range plugin.headerMap {
		value, ok := claims[claim]
		if ok {
			request.Header.Del(header)
			switch value := value.(type) {
			case nil:
				// yaegi leaves value stale if nil shares a case with other types
				request.Header.Add(header, "null")
			case []any, map[string]any:
				json, err := json.Marshal(value)
				if err == nil {
					request.Header.Add(header, string(json))
				}
				// Although we check err, we don't have a branch to log an error for err != nil, because it's not possible
				// that the value won't be marshallable to json, given it has already been unmarshalled _from_ json to get here
			default:
				request.Header.Add(header, fmt.Sprint(value))
			}
		} else if plugin.removeMissingHeaders {
			request.Header.Del(header)
		}
	}
}

// removeMappedHeaders arbitrarily removes all target headers named in the headerMap from the request.
func (plugin *JWTPlugin) removeMappedHeaders(request *http.Request) {
	for header := range plugin.headerMap {
		request.Header.Del(header)
	}
}

// getKey gets the key for the given key ID.
// It checks first the plugin's configured fixed keys and then the shared key store for the token's issuer.
// If the token's iss is a trusted issuer and the key isn't present, the issuer's keys are fetched, unless they
// were fetched within the configured refetchCooldown, and the key is looked up again.
// If the key is still not found, it checks the keys already fetched from all trusted issuers for the key ID,
// unless strictIssuer is set, in which case fetched keys only verify tokens whose iss is the issuer they were
// fetched from, and only the fixed secret fallback remains.
func (plugin *JWTPlugin) getKey(token *jwt.Token) (any, error) {
	err := fmt.Errorf("no secret configured")
	if len(plugin.issuers) > 0 || len(plugin.keys) > 0 {
		kid, ok := token.Header["kid"]
		if ok {
			kidString, ok := kid.(string)
			if !ok {
				return nil, fmt.Errorf("invalid kid: expected string, got %T", kid)
			}

			key, ok := plugin.keys[kidString]
			if ok {
				return key, nil
			}

			issuer, ok := token.Claims.(jwt.MapClaims)["iss"].(string)
			if ok {
				key, err = plugin.issuerKey(canonicalizeDomain(issuer), kidString)
				if key != nil {
					return key, nil
				}
			} else if plugin.strictIssuer {
				err = fmt.Errorf("token has no valid iss claim")
			}

			// Unless strictIssuer is set, keys already fetched from any trusted issuer (e.g. by prefetch) can verify
			// the token, whatever its iss. This lets internal tokens signed with one issuer's key name another.
			if !plugin.strictIssuer {
				key = keystore.key(kidString, plugin.fingerprint, plugin.fetchTimeout, plugin.source)
				if key != nil {
					return key, nil
				}
			}
		}
	}

	// We fall back to any fixed secret or return the error
	if plugin.secret == nil {
		return nil, err
	}

	return plugin.secret, nil
}

// issuerKey returns the key with the given key ID from the shared key store of the given issuer, or nil and the
// reason. If the store doesn't hold the key, the issuer's keys are fetched, unless they were fetched within the
// refetchCooldown, and the key is looked up again. If the plugin doesn't trust the issuer, it returns an error
// and doesn't create a store.
func (plugin *JWTPlugin) issuerKey(issuer string, kid string) (any, error) {
	if !plugin.isValidIssuer(issuer) {
		return nil, fmt.Errorf("issuer %s is not valid", issuer)
	}

	var err error
	store := plugin.store(issuer)
	key := store.key(kid)
	if key == nil {
		// Look again even if the refetch was refused: a fetch, such as the prefetch, may have
		// completed since the lookup above and started the cooldown
		err = store.refetch(plugin.refetchCooldown)
		key = store.key(kid)
	}
	// Scheduling here restarts a retired refresh. It is also the only place a wildcard-matched
	// issuer's refresh is scheduled, because the prefetch only covers exact issuers. Any caller
	// can invent an issuer that matches a wildcard pattern, so only a store that holds keys is
	// scheduled, as its keys show the issuer is real. Stores without keys stay idle, so
	// KeyStore.evict can remove them.
	if !store.empty() {
		store.schedule(plugin.refreshKeysInterval)
	}
	if key != nil {
		return key, nil
	}

	if err == nil {
		logger.Log("WARN", "key %s: refreshed keys from %s and still no match", kid, issuer)
		err = fmt.Errorf("key %s not found for issuer %s", kid, issuer)
	} else if errors.Is(err, errRefetchCooldown) {
		logger.Log("DEBUG", "key %s: %v\n", kid, err)
	} else {
		log.Printf("failed to fetch keys for %s: %v", issuer, err)
	}
	return nil, err
}

// store returns the shared key store for the given issuer and the plugin's fetch configuration
// (its JWKS source for the issuer, its TLS configuration and its fetch timeout), creating it if no plugin with the
// same configuration has yet done so.
// Every call registers the plugin with the store, keeping its background refresh alive.
func (plugin *JWTPlugin) store(issuer string) *Store {
	identity := Identity{issuer: issuer, source: plugin.issuerJWKS[issuer], fingerprint: plugin.fingerprint, timeout: plugin.fetchTimeout}
	return keystore.store(identity, plugin.clients, plugin.defaultClient)
}

// source returns the plugin's configured JWKS source for the issuer (empty for discovery) and
// whether the plugin trusts the issuer at all.
func (plugin *JWTPlugin) source(issuer string) (string, bool) {
	return plugin.issuerJWKS[issuer], plugin.isValidIssuer(issuer)
}

// isValidIssuer returns true if the issuer is allowed by the Issers configuration.
func (plugin *JWTPlugin) isValidIssuer(issuer string) bool {
	// No real issuer contains '*'. Such an iss could only be a wildcard pattern's own text, which would
	// match the pattern and be verified by the keys configured for it, while require reads it as a pattern.
	if strings.Contains(issuer, "*") {
		return false
	}
	plain := isPlainURL(issuer)
	for _, allowed := range plugin.issuers {
		// An issuer configured verbatim is trusted as written: only pattern matching can be spoofed,
		// so issuers that are not plain URLs (e.g. a service account email) remain usable.
		if allowed == issuer {
			return true
		}
		// Patterns are matched as text. FNM_PATHNAME keeps wildcards from crossing '/', so a wildcard
		// issuer cannot be spoofed by a foreign host embedding the trusted string in its URL path
		// (e.g. https://evil.com/x.example.com/realms/y).
		if plain && fnmatch.Match(allowed, issuer, fnmatch.FNM_PATHNAME) {
			return true
		}
	}
	return false
}

// isPlainURL returns true if the issuer is safe to match against configured issuer patterns and to
// build a discovery URL from: no query, fragment, userinfo, backslash, whitespace or control
// characters, any of which can make the host that is fetched differ from the host that a
// wildcard appears to match (e.g. https://attacker.com?.example.com/), and a hostname without
// a ':' (outside an IPv6 literal) or an IPv6 zone. With that, the only ':' in the issuer's host and port is the
// port separator, so a wildcard cannot span a ':' to make the hostname differ from the one that
// the pattern appears to trust (e.g. https://evil.com:8443.example.com:8443/ against
// https://*.example.com:8443/).
// Issuers without "://" are subject only to the character check: Go's HTTP client cannot
// fetch from them (no scheme, or no host), so they cannot redirect discovery to another host,
// and they need not parse as a URL (e.g. 1abc:def).
func isPlainURL(issuer string) bool {
	if strings.IndexFunc(issuer, isUnsafe) >= 0 {
		return false
	}
	if !strings.Contains(issuer, "://") {
		return true
	}
	parsed, err := url.Parse(issuer)
	if err != nil {
		return false
	}
	// Hostname strips only the last port, so anything but an IPv6 literal that still holds a ':' is not a hostname.
	// An IPv6 zone (after '%') is free text, so it could hold the text that a wildcard matches.
	name := parsed.Hostname()
	if strings.Contains(name, "%") || strings.Contains(name, ":") && !strings.HasPrefix(parsed.Host, "[") {
		return false
	}
	return parsed.RawQuery == "" && !parsed.ForceQuery && parsed.Fragment == "" && parsed.RawFragment == "" && parsed.User == nil
}

// isUnsafe returns true if the character may not appear in an issuer.
func isUnsafe(character rune) bool {
	return strings.ContainsRune("?#@\\", character) || unicode.IsSpace(character) || unicode.IsControl(character)
}

// hostname returns the hostname for the given URL.
func hostname(address string) string {
	parsed, err := url.Parse(address)
	if err != nil {
		log.Printf("failed to parse url %s: %v", address, err)
		return ""
	}
	return parsed.Hostname()
}

// prefetch fetches keys for all fixed (non-wildcard) issuers in the plugin's configuration after the
// given delay (which may be 0), skipping issuers whose shared stores are already populated
// (a store populated by an earlier plugin instance survives traefik's middleware rebuilds).
// Each issuer is prefetched independently, so a fetch that stalls for one issuer (which a prefetch joins if it
// is already in progress) doesn't hold up the others.
func (plugin *JWTPlugin) prefetch(delayPrefetch time.Duration) {
	time.Sleep(delayPrefetch)
	for _, issuer := range plugin.issuers {
		if !strings.Contains(issuer, "*") {
			go plugin.prefetchIssuer(issuer)
		}
	}
}

// prefetchIssuer fetches the issuer's keys unless its shared store is already populated, and then schedules
// the plugin's refresh cadence, deferred to here from plugin build time so that a configured prefetch delay
// precedes any background fetch.
func (plugin *JWTPlugin) prefetchIssuer(issuer string) {
	store := plugin.store(issuer)
	if !store.warm() {
		err := store.fetch()
		if err != nil {
			log.Printf("failed to fetch keys for %s: %v", issuer, err)
		}
	}
	store.schedule(plugin.refreshKeysInterval)
}

// isInlineJWKS returns true if the given string is a JWKS document
func isInlineJWKS(jwks string) bool {
	return strings.HasPrefix(jwks, "{")
}

// parseIssuers splits a mixed []any issuers list into canonicalized issuer names and configured JWKS sources.
func parseIssuers(raw []any) ([]string, map[string]string, error) {
	issuers := make([]string, 0, len(raw))
	issuerJWKS := make(map[string]string)
	for _, entry := range raw {
		switch value := entry.(type) {
		case string:
			issuers = append(issuers, canonicalizeDomain(value))
		case map[string]any:
			issuer, ok := value["issuer"].(string)
			if !ok || issuer == "" {
				return nil, nil, fmt.Errorf("issuer map entry is missing a valid \"issuer\" key")
			}
			issuer = canonicalizeDomain(issuer)
			issuers = append(issuers, issuer)
			if jwks, ok := value["jwks"].(string); ok && jwks != "" {
				if isInlineJWKS(jwks) {
					if err := validateInlineJWKS(jwks); err != nil {
						return nil, nil, fmt.Errorf("issuer %q: %w", issuer, err)
					}
				}
				issuerJWKS[issuer] = jwks
			}
		}
	}
	return issuers, issuerJWKS, nil
}

// validateInlineJWKS checks that inline data is a JWKS document with an array-valued keys member.
func validateInlineJWKS(data string) error {
	var document struct {
		Keys json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal([]byte(data), &document); err != nil {
		return fmt.Errorf("invalid inline JWKS JSON")
	}
	if len(document.Keys) == 0 || bytes.Equal(bytes.TrimSpace(document.Keys), []byte("null")) {
		return fmt.Errorf("inline JWKS \"keys\" must be an array")
	}
	var keys []json.RawMessage
	if err := json.Unmarshal(document.Keys, &keys); err != nil {
		return fmt.Errorf("inline JWKS \"keys\" must be an array")
	}
	return nil
}

// canonicalizeDomain adds a trailing slash to the domain
func canonicalizeDomain(domain string) string {
	if !strings.HasSuffix(domain, "/") {
		domain += "/"
	}
	return domain
}

// canonicalizeDomains adds a trailing slash to all domains
func canonicalizeDomains(domains []string) []string {
	for index, domain := range domains {
		domains[index] = canonicalizeDomain(domain)
	}
	return domains
}

// pemContent returns the value if it is alread a PEM or reads the file if it is a filename.
func pemContent(value string) (string, error) {
	if value == "" || strings.HasPrefix(value, "-----BEGIN") {
		return value, nil
	}
	content, err := os.ReadFile(value)
	if err != nil {
		return "", err
	}
	return string(content), nil
}

// fingerprint returns a hex SHA-256 digest identifying the TLS configuration used to fetch keys.
// Both lists are sorted so that order doesn't matter, and JSON encoding keeps entry and list boundaries unambiguous.
func fingerprint(insecureSkipVerify []string, rootCAs []string) string {
	lists := [][]string{sorted(insecureSkipVerify), sorted(rootCAs)}
	encoded, _ := json.Marshal(lists) // Marshalling string slices cannot fail
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:])
}

// sorted returns a sorted copy of values, leaving the original unchanged.
func sorted(values []string) []string {
	copied := append([]string{}, values...)
	sort.Strings(copied)
	return copied
}

// NewDefaultClient returns an http.Client with the given root CAs, or a default client if no root CAs are provided.
// A nonzero timeout bounds each request made with the client; zero means no timeout.
func NewDefaultClient(pems []string, useSystemCertPool bool, timeout time.Duration) *http.Client {
	if pems == nil {
		return &http.Client{Timeout: timeout}
	}
	certs, _ := x509.SystemCertPool()
	if certs == nil || !useSystemCertPool {
		// We don't plan an option to set useSystemCertPool=false but it helps with test coverage
		certs = x509.NewCertPool()
	}
	for _, pem := range pems {
		if !certs.AppendCertsFromPEM([]byte(pem)) {
			log.Printf("failed to add root CA:\n%s", pem)
		}
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs: certs,
		},
	}
	return &http.Client{Transport: transport, Timeout: timeout}
}

// NewClients reads a list of domains in the InsecureSkipVerify configuration and creates a map of domains to http.Client with InsecureSkipVerify set.
// A nonzero timeout bounds each request made with the clients; zero means no timeout.
func NewClients(insecureSkipVerify []string, timeout time.Duration) map[string]*http.Client {
	// Create a single client with InsecureSkipVerify set
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // NOSONAR - intentional, opt-in per issuer via config (see README)
	}
	client := &http.Client{Transport: transport, Timeout: timeout}

	// Use it for all issuers in the InsecureSkipVerify configuration
	clients := make(map[string]*http.Client, len(insecureSkipVerify))
	for _, issuer := range insecureSkipVerify {
		clients[issuer] = client
	}
	return clients
}

// NewTemplate creates a template from the given string, or nil if not specified.
func NewTemplate(text string) *template.Template {
	if text == "" {
		return nil
	}
	functions := template.FuncMap{
		"URLQueryEscape": url.QueryEscape,
		"HTMLEscape":     html.EscapeString,
		"Split":          strings.Split,
		"Index":          func(slice []string, index int) string { return slice[index] },
	}
	return template.Must(template.New("template").Funcs(functions).Option("missingkey=error").Parse(text))
}

// NewTemplateVariables creates a template data map for the given request.
// We start with a clone of our environment variables and add the the per-request variables.
// The purpose of environment variables is to allow a easier way to set a configurable but then fixed value for a claim
// requirement in the configuration file (as rewriting the configuration file is harder than setting environment variables).
func (plugin *JWTPlugin) NewTemplateVariables(request *http.Request) *TemplateVariables {
	// copy the environment variables
	variables := make(TemplateVariables, len(plugin.environment)+6)
	for key, value := range plugin.environment {
		variables[key] = value
	}

	variables["Method"] = request.Method
	variables["Host"] = request.Host
	variables["Path"] = request.URL.RequestURI()
	if request.URL.Host != "" {
		// If request.URL.Host is set, we can use all the URL values directly
		variables["Scheme"] = request.URL.Scheme
		variables["URL"] = request.URL.String()
	} else {
		// (In at least some situations) Traefik sets only the path in the request.URL, so we need to reconstruct it
		variables["Scheme"] = request.Header.Get("X-Forwarded-Proto")
		if variables["Scheme"] == "" {
			variables["Scheme"] = "https"
		}
		variables["URL"] = fmt.Sprintf("%s://%s%s", variables["Scheme"], variables["Host"], variables["Path"])
	}

	if plugin.logUnauthorized != "" {
		variables["logUnauthorized"] = plugin.logUnauthorized
	}

	return &variables
}

// NewStringSet returns a set of strings
func NewCaseInsensitiveSet(values []string) map[string]struct{} {
	set := make(map[string]struct{}, len(values))
	for _, value := range values {
		if value != "" {
			set[strings.ToUpper(value)] = struct{}{}
		}
	}
	return set
}

// expandTemplate returns the redirect URL from the plugin.redirect template and expands it with the given parameters.
func expandTemplate(redirectTemplate *template.Template, variables *TemplateVariables) (string, error) {
	var buffer bytes.Buffer
	err := redirectTemplate.Execute(&buffer, variables)
	if err != nil {
		return "", err
	}
	return buffer.String(), nil

}

// extractToken extracts the token from the request using the first configured method that finds one, in order of cookie, header, query parameter.
func (plugin *JWTPlugin) extractToken(request *http.Request) string {
	token := ""
	if plugin.cookieName != "" {
		token = plugin.extractTokenFromCookie(request)
	}
	if len(token) == 0 && plugin.headerName != "" {
		token = plugin.extractTokenFromHeader(request)
	}
	if len(token) == 0 && plugin.parameterName != "" {
		token = plugin.extractTokenFromQuery(request)
	}
	return token
}

// extractTokenFromCookie extracts the token from the cookie. If the token is found, it is removed from the cookies unless forwardToken is true.
func (plugin *JWTPlugin) extractTokenFromCookie(request *http.Request) string {
	cookie, err := request.Cookie(plugin.cookieName)
	if err != nil {
		return ""
	}
	if !plugin.forwardToken {
		cookies := request.Cookies()
		request.Header.Del("Cookie")
		for _, cookie := range cookies {
			if cookie.Name != plugin.cookieName {
				request.AddCookie(cookie)
			}
		}
	}
	return cookie.Value
}

// extractTokenFromHeader extracts the token from the header. If the token is found, it is removed from the header unless forwardToken is true.
func (plugin *JWTPlugin) extractTokenFromHeader(request *http.Request) string {
	header, ok := request.Header[plugin.headerName]
	if !ok {
		return ""
	}

	token := header[0]

	if !plugin.forwardToken {
		request.Header.Del(plugin.headerName)
	}

	if len(token) >= 7 && strings.EqualFold(token[:7], "Bearer ") {
		return token[7:]
	}
	return token
}

// extractTokenFromQuery extracts the token from the query parameter. If the token is found, it is removed from the query unless forwardToken is true.
func (plugin *JWTPlugin) extractTokenFromQuery(request *http.Request) string {
	if request.URL.Query().Has(plugin.parameterName) {
		token := request.URL.Query().Get(plugin.parameterName)
		if !plugin.forwardToken {
			query := request.URL.Query()
			query.Del(plugin.parameterName)
			request.URL.RawQuery = query.Encode()
			request.RequestURI = request.URL.RequestURI()
		}
		return token
	}
	return ""
}

// The following code is copied from the Go standard library net/http package, as hasToken is not exported.
// We have also added '+' as a token boundary character.

// hasToken returns true if the header contains the token.
// case-insensitive, with space, comma boundaries.
// header may contain mixed cased; token must be all lowercase.
func hasToken(header, token string) bool {
	if len(token) > len(header) || token == "" {
		return false
	}
	if header == token {
		return true
	}
	for start := 0; start <= len(header)-len(token); start++ {
		// Check that first character is good.
		// The token is ASCII, so checking only a single byte
		// is sufficient. We skip this potential starting
		// position if both the first byte and its potential
		// ASCII uppercase equivalent (b|0x20) don't match.
		// False positives ('^' => '~') are caught by EqualFold.
		if character := header[start]; character != token[0] && character|0x20 != token[0] {
			continue
		}
		// Check that start is on a valid token boundary.
		if start > 0 && !isTokenBoundary(header[start-1]) {
			continue
		}
		end := start + len(token)
		// Check that end is on a valid token boundary.
		if end != len(header) && !isTokenBoundary(header[end]) {
			continue
		}
		if strings.EqualFold(header[start:end], token) {
			return true
		}
	}
	return false
}

// isTokenBoundary returns true if the character is a token boundary.
func isTokenBoundary(character byte) bool {
	return character == ' ' || character == ',' || character == '\t' || character == '+'
}
