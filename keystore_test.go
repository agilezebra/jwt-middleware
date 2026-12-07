package jwt_middleware

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
)

// countingServer runs a test server that serves the given JWKS and counts the fetches made to its jwks endpoint.
func countingServer(keys jose.JSONWebKeySet, fetches *atomic.Int64) *httptest.Server {
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	mux.HandleFunc("/.well-known/openid-configuration", func(response http.ResponseWriter, request *http.Request) {
		payload, err := json.Marshal(OpenIDConfiguration{JWKSURI: server.URL + "/.well-known/jwks.json"})
		if err != nil {
			panic(err)
		}
		fmt.Fprintln(response, string(payload)) //nolint:errcheck
	})
	mux.HandleFunc("/.well-known/jwks.json", func(response http.ResponseWriter, request *http.Request) {
		fetches.Add(1)
		payload, err := json.Marshal(keys)
		if err != nil {
			panic(err)
		}
		fmt.Fprintln(response, string(payload)) //nolint:errcheck
	})
	return server
}

// signingKey generates an RSA key pair, returning the private key, a JWKS holding the public key, and its kid.
func signingKey(tester *testing.T) (*rsa.PrivateKey, jose.JSONWebKeySet, string) {
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		tester.Fatal(err)
	}
	jwk, kid := convertKeyToJWKWithKID(&private.PublicKey, "RS256")
	return private, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}}, kid
}

// signToken signs a token with the given private key and kid, bearing the given issuer (or no iss claim if empty).
func signToken(tester *testing.T, private *rsa.PrivateKey, kid string, issuer string) string {
	claims := jwt.MapClaims{}
	if issuer != "" {
		claims["iss"] = issuer
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = kid
	signed, err := token.SignedString(private)
	if err != nil {
		tester.Fatal(err)
	}
	return signed
}

// buildPlugin creates a plugin instance the way traefik does on every dynamic configuration change.
func buildPlugin(tester *testing.T, configText string) http.Handler {
	config, err := createConfig(configText)
	if err != nil {
		tester.Fatal(err)
	}
	next := http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {})
	plugin, err := New(context.Background(), next, config, "test-jwt-middleware")
	if err != nil {
		tester.Fatal(err)
	}
	return plugin
}

// sendRequest sends a request with the given token through the plugin and returns the response status code.
func sendRequest(tester *testing.T, plugin http.Handler, token string) int {
	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://app.example.com/home", nil)
	if err != nil {
		tester.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	plugin.ServeHTTP(response, request)
	return response.Code
}

// TestKeyCacheSurvivesRebuild verifies that keys fetched on demand by one plugin instance are
// still cached when the instance is replaced: traefik re-instantiates middleware plugins on
// every dynamic configuration change and the replacement must not re-fetch from the issuer.
func TestKeyCacheSurvivesRebuild(tester *testing.T) {
	private, keys, kid := signingKey(tester)
	var fetches atomic.Int64
	server := countingServer(keys, &fetches)
	defer server.Close()
	token := signToken(tester, private, kid, server.URL)

	configText := fmt.Sprintf(`
		issuers:
			- %s
		skipPrefetch: true`, server.URL)

	plugin := buildPlugin(tester, configText)
	if code := sendRequest(tester, plugin, token); code != http.StatusOK {
		tester.Fatalf("first instance: expected %d, got %d", http.StatusOK, code)
	}
	if count := fetches.Load(); count != 1 {
		tester.Fatalf("expected 1 fetch after the first instance, got %d", count)
	}

	rebuilt := buildPlugin(tester, configText)
	if code := sendRequest(tester, rebuilt, token); code != http.StatusOK {
		tester.Fatalf("rebuilt instance: expected %d, got %d", http.StatusOK, code)
	}
	if count := fetches.Load(); count != 1 {
		tester.Fatalf("keys were re-fetched on middleware rebuild: %d fetches", count)
	}
}

// inlineConfig returns a plugin configuration trusting the issuer with the given keys as inline JWKS data.
func inlineConfig(tester *testing.T, issuer string, keys jose.JSONWebKeySet) string {
	data, err := json.Marshal(keys)
	if err != nil {
		tester.Fatal(err)
	}
	return fmt.Sprintf(`
		issuers:
			- issuer: %s
			  jwks: '%s'
		skipPrefetch: true`, issuer, data)
}

// TestInlineJWKSRotationCreatesNewStore verifies that changed inline data gives the rebuilt plugin
// a new store, and that the rebuilt plugin does not accept the keys still cached in the old one.
func TestInlineJWKSRotationCreatesNewStore(tester *testing.T) {
	oldPrivate, oldKeys, oldKid := signingKey(tester)
	newPrivate, newKeys, newKid := signingKey(tester)
	issuer := "https://inline-rotation.example.com"

	plugin := buildPlugin(tester, inlineConfig(tester, issuer, oldKeys))
	oldToken := signToken(tester, oldPrivate, oldKid, issuer)
	if code := sendRequest(tester, plugin, oldToken); code != http.StatusOK {
		tester.Fatalf("old data: expected %d, got %d", http.StatusOK, code)
	}

	rebuilt := buildPlugin(tester, inlineConfig(tester, issuer, newKeys))
	if plugin.(*JWTPlugin).store(canonicalizeDomain(issuer)) == rebuilt.(*JWTPlugin).store(canonicalizeDomain(issuer)) {
		tester.Fatal("rotated inline data shares the old store")
	}
	newToken := signToken(tester, newPrivate, newKid, issuer)
	if code := sendRequest(tester, rebuilt, newToken); code != http.StatusOK {
		tester.Fatalf("new data: expected %d, got %d", http.StatusOK, code)
	}
	if code := sendRequest(tester, rebuilt, oldToken); code != http.StatusUnauthorized {
		tester.Fatalf("retired data: expected %d, got %d", http.StatusUnauthorized, code)
	}
	if code := sendRequest(tester, rebuilt, signToken(tester, oldPrivate, oldKid, "")); code != http.StatusUnauthorized {
		tester.Fatalf("retired data without iss: expected %d, got %d", http.StatusUnauthorized, code)
	}
}

// TestInlineJWKSDoesNotParseSourceAsURL verifies that inline data bypasses URL-specific client selection.
func TestInlineJWKSDoesNotParseSourceAsURL(tester *testing.T) {
	_, keys, kid := signingKey(tester)
	data, err := json.Marshal(keys)
	if err != nil {
		tester.Fatal(err)
	}

	var output bytes.Buffer
	previousOutput := log.Writer()
	log.SetOutput(&output)
	tester.Cleanup(func() { log.SetOutput(previousOutput) })

	localKeystore := &KeyStore{stores: make(map[Identity]*Store)}
	store := localKeystore.store(Identity{issuer: "https://inline.example.com/", source: string(data)}, nil, &http.Client{})
	if err := store.fetch(); err != nil {
		tester.Fatal(err)
	}
	if store.key(kid) == nil {
		tester.Fatal("inline source did not populate the store")
	}
	if strings.Contains(output.String(), "failed to parse url") {
		tester.Fatalf("inline source was parsed as a URL: %s", output.String())
	}
}

// TestSourcesAreIsolated verifies that a middleware declaring its own JWKS source for an issuer
// cannot make another middleware trusting the same issuer accept its keys, whichever is built first.
func TestSourcesAreIsolated(tester *testing.T) {
	for _, inlineFirst := range []bool{false, true} {
		tester.Run(fmt.Sprintf("inlineFirst=%v", inlineFirst), func(tester *testing.T) {
			discoveredPrivate, discoveredKeys, discoveredKid := signingKey(tester)
			inlinePrivate, inlineKeys, inlineKid := signingKey(tester)
			var fetches atomic.Int64
			server := countingServer(discoveredKeys, &fetches)
			defer server.Close()

			discoveryConfig := fmt.Sprintf(`
				issuers:
					- %s
				skipPrefetch: true`, server.URL)
			var discovery, inline http.Handler
			if inlineFirst {
				inline = buildPlugin(tester, inlineConfig(tester, server.URL, inlineKeys))
				discovery = buildPlugin(tester, discoveryConfig)
			} else {
				discovery = buildPlugin(tester, discoveryConfig)
				inline = buildPlugin(tester, inlineConfig(tester, server.URL, inlineKeys))
			}

			discoveredToken := signToken(tester, discoveredPrivate, discoveredKid, server.URL)
			inlineToken := signToken(tester, inlinePrivate, inlineKid, server.URL)
			cases := []struct {
				name   string
				plugin http.Handler
				token  string
				status int
			}{
				{"discovery accepts discovered key", discovery, discoveredToken, http.StatusOK},
				{"inline accepts inline key", inline, inlineToken, http.StatusOK},
				{"discovery rejects inline key", discovery, inlineToken, http.StatusUnauthorized},
				{"inline rejects discovered key", inline, discoveredToken, http.StatusUnauthorized},
				{"discovery rejects inline key without iss", discovery, signToken(tester, inlinePrivate, inlineKid, ""), http.StatusUnauthorized},
				{"inline rejects discovered key without iss", inline, signToken(tester, discoveredPrivate, discoveredKid, ""), http.StatusUnauthorized},
			}
			for _, test := range cases {
				if code := sendRequest(tester, test.plugin, test.token); code != test.status {
					tester.Errorf("%s: expected %d, got %d", test.name, test.status, code)
				}
			}
		})
	}
}

// TestIdenticalConfigurationsShareStore verifies that middlewares with the same issuer, source and
// TLS configuration share one store, whatever the order of their TLS configuration lists.
func TestIdenticalConfigurationsShareStore(tester *testing.T) {
	issuer := "https://shared.example.com/"
	configText := func(hosts string) string {
		return fmt.Sprintf(`
			issuers:
				- %s
			insecureSkipVerify: [%s]
			skipPrefetch: true`, issuer, hosts)
	}
	first := buildPlugin(tester, configText("one.example.com, two.example.com")).(*JWTPlugin)
	second := buildPlugin(tester, configText("two.example.com, one.example.com")).(*JWTPlugin)
	if first.store(issuer) != second.store(issuer) {
		tester.Fatal("identically configured middlewares have different stores")
	}
}

// TestFetchTimeoutIsIsolated verifies that middlewares with different fetch timeouts use separate
// stores, each fetching with its own timeout, and that, as for any other difference in fetch
// configuration, neither looks up keys in the other's store.
func TestFetchTimeoutIsIsolated(tester *testing.T) {
	issuer := "https://timeout.example.com/"
	configText := func(timeout string) string {
		return fmt.Sprintf(`
			issuers:
				- %s
			insecureSkipVerify: [timeout.example.com]
			fetchTimeout: "%s"
			skipPrefetch: true`, issuer, timeout)
	}
	short := buildPlugin(tester, configText("1s")).(*JWTPlugin)
	long := buildPlugin(tester, configText("2s")).(*JWTPlugin)
	shortStore := short.store(issuer)
	longStore := long.store(issuer)
	if shortStore == longStore {
		tester.Fatal("middlewares with different fetchTimeout share a store")
	}
	for _, test := range []struct {
		store    *Store
		expected time.Duration
	}{{shortStore, time.Second}, {longStore, 2 * time.Second}} {
		if timeout := test.store.defaultClient.Timeout; timeout != test.expected {
			tester.Errorf("default client: expected timeout %v, got %v", test.expected, timeout)
		}
		if timeout := test.store.clientFor(issuer).Timeout; timeout != test.expected {
			tester.Errorf("insecure client: expected timeout %v, got %v", test.expected, timeout)
		}
	}

	shortStore.lock.Lock()
	shortStore.keys["isolated"] = "key"
	shortStore.lock.Unlock()
	if key := keystore.key("isolated", long.fingerprint, long.fetchTimeout, long.source); key != nil {
		tester.Errorf("a key fetched with another timeout matched: %v", key)
	}
	if key := keystore.key("isolated", short.fingerprint, short.fetchTimeout, short.source); key != "key" {
		tester.Errorf("expected the key fetched with the same timeout to match, got %v", key)
	}
}

// TestInsecureSkipVerifyIsIsolated verifies that one middleware skipping certificate verification for an
// issuer's host does not cause another middleware trusting the same issuer to skip verification.
func TestInsecureSkipVerifyIsIsolated(tester *testing.T) {
	private, keys, kid := signingKey(tester)
	server := httptest.NewTLSServer(http.NewServeMux())
	defer server.Close()
	server.Config.Handler.(*http.ServeMux).HandleFunc("/.well-known/jwks.json", func(response http.ResponseWriter, request *http.Request) {
		payload, err := json.Marshal(keys)
		if err != nil {
			panic(err)
		}
		fmt.Fprintln(response, string(payload)) //nolint:errcheck
	})
	host := hostname(server.URL)
	token := signToken(tester, private, kid, server.URL)

	insecure := buildPlugin(tester, fmt.Sprintf(`
		issuers:
			- %s
		insecureSkipVerify: [%s]
		skipPrefetch: true`, server.URL, host))
	verifying := buildPlugin(tester, fmt.Sprintf(`
		issuers:
			- %s
		skipPrefetch: true`, server.URL))

	issuer := canonicalizeDomain(server.URL)
	insecureStore := insecure.(*JWTPlugin).store(issuer)
	verifyingStore := verifying.(*JWTPlugin).store(issuer)
	if insecureStore == verifyingStore {
		tester.Fatal("middlewares with different insecureSkipVerify share a store")
	}
	if insecureStore.clientFor(server.URL) == verifyingStore.clientFor(server.URL) {
		tester.Fatal("middlewares with different insecureSkipVerify share a client")
	}
	if _, ok := verifyingStore.clients[host]; ok {
		tester.Fatal("the verifying middleware's store skips verification")
	}

	if code := sendRequest(tester, insecure, token); code != http.StatusOK {
		tester.Fatalf("insecure: expected %d, got %d", http.StatusOK, code)
	}
	if code := sendRequest(tester, verifying, token); code != http.StatusUnauthorized {
		tester.Fatalf("verifying: expected %d, got %d", http.StatusUnauthorized, code)
	}
}

// TestKeyMatchesCallerIdentity verifies that the any-trusted-issuer lookup only considers stores
// whose identity is the one the caller would itself use.
func TestKeyMatchesCallerIdentity(tester *testing.T) {
	localKeystore := &KeyStore{stores: make(map[Identity]*Store)}
	issuer := "https://identity.example.com/"
	store := localKeystore.store(Identity{issuer: issuer, source: "source", fingerprint: "fingerprint"}, nil, &http.Client{})
	store.keys["kid"] = "key"

	other := localKeystore.store(Identity{issuer: "https://other.example.com/", source: "source", fingerprint: "fingerprint"}, nil, &http.Client{})
	other.keys["other"] = "other key"

	// The caller trusts only the identity issuer, so the other store must never match
	configured := func(source string, trusted bool) func(string) (string, bool) {
		return func(candidate string) (string, bool) {
			if candidate != issuer {
				return "", false
			}
			return source, trusted
		}
	}
	cases := []struct {
		name        string
		fingerprint string
		timeout     time.Duration
		configured  func(string) (string, bool)
		expected    any
	}{
		{"matching identity", "fingerprint", 0, configured("source", true), "key"},
		{"different fingerprint", "other", 0, configured("source", true), nil},
		{"different timeout", "fingerprint", time.Second, configured("source", true), nil},
		{"different source", "fingerprint", 0, configured("other", true), nil},
		{"untrusted issuer", "fingerprint", 0, configured("source", false), nil},
	}
	for _, test := range cases {
		if key := localKeystore.key("kid", test.fingerprint, test.timeout, test.configured); key != test.expected {
			tester.Errorf("%s: expected %v, got %v", test.name, test.expected, key)
		}
	}
	if key := localKeystore.key("missing", "fingerprint", 0, configured("source", true)); key != nil {
		tester.Errorf("missing kid: expected nil, got %v", key)
	}
	if key := localKeystore.key("other", "fingerprint", 0, configured("source", true)); key != nil {
		tester.Errorf("untrusted other issuer: expected nil, got %v", key)
	}
}

// TestRefreshSurvivesRebuilds verifies that background key refresh runs once per issuer store
// no matter how many times traefik rebuilds the middleware: without this, every rebuild
// leaks an immortal refresh goroutine and the fetch rate against the issuer grows without bound.
func TestRefreshSurvivesRebuilds(tester *testing.T) {
	_, keys, _ := signingKey(tester)
	var fetches atomic.Int64
	server := countingServer(keys, &fetches)
	defer server.Close()

	configText := fmt.Sprintf(`
		issuers:
			- %s
		skipPrefetch: true
		refreshKeysInterval: 50ms`, server.URL)

	for range 5 {
		buildPlugin(tester, configText)
	}
	time.Sleep(500 * time.Millisecond)
	if count := fetches.Load(); count > 15 {
		tester.Fatalf("fetch rate implies duplicated refresh loops: %d fetches in 500ms at a 50ms interval", count)
	}
}

// storeFor returns the existing shared store for the given issuer, discovered with the default TLS
// configuration, without registering with it.
func storeFor(tester *testing.T, issuer string) *Store {
	keystore.lock.RLock()
	defer keystore.lock.RUnlock()
	store, ok := keystore.stores[Identity{issuer: canonicalizeDomain(issuer), fingerprint: fingerprint(nil, nil)}]
	if !ok {
		tester.Fatalf("no store for issuer %s", issuer)
	}
	return store
}

// refreshing returns whether the store is being arbitrarily refreshed
// (refreshing is scheduled while the store's interval is nonzero).
func refreshing(store *Store) bool {
	store.lock.RLock()
	defer store.lock.RUnlock()
	return store.interval > 0
}

// due returns when the store's next arbitrary refresh is due.
func due(store *Store) time.Time {
	store.lock.RLock()
	defer store.lock.RUnlock()
	return store.deadline
}

// TestShortestRefreshIntervalWins verifies that a store shared by middlewares with different
// refreshKeysInterval values adopts the shortest, including when the shorter interval arrives
// while a refresh is already scheduled at a longer cadence.
func TestShortestRefreshIntervalWins(tester *testing.T) {
	_, keys, _ := signingKey(tester)
	var fetches atomic.Int64
	server := countingServer(keys, &fetches)
	defer server.Close()

	// The long cadence is 1s: it must never fire within the observation window below,
	// but be short enough for this test to outlive its superseded sleeper (see below)
	buildPlugin(tester, fmt.Sprintf(`
		issuers:
			- %s
		skipPrefetch: true
		refreshKeysInterval: 1s`, server.URL))
	buildPlugin(tester, fmt.Sprintf(`
		issuers:
			- %s
		skipPrefetch: true
		refreshKeysInterval: 50ms`, server.URL))

	time.Sleep(500 * time.Millisecond)
	if count := fetches.Load(); count < 3 {
		tester.Fatalf("later registrant's shorter interval did not take effect: %d fetches in 500ms at a 50ms interval", count)
	}

	// Outlive the long cadence's superseded sleeper, which wakes at its original deadline (~1s)
	// and must exit without fetching or re-arming; doing so here (rather than relying on later
	// tests to keep the process alive) guarantees it however the suite is composed or filtered
	time.Sleep(700 * time.Millisecond)

	// Had the superseded sleeper wrongly re-armed, it would have spawned a second chain alongside
	// the original, and the fetch rate would now be roughly double the 50ms cadence
	count := fetches.Load()
	time.Sleep(500 * time.Millisecond)
	if delta := fetches.Load() - count; delta > 15 {
		tester.Fatalf("fetch rate implies the superseded sleeper spawned a second chain: %d fetches in 500ms at a 50ms interval", delta)
	}
}

// TestRefreshRetiresAndResurrects verifies that a store's scheduled refresh retires once the
// middleware set has been rebuilt without it (its issuer has left the dynamic configuration) and
// resumes when a later configuration references the issuer again.
func TestRefreshRetiresAndResurrects(tester *testing.T) {
	_, keys, _ := signingKey(tester)
	var fetches atomic.Int64
	server := countingServer(keys, &fetches)
	defer server.Close()

	_, otherKeys, _ := signingKey(tester)
	var otherFetches atomic.Int64
	other := countingServer(otherKeys, &otherFetches)
	defer other.Close()

	configText := fmt.Sprintf(`
		issuers:
			- %s
		skipPrefetch: true
		refreshKeysInterval: 50ms`, server.URL)
	buildPlugin(tester, configText)

	// Simulate "the middleware set was rebuilt without me": age the store's own registration
	// beyond the grace, then register a different issuer to advance the keystore's registration
	store := storeFor(tester, server.URL)
	store.lock.Lock()
	store.registered = time.Now().Add(-2 * retirementGrace)
	store.lock.Unlock()
	buildPlugin(tester, fmt.Sprintf(`
		issuers:
			- %s
		skipPrefetch: true`, other.URL))

	deadline := time.Now().Add(5 * time.Second)
	for refreshing(store) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if refreshing(store) {
		tester.Fatal("refresh did not retire after the middleware set was rebuilt without its store")
	}
	count := fetches.Load()
	time.Sleep(300 * time.Millisecond)
	if grown := fetches.Load(); grown != count {
		tester.Fatalf("fetches continued after retirement: %d -> %d", count, grown)
	}

	// After a quiet period, the next configuration apply removes the retired store from the
	// keystore: age the previous apply's last rebuild beyond the grace, and the retired store's
	// registration beyond the grace before that
	now := time.Now()
	store.lock.Lock()
	store.registered = now.Add(-4 * retirementGrace)
	store.lock.Unlock()
	keystore.lock.Lock()
	keystore.registered = now.Add(-2 * retirementGrace)
	keystore.lock.Unlock()
	buildPlugin(tester, fmt.Sprintf(`
		issuers:
			- %s
		skipPrefetch: true`, other.URL))
	keystore.lock.RLock()
	_, kept := keystore.stores[Identity{issuer: canonicalizeDomain(server.URL), fingerprint: fingerprint(nil, nil)}]
	keystore.lock.RUnlock()
	if kept {
		tester.Fatal("rebuild kept a store whose refresh had retired")
	}

	// A rebuild that references the issuer again resurrects the loop
	buildPlugin(tester, configText)
	deadline = time.Now().Add(5 * time.Second)
	for fetches.Load() == count && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if fetches.Load() == count {
		tester.Fatal("refresh did not resume after the issuer was registered again")
	}
}

// TestRebuiltRemovesOrphanedStores verifies that the first rebuild of a configuration apply removes
// the stores left out of the previous apply, so that stores keyed by superseded sources or TLS
// settings do not accumulate, while keeping every store the previous apply used.
func TestRebuiltRemovesOrphanedStores(tester *testing.T) {
	localKeystore := &KeyStore{stores: make(map[Identity]*Store)}
	orphaned := Identity{issuer: "https://orphaned.example.com/"}
	lagging := Identity{issuer: "https://lagging.example.com/"}
	current := Identity{issuer: "https://current.example.com/"}
	stores := map[Identity]*Store{}
	for _, identity := range []Identity{orphaned, lagging, current} {
		stores[identity] = localKeystore.store(identity, nil, http.DefaultClient)
	}

	// The previous apply's last rebuild happened a quiet period ago: the orphaned store missed it
	// by more than the grace, the lagging store registered within the grace before it, and the
	// current store with it
	previous := time.Now().Add(-2 * retirementGrace)
	localKeystore.registered = previous
	ages := map[Identity]time.Time{
		orphaned: previous.Add(-2 * retirementGrace),
		lagging:  previous.Add(-retirementGrace / 2),
		current:  previous,
	}
	for identity, registered := range ages {
		stores[identity].registered = registered
	}

	localKeystore.rebuilt()

	if !localKeystore.applied.Equal(previous) {
		tester.Fatal("a rebuild after a quiet period did not take the previous rebuild as the previous apply")
	}
	if _, ok := localKeystore.stores[orphaned]; ok {
		tester.Fatal("rebuild kept a store left out of the previous configuration apply")
	}
	for _, identity := range []Identity{lagging, current} {
		if localKeystore.stores[identity] != stores[identity] {
			tester.Fatalf("rebuild removed store %s that the previous configuration apply used", identity.issuer)
		}
	}
}

// TestRebuiltKeepsStoresAcrossAnApply verifies that the later rebuilds of a configuration apply
// keep the stores of middlewares not yet rebuilt in it: traefik rebuilds middlewares one after
// another, so comparing against the previous middleware's rebuild rather than the previous apply
// would discard the warm caches of every middleware rebuilt after the first.
func TestRebuiltKeepsStoresAcrossAnApply(tester *testing.T) {
	localKeystore := &KeyStore{stores: make(map[Identity]*Store)}
	identities := []Identity{
		{issuer: "https://first.example.com/"},
		{issuer: "https://second.example.com/"},
		{issuer: "https://third.example.com/"},
	}
	stores := map[Identity]*Store{}
	previous := time.Now().Add(-2 * retirementGrace)
	for _, identity := range identities {
		stores[identity] = localKeystore.store(identity, nil, http.DefaultClient)
		stores[identity].registered = previous
	}
	localKeystore.registered = previous

	// Rebuild each middleware in turn, as an apply after a quiet period does
	for _, identity := range identities {
		localKeystore.store(identity, nil, http.DefaultClient)
		localKeystore.rebuilt()
		for _, other := range identities {
			if localKeystore.stores[other] != stores[other] {
				tester.Fatalf("rebuilding %s removed store %s", identity.issuer, other.issuer)
			}
		}
	}
	if !localKeystore.applied.Equal(previous) {
		tester.Fatal("a rebuild within an apply moved the previous apply's timestamp")
	}
}

// TestRebuiltRemovesOrphanedStoresWithoutQuietPeriods verifies that orphaned stores are still removed
// when configuration applies follow one another more closely than the grace, so that no rebuild is
// ever followed by a quiet period, while stores every apply registers are kept.
func TestRebuiltRemovesOrphanedStoresWithoutQuietPeriods(tester *testing.T) {
	localKeystore := &KeyStore{stores: make(map[Identity]*Store)}
	orphaned := Identity{issuer: "https://orphaned.example.com/"}
	current := Identity{issuer: "https://current.example.com/"}
	original := localKeystore.store(current, nil, http.DefaultClient)
	localKeystore.store(orphaned, nil, http.DefaultClient)

	// Simulate rebuilds every half grace, each registering only the current store, by shifting
	// every recorded time back by half the grace before each rebuild
	shift := func(times ...*time.Time) {
		for _, recorded := range times {
			*recorded = recorded.Add(-retirementGrace / 2)
		}
	}
	for step := 0; ; step++ {
		if step > 10 {
			tester.Fatal("rebuilds closer together than the grace never removed the orphaned store")
		}
		shift(&localKeystore.registered, &localKeystore.applied, &localKeystore.checkpoint)
		for _, store := range localKeystore.stores {
			shift(&store.registered)
		}
		localKeystore.store(current, nil, http.DefaultClient)
		localKeystore.rebuilt()
		if localKeystore.stores[current] != original {
			tester.Fatal("rebuild removed the store every apply registered")
		}
		if _, ok := localKeystore.stores[orphaned]; !ok {
			break
		}
	}
}

// TestBuildingPluginsKeepsWarmStores verifies end to end that rebuilding several differently
// configured middlewares after a quiet period reuses each one's warm store without refetching.
func TestBuildingPluginsKeepsWarmStores(tester *testing.T) {
	configs := []string{}
	counters := []*atomic.Int64{}
	urls := []string{}
	for range 3 {
		_, keys, _ := signingKey(tester)
		fetches := &atomic.Int64{}
		server := countingServer(keys, fetches)
		defer server.Close()
		counters = append(counters, fetches)
		urls = append(urls, server.URL)
		configs = append(configs, fmt.Sprintf(`
			issuers:
				- %s
			skipPrefetch: true`, server.URL))
	}
	stores := []*Store{}
	for index, config := range configs {
		buildPlugin(tester, config)
		store := storeFor(tester, urls[index])
		if err := store.fetch(); err != nil {
			tester.Fatal(err)
		}
		stores = append(stores, store)
	}

	// Age every registration as a quiet period would
	past := time.Now().Add(-2 * retirementGrace)
	for _, store := range stores {
		store.lock.Lock()
		store.registered = past
		store.lock.Unlock()
	}
	keystore.lock.Lock()
	keystore.registered = past
	keystore.lock.Unlock()

	for index, config := range configs {
		buildPlugin(tester, config)
		if store := storeFor(tester, urls[index]); store != stores[index] || !store.warm() {
			tester.Fatalf("rebuild %d did not reuse its warm store", index)
		}
	}
	for index, fetches := range counters {
		if count := fetches.Load(); count != 1 {
			tester.Fatalf("issuer %d: expected 1 fetch, got %d", index, count)
		}
	}
}

// TestKeystoreConcurrentAccess exercises store, rebuilt and key concurrently, for the race
// detector to verify their locking.
func TestKeystoreConcurrentAccess(tester *testing.T) {
	localKeystore := &KeyStore{stores: make(map[Identity]*Store)}
	configured := func(string) (string, bool) { return "", true }
	var group sync.WaitGroup
	for worker := range 8 {
		group.Add(1)
		go func() {
			defer group.Done()
			for iteration := range 200 {
				identity := Identity{issuer: fmt.Sprintf("https://%d-%d.example.com/", worker, iteration%5)}
				localKeystore.store(identity, nil, http.DefaultClient)
				localKeystore.rebuilt()
				localKeystore.key("kid", "", 0, configured)
			}
		}()
	}
	group.Wait()
}

// TestQuietClusterNeverRetires verifies that retirement is driven by rebuilds, not by time:
// with no registrations happening anywhere, a store keeps refreshing indefinitely,
// however long ago the store was last registered.
func TestQuietClusterNeverRetires(tester *testing.T) {
	_, keys, _ := signingKey(tester)
	var fetches atomic.Int64
	server := countingServer(keys, &fetches)
	defer server.Close()

	buildPlugin(tester, fmt.Sprintf(`
		issuers:
			- %s
		skipPrefetch: true
		refreshKeysInterval: 50ms`, server.URL))

	// Move both registration timestamps equally far into the past: on a quiet cluster the two
	// stay equal however much time passes, and equal timestamps must never trigger retirement
	store := storeFor(tester, server.URL)
	past := time.Now().Add(-10 * retirementGrace)
	store.lock.Lock()
	store.registered = past
	store.lock.Unlock()
	keystore.lock.Lock()
	keystore.registered = past
	keystore.lock.Unlock()

	count := fetches.Load()
	time.Sleep(500 * time.Millisecond)
	if !refreshing(store) {
		tester.Fatal("refresh retired on a quiet cluster")
	}
	if fetches.Load() <= count {
		tester.Fatal("refresh stopped fetching on a quiet cluster")
	}
}

// TestTrafficDoesNotRetirePeers verifies that request-time lookups are not mistaken for
// configuration rebuilds: only a middleware (re)registering its issuers advances the keystore's
// rebuild timestamp, so sustained traffic for one issuer can never age another, quieter issuer
// towards retirement — while still keeping the trafficked store itself registered.
func TestTrafficDoesNotRetirePeers(tester *testing.T) {
	private, keys, kid := signingKey(tester)
	var fetches atomic.Int64
	server := countingServer(keys, &fetches)
	defer server.Close()
	token := signToken(tester, private, kid, server.URL)

	plugin := buildPlugin(tester, fmt.Sprintf(`
		issuers:
			- %s
		skipPrefetch: true`, server.URL))
	store := storeFor(tester, server.URL)

	keystore.lock.RLock()
	rebuilt := keystore.registered
	keystore.lock.RUnlock()
	store.lock.RLock()
	registered := store.registered
	store.lock.RUnlock()

	// Ensure the clock advances past the registration timestamp whatever its granularity
	time.Sleep(10 * time.Millisecond)
	if code := sendRequest(tester, plugin, token); code != http.StatusOK {
		tester.Fatalf("expected %d, got %d", http.StatusOK, code)
	}

	keystore.lock.RLock()
	advanced := keystore.registered
	keystore.lock.RUnlock()
	if !advanced.Equal(rebuilt) {
		tester.Fatal("request traffic advanced the keystore's rebuild timestamp: traffic for one issuer could retire another")
	}
	store.lock.RLock()
	touched := store.registered
	store.lock.RUnlock()
	if !touched.After(registered) {
		tester.Fatal("request traffic did not keep the trafficked store registered")
	}
}

// TestFetchPostponesScheduledRefresh verifies that any fetch restarts the full refresh interval:
// refreshing means "fetch if not fetched within the interval", not a fixed metronome, so when the
// scheduled refresh comes due after an intervening fetch it re-arms for the remainder rather than
// fetching again.
func TestFetchPostponesScheduledRefresh(tester *testing.T) {
	_, keys, _ := signingKey(tester)
	var fetches atomic.Int64
	server := countingServer(keys, &fetches)
	defer server.Close()

	buildPlugin(tester, fmt.Sprintf(`
		issuers:
			- %s
		skipPrefetch: true
		refreshKeysInterval: 500ms`, server.URL))

	store := storeFor(tester, server.URL)
	before := due(store)
	time.Sleep(400 * time.Millisecond)
	if err := store.fetch(); err != nil {
		tester.Fatal(err)
	}

	// When the original deadline expires, the scheduled refresh re-arms rather than fetches
	deadline := time.Now().Add(5 * time.Second)
	for !due(store).After(before) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !due(store).After(before) {
		tester.Fatal("the scheduled refresh was not postponed by the fetch")
	}
	if count := fetches.Load(); count != 1 {
		tester.Fatalf("the scheduled refresh fetched despite the intervening fetch: %d fetches", count)
	}

	// And refreshing continues from the postponed deadline
	for fetches.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if count := fetches.Load(); count < 2 {
		tester.Fatalf("scheduled refreshing did not continue after being postponed: %d fetches", count)
	}
}

// TestRefreshWaitsForPrefetchDelay verifies that a configured prefetch delay is honored even when
// refreshKeysInterval is shorter: the delay exists to give an issuer behind the same traefik time
// to come up, so no background fetch of any kind may hit it earlier, and the prefetch (not a
// refresh tick) must be the first fetch.
func TestRefreshWaitsForPrefetchDelay(tester *testing.T) {
	_, keys, _ := signingKey(tester)
	var fetches atomic.Int64
	server := countingServer(keys, &fetches)
	defer server.Close()

	buildPlugin(tester, fmt.Sprintf(`
		issuers:
			- %s
		delayPrefetch: 300ms
		refreshKeysInterval: 50ms`, server.URL))

	time.Sleep(150 * time.Millisecond)
	if count := fetches.Load(); count != 0 {
		tester.Fatalf("issuer was fetched %d times before the prefetch delay", count)
	}
	deadline := time.Now().Add(5 * time.Second)
	for fetches.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if fetches.Load() == 0 {
		tester.Fatal("prefetch never happened after the delay")
	}
}

// TestPrefetchSkipsWarmStores verifies that the prefetch performed on plugin creation is
// skipped when an earlier instance has already fetched the issuer's keys, so that constant
// middleware rebuilds do not translate into constant fetches from the issuer.
func TestPrefetchSkipsWarmStores(tester *testing.T) {
	_, keys, _ := signingKey(tester)
	var fetches atomic.Int64
	server := countingServer(keys, &fetches)
	defer server.Close()

	configText := fmt.Sprintf(`
		issuers:
			- %s`, server.URL)

	buildPlugin(tester, configText)
	deadline := time.Now().Add(5 * time.Second)
	for fetches.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if count := fetches.Load(); count != 1 {
		tester.Fatalf("expected 1 prefetch from the first instance, got %d", count)
	}
	time.Sleep(200 * time.Millisecond) // allow the fetched keys to reach the store before rebuilding

	for range 4 {
		buildPlugin(tester, configText)
	}
	time.Sleep(300 * time.Millisecond) // allow any (erroneous) prefetches from the rebuilds to happen
	if count := fetches.Load(); count != 1 {
		tester.Fatalf("prefetch re-fetched keys on middleware rebuild: %d fetches", count)
	}
}

// TestReturningIssuerStartsWithFreshStore verifies that a configuration reintroducing an issuer
// that an earlier configuration left unused discards the stale store rather than reviving it: the
// rebuild removes orphaned stores before the plugin registers its own issuers.
func TestReturningIssuerStartsWithFreshStore(tester *testing.T) {
	_, keys, _ := signingKey(tester)
	var fetches atomic.Int64
	server := countingServer(keys, &fetches)
	defer server.Close()
	configText := fmt.Sprintf(`
		issuers:
			- %s
		skipPrefetch: true`, server.URL)

	buildPlugin(tester, configText)
	stale := storeFor(tester, server.URL)
	if err := stale.fetch(); err != nil {
		tester.Fatal(err)
	}

	// The previous apply's last rebuild happened a quiet period ago, and the store missed it
	past := time.Now().Add(-2 * retirementGrace)
	stale.lock.Lock()
	stale.registered = past.Add(-2 * retirementGrace)
	stale.lock.Unlock()
	keystore.lock.Lock()
	keystore.registered = past
	keystore.lock.Unlock()

	buildPlugin(tester, configText)
	if store := storeFor(tester, server.URL); store == stale || store.warm() {
		tester.Fatal("a returning issuer revived the store an earlier configuration left unused")
	}
}

// TestFallbackLookupKeepsStoreRegistered verifies that a key found for a token without an iss claim
// counts as use of its store, so that a store used only that way (as a wildcard-matched store may be,
// as no rebuild registers it) survives the next rebuild.
func TestFallbackLookupKeepsStoreRegistered(tester *testing.T) {
	localKeystore := &KeyStore{stores: make(map[Identity]*Store)}
	identity := Identity{issuer: "https://tenant.example.com/"}
	store := localKeystore.store(identity, nil, http.DefaultClient)
	store.keys["kid"] = "key"

	previous := time.Now().Add(-2 * retirementGrace)
	store.registered = previous.Add(-2 * retirementGrace)
	localKeystore.registered = previous

	configured := func(string) (string, bool) { return "", true }
	if localKeystore.key("kid", "", 0, configured) != "key" {
		tester.Fatal("fallback lookup did not find the cached key")
	}
	localKeystore.rebuilt()
	if localKeystore.stores[identity] != store {
		tester.Fatal("rebuild removed a store in use by tokens without an iss claim")
	}
}

// blockingServer runs a test server whose JWKS endpoint counts its requests, signals each arrival and
// then blocks until released, before responding with the given status and, if it is OK, the given keys.
func blockingServer(status int, keys jose.JSONWebKeySet, fetches *atomic.Int64, arrived chan<- struct{}, release <-chan struct{}) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		fetches.Add(1)
		arrived <- struct{}{}
		<-release
		if status != http.StatusOK {
			response.WriteHeader(status)
			return
		}
		payload, err := json.Marshal(keys)
		if err != nil {
			panic(err)
		}
		fmt.Fprintln(response, string(payload)) //nolint:errcheck
	}))
}

// concurrentFetches makes the given number of concurrent calls of fetch (such as Store.fetch or Store.refetch)
// on a store whose JWKS endpoint is served by blockingServer with the given status, and returns each caller's
// error along with the number of requests the endpoint received. The server is only released once every call
// that does not start the request has joined the fetch in progress.
func concurrentFetches(tester *testing.T, status int, keys jose.JSONWebKeySet, count int, call func(*Store) error) (*Store, []error, int64) {
	var fetches atomic.Int64
	arrived := make(chan struct{}, count)
	release := make(chan struct{})
	server := blockingServer(status, keys, &fetches, arrived, release)
	defer server.Close()
	store := &Store{
		issuer:        server.URL + "/",
		endpoint:      server.URL + "/jwks.json",
		defaultClient: http.DefaultClient,
		keys:          make(map[string]any),
	}

	errs := make([]error, count)
	var finished sync.WaitGroup
	fetch := func(index int) {
		defer finished.Done()
		errs[index] = call(store)
	}
	finished.Add(count)
	go fetch(0)
	<-arrived // the first fetch is now in progress
	for index := 1; index < count; index++ {
		go fetch(index)
	}
	deadline := time.Now().Add(5 * time.Second)
	for waiters(store) < count-1 {
		if time.Now().After(deadline) {
			close(release)
			tester.Fatalf("only %d of %d fetches joined the fetch in progress", waiters(store), count-1)
		}
		time.Sleep(time.Millisecond)
	}
	close(release)
	finished.Wait()
	return store, errs, fetches.Load()
}

// waiters returns the number of fetches that have joined the store's fetch in progress, or zero if there is none.
func waiters(store *Store) int {
	store.lock.RLock()
	defer store.lock.RUnlock()
	if store.flight == nil {
		return 0
	}
	return store.flight.waiters
}

// TestConcurrentFetchesShareOneRequest verifies that concurrent fetches of the same store make a
// single request to the issuer and all receive its successful outcome, so that a burst of unknown
// kids cannot multiply the requests made to the issuer.
func TestConcurrentFetchesShareOneRequest(tester *testing.T) {
	_, keys, kid := signingKey(tester)
	store, errs, fetches := concurrentFetches(tester, http.StatusOK, keys, 10, (*Store).fetch)
	if fetches != 1 {
		tester.Fatalf("concurrent fetches made %d requests to the issuer", fetches)
	}
	for index, err := range errs {
		if err != nil {
			tester.Fatalf("fetch %d failed: %v", index, err)
		}
	}
	if store.key(kid) == nil || !store.warm() {
		tester.Fatal("the shared fetch did not populate the store")
	}
	store.lock.RLock()
	defer store.lock.RUnlock()
	if store.flight != nil {
		tester.Fatal("the completed fetch was left in progress")
	}
}

// TestConcurrentFetchesShareFailure verifies that fetches waiting for a fetch in progress receive
// its error when it fails, rather than each retrying the issuer, and that a later fetch makes a new request.
func TestConcurrentFetchesShareFailure(tester *testing.T) {
	store, errs, fetches := concurrentFetches(tester, http.StatusInternalServerError, jose.JSONWebKeySet{}, 10, (*Store).fetch)
	if fetches != 1 {
		tester.Fatalf("concurrent fetches made %d requests to the issuer", fetches)
	}
	if errs[0] == nil {
		tester.Fatal("the fetch succeeded despite the issuer failing")
	}
	for index, err := range errs {
		if err != errs[0] {
			tester.Fatalf("fetch %d got %v rather than the shared error %v", index, err, errs[0])
		}
	}
	if store.warm() {
		tester.Fatal("a failed fetch populated the store")
	}

	// The failed fetch is not in progress, so the next fetch contacts the issuer itself
	if err := store.fetch(); err == nil || err == errs[0] {
		tester.Fatalf("a fetch after the failed one did not make its own request: %v", err)
	}
}

// TestConcurrentRefetchesShareOneRequest verifies that refetches made while a fetch is in progress join it
// rather than being refused or making their own requests, and that a refetch once it has completed is refused
// by the cooldown without contacting the issuer.
func TestConcurrentRefetchesShareOneRequest(tester *testing.T) {
	_, keys, kid := signingKey(tester)
	store, errs, fetches := concurrentFetches(tester, http.StatusOK, keys, 10, func(store *Store) error { return store.refetch(testCooldown) })
	if fetches != 1 {
		tester.Fatalf("concurrent refetches made %d requests to the issuer", fetches)
	}
	for index, err := range errs {
		if err != nil {
			tester.Fatalf("refetch %d failed: %v", index, err)
		}
	}
	if store.key(kid) == nil {
		tester.Fatal("the shared refetch did not populate the store")
	}
	// The server has been closed, so a refetch that was not refused would fail with some other error
	if err := store.refetch(testCooldown); !errors.Is(err, errRefetchCooldown) {
		tester.Fatalf("a refetch after the shared one was not refused by the cooldown: %v", err)
	}
}

// testCooldown is the refetchCooldown the tests configure; the cooldown is disabled by default.
const testCooldown = 10 * time.Second

// elapseCooldown backdates the store's last fetch attempt as though testCooldown had since elapsed.
func elapseCooldown(store *Store) {
	store.lock.Lock()
	defer store.lock.Unlock()
	store.attempted = time.Now().Add(-testCooldown)
}

// forget removes the stores for the given issuer, and for any issuer under it such as a server's tenants, from
// the process-wide keystore. This discards any that an earlier test left for a server whose port the issuer's
// server has reused, as their fetches may still be holding back refetches (see testCooldown) and tests that
// count a server's stores would count them too.
func forget(issuer string) {
	keystore.lock.Lock()
	defer keystore.lock.Unlock()
	for identity := range keystore.stores {
		if strings.HasPrefix(identity.issuer, canonicalizeDomain(issuer)) {
			delete(keystore.stores, identity)
		}
	}
}

// failingServer runs a test server that fails every request and counts those made to its jwks endpoint.
func failingServer(fetches *atomic.Int64) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/.well-known/jwks.json" {
			fetches.Add(1)
		}
		response.WriteHeader(http.StatusInternalServerError)
	}))
}

// TestRefetch verifies that a refetch fetches a store that has never been fetched, however recently it
// was created, refuses to fetch one fetched within the cooldown, fetches once the cooldown has elapsed,
// and always fetches when the cooldown is zero.
func TestRefetch(tester *testing.T) {
	_, keys, _ := signingKey(tester)
	var fetches atomic.Int64
	server := countingServer(keys, &fetches)
	defer server.Close()
	store := &Store{
		issuer:        server.URL + "/",
		endpoint:      server.URL + "/.well-known/jwks.json",
		defaultClient: http.DefaultClient,
		keys:          make(map[string]any),
		attempted:     time.Now(),
	}

	if err := store.refetch(testCooldown); err != nil || fetches.Load() != 1 {
		tester.Fatalf("a refetch of a new store did not fetch: %v, %d fetches", err, fetches.Load())
	}
	expect := fmt.Sprintf("keys for %s/ were fetched too recently to refetch", server.URL)
	if err := store.refetch(testCooldown); err == nil || err.Error() != expect || fetches.Load() != 1 {
		tester.Fatalf("a refetch within the cooldown got %v after %d fetches; expect %q after 1", err, fetches.Load(), expect)
	}
	elapseCooldown(store)
	if err := store.refetch(testCooldown); err != nil || fetches.Load() != 2 {
		tester.Fatalf("a refetch after the cooldown did not fetch: %v, %d fetches", err, fetches.Load())
	}
	if err := store.refetch(0); err != nil || fetches.Load() != 3 {
		tester.Fatalf("a refetch with no cooldown did not fetch: %v, %d fetches", err, fetches.Load())
	}
}

// TestRefetchCooldown verifies that, after a fetch that succeeded or failed, a token with another unknown kid
// for the same issuer is refused without contacting the issuer until the configured refetchCooldown has elapsed, and that
// the next unknown kid after that fetches again, so a rotated key is picked up.
func TestRefetchCooldown(tester *testing.T) {
	for _, succeed := range []bool{true, false} {
		tester.Run(fmt.Sprintf("succeed %t", succeed), func(tester *testing.T) {
			private, keys, kid := signingKey(tester)
			rotated, rotatedKeys, rotatedKid := signingKey(tester)
			var fetches atomic.Int64
			var lock sync.Mutex
			served := keys
			mux := http.NewServeMux()
			mux.HandleFunc("/.well-known/jwks.json", func(response http.ResponseWriter, request *http.Request) {
				fetches.Add(1)
				if !succeed {
					response.WriteHeader(http.StatusInternalServerError)
					return
				}
				lock.Lock()
				defer lock.Unlock()
				json.NewEncoder(response).Encode(served) //nolint:errcheck
			})
			server := httptest.NewServer(mux)
			defer server.Close()
			forget(server.URL)
			plugin := buildPlugin(tester, fmt.Sprintf(`
				issuers:
					- %s
				skipPrefetch: true
				refetchCooldown: %s`, server.URL, testCooldown))

			expect := http.StatusOK
			if !succeed {
				expect = http.StatusUnauthorized
			}
			if status := sendRequest(tester, plugin, signToken(tester, private, kid, server.URL)); status != expect || fetches.Load() != 1 {
				tester.Fatalf("the first unknown kid got %d after %d fetches; expect %d after 1", status, fetches.Load(), expect)
			}

			lock.Lock()
			served = rotatedKeys
			lock.Unlock()
			token := signToken(tester, rotated, rotatedKid, server.URL)
			var output bytes.Buffer
			previousOutput := log.Writer()
			log.SetOutput(&output)
			status := sendRequest(tester, plugin, token)
			log.SetOutput(previousOutput)
			if status != http.StatusUnauthorized || fetches.Load() != 1 {
				tester.Fatalf("an unknown kid within the cooldown got %d after %d fetches; expect 401 after 1", status, fetches.Load())
			}
			// A refusal is expected under a flood of made-up kids, so it is not logged as a failed fetch. The log is
			// process-wide, so it may also hold failures of other tests' refresh loops, which are ignored
			if strings.Contains(output.String(), errRefetchCooldown.Error()) {
				tester.Fatalf("a refetch refused by the cooldown was logged as an error: %s", output.String())
			}

			elapseCooldown(storeFor(tester, server.URL))
			expect = http.StatusOK
			if !succeed {
				expect = http.StatusUnauthorized
			}
			if status := sendRequest(tester, plugin, token); status != expect || fetches.Load() != 2 {
				tester.Fatalf("an unknown kid after the cooldown got %d after %d fetches; expect %d after 2", status, fetches.Load(), expect)
			}
		})
	}
}

// TestCooldownSparesScheduledFetches verifies that the cooldown only holds back fetches triggered by unknown
// kids: scheduled refreshes and prefetches still fetch within the cooldown of a miss-triggered fetch.
func TestCooldownSparesScheduledFetches(tester *testing.T) {
	tester.Run("refresh", func(tester *testing.T) {
		private, keys, kid := signingKey(tester)
		var fetches atomic.Int64
		server := countingServer(keys, &fetches)
		defer server.Close()
		forget(server.URL)
		plugin := buildPlugin(tester, fmt.Sprintf(`
			issuers:
				- %s
			skipPrefetch: true
			refetchCooldown: %s
			refreshKeysInterval: 200ms`, server.URL, testCooldown))

		if status := sendRequest(tester, plugin, signToken(tester, private, kid, server.URL)); status != http.StatusOK {
			tester.Fatalf("the first unknown kid got %d; expect 200", status)
		}
		count := fetches.Load()
		deadline := time.Now().Add(5 * time.Second)
		for fetches.Load() == count && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if fetches.Load() == count {
			tester.Fatal("the scheduled refresh was held back by the cooldown")
		}
	})

	tester.Run("prefetch", func(tester *testing.T) {
		var fetches atomic.Int64
		server := failingServer(&fetches)
		defer server.Close()
		forget(server.URL)
		configText := `
			issuers:
				- %s
			skipPrefetch: %t`
		buildPlugin(tester, fmt.Sprintf(configText, server.URL, true))
		if err := storeFor(tester, server.URL).refetch(testCooldown); err == nil || fetches.Load() != 1 {
			tester.Fatalf("the miss-triggered fetch got %v after %d fetches; expect an error after 1", err, fetches.Load())
		}

		// The failed fetch left the store cold, so a rebuilt middleware's prefetch fetches it again at once
		buildPlugin(tester, fmt.Sprintf(configText, server.URL, false))
		deadline := time.Now().Add(5 * time.Second)
		for fetches.Load() == 1 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if fetches.Load() == 1 {
			tester.Fatal("the prefetch was held back by the cooldown")
		}
	})
}

// TestStalledPrefetchDoesNotHoldUpOthers verifies that a prefetch that stalls for one issuer does not stop the
// middleware's other issuers from being prefetched.
func TestStalledPrefetchDoesNotHoldUpOthers(tester *testing.T) {
	release := make(chan struct{})
	stalled := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		<-release
	}))
	defer stalled.Close()
	defer close(release) // Deferred after Close, so it runs first: Close waits for the stalled handler to return
	_, keys, _ := signingKey(tester)
	var fetches atomic.Int64
	server := countingServer(keys, &fetches)
	defer server.Close()
	forget(stalled.URL)
	forget(server.URL)

	buildPlugin(tester, fmt.Sprintf(`
		issuers:
			- %s
			- %s`, stalled.URL, server.URL))
	deadline := time.Now().Add(5 * time.Second)
	for fetches.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if fetches.Load() == 0 {
		tester.Fatal("a stalled prefetch of the first issuer held up the prefetch of the second")
	}
}

// tenantServer runs a test server for any number of tenants. It answers every path except a JWKS with 404,
// so OpenID Connect discovery fails and each tenant falls back to its direct JWKS URL. It counts the JWKS
// requests and answers them with the given status and, if that is OK, the given keys.
func tenantServer(status int, keys jose.JSONWebKeySet, fetches *atomic.Int64) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if !strings.HasSuffix(request.URL.Path, "/.well-known/jwks.json") {
			response.WriteHeader(http.StatusNotFound)
			return
		}
		fetches.Add(1)
		response.WriteHeader(status)
		if status == http.StatusOK {
			payload, err := json.Marshal(keys)
			if err != nil {
				panic(err)
			}
			response.Write(payload) //nolint:errcheck
		}
	}))
}

// tenantStores returns the stores in the process-wide keystore for the server's tenants.
func tenantStores(server *httptest.Server) []*Store {
	keystore.lock.RLock()
	defer keystore.lock.RUnlock()
	var stores []*Store
	for identity, store := range keystore.stores {
		if strings.HasPrefix(identity.issuer, server.URL+"/") {
			stores = append(stores, store)
		}
	}
	return stores
}

// tenantConfig returns a plugin configuration trusting every tenant of the server through a wildcard
// pattern, with background refresh requested at the given interval.
func tenantConfig(server *httptest.Server, interval string) string {
	return fmt.Sprintf(`
		issuers:
			- %s/*/
		skipPrefetch: true
		refreshKeysInterval: %s`, server.URL, interval)
}

// TestUnverifiedWildcardIssuersAreNotRefreshed verifies that tokens naming any number of invented issuers
// that match a wildcard pattern don't start a refresh and leave only idle stores, which the keystore can evict,
// when the issuers' keys can't be fetched or their JWKS holds no keys.
func TestUnverifiedWildcardIssuersAreNotRefreshed(tester *testing.T) {
	private, keys, kid := signingKey(tester)
	tests := []struct {
		name   string
		status int
		keys   jose.JSONWebKeySet
	}{
		{name: "fetch failed", status: http.StatusNotFound, keys: keys},
		{name: "fetch empty", status: http.StatusOK, keys: jose.JSONWebKeySet{Keys: []jose.JSONWebKey{}}},
	}
	for _, test := range tests {
		tester.Run(test.name, func(tester *testing.T) {
			var fetches atomic.Int64
			server := tenantServer(test.status, test.keys, &fetches)
			defer server.Close()
			forget(server.URL)
			// With a short interval, a refresh started by mistake for an unverified issuer shows up as extra fetches
			plugin := buildPlugin(tester, tenantConfig(server, "50ms"))

			for index := range 100 {
				token := signToken(tester, private, kid, fmt.Sprintf("%s/tenant%d/", server.URL, index))
				if code := sendRequest(tester, plugin, token); code != http.StatusUnauthorized {
					tester.Fatalf("expected %d, got %d", http.StatusUnauthorized, code)
				}
			}
			for _, store := range tenantStores(server) {
				if !store.idle() {
					tester.Fatalf("the store of the unverified issuer %s is not idle", store.issuer)
				}
			}
			time.Sleep(300 * time.Millisecond)
			if count := fetches.Load(); count != 100 {
				tester.Fatalf("expected each invented issuer to be fetched once and never refreshed, got %d fetches", count)
			}
		})
	}
}

// TestVerifiedWildcardIssuerIsRetained verifies that the first token naming a real issuer that matches a
// wildcard pattern creates exactly one store for it and schedules its refresh, that a later token reuses
// the store without fetching, and that a token with a kid the issuer doesn't hold is refused and reported.
func TestVerifiedWildcardIssuerIsRetained(tester *testing.T) {
	private, keys, kid := signingKey(tester)
	var fetches atomic.Int64
	server := tenantServer(http.StatusOK, keys, &fetches)
	defer server.Close()
	forget(server.URL)
	plugin := buildPlugin(tester, tenantConfig(server, "1h"))
	issuer := server.URL + "/tenant/"
	token := signToken(tester, private, kid, issuer)

	if code := sendRequest(tester, plugin, token); code != http.StatusOK {
		tester.Fatalf("first request: expected %d, got %d", http.StatusOK, code)
	}
	stores := tenantStores(server)
	if len(stores) != 1 || stores[0].issuer != issuer || due(stores[0]).IsZero() || fetches.Load() != 1 {
		tester.Fatalf("expected one scheduled store for %s after one fetch, got %d stores after %d fetches", issuer, len(stores), fetches.Load())
	}

	if code := sendRequest(tester, plugin, token); code != http.StatusOK {
		tester.Fatalf("second request: expected %d, got %d", http.StatusOK, code)
	}
	if again := tenantStores(server); len(again) != 1 || again[0] != stores[0] || fetches.Load() != 1 {
		tester.Fatalf("second request did not reuse the store: %d stores after %d fetches", len(again), fetches.Load())
	}

	// A new tenant whose JWKS lacks the token's kid still has keys, so its store is scheduled, but the token is refused
	other := server.URL + "/other/"
	handler := plugin.(*JWTPlugin)
	_, err := handler.getKey(&jwt.Token{Header: map[string]any{"kid": "missing"}, Claims: jwt.MapClaims{"iss": other}})
	if expect := "key missing not found for issuer " + other; err == nil || err.Error() != expect {
		tester.Fatalf("getKey() err = %v; expect %q", err, expect)
	}
	stores = tenantStores(server)
	if len(stores) != 2 || due(stores[0]).IsZero() || due(stores[1]).IsZero() {
		tester.Fatalf("expected the second real tenant to have a scheduled store, got %d stores", len(stores))
	}
}

// TestIdleStoresAreEvicted verifies that, once the keystore holds evictionThreshold stores, creating another evicts
// an idle one, so that invented issuers cannot grow the keystore without bound, and that stores which hold keys,
// have a refresh scheduled or have a fetch in progress are never evicted, even when no idle store is left.
func TestIdleStoresAreEvicted(tester *testing.T) {
	localKeystore := &KeyStore{stores: make(map[Identity]*Store)}
	populated := Identity{issuer: "https://populated.example.com/"}
	scheduled := Identity{issuer: "https://scheduled.example.com/"}
	fetching := Identity{issuer: "https://fetching.example.com/"}
	localKeystore.store(populated, nil, http.DefaultClient).keys["kid"] = "key"
	localKeystore.store(scheduled, nil, http.DefaultClient).deadline = time.Now().Add(time.Hour)
	localKeystore.store(fetching, nil, http.DefaultClient).flight = &Flight{}

	var latest Identity
	for index := range evictionThreshold + 10 {
		latest = Identity{issuer: fmt.Sprintf("https://tenant%d.example.com/", index)}
		localKeystore.store(latest, nil, http.DefaultClient)
	}
	if count := len(localKeystore.stores); count != evictionThreshold {
		tester.Fatalf("expected %d stores, got %d", evictionThreshold, count)
	}
	for _, identity := range []Identity{populated, scheduled, fetching, latest} {
		if _, ok := localKeystore.stores[identity]; !ok {
			tester.Fatalf("the store for %s was evicted", identity.issuer)
		}
	}

	// With no idle store left, nothing is evicted and the keystore grows past the threshold
	for _, store := range localKeystore.stores {
		store.keys["kid"] = "key"
	}
	localKeystore.store(Identity{issuer: "https://another.example.com/"}, nil, http.DefaultClient)
	if count := len(localKeystore.stores); count != evictionThreshold+1 {
		tester.Fatalf("expected %d stores when none is idle, got %d", evictionThreshold+1, count)
	}
}

// TestUnverifiedWildcardIssuerHonoursCooldown verifies that repeated tokens naming the same wildcard-matched
// issuer whose keys cannot be fetched are held back by the refetchCooldown, and that its store stays idle.
func TestUnverifiedWildcardIssuerHonoursCooldown(tester *testing.T) {
	private, keys, kid := signingKey(tester)
	var fetches atomic.Int64
	server := tenantServer(http.StatusNotFound, keys, &fetches)
	defer server.Close()
	forget(server.URL)
	plugin := buildPlugin(tester, tenantConfig(server, "50ms")+`
		refetchCooldown: 10s`)
	token := signToken(tester, private, kid, server.URL+"/tenant/")

	for range 3 {
		if code := sendRequest(tester, plugin, token); code != http.StatusUnauthorized {
			tester.Fatalf("expected %d, got %d", http.StatusUnauthorized, code)
		}
	}
	if stores := tenantStores(server); len(stores) != 1 || !stores[0].idle() {
		tester.Fatalf("expected one idle store for the unverified issuer, got %d stores", len(stores))
	}
	time.Sleep(300 * time.Millisecond)
	if count := fetches.Load(); count != 1 {
		tester.Fatalf("expected the cooldown to hold back refetches and no refresh, got %d fetches", count)
	}
}

// TestConcurrentWildcardRequestsShareFetch verifies that concurrent first requests naming the same
// wildcard-matched issuer share a single store and a single fetch of its keys, and that its refresh is then scheduled.
func TestConcurrentWildcardRequestsShareFetch(tester *testing.T) {
	private, keys, kid := signingKey(tester)
	const count = 5
	var fetches atomic.Int64
	arrived := make(chan struct{}, count)
	release := make(chan struct{})
	inner := tenantServer(http.StatusOK, keys, &fetches)
	defer inner.Close()
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if strings.HasSuffix(request.URL.Path, "/.well-known/jwks.json") {
			arrived <- struct{}{}
			<-release
		}
		inner.Config.Handler.ServeHTTP(response, request)
	}))
	defer server.Close()
	forget(server.URL)
	plugin := buildPlugin(tester, tenantConfig(server, "1h"))
	token := signToken(tester, private, kid, server.URL+"/tenant/")

	codes := make([]int, count)
	var finished sync.WaitGroup
	send := func(index int) {
		defer finished.Done()
		codes[index] = sendRequest(tester, plugin, token)
	}
	finished.Add(count)
	go send(0)
	<-arrived // the first fetch is now in progress
	stores := tenantStores(server)
	if len(stores) != 1 {
		close(release)
		tester.Fatalf("expected one store while the first fetch is in progress, got %d", len(stores))
	}
	store := stores[0]
	for index := 1; index < count; index++ {
		go send(index)
	}
	deadline := time.Now().Add(5 * time.Second)
	for waiters(store) < count-1 {
		if time.Now().After(deadline) {
			close(release)
			tester.Fatalf("only %d of %d requests joined the fetch in progress", waiters(store), count-1)
		}
		time.Sleep(time.Millisecond)
	}
	close(release)
	finished.Wait()

	for index, code := range codes {
		if code != http.StatusOK {
			tester.Fatalf("request %d: expected %d, got %d", index, http.StatusOK, code)
		}
	}
	stores = tenantStores(server)
	if len(stores) != 1 || stores[0] != store || due(store).IsZero() || fetches.Load() != 1 {
		tester.Fatalf("expected one scheduled store after one fetch, got %d stores after %d fetches", len(stores), fetches.Load())
	}
}

// TestRetiredWildcardStoreIsRevived verifies that a request naming a wildcard-matched issuer whose store's
// refresh has retired restarts that refresh. Requests are the only way to restart it, because configuration
// rebuilds only register the stores of exact issuers.
func TestRetiredWildcardStoreIsRevived(tester *testing.T) {
	private, keys, kid := signingKey(tester)
	var fetches atomic.Int64
	server := tenantServer(http.StatusOK, keys, &fetches)
	defer server.Close()
	forget(server.URL)
	plugin := buildPlugin(tester, tenantConfig(server, "1h"))
	token := signToken(tester, private, kid, server.URL+"/tenant/")
	if code := sendRequest(tester, plugin, token); code != http.StatusOK {
		tester.Fatalf("first request: expected %d, got %d", http.StatusOK, code)
	}
	stores := tenantStores(server)
	if len(stores) != 1 {
		tester.Fatalf("expected one store, got %d", len(stores))
	}

	// Retire the refresh as expire does, leaving the store and its keys in place
	store := stores[0]
	store.lock.Lock()
	store.interval = 0
	store.deadline = time.Time{}
	store.lock.Unlock()

	if code := sendRequest(tester, plugin, token); code != http.StatusOK {
		tester.Fatalf("second request: expected %d, got %d", http.StatusOK, code)
	}
	if !refreshing(store) || due(store).IsZero() {
		tester.Fatal("a request for the retired wildcard-matched store did not restart its refresh")
	}
}
