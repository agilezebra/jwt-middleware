package jwt_middleware

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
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
		configured  func(string) (string, bool)
		expected    any
	}{
		{"matching identity", "fingerprint", configured("source", true), "key"},
		{"different fingerprint", "other", configured("source", true), nil},
		{"different source", "fingerprint", configured("other", true), nil},
		{"untrusted issuer", "fingerprint", configured("source", false), nil},
	}
	for _, test := range cases {
		if key := localKeystore.key("kid", test.fingerprint, test.configured); key != test.expected {
			tester.Errorf("%s: expected %v, got %v", test.name, test.expected, key)
		}
	}
	if key := localKeystore.key("missing", "fingerprint", configured("source", true)); key != nil {
		tester.Errorf("missing kid: expected nil, got %v", key)
	}
	if key := localKeystore.key("other", "fingerprint", configured("source", true)); key != nil {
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
				localKeystore.key("kid", "", configured)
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
	if localKeystore.key("kid", "", configured) != "key" {
		tester.Fatal("fallback lookup did not find the cached key")
	}
	localKeystore.rebuilt()
	if localKeystore.stores[identity] != store {
		tester.Fatal("rebuild removed a store in use by tokens without an iss claim")
	}
}
