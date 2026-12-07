package jwt_middleware

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/agilezebra/jwt-middleware/logger"
)

// retirementGrace is how much more recent the keystore's last registration may be than a store's own
// before the store's scheduled refresh concludes the middleware set was rebuilt without it and retires.
// It need only comfortably exceed the duration of a single dynamic configuration apply.
const retirementGrace = time.Minute

// evictionThreshold is the number of stores at which creating a new store first evicts an idle one
// (see evict). It is not a limit on the stores in use: only idle stores are ever evicted
const evictionThreshold = 1024

// Identity identifies a Store by everything that determines how it fetches keys: the issuer,
// its configured JWKS source, the TLS configuration and the timeout used to fetch it. Middlewares
// share a store only when all four match, so no middleware can change the keys, certificate
// verification or fetch timeout that another middleware relies on. Middlewares that differ in any of
// them never share keys: a key the issuer drops stays in each store until that store refreshes.
type Identity struct {
	issuer      string        // The issuer whose keys the store holds
	source      string        // A hard-coded JWKS endpoint or data, or empty for OpenID Connect discovery
	fingerprint string        // A digest of the TLS configuration used to fetch the keys (see fingerprint)
	timeout     time.Duration // The limit on each fetch, or zero for none
}

// Store is a process-wide cache of the keys fetched for a single issuer, along with the
// configuration needed to fetch them. The configuration is fixed at creation, as it is part of
// the store's Identity.
type Store struct {
	issuer        string                  // The issuer whose keys the store holds
	endpoint      string                  // A hard-coded JWKS endpoint or data, or empty for OpenID Connect discovery
	clients       map[string]*http.Client // A map of clients for specific hosts that skip certificate verification
	defaultClient *http.Client            // A default client for fetching keys with certificate verification
	lock          sync.RWMutex            // Read-write lock for keys, populated, interval, registered, attempted, contacted, deadline, and flight
	keys          map[string]any          // A map of key IDs to public keys
	populated     bool                    // Whether the store has completed at least one successful fetch
	interval      time.Duration           // The shortest refresh interval any registrant has requested, or zero when refreshing is retired or unwanted
	registered    time.Time               // When a plugin last registered this store
	attempted     time.Time               // When the issuer was last fetched (successfully or not); initially the store's creation
	contacted     bool                    // Whether the issuer has been fetched at least once (successfully or not)
	deadline      time.Time               // When the next arbitrary refresh is due, or zero when none is scheduled
	flight        *Flight                 // The fetch in progress, or nil when none is
}

// Flight is a fetch in progress, which concurrent fetches of the same store wait for and share.
type Flight struct {
	done    chan struct{} // Closed when the fetch completes, after which err is set
	err     error         // The outcome of the fetch
	waiters int           // The number of fetches that have joined this one (guarded by the store's lock)
}

// KeyStore resolves issuers to their shared key Stores.
type KeyStore struct {
	lock       sync.RWMutex
	stores     map[Identity]*Store
	registered time.Time // When any store was last registered
	applied    time.Time // When the previous configuration apply last rebuilt a middleware (see rebuilt)
	checkpoint time.Time // A recent rebuild that becomes applied once it is more than the grace old (see rebuilt)
}

// keystore is the process-wide singleton through which all key fetching and caching happens.
// traefik re-instantiates middleware plugins on every dynamic configuration change and offers
// them no way to carry state across rebuilds other than the package scope, so this is the
// an unavoidable global that lets keys survive the rebuilds.
var keystore = &KeyStore{stores: make(map[Identity]*Store)}

// store returns the Store with the given identity, creating it if absent, and registers the caller with it.
// The clients are only used when creating the store: callers with the same identity's fingerprint and
// timeout have equivalent clients, so any of them may supply the store's.
// Every call touches the store's registration: any resolution, whether a rebuild's issuer loop or
// request traffic, is evidence the store is still wanted and keeps its scheduled refresh alive
// (see expire). The keystore-wide rebuild timestamp is deliberately not touched here: request
// traffic for one issuer must never age another towards retirement (see rebuilt).
// The registration is touched before the keystore's lock is released, so that rebuilt can never
// remove a store that is being returned. This takes the store's lock while holding the keystore's,
// which is the same order as key and rebuilt.
// Any caller can invent an issuer that matches a wildcard pattern. Each invented issuer gets a store like any
// other, so concurrent requests for it share one fetch and its failed fetches are subject to the refetch cooldown.
// Requests only schedule a refresh for a store that holds keys (see JWTPlugin.issuerKey), so these stores stay
// idle and evict keeps their number bounded.
func (keystore *KeyStore) store(identity Identity, clients map[string]*http.Client, defaultClient *http.Client) *Store {
	keystore.lock.Lock()
	defer keystore.lock.Unlock()
	store, ok := keystore.stores[identity]
	if !ok {
		if len(keystore.stores) >= evictionThreshold {
			keystore.evict()
		}
		store = &Store{
			issuer:        identity.issuer,
			endpoint:      identity.source,
			clients:       clients,
			defaultClient: defaultClient,
			keys:          make(map[string]any),
			attempted:     time.Now(),
		}
		keystore.stores[identity] = store
	}

	store.touch()
	return store
}

// evict removes one idle store, chosen arbitrarily, if there is one. An idle store holds only the time of its
// last fetch, so removing it only cuts short its issuer's refetch cooldown. The store is recreated if anything
// resolves its identity again.
// The caller must hold keystore.lock.
func (keystore *KeyStore) evict() {
	for identity, store := range keystore.stores {
		if store.idle() {
			delete(keystore.stores, identity)
			return
		}
	}
}

// idle returns true if the store holds no keys, has no refresh scheduled and has no fetch in progress.
func (store *Store) idle() bool {
	store.lock.RLock()
	defer store.lock.RUnlock()
	return len(store.keys) == 0 && store.deadline.IsZero() && store.flight == nil
}

// touch records that the store is still wanted (see expire and rebuilt).
func (store *Store) touch() {
	store.lock.Lock()
	store.registered = time.Now()
	store.lock.Unlock()
}

// rebuilt records that a middleware instance has (re)registered its configured issuers: traefik
// rebuilds every middleware on every dynamic configuration apply, so a store whose own
// registration lags this timestamp by more than the grace was rebuilt without and retires
// (see expire).
// A configuration apply rebuilds its middlewares one after another, so a rebuild that follows the
// previous one by more than the grace begins a new apply, and the previous rebuild was the last of
// the previous apply. Every store the previous apply used was registered during it, so stores whose
// registration lags its last rebuild by more than the grace were left out of it and are removed:
// as stores are keyed by their full fetch configuration, every changed source or TLS setting would
// otherwise leave one behind. Every rebuild within an apply compares against the same previous apply,
// so the stores of middlewares not yet rebuilt in the current apply are kept. A removed store is
// simply recreated if anything resolves its identity again.
// On a busy cluster, applies may follow one another with no gap longer than the grace, so no rebuild
// is ever recognised as the last of an apply. As an apply completes within the grace, any rebuild more
// than the grace before the current one also belongs to a completed earlier apply, so the checkpoint
// (a rebuild sampled at most once per grace) is taken as the previous apply once it is that old. This
// keeps removing orphaned stores however frequent the applies are.
// Each store's lock is taken while holding the keystore's, which is the same order as key; expire
// never holds a store's lock while taking the keystore's.
func (keystore *KeyStore) rebuilt() {
	keystore.lock.Lock()
	defer keystore.lock.Unlock()
	now := time.Now()
	if now.Sub(keystore.registered) > retirementGrace {
		keystore.applied = keystore.registered
		keystore.checkpoint = now
	} else if now.Sub(keystore.checkpoint) > retirementGrace {
		keystore.applied = keystore.checkpoint
		keystore.checkpoint = now
	}
	keystore.registered = now
	for identity, store := range keystore.stores {
		store.lock.RLock()
		registered := store.registered
		store.lock.RUnlock()
		if keystore.applied.Sub(registered) > retirementGrace {
			delete(keystore.stores, identity)
		}
	}
}

// key returns the cached key for the given key ID from any store the caller would itself use, or nil.
// Tokens are not required to carry an iss claim: a key already fetched from any trusted issuer matches by kid alone.
// A store is only considered if its identity is the one the caller would resolve for its issuer: the caller's
// fingerprint and timeout, and the source returned by configured, which reports false for issuers the caller does
// not trust.
// The matching store is registered as in use, which takes its lock while holding the keystore's, as store does.
func (keystore *KeyStore) key(kid string, fingerprint string, timeout time.Duration, configured func(issuer string) (string, bool)) any {
	keystore.lock.RLock()
	defer keystore.lock.RUnlock()
	for identity, store := range keystore.stores {
		if identity.fingerprint != fingerprint || identity.timeout != timeout {
			continue
		}
		source, trusted := configured(identity.issuer)
		if trusted && source == identity.source {
			if key := store.key(kid); key != nil {
				// A match is use of the store like any other resolution: without this, a wildcard-matched
				// store serving only tokens without an iss claim would be removed by the next rebuild
				store.touch()
				return key
			}
		}
	}
	return nil
}

// key returns the cached key for the given key ID, or nil if not present.
func (store *Store) key(kid string) any {
	store.lock.RLock()
	defer store.lock.RUnlock()
	return store.keys[kid]
}

// empty returns true if the store holds no keys.
func (store *Store) empty() bool {
	store.lock.RLock()
	defer store.lock.RUnlock()
	return len(store.keys) == 0
}

// warm returns true if the store already holds the result of a successful fetch.
func (store *Store) warm() bool {
	store.lock.RLock()
	defer store.lock.RUnlock()
	return store.populated
}

// clientFor returns the http.Client for the given URL, or the store's default client if no specific client is configured.
func (store *Store) clientFor(address string) *http.Client {
	client, ok := store.clients[hostname(address)]
	if ok {
		return client
	}
	return store.defaultClient
}

// errRefetchCooldown is the error a refetch returns when it is refused because the issuer was fetched
// within the cooldown.
var errRefetchCooldown = errors.New("fetched too recently to refetch")

// fetch fetches the issuer's keys (see download), sharing the fetch in progress if there is one:
// concurrent misses for the same issuer wait for and share the outcome of a single fetch rather than
// each contacting the issuer. The fetch is made without holding the store's lock, as we don't want to
// block readers that can immediately use the available keys, given the store is shared by all
// middlewares in the process.
// Scheduled refreshes and prefetches call fetch and are never held back by the cooldown.
func (store *Store) fetch() error {
	return store.share(0)
}

// refetch fetches the issuer's keys (see fetch) for a token whose kid the store doesn't hold, unless the
// issuer was fetched (successfully or not) less than cooldown ago, in which case it returns an error
// wrapping errRefetchCooldown. The cooldown stops tokens bearing made-up kids, which are looked up before
// any signature is checked, from driving unlimited requests to the issuer; zero disables it.
// A store that has never been fetched is always fetched, whenever it was created.
// A fetch in progress has not yet recorded its attempt, so a refetch during it joins it rather than being refused.
func (store *Store) refetch(cooldown time.Duration) error {
	return store.share(cooldown)
}

// share joins the fetch in progress or, unless the issuer was fetched within cooldown, starts one.
// The cooldown is checked under the same lock as the fetch in progress, so a fetch completing
// in between cannot let a refetch start another straight after it.
func (store *Store) share(cooldown time.Duration) error {
	store.lock.Lock()
	if flight := store.flight; flight != nil {
		flight.waiters++
		store.lock.Unlock()
		<-flight.done
		return flight.err
	}
	if store.contacted && time.Since(store.attempted) < cooldown {
		store.lock.Unlock()
		return fmt.Errorf("keys for %s were %w", store.issuer, errRefetchCooldown)
	}
	flight := &Flight{done: make(chan struct{})}
	store.flight = flight
	store.lock.Unlock()

	flight.err = store.download()

	store.lock.Lock()
	store.flight = nil
	store.lock.Unlock()
	close(flight.done)
	return flight.err
}

// download fetches the issuer's keys from its hard-coded or discovered JWKS endpoint and replaces the store's cached keys.
// The attempt is recorded whether it succeeds or not, so that the scheduled arbitrary refresh can wait a full
// interval from the most recent contact with the issuer, whatever triggered it (see schedule and expire).
func (store *Store) download() error {
	source := store.endpoint
	if source == "" {
		configURL := store.issuer + ".well-known/openid-configuration" // issuer has trailing slash
		config, err := FetchOpenIDConfiguration(configURL, store.clientFor(configURL))

		if err != nil {
			// Fall back to direct JWKS URL if OpenID configuration fetch fails
			source = store.issuer + ".well-known/jwks.json"
			logger.Log("WARN", "failed to fetch openid-configuration from url:%s; falling back to direct JWKS URL:%s", configURL, source)
		} else {
			logger.Log("INFO", "fetched openid-configuration from url:%s", configURL)
			source = config.JWKSURI
		}
	}

	var client *http.Client
	var description string
	if isInlineJWKS(source) {
		description = "inline JWKS"
	} else {
		client = store.clientFor(source)
		description = source
	}
	keys, err := FetchJWKS(source, client)
	if err != nil {
		store.lock.Lock()
		store.attempted = time.Now()
		store.contacted = true
		store.lock.Unlock()
		return err
	}

	store.lock.Lock()
	defer store.lock.Unlock()
	for kid := range store.keys {
		if _, ok := keys[kid]; !ok {
			logger.Log("INFO", "key:%s dropped", kid)
		}
	}
	for kid := range keys {
		if _, ok := store.keys[kid]; !ok {
			logger.Log("INFO", "fetched key:%s from source:%s", kid, description)
		}
	}
	store.keys = keys
	store.populated = true
	store.attempted = time.Now()
	store.contacted = true

	return nil
}

// adopt takes on the given interval as the store's refresh cadence if it is nonzero and shorter
// than the current cadence: most-demanding-wins, because the keys are identical for all sharers,
// so refreshing at the fastest requested cadence is safe and benefits everyone.
// The caller must hold store.lock.
func (store *Store) adopt(interval time.Duration) {
	if interval > 0 && (store.interval == 0 || interval < store.interval) {
		store.interval = interval
	}
}

// schedule registers the caller's refresh cadence and ensures that, if any registrant wants
// refreshing at all, an arbitrary refresh is scheduled for one interval after the last fetch
// attempt (a fresh store's creation counts): a sooner-scheduled refresh stands, a later one is
// pulled in (and its sleeper superseded). A refresh is pending exactly while the store's deadline
// is nonzero, so scheduling a first cadence starts refreshing and a call after retirement restarts it.
func (store *Store) schedule(interval time.Duration) {
	store.lock.Lock()
	defer store.lock.Unlock()
	store.adopt(interval)
	if store.interval == 0 {
		return
	}
	deadline := store.attempted.Add(store.interval)
	if store.deadline.IsZero() || deadline.Before(store.deadline) {
		store.deadline = deadline
		go store.expire(deadline)
	}
}

// expire performs the arbitrary refresh scheduled for the given deadline and schedules its own
// successor: each goroutine sleeps once and exits, so no refresh machinery can outlive its own
// deadline. A refresh superseded by a shorter cadence exits in favor of the sooner sleeper, and
// one that finds a fetch happened while it slept re-arms for the remainder instead of fetching:
// refreshing means "fetch if not fetched, for any reason, within the interval" (not a metronome).
// The refresh retires (zeroing the store's cadence and scheduling nothing) when the middleware set
// has been rebuilt without the store: every dynamic configuration apply re-registers every live
// store, so a store whose own registration is significantly older than the keystore's latest is
// no longer part of the configuration. A retired store keeps serving its cached keys and resumes
// refreshing if it is registered again (by a later configuration, or by a request for a
// wildcard-matched issuer). On a quiet cluster nothing registers again, the two timestamps stay
// equal, and refreshing continues forever (as it is a warm-cache guarantee and does not depend on traffic).
func (store *Store) expire(deadline time.Time) {
	time.Sleep(time.Until(deadline))

	// keystore.key takes the keystore's lock and then each store's, so we must not hold the
	// store's lock while taking the keystore's: read the keystore's timestamp separately first
	keystore.lock.RLock()
	latest := keystore.registered
	keystore.lock.RUnlock()

	store.lock.Lock()
	if !store.deadline.Equal(deadline) {
		store.lock.Unlock()
		return // superseded while we slept
	}
	if due := store.attempted.Add(store.interval); due.After(deadline) {
		// A fetch while we slept restarted the interval: re-arm for the remainder
		store.deadline = due
		go store.expire(due)
		store.lock.Unlock()
		return
	}
	if latest.Sub(store.registered) > retirementGrace {
		store.interval = 0
		store.deadline = time.Time{}
		store.lock.Unlock()
		return
	}
	store.lock.Unlock()

	err := store.fetch()
	if err != nil {
		log.Printf("failed to fetch keys for %s: %v", store.issuer, err)
	}

	store.lock.Lock()
	deadline = store.attempted.Add(store.interval) // the fetch we just made, successful or not
	store.deadline = deadline
	go store.expire(deadline)
	store.lock.Unlock()
}
