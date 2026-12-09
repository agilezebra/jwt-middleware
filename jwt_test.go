package jwt_middleware

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"github.com/mitchellh/mapstructure"
	"gopkg.in/yaml.v3"
)

type Test struct {
	Name                  string             // The name of the test
	Allowed               bool               // Whether the request was actually allowed through by the plugin (set by next)
	Expect                int                // Response status code expected
	ExpectCounts          map[string]int     // Map of expected counts
	ExpectError           string             // If set, expect this error response from a request
	ExpectPluginError     string             // If set, expect this error message from plugin on initialization
	ExpectRedirect        string             // Full URL to expect redirection to
	ExpectHeaders         map[string]string  // Headers to expect in the downstream request as passed to next
	ExpectCookies         map[string]string  // Cookies to expect in the downstream request as passed to next
	ExpectResponseHeaders map[string]string  // Headers to expect in the response
	Config                string             // The dynamic yml configuration to pass to the plugin
	URL                   string             // Used to pass the URL from the server to the handlers (which must exist before the server)
	Keys                  jose.JSONWebKeySet // JWKS used in test server
	RequestMethod         string             // HTTP method used for the request
	Method                jwt.SigningMethod  // Signing method for the token
	Secret                string             // Shared secret to use instead of that in the config for signing during test (empty means use config)
	Private               string             // Private key to use to sign the token rather than generating one
	Kid                   string             // Kid for private key to use to sign the token rather than generating one
	CookieName            string             // The name of the cookie to use
	HeaderName            string             // The name of the header to use
	ParameterName         string             // The name of the parameter to use
	BearerPrefix          bool               // Whether to use the Bearer prefix or not
	Cookies               map[string]string  // Cookies to set in the incomming request
	Headers               map[string]string  // Headers to set in the incomming request
	Claims                string             // The claims to use in the token as a JSON string
	ClaimsMap             jwt.MapClaims      // claims mapped from `Claims`
	Actions               map[string]string  // Map of "actions" to take during the test, some are just flags and some have values
	Environment           map[string]string  // Map of environment variables to simulate for the test
	Counts                map[string]int     // Map of arbitrary counts recorded in the test
	Wait                  string             // Duration to wait before simulating the request
}

const (
	jwksCalls          = "jwksCalls"
	useFixedSecret     = "useFixedSecret"
	noAddIsser         = "noAddIsser"
	rotateKey          = "rotateKey"
	excludeIss         = "excludeIss"
	configBadBody      = "configBadBody"
	keysBadURL         = "keysBadURL"
	keysBadBody        = "keysBadBody"
	configServerStatus = "configServerStatus"
	keysServerStatus   = "keysServerStatus"
	invalidJSON        = "invalidJSON"
	traefikURL         = "traefikURL"
	customJWKSEndpoint = "customJWKSEndpoint"
	inlineJWKS         = "inlineJWKS"
	noIssuerKey        = "noIssuerKey"
	algorithmConfusion = "algorithmConfusion"
	spoofIssuer        = "spoofIssuer"
	yes                = "yes"
	invalid            = "invalid/dummy"
)

func TestServeHTTP(tester *testing.T) {
	tests := []Test{
		{
			Name:   "no token",
			Expect: http.StatusUnauthorized,
			Config: `
				require:
					aud: test
				parameterName: token`,
		},
		{
			Name:    "no token grpc",
			Expect:  http.StatusOK,
			Headers: map[string]string{"content-type": "application/grpc"},
			ExpectResponseHeaders: map[string]string{
				"grpc-status":  "16",
				"grpc-message": "UNAUTHENTICATED",
			},
			Config: `
				require:
					aud: test
				parameterName: token`,
		},
		{
			Name:   "optional with no token",
			Expect: http.StatusOK,
			Config: `
				require:
					aud: test
				optional: true
				parameterName: token`,
		},
		{
			Name:          "unauthenticated method options with no token",
			RequestMethod: http.MethodOptions,
			Expect:        http.StatusOK,
			Config: `
				unauthenticatedMethods:
					- "options"
				require:
					aud: test
				parameterName: token`,
		},
		{
			Name:   "token in cookie",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodHS256,
			CookieName: "Authorization",
		},
		{
			Name:   "token in header",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "token in header with Bearer prefix",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				require:
					aud: test`,
			Claims:       `{"aud": "test"}`,
			Method:       jwt.SigningMethodHS256,
			HeaderName:   "Authorization",
			BearerPrefix: true,
		},

		{
			Name:   "token in query string",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				require:
					aud: test
				parameterName: "token"
				forwardToken: false`,
			Claims:        `{"aud": "test"}`,
			Method:        jwt.SigningMethodHS256,
			ParameterName: "token",
		},

		{
			Name:   "expired token",
			Expect: http.StatusUnauthorized,
			Config: `
				secret: fixed secret
				require:
					aud: test`,
			Claims:     `{"aud": "test", "exp": 1692043084}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:        "requireExpiry with no exp",
			Expect:      http.StatusUnauthorized,
			ExpectError: "token has invalid claims: token is missing required claim: exp claim is required",
			Config: `
				secret: fixed secret
				requireExpiry: true
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:        "requireExpiry and leeway with no exp",
			Expect:      http.StatusUnauthorized,
			ExpectError: "token has invalid claims: token is missing required claim: exp claim is required",
			Config: `
				secret: fixed secret
				requireExpiry: true
				leeway: 30s
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "requireExpiry and leeway with exp inside leeway",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				requireExpiry: true
				leeway: 30s
				require:
					aud: test`,
			ClaimsMap:  jwt.MapClaims{"aud": "test", "exp": time.Now().Add(-10 * time.Second).Unix()},
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "requireExpiry with past exp",
			Expect: http.StatusUnauthorized,
			Config: `
				secret: fixed secret
				requireExpiry: true
				require:
					aud: test`,
			Claims:     `{"aud": "test", "exp": 1692043084}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "requireExpiry with future exp",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				requireExpiry: true
				require:
					aud: test`,
			Claims:     `{"aud": "test", "exp": 4102444800}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "requireExpiry default with no exp",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "leeway with exp inside leeway",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				leeway: 30s
				require:
					aud: test`,
			ClaimsMap:  jwt.MapClaims{"aud": "test", "exp": time.Now().Add(-10 * time.Second).Unix()},
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "leeway with exp outside leeway",
			Expect: http.StatusUnauthorized,
			Config: `
				secret: fixed secret
				leeway: 30s
				require:
					aud: test`,
			ClaimsMap:  jwt.MapClaims{"aud": "test", "exp": time.Now().Add(-60 * time.Second).Unix()},
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "leeway with nbf inside leeway",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				leeway: 30s
				require:
					aud: test`,
			ClaimsMap:  jwt.MapClaims{"aud": "test", "nbf": time.Now().Add(10 * time.Second).Unix()},
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "leeway with nbf outside leeway",
			Expect: http.StatusUnauthorized,
			Config: `
				secret: fixed secret
				leeway: 30s
				require:
					aud: test`,
			ClaimsMap:  jwt.MapClaims{"aud": "test", "nbf": time.Now().Add(60 * time.Second).Unix()},
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "no leeway with future nbf",
			Expect: http.StatusUnauthorized,
			Config: `
				secret: fixed secret
				require:
					aud: test`,
			ClaimsMap:  jwt.MapClaims{"aud": "test", "nbf": time.Now().Add(10 * time.Second).Unix()},
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "invalid claim",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				require:
					aud: test`,
			Claims:     `{"aud": "other"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:    "valid grpc",
			Expect:  http.StatusOK,
			Headers: map[string]string{"content-type": "application/grpc"},
			Config: `
				secret: fixed secret
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:    "invalid claim grpc",
			Expect:  http.StatusOK,
			Headers: map[string]string{"content-type": "application/grpc"},
			ExpectResponseHeaders: map[string]string{
				"grpc-status":  "7",
				"grpc-message": "PERMISSION_DENIED",
			},
			Config: `
				secret: fixed secret
				require:
					aud: test`,
			Claims:     `{"aud": "other"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:    "invalid claim grpc with proto content-type",
			Expect:  http.StatusOK,
			Headers: map[string]string{"content-type": "application/grpc+proto"},
			ExpectResponseHeaders: map[string]string{
				"grpc-status":  "7",
				"grpc-message": "PERMISSION_DENIED",
			},
			Config: `
				secret: fixed secret
				require:
					aud: test`,
			Claims:     `{"aud": "other"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "value requirement with invalid type of claim",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				require:
					aud: 123`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "missing claim",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				require:
					aud: test`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "StatusUnauthorized when outside window of freshness",
			Expect: http.StatusUnauthorized,
			Config: `
				secret: fixed secret
				require:
					aud: test`,
			Claims:     `{"aud": "other", "iat": 1692451139}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "StatusForbidden when no window of freshness",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				freshness: 0
				require:
					aud: test`,
			Claims:     `{"aud": "other", "iat": 1692451139}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "StatusForbidden when iat is not a number (no panic)",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				require:
					aud: test`,
			Claims:     `{"aud": "other", "iat": "not-a-number"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "template requirement",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				require:
					authority: "{{.Host}}"`,
			Claims:     `{"authority": "app.example.com"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "template requirement with functions",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				require:
					authority: '{{Index (Split .Host ".") 0}}'`,
			Claims:     `{"authority": "app"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "template requirement wth wildcard claim",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				require:
					authority: "{{.Host}}"`,
			Claims:     `{"authority": "*.example.com"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "template requirement from environment variable",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				require:
					authority: "{{.Domain}}"`,
			Claims:      `{"authority": "*.example.com"}`,
			Method:      jwt.SigningMethodHS256,
			HeaderName:  "Authorization",
			Environment: map[string]string{"Domain": "app.example.com"},
		},
		{
			Name:   "invalid claim for template requirement from environment variable",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				require:
					authority: "{{.Domain}}"`,
			Claims:      `{"authority": "*.example.com"}`,
			Method:      jwt.SigningMethodHS256,
			HeaderName:  "Authorization",
			Environment: map[string]string{"Domain": "app.other.com"},
		},
		{
			Name:   "template requirement from environment variable whose value contains '='",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				require:
					authority: "{{.Domain}}"`,
			Claims:      `{"authority": "tenant=app.example.com"}`,
			Method:      jwt.SigningMethodHS256,
			HeaderName:  "Authorization",
			Environment: map[string]string{"Domain": "tenant=app.example.com"},
		},
		{
			Name:   "template requirement from missing environment variable",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				require:
					authority: "{{.Domain}}"`,
			Claims:     `{"authority": "*.example.com"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "bad template requirement",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				require:
					authority: "{{.XHost}}"`,
			Claims:     `{"authority": "*.example.com"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "wildcard claim",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				require:
					authority: test.example.com`,
			Claims:     `{"authority": "*.example.com"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "wildcard claim no subdomain",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				require:
					authority: example.com`,
			Claims:     `{"authority": "*.example.com"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "wildcard list claim",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				require:
					authority: test.example.com`,
			Claims:     `{"authority": ["*.example.com", "other.example.com"]}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "list with wildcard list claim",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				require:
					authority: ["test.example.com", "other.other.com"]`,
			Claims:     `{"authority": ["*.example.com", "other.example.com"]}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "wildcard object and single required and nested",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				require:
					authority:
						"test.example.com": "user"`,
			Claims: `{
				"authority": {
					"*.example.com": "user"
				}
			}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "wildcard object and single requred and multilpe nested",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				require:
					authority:
						"test.example.com": "user"`,
			Claims: `{
				"authority": {
					"*.example.com": ["user", "admin"]
				}
			}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "wildcard object and multiple required and single nested",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				require:
					authority:
						"test.example.com": ["user", "admin"]`,
			Claims: `{
				"authority": {
					"*.example.com": "user"
				}
			}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "wildcard object and multiple required and single invalid nested",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				require:
					authority:
						"test.example.com": ["user", "admin"]`,
			Claims: `{
				"authority": {
					"*.example.com": "other"
				}
			}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "wildcard object and irrelevant nested value claim",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				require:
					authority: "test.example.com"`,
			Claims: `{
				"authority": {
					"*.example.com": ["user", "admin"]
				}
			}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "wildcard object bad nested value claim",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				require:
					authority:
						"test.example.com": "admin"`,
			Claims: `{
				"authority": {
					"*.example.com": ["user", "guest"]
				}
			}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "bad wildcard claim",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				logUnauthorized: info
				require:
					authority: "test.company.com"`,
			Claims:     `{"authority": "*.example.com"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "bad wildcard list claim",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				require:
					authority: "test.example.com"`,
			Claims:     `{"authority": ["*.company.com", "other.example.com"]}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "bad wildcard object claim",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				require:
					authority: "test.example.com"`,
			Claims: `{
				"authority": {
					"*.company.com": ["user", "admin"]
				}
			}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "wildcardClaims true explicitly",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				wildcardClaims: true
				require:
					aud: customer.example.com`,
			Claims:     `{"aud": "*.example.com"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "wildcardClaims false wildcard claim value",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				wildcardClaims: false
				require:
					aud: customer.example.com`,
			Claims:     `{"aud": "*.example.com"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "wildcardClaims false wildcard claim value logged",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				wildcardClaims: false
				logUnauthorized: info
				require:
					aud: customer.example.com`,
			Claims:     `{"aud": "*"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "wildcardClaims false wildcard list claim",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				wildcardClaims: false
				require:
					aud: customer.example.com`,
			Claims:     `{"aud": ["*.example.com", "other.example.com"]}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "wildcardClaims false exact list claim",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				wildcardClaims: false
				require:
					aud: customer.example.com`,
			Claims:     `{"aud": ["*.example.com", "customer.example.com"]}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "wildcardClaims false wildcard claim name",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				wildcardClaims: false
				require:
					role: admin`,
			Claims:     `{"*": "admin"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "wildcardClaims true wildcard claim name",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				require:
					role: admin`,
			Claims:     `{"*": "admin"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "wildcardClaims false wildcard nested claim name",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				wildcardClaims: false
				require:
					authority:
						"test.example.com": "user"`,
			Claims: `{
				"authority": {
					"*.example.com": "user"
				}
			}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "wildcardClaims false wildcard object key for string requirement",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				wildcardClaims: false
				require:
					authority: "test.example.com"`,
			Claims: `{
				"authority": {
					"*": ["user", "admin"]
				}
			}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "wildcardClaims false exact object key for string requirement",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				wildcardClaims: false
				require:
					authority: "test.example.com"`,
			Claims: `{
				"authority": {
					"*": "guest",
					"test.example.com": ["user", "admin"]
				}
			}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "wildcardClaims false literal pattern characters",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				wildcardClaims: false
				require:
					group: "team[a]?*"
					scope:
						"read[x]?*": "all"`,
			Claims: `{
				"group": "team[a]?*",
				"scope": {
					"read[x]?*": "all"
				}
			}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "wildcardClaims true literal pattern characters are misinterpreted",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				require:
					group: "team[a]?*"`,
			Claims:     `{"group": "team[a]?*"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "wildcardClaims false template requirement with wildcard claim",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				wildcardClaims: false
				require:
					authority: "{{.Domain}}"`,
			Claims:      `{"authority": "*.example.com"}`,
			Method:      jwt.SigningMethodHS256,
			HeaderName:  "Authorization",
			Environment: map[string]string{"Domain": "app.example.com"},
		},
		{
			Name:   "wildcardClaims false template requirement with exact claim",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				wildcardClaims: false
				require:
					authority: "{{.Domain}}"`,
			Claims:      `{"authority": "app.example.com"}`,
			Method:      jwt.SigningMethodHS256,
			HeaderName:  "Authorization",
			Environment: map[string]string{"Domain": "app.example.com"},
		},
		{
			Name:   "$wildcard claim value",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				wildcardClaims: false
				require:
					aud:
						$wildcard: customer.example.com
					email: boss@example.com`,
			Claims:     `{"aud": "*.example.com", "email": "boss@example.com"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "$wildcard leaves other claims literal",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				wildcardClaims: false
				require:
					aud:
						$wildcard: customer.example.com
					email: boss@example.com`,
			Claims:     `{"aud": "*.example.com", "email": "*@example.com"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "$wildcard claim name",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				wildcardClaims: false
				require:
					aud:
						$wildcard: customer.example.com
					email: boss@example.com`,
			Claims:     `{"a*": "customer.example.com", "email": "boss@example.com"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "$wildcard leaves other claim names literal",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				wildcardClaims: false
				require:
					aud:
						$wildcard: customer.example.com
					email: boss@example.com`,
			Claims:     `{"aud": "customer.example.com", "e*": "boss@example.com"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "$literal claim value",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				require:
					aud: customer.example.com
					email:
						$literal: boss@example.com`,
			Claims:     `{"aud": "*.example.com", "email": "*@example.com"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "$literal leaves other claims wildcard",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				require:
					aud: customer.example.com
					email:
						$literal: boss@example.com`,
			Claims:     `{"aud": "*.example.com", "email": "boss@example.com"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "$literal claim name",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				require:
					aud: customer.example.com
					email:
						$literal: boss@example.com`,
			Claims:     `{"aud": "customer.example.com", "e*": "boss@example.com"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "$literal leaves other claim names wildcard",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				require:
					aud: customer.example.com
					email:
						$literal: boss@example.com`,
			Claims:     `{"a*": "customer.example.com", "email": "boss@example.com"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "$wildcard single value in list",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				wildcardClaims: false
				require:
					aud:
						- $wildcard: customer.example.com
						- other.example.com`,
			Claims:     `{"aud": "*.example.com"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "$wildcard single value in list leaves others literal",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				wildcardClaims: false
				require:
					aud:
						- $wildcard: customer.example.com
						- other.example.com`,
			Claims:     `{"aud": "other.*"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "$wildcard list of values",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				wildcardClaims: false
				require:
					aud:
						$wildcard:
							- customer.example.com
							- other.example.com`,
			Claims:     `{"aud": "other.*"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "$wildcard template requirement",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				wildcardClaims: false
				require:
					aud:
						$wildcard: "{{.Host}}"`,
			Claims:     `{"aud": "*"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "$literal nested map",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				require:
					authority:
						$literal:
							app.example.com: admin`,
			Claims:     `{"authority": {"*.example.com": "admin"}}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "$wildcard nested map",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				wildcardClaims: false
				require:
					authority:
						$wildcard:
							app.example.com: admin`,
			Claims:     `{"authority": {"*.example.com": "a*"}}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "$literal within $wildcard",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				wildcardClaims: false
				require:
					$wildcard:
						aud: customer.example.com
						email:
							$literal: boss@example.com`,
			Claims:     `{"aud": "*.example.com", "email": "*@example.com"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "$wildcard around whole requirement",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				wildcardClaims: false
				require:
					$wildcard:
						aud: customer.example.com
						email:
							$literal: boss@example.com`,
			Claims:     `{"a*": "*.example.com", "email": "boss@example.com"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "$literal within $and keeps all values required",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				require:
					roles:
						$and:
							$literal: [admin, other]`,
			Claims:     `{"roles": ["admin"]}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "$literal within $and accepts all values",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				require:
					roles:
						$and:
							$literal: [admin, other]`,
			Claims:     `{"roles": ["admin", "other"]}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "innermost operator on a claim decides a literal claim name",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				require:
					email:
						$wildcard:
							$literal: boss@example.com`,
			Claims:     `{"e*": "boss@example.com"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "innermost operator on a claim decides a wildcard claim name",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				wildcardClaims: false
				require:
					aud:
						$literal:
							$wildcard: customer.example.com`,
			Claims:     `{"a*": "customer.example.com"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "wildcardClaims false wildcard claim with $or",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				wildcardClaims: false
				require:
					$or:
						- aud: customer.example.com
						- role: admin`,
			Claims:     `{"aud": "*.example.com", "role": "*"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "wildcardClaims false exact claim with $or",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				wildcardClaims: false
				require:
					$or:
						- aud: customer.example.com
						- role: admin`,
			Claims:     `{"aud": "*.example.com", "role": "admin"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "wildcardClaims false wildcard claim with $and",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				wildcardClaims: false
				require:
					$and:
						- aud: customer.example.com
						- role: admin`,
			Claims:     `{"aud": "customer.example.com", "role": "*"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "wildcardClaims false exact claims with $and",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				wildcardClaims: false
				require:
					$and:
						- aud: customer.example.com
						- role: admin`,
			Claims:     `{"aud": "customer.example.com", "role": "admin"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "wildcardClaims false wildcard claim with list requirement",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				wildcardClaims: false
				require:
					aud:
						- customer.example.com
						- other.example.com`,
			Claims:     `{"aud": "*.example.com"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "wildcardClaims false exact claim with list requirement",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				wildcardClaims: false
				require:
					aud:
						- customer.example.com
						- other.example.com`,
			Claims:     `{"aud": "other.example.com"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "wildcardClaims false wildcard claim with nested operators",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				wildcardClaims: false
				require:
					$or:
						- aud:
							$and: ["customer.example.com", "other.example.com"]
						- role: admin`,
			Claims:     `{"aud": ["*.example.com", "other.example.com"]}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "wildcardClaims false exact claims with nested operators",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				wildcardClaims: false
				require:
					$or:
						- aud:
							$and: ["customer.example.com", "other.example.com"]
						- role: admin`,
			Claims:     `{"aud": ["customer.example.com", "other.example.com"]}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "wildcard claim value with many wildcards",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				require:
					aud: customer.example.com`,
			Claims:     `{"aud": "*c*u*s*t*omer.example.com"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "wildcard claim name with many wildcards",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				require:
					role: admin`,
			Claims:     `{"*r*o*l*e*": "admin"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "wildcard claim with unterminated set",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				require:
					aud: customer.example.com`,
			Claims:     `{"aud": "[é"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "wildcard claim against long template requirement",
			Expect: http.StatusForbidden,
			Config: `
				secret: fixed secret
				require:
					aud: "{{.Audience}}"`,
			Claims:      `{"aud": ["*a*a*a*ab", "*a*a*a*ab", "*a*a*a*ab"]}`,
			Method:      jwt.SigningMethodHS256,
			HeaderName:  "Authorization",
			Environment: map[string]string{"Audience": strings.Repeat("a", 2000)},
		},
		{
			Name:   "SigningMethodHS256",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "SigningMethodHS384",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodHS384,
			HeaderName: "Authorization",
		},
		{
			Name:   "SigningMethodHS512",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodHS512,
			HeaderName: "Authorization",
		},
		{
			Name:   "SigningMethodRS256",
			Expect: http.StatusOK,
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "SigningMethodRS384",
			Expect: http.StatusOK,
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodRS384,
			HeaderName: "Authorization",
		},
		{
			Name:   "SigningMethodRS512",
			Expect: http.StatusOK,
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodRS512,
			HeaderName: "Authorization",
		},
		{
			Name:   "SigningMethodES256",
			Expect: http.StatusOK,
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodES256,
			HeaderName: "Authorization",
		},
		{
			Name:   "SigningMethodES384",
			Expect: http.StatusOK,
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodES384,
			HeaderName: "Authorization",
		},
		{
			Name:   "SigningMethodES512",
			Expect: http.StatusOK,
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodES512,
			HeaderName: "Authorization",
		},
		{
			Name:   "SigningMethodEdDSA",
			Expect: http.StatusOK,
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodEdDSA,
			HeaderName: "Authorization",
		},
		{
			Name:   "SigningMethodEdDSA with missing kid",
			Expect: http.StatusOK,
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodEdDSA,
			HeaderName: "Authorization",
			Actions:    map[string]string{"set:kid": ""},
		},
		{
			Name:   "SigningMethodEdDSA with bad x",
			Expect: http.StatusUnauthorized,
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodEdDSA,
			HeaderName: "Authorization",
			Actions:    map[string]string{"set:x": invalid},
		},
		{
			Name:   "SigningMethodEdDSA with wrong length x",
			Expect: http.StatusUnauthorized,
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodEdDSA,
			HeaderName: "Authorization",
			Actions:    map[string]string{"set:x": "AA"},
		},
		{
			Name:   "SigningMethodEdDSA with missing crv",
			Expect: http.StatusUnauthorized,
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodEdDSA,
			HeaderName: "Authorization",
			Actions:    map[string]string{"set:crv": ""},
		},
		{
			Name:   "SigningMethodRS256 with missing kid",
			Expect: http.StatusOK,
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
			Actions:    map[string]string{"set:kid": ""},
		},
		{
			Name:   "SigningMethodRS256 with bad n",
			Expect: http.StatusUnauthorized,
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
			Actions:    map[string]string{"set:n": invalid},
		},
		{
			Name:   "SigningMethodRS256 with bad e",
			Expect: http.StatusUnauthorized,
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
			Actions:    map[string]string{"set:e": invalid},
		},
		{
			Name:   "SigningMethodES256 with missing kid",
			Expect: http.StatusOK,
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodES256,
			HeaderName: "Authorization",
			Actions:    map[string]string{"set:kid": ""},
		},
		{
			Name:   "SigningMethodES256 with bad x",
			Expect: http.StatusUnauthorized,
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodES256,
			HeaderName: "Authorization",
			Actions:    map[string]string{"set:x": invalid},
		},
		{
			Name:   "SigningMethodES256 with bad y",
			Expect: http.StatusUnauthorized,
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodES256,
			HeaderName: "Authorization",
			Actions:    map[string]string{"set:y": invalid},
		},
		{
			Name:   "SigningMethodES256 with missing crv",
			Expect: http.StatusOK,
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodES256,
			HeaderName: "Authorization",
			Actions:    map[string]string{"set:crv": invalid},
		},
		{
			Name:   "SigningMethodES256 with missing crv and alg",
			Expect: http.StatusOK,
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodES256,
			HeaderName: "Authorization",
			Actions:    map[string]string{"set:crv": invalid, "set:alg": invalid},
		},
		{
			Name:   "SigningMethodES384 with missing crv",
			Expect: http.StatusOK,
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodES384,
			HeaderName: "Authorization",
			Actions:    map[string]string{"set:crv": invalid},
		},
		{
			Name:   "SigningMethodES512 with missing crv",
			Expect: http.StatusOK,
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodES512,
			HeaderName: "Authorization",
			Actions:    map[string]string{"set:crv": invalid},
		},
		{
			Name:   "SigningMethodRS256 in fixed secret",
			Expect: http.StatusOK,
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
			Actions:    map[string]string{useFixedSecret: yes, noAddIsser: yes},
		},
		{
			Name:   "SigningMethodRS512 in fixed secret",
			Expect: http.StatusOK,
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodRS512,
			HeaderName: "Authorization",
			Actions:    map[string]string{useFixedSecret: yes, noAddIsser: yes},
		},
		{
			Name:   "SigningMethodES256 in fixed secret",
			Expect: http.StatusOK,
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodES256,
			HeaderName: "Authorization",
			Actions:    map[string]string{useFixedSecret: yes, noAddIsser: yes},
		},
		{
			Name:   "SigningMethodES384 in fixed secret",
			Expect: http.StatusOK,
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodES384,
			HeaderName: "Authorization",
			Actions:    map[string]string{useFixedSecret: yes, noAddIsser: yes},
		},
		{
			Name:   "SigningMethodES512 in fixed secret",
			Expect: http.StatusOK,
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodES512,
			HeaderName: "Authorization",
			Actions:    map[string]string{useFixedSecret: yes, noAddIsser: yes},
		},
		{
			Name:              "bad fixed secret",
			ExpectPluginError: "invalid key: Key must be a PEM encoded PKCS1 or PKCS8 key",
			Config: `
				secret: -----BEGIN RSA PUBLIC KEY 
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodRS512,
			CookieName: "Authorization",
		},
		{
			Name:         "EC fixed secrets",
			Expect:       http.StatusOK,
			ExpectCounts: map[string]int{jwksCalls: 0},
			Config: `
				secrets:
					43263adb454e2217b26212b925498a139438912d: |
						-----BEGIN EC PUBLIC KEY-----
						MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEE7gFCo/g2PQmC3i5kIqVgCCzr2D1
						nbCeipqfvK1rkqmKfhb7rlVehfC7ITUAy8NIvQ/AsXClvgHDv55BfOoL6w==
						-----END EC PUBLIC KEY-----
				skipPrefetch: true
				require:
					aud: test`,
			Claims: `{"aud": "test"}`,
			Method: jwt.SigningMethodES256,
			Private: `
				-----BEGIN EC PRIVATE KEY-----
				MHcCAQEEIOGYoXIkNQh/7WBgOwZ+epQFMdkgGcdHwLQFL69oYEodoAoGCCqGSM49
				AwEHoUQDQgAEE7gFCo/g2PQmC3i5kIqVgCCzr2D1nbCeipqfvK1rkqmKfhb7rlVe
				hfC7ITUAy8NIvQ/AsXClvgHDv55BfOoL6w==
				-----END EC PRIVATE KEY-----`,
			Kid:        "43263adb454e2217b26212b925498a139438912d",
			CookieName: "Authorization",
			Actions:    map[string]string{noAddIsser: yes},
		},
		{
			Name:         "RSA fixed secrets",
			Expect:       http.StatusOK,
			ExpectCounts: map[string]int{jwksCalls: 0},
			Config: `
				secrets:
					43263adb454e2217b26212b925498a139438912d: |
						-----BEGIN RSA PUBLIC KEY-----
						MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDXmKeNKX/IRWeNcD6LQjAWWOAZ
						SqnLCbjo0kQxXS7hZb8SLe03vogapSv9Ld6Cocs0aFjfkzbrQPdTskooAWfWr8Yq
						x2y2JQTLhjxHpjp/napf5SLG9jbu02jpgWSY/Zks/21ARQ4mXS3T5OlXMJc94BA/
						nT57PUdl55RWyQJxmwIDAQAB
						-----END RSA PUBLIC KEY-----
				skipPrefetch: true
				require:
					aud: test`,
			Claims: `{"aud": "test"}`,
			Method: jwt.SigningMethodRS256,
			Private: `
				-----BEGIN RSA PRIVATE KEY-----
				MIICXAIBAAKBgQDXmKeNKX/IRWeNcD6LQjAWWOAZSqnLCbjo0kQxXS7hZb8SLe03
				vogapSv9Ld6Cocs0aFjfkzbrQPdTskooAWfWr8Yqx2y2JQTLhjxHpjp/napf5SLG
				9jbu02jpgWSY/Zks/21ARQ4mXS3T5OlXMJc94BA/nT57PUdl55RWyQJxmwIDAQAB
				AoGATvc2x1lf2DazivaFsfP4MPc0fY7/ScKx23TITVxYA26E4V+49yXuK/Q7fGwE
				h8xC5Vsi0iDViK0u6ZTv3F9HbIqhmuVoSBWL5PlAZWvEWMwTldHnmQDCQBraQndV
				ZAtJi1CTdVH4LbtCgRfu74yjUktUZqQKHzGi94lkRz5/i4ECQQDx1f47EsBU4v14
				cgXMFVkWAEH23dNGarOc9j6mldiVGQwbqsnO94aY3ki7tEd2n59ByEFpYeXiX/Ei
				kSIXEKGxAkEA5Dk7yco5aK7PffhX/Z534JAd9R9We4FP2SBSBUFibAY47VQVDeXT
				IosMxwExY63UeBJ6FMwgAFCZc/YaQlwvCwJAfWRkrsKZQSp1HMeaY+hJydOWYGdC
				TgezW9Z+Q6f8pcpX8dyLSSok+wx+j/z49PPtApHQANFG/iqbAD5ae7Ue8QJAXuQR
				IOCtKAJvEVBdvXzTGRKy8gU6nxVwDrYqhDbgZkvcBYmNS38AX39zK5cqYuiWy+na
				yqTotVjNxPJRjr/nawJBAOwxui0TfED16oSMbFD6kxfcjnxtHSTu/2AlO/+0ydpE
				9CbIg52IdIg+zM55iKwjllF59cVayR2AeAywT3VyNd8=
				-----END RSA PRIVATE KEY-----`,
			Kid:        "43263adb454e2217b26212b925498a139438912d",
			CookieName: "Authorization",
			Actions:    map[string]string{noAddIsser: yes},
		},
		{
			Name:         "EC fixed secrets no type",
			Expect:       http.StatusOK,
			ExpectCounts: map[string]int{jwksCalls: 0},
			Config: `
				secrets:
					43263adb454e2217b26212b925498a139438912d: |
						-----BEGIN PUBLIC KEY-----
						MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEE7gFCo/g2PQmC3i5kIqVgCCzr2D1
						nbCeipqfvK1rkqmKfhb7rlVehfC7ITUAy8NIvQ/AsXClvgHDv55BfOoL6w==
						-----END PUBLIC KEY-----
				skipPrefetch: true
				require:
					aud: test`,
			Claims: `{"aud": "test"}`,
			Method: jwt.SigningMethodES256,
			Private: `
				-----BEGIN EC PRIVATE KEY-----
				MHcCAQEEIOGYoXIkNQh/7WBgOwZ+epQFMdkgGcdHwLQFL69oYEodoAoGCCqGSM49
				AwEHoUQDQgAEE7gFCo/g2PQmC3i5kIqVgCCzr2D1nbCeipqfvK1rkqmKfhb7rlVe
				hfC7ITUAy8NIvQ/AsXClvgHDv55BfOoL6w==
				-----END EC PRIVATE KEY-----`,
			Kid:        "43263adb454e2217b26212b925498a139438912d",
			CookieName: "Authorization",
			Actions:    map[string]string{noAddIsser: yes},
		},
		{
			Name:         "RSA fixed secrets no type",
			Expect:       http.StatusOK,
			ExpectCounts: map[string]int{jwksCalls: 0},
			Config: `
				secrets:
					43263adb454e2217b26212b925498a139438912d: |
						-----BEGIN PUBLIC KEY-----
						MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDXmKeNKX/IRWeNcD6LQjAWWOAZ
						SqnLCbjo0kQxXS7hZb8SLe03vogapSv9Ld6Cocs0aFjfkzbrQPdTskooAWfWr8Yq
						x2y2JQTLhjxHpjp/napf5SLG9jbu02jpgWSY/Zks/21ARQ4mXS3T5OlXMJc94BA/
						nT57PUdl55RWyQJxmwIDAQAB
						-----END PUBLIC KEY-----
				skipPrefetch: true
				require:
					aud: test`,
			Claims: `{"aud": "test"}`,
			Method: jwt.SigningMethodRS256,
			Private: `
				-----BEGIN RSA PRIVATE KEY-----
				MIICXAIBAAKBgQDXmKeNKX/IRWeNcD6LQjAWWOAZSqnLCbjo0kQxXS7hZb8SLe03
				vogapSv9Ld6Cocs0aFjfkzbrQPdTskooAWfWr8Yqx2y2JQTLhjxHpjp/napf5SLG
				9jbu02jpgWSY/Zks/21ARQ4mXS3T5OlXMJc94BA/nT57PUdl55RWyQJxmwIDAQAB
				AoGATvc2x1lf2DazivaFsfP4MPc0fY7/ScKx23TITVxYA26E4V+49yXuK/Q7fGwE
				h8xC5Vsi0iDViK0u6ZTv3F9HbIqhmuVoSBWL5PlAZWvEWMwTldHnmQDCQBraQndV
				ZAtJi1CTdVH4LbtCgRfu74yjUktUZqQKHzGi94lkRz5/i4ECQQDx1f47EsBU4v14
				cgXMFVkWAEH23dNGarOc9j6mldiVGQwbqsnO94aY3ki7tEd2n59ByEFpYeXiX/Ei
				kSIXEKGxAkEA5Dk7yco5aK7PffhX/Z534JAd9R9We4FP2SBSBUFibAY47VQVDeXT
				IosMxwExY63UeBJ6FMwgAFCZc/YaQlwvCwJAfWRkrsKZQSp1HMeaY+hJydOWYGdC
				TgezW9Z+Q6f8pcpX8dyLSSok+wx+j/z49PPtApHQANFG/iqbAD5ae7Ue8QJAXuQR
				IOCtKAJvEVBdvXzTGRKy8gU6nxVwDrYqhDbgZkvcBYmNS38AX39zK5cqYuiWy+na
				yqTotVjNxPJRjr/nawJBAOwxui0TfED16oSMbFD6kxfcjnxtHSTu/2AlO/+0ydpE
				9CbIg52IdIg+zM55iKwjllF59cVayR2AeAywT3VyNd8=
				-----END RSA PRIVATE KEY-----`,
			Kid:        "43263adb454e2217b26212b925498a139438912d",
			CookieName: "Authorization",
			Actions:    map[string]string{noAddIsser: yes},
		},
		{
			Name:              "bad fixed secrets",
			ExpectPluginError: "kid b6a5717df9dc13c9b15aab32dc811fd38144d43c: invalid key: Key must be a PEM encoded PKCS1 or PKCS8 key",
			Config: `
				secrets:
				  b6a5717df9dc13c9b15aab32dc811fd38144d43c: |
				    -----BEGIN RSA PUBLIC KEY 
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodRS512,
			CookieName: "Authorization",
			Actions:    map[string]string{noAddIsser: yes},
		},
		{
			Name:              "empty fixed secrets",
			ExpectPluginError: "kid b6a5717df9dc13c9b15aab32dc811fd38144d43c: invalid key: Key is empty",
			Config: `
				secrets:
				  b6a5717df9dc13c9b15aab32dc811fd38144d43c: ""
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodRS512,
			CookieName: "Authorization",
			Actions:    map[string]string{noAddIsser: yes},
		},
		{
			Name:   "skipPrefetch",
			Expect: http.StatusOK,
			Config: `
			    skipPrefetch: true
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "delayPrefetch",
			Expect: http.StatusOK,
			Config: `
			    delayPrefetch: "1s"
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
		},
		{
			Name:              "bad delayPrefetch",
			ExpectPluginError: `invalid delayPrefetch: time: invalid duration "s"`,
			Config: `
			    delayPrefetch: "s"
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "refreshKeysInterval",
			Expect: http.StatusOK,
			Config: `
			    refreshKeysInterval: "3s"
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "fetchTimeout",
			Expect: http.StatusOK,
			Config: `
			    fetchTimeout: "5s"
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
		},
		{
			Name:              "bad leeway",
			ExpectPluginError: `invalid leeway: time: invalid duration "s"`,
			Config: `
			    leeway: "s"
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
		},
		{
			Name:              "bad fetchTimeout",
			ExpectPluginError: `invalid fetchTimeout: time: invalid duration "s"`,
			Config: `
			    fetchTimeout: "s"
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
		},
		{
			Name:              "negative leeway",
			ExpectPluginError: `invalid leeway: must not be negative`,
			Config: `
			    leeway: "-30s"
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
		},
		{
			Name:              "negative fetchTimeout",
			ExpectPluginError: `invalid fetchTimeout: must not be negative`,
			Config: `
			    fetchTimeout: "-1s"
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
		},
		{
			Name:              "negative refetchCooldown",
			ExpectPluginError: `invalid refetchCooldown: must not be negative`,
			Config: `
			    refetchCooldown: "-1s"
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
		},
		{
			Name:              "bad refetchCooldown",
			ExpectPluginError: `invalid refetchCooldown: time: invalid duration "s"`,
			Config: `
			    refetchCooldown: "s"
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
		},
		{
			Name:              "bad refreshKeysInterval",
			ExpectPluginError: `invalid refreshKeysInterval: time: invalid duration "s"`,
			Config: `
			    refreshKeysInterval: "s"
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "unknown issuer",
			Expect: http.StatusUnauthorized,
			Config: `
			    skipPrefetch: true
				require:
					aud: test`,
			Claims:     `{"aud": "test", "iss": "unknown.com"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "no issuer",
			Expect: http.StatusUnauthorized,
			Config: `
			    skipPrefetch: true
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
			Actions:    map[string]string{excludeIss: yes},
		},
		{
			Name:   "wildcard isser",
			Expect: http.StatusOK,
			Config: `
				issuers:
				    - "http://127.0.0.1:*/"
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodES256,
			HeaderName: "Authorization",
			Actions:    map[string]string{noAddIsser: yes},
		},
		{
			Name:   "bad wildcard isser",
			Expect: http.StatusUnauthorized,
			Config: `
				issuers:
				    - "http://example.com:*/"
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodES256,
			HeaderName: "Authorization",
			Actions:    map[string]string{noAddIsser: yes},
		},
		{
			// The test server plays the attacker's host: the '?' turns the trusted suffix into a
			// query string, so discovery for the "matching" issuer resolves to the attacker.
			Name:         "wildcard isser spoofed by query",
			Expect:       http.StatusUnauthorized,
			ExpectCounts: map[string]int{jwksCalls: 0},
			Config: `
				issuers:
				    - "http://*.example.com"
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodES256,
			HeaderName: "Authorization",
			Actions:    map[string]string{noAddIsser: yes, spoofIssuer: "?.example.com"},
		},
		{
			// As above, with the trusted suffix hidden in a fragment.
			Name:         "wildcard isser spoofed by fragment",
			Expect:       http.StatusUnauthorized,
			ExpectCounts: map[string]int{jwksCalls: 0},
			Config: `
				issuers:
				    - "http://*.example.com"
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodES256,
			HeaderName: "Authorization",
			Actions:    map[string]string{noAddIsser: yes, spoofIssuer: "#.example.com"},
		},
		{
			// A wildcard port leaves the pattern unparseable, so there is no hostname comparison
			// and the structural check on the iss is the only defence.
			Name:         "wildcard isser with wildcard port spoofed by query",
			Expect:       http.StatusUnauthorized,
			ExpectCounts: map[string]int{jwksCalls: 0},
			Config: `
				issuers:
				    - "http://127.0.0.1:*/.example.com"
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodES256,
			HeaderName: "Authorization",
			Actions:    map[string]string{noAddIsser: yes, spoofIssuer: "?/.example.com"},
		},
		{
			Name:         "key rotation",
			Expect:       http.StatusOK,
			ExpectCounts: map[string]int{jwksCalls: 2},
			Config: `
			    skipPrefetch: true
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
			Actions:    map[string]string{rotateKey: yes},
		},
		{
			// A rotated key is fetched once the cooldown has elapsed (see TestRefetchCooldown)
			Name:         "key rotation within refetch cooldown",
			Expect:       http.StatusUnauthorized,
			ExpectCounts: map[string]int{jwksCalls: 1},
			Config: `
			    skipPrefetch: true
			    refetchCooldown: "10s"
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
			Actions:    map[string]string{rotateKey: yes},
		},
		{
			Name:   "config bad body",
			Expect: http.StatusOK,
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodES256,
			HeaderName: "Authorization",
			Actions:    map[string]string{configBadBody: yes},
		},
		{
			Name:   "keys bad url",
			Expect: http.StatusUnauthorized,
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodES256,
			HeaderName: "Authorization",
			Actions:    map[string]string{keysBadURL: yes},
		},
		{
			Name:   "keys bad body",
			Expect: http.StatusUnauthorized,
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodES256,
			HeaderName: "Authorization",
			Actions:    map[string]string{keysBadBody: yes},
		},
		{
			Name:   "config server internal error",
			Expect: http.StatusOK,
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodES256,
			HeaderName: "Authorization",
			Actions:    map[string]string{configServerStatus: "500"},
		},
		{
			Name:   "keys server internal error",
			Expect: http.StatusUnauthorized,
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodES256,
			HeaderName: "Authorization",
			Actions:    map[string]string{keysServerStatus: "500"},
		},
		{
			Name:   "invalid json",
			Expect: http.StatusUnauthorized,
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodES256,
			HeaderName: "Authorization",
			Actions:    map[string]string{invalidJSON: invalid},
		},
		{
			Name:           "redirect with expired token",
			Expect:         http.StatusFound,
			ExpectRedirect: "https://example.com/login?return_to=https%3A%2F%2Fapp.example.com%2Fhome%3Fid%3D1%26other%3D2",
			Config: `
				secret: fixed secret
				require:
					aud: test
				redirectUnauthorized: https://example.com/login?return_to={{URLQueryEscape .URL}}
				redirectForbidden: https://example.com/unauthorized?return_to={{URLQueryEscape .URL}}`,
			Claims:     `{"aud": "test", "exp": 1692043084}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:           "redirect with expired token and traefik-style URL",
			Expect:         http.StatusFound,
			ExpectRedirect: "https://example.com/login?return_to=https%3A%2F%2Fapp.example.com%2Fhome%3Fid%3D1%26other%3D2",
			Config: `
				secret: fixed secret
				require:
					aud: test
				redirectUnauthorized: https://example.com/login?return_to={{URLQueryEscape .URL}}
				redirectForbidden: https://example.com/unauthorized?return_to={{URLQueryEscape .URL}}`,
			Claims:     `{"aud": "test", "exp": 1692043084}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
			Actions:    map[string]string{traefikURL: invalid},
		},
		{
			Name:           "redirect with missing claim",
			Expect:         http.StatusFound,
			ExpectRedirect: "https://example.com/unauthorized?return_to=https%3A%2F%2Fapp.example.com%2Fhome%3Fid%3D1%26other%3D2",
			Config: `
				secret: fixed secret
				require:
					aud: test
				redirectUnauthorized: https://example.com/login?return_to={{URLQueryEscape .URL}}
				redirectForbidden: https://example.com/unauthorized?return_to={{URLQueryEscape .URL}}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "redirect with bad interpolation",
			Expect: http.StatusInternalServerError,
			Config: `
				secret: fixed secret
				require:
					aud: test
				redirectUnauthorized: https://example.com/login?return_to={{URLQueryEscape .URL}}
				redirectForbidden: https://example.com/unauthorized?return_to={{URLQueryEscape .Unknown}}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:          "map headers",
			Expect:        http.StatusOK,
			ExpectHeaders: map[string]string{"X-Number": "1234", "X-Array": `["test",1,null]`, "X-Map": `{"a":1,"b":2}`, "X-Boolean": "true", "X-Null": "null", "X-Text": "Hello, world!"},
			Config: `
				secret: fixed secret
				require:
					aud: test
				headerMap:
					X-Number: number
					X-Array: array
					X-Map: map
					X-Boolean: boolean
					X-Null: nulled
					X-Text: text
				forwardToken: false`,
			Claims:     `{"aud": "test", "number": "1234", "array": ["test", 1, null], "map": {"a": 1, "b": 2}, "boolean": true, "nulled": null, "text": "Hello, world!"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:          "remove missing headers",
			Expect:        http.StatusOK,
			Headers:       map[string]string{"X-Other": "other", "X-Id": "impersonated"},
			ExpectHeaders: map[string]string{"X-Other": "other", "X-Audience": "test"},
			Config: `
				secret: fixed secret
				require:
					aud: test
				headerMap:
					X-Audience: aud
					X-Id: user
				removeMissingHeaders: true`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:          "remove headers when optional and no token",
			Expect:        http.StatusOK,
			Headers:       map[string]string{"X-Other": "other", "X-Id": "impersonated"},
			ExpectHeaders: map[string]string{"X-Other": "other"},
			Config: `
				secret: fixed secret
				require:
					aud: test
				optional: true
				headerMap:
					X-Audience: aud
					X-Id: user
				removeMissingHeaders: true`,
		},
		{
			Name:          "cookies",
			Expect:        http.StatusOK,
			ExpectCookies: map[string]string{"Test": "test", "Other": "other"},
			Cookies:       map[string]string{"Test": "test", "Other": "other"},
			Config: `
				secret: fixed secret
				require:
					aud: test
				forwardToken: false`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodHS256,
			CookieName: "Authorization",
		},
		{
			Name:         "Prefetch",
			Expect:       http.StatusOK,
			ExpectCounts: map[string]int{jwksCalls: 1},
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
			Wait:       "1s",
		},
		{
			Name:         "Prefetch with no issuer claim",
			Expect:       http.StatusOK,
			ExpectCounts: map[string]int{jwksCalls: 1},
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
			Actions:    map[string]string{excludeIss: yes},
			Wait:       "1s",
		},
		{
			Name:         "Prefetch with non-matching issuer claim",
			Expect:       http.StatusOK,
			ExpectCounts: map[string]int{jwksCalls: 1},
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test", "iss": "https://elsewhere.example.com"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
			Wait:       "1s",
		},
		{
			Name:   "Non-existant issuers",
			Expect: http.StatusOK,
			Config: `
				issuers:
					- https://dummy.example.com
					- https://example.com
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "InsecureSkipVerify",
			Expect: http.StatusOK,
			Config: `
				issuers:
					- "https://127.0.0.1/"
				insecureSkipVerify:
					- "127.0.0.1"
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodES256,
			HeaderName: "Authorization",
		},
		{
			Name:   "RootCAs",
			Expect: http.StatusOK,
			Config: `
				rootCAs: |
                    -----BEGIN CERTIFICATE-----
                    MIIDJzCCAg+gAwIBAgIUDDYN8pGCpUC6tsqDW4meIXsmN04wDQYJKoZIhvcNAQEL
                    BQAwIzELMAkGA1UEBhMCVUsxFDASBgNVBAoMC0FnaWxlIFplYnJhMB4XDTI1MDMx
                    MTE0MTU1MloXDTM1MDMwOTE0MTU1MlowIzELMAkGA1UEBhMCVUsxFDASBgNVBAoM
                    C0FnaWxlIFplYnJhMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA70Gs
                    A3QEKB94Eqyt+V07qDNtykhlyOLSiGIRk1/Slr5B1mTY8Mt88gg8MFldyVukjze+
                    /5GT/lZ3plMMiA7wnpJ683iWqMVOzQTtYlgcMknnrRJhHuDIGmcdakudXl484emE
                    9iz+cWgl2cw1rb0rtNC1koQ90MohcTqW+5By0TUaulf80ZcJbGFG8LTqVKVJatET
                    QedgrYR3tIR6VRtj7pnFZ1w9gZhpPL26mrMg3Wk3GHf/j48jebHVYbeuuSoBXJX8
                    rGmfCtwzMWqyZvMU9MRP6KpPu20UIOuzau6JyD22RhlLSrX/1eI9Et0IMqEF/iM/
                    EGpTGDJTeX3bJavzAQIDAQABo1MwUTAdBgNVHQ4EFgQUwR3igK8QvKXQ3JuGlYUc
                    1jHwBqUwHwYDVR0jBBgwFoAUwR3igK8QvKXQ3JuGlYUc1jHwBqUwDwYDVR0TAQH/
                    BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAoEgu6gQTf8Br0Id7Jp6Oht6XSG0o
                    RtYJ4SwWD0U1acJpWKgtTkBA9cfGMYngFzUe9Xmxt1iBSCJtbQ/SQj5x0vcXsoR0
                    zWBnihf3XERnJOyLWR7cUCfVYEu0xFCNrc1m5Wzj4IG2NJBTtiIiAdnTbEcBd7hk
                    f7Vy+al187qn3HQcwdRfMatjFrrM92tHvd79VJsZcgj8Yl3QcgZFIQ2O+PtrXxLR
                    2auMwVTxdRe0QUT6zvtZGf1niNH5s8DBVeDWqBArlC7M/HuLj6QOIMDEI2aC3yS1
                    LT12fZ0MWBjfGc90EEJ9z4/CRUWMdtlOaLnXinyrvOH+SSTJD8xfwKqH6g==
                    -----END CERTIFICATE-----
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodES256,
			HeaderName: "Authorization",
		},
		{
			Name:   "RootCAs from file",
			Expect: http.StatusOK,
			Config: `
				rootCAs: 
					- testing/rootca.pem
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodES256,
			HeaderName: "Authorization",
		},
		{
			Name:              "RootCAs from bad file",
			ExpectPluginError: "failed to load root CA: open notexist/rootca.pem: no such file or directory",
			Config: `
				rootCAs: 
					- notexist/rootca.pem
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodES256,
			HeaderName: "Authorization",
		},
		{
			Name:   "Bad RootCAs",
			Expect: http.StatusOK,
			Config: `
				rootCAs: |
                    -----BEGIN CERTIFICATE-----
                    bad
                    -----END CERTIFICATE-----
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodES256,
			HeaderName: "Authorization",
		},
		{
			Name:   "infoToStdout",
			Expect: http.StatusOK,
			Config: `
				infoToStdout: true
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodES256,
			CookieName: "Authorization",
		},
		{
			Name:   "large integer needing json.Number to keep precision",
			Expect: http.StatusOK,
			Config: `
				infoToStdout: true
				require:
					large: 1147953659032899584`,
			ClaimsMap:  jwt.MapClaims{"large": 1147953659032899584},
			Method:     jwt.SigningMethodES256,
			CookieName: "Authorization",
		},
		{
			Name:   "invalid integer claim",
			Expect: http.StatusForbidden,
			Config: `
				infoToStdout: true
				logUnauthorized: info
				require:
					int: 0`,
			ClaimsMap:  jwt.MapClaims{"int": 1},
			Method:     jwt.SigningMethodES256,
			CookieName: "Authorization",
		},
		{
			Name:   "float claim",
			Expect: http.StatusOK,
			Config: `
				infoToStdout: true
				require:
					float: 0.0`,
			ClaimsMap:  jwt.MapClaims{"float": 0.0},
			Method:     jwt.SigningMethodES256,
			CookieName: "Authorization",
		},
		{
			Name:   "invalid float claim",
			Expect: http.StatusForbidden,
			Config: `
				infoToStdout: true
				logUnauthorized: info
				require:
					float: 0.0`,
			ClaimsMap:  jwt.MapClaims{"float": 1.0},
			Method:     jwt.SigningMethodES256,
			CookieName: "Authorization",
		},
		{
			Name:   "claim with different type",
			Expect: http.StatusForbidden,
			Config: `
				infoToStdout: true
				require:
					large: "1147953659032899584"`,
			ClaimsMap:  jwt.MapClaims{"large": 1147953659032899584},
			Method:     jwt.SigningMethodES256,
			CookieName: "Authorization",
		},
		{
			Name:   "deeply nested valid claims",
			Expect: http.StatusOK,
			Config: `
					secret: fixed secret
					require:
						aud: test
						roles:
							nested:
								roles: ["other", "test"]
				`,
			Claims: `
					{
						"aud": "test",
						"iss": "https://auth.example.com",
						"roles": {
							"nested": {
								"other": "admin",
								"roles": "test"
							}
						}
					}
				`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "deeply nested invalid claims",
			Expect: http.StatusForbidden,
			Config: `
					secret: fixed secret
					require:
						aud: test
						roles:
							nested:
								roles: ["admin", "test"]
				`,
			Claims: `
					{
						"aud": "test",
						"iss": "https://auth.example.com",
						"roles": {
							"nested": {
								"other": "admin",
								"roles": "other"
							}
						}
					}
				`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "and requirement with valid claims",
			Expect: http.StatusOK,
			Config: `
							secret: fixed secret
							require:
								aud: test
								roles:
									"$and": ["admin", "other"]
						`,
			Claims: `
						    {
								"aud": "test",
								"iss": "https://auth.example.com",
								"roles": ["admin", "other"]
							}
					    `,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "and requirement with invalid claims",
			Expect: http.StatusForbidden,
			Config: `
							secret: fixed secret
							require:
								aud: test
								roles:
									"$and": ["admin", "other"]
						`,
			Claims: `
						    {
								"aud": "test",
								"iss": "https://auth.example.com",
								"roles": ["admin"]
							}
					    `,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "complex and/or requirement with valid and claims",
			Expect: http.StatusOK,
			Config: `
							secret: fixed secret
							require:
								aud: test
								roles:
									$or:
										- $and: ["hr", "power"]
										- "admin"
						`,
			Claims: `
						    {
								"aud": "test",
								"iss": "https://auth.example.com",
								"roles": ["hr", "power"]
							}
					    `,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "complex and/or requirement with valid or claim",
			Expect: http.StatusOK,
			Config: `
							secret: fixed secret
							require:
								aud: test
								roles:
									$or:
										- $and: ["hr", "power"]
										- "admin"
						`,
			Claims: `
						    {
								"aud": "test",
								"iss": "https://auth.example.com",
								"roles": ["admin"]
							}
					    `,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "complex and/or requirement with invalid claims",
			Expect: http.StatusForbidden,
			Config: `
							secret: fixed secret
							require:
								aud: test
								roles:
									$or:
										- $and: ["hr", "power"]
										- "admin"
						`,
			Claims: `
						    {
								"aud": "test",
								"iss": "https://auth.example.com",
								"roles": ["hr"]
							}
					    `,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
		},
		{
			Name:   "base64 encoded secret",
			Expect: http.StatusOK,
			Config: `
				secret: gJhi9UQPUVB4GdkPibMLdNVqj1Y6t4ZYHGAnZhUkVoA=
				secretBase64Encoded: true
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodHS256,
			CookieName: "Authorization",
		},
		{
			Name:         "custom JWKS endpoint (Firebase App Check style)",
			Expect:       http.StatusOK,
			ExpectCounts: map[string]int{jwksCalls: 1},
			Config: `
				skipPrefetch: true
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
			Actions:    map[string]string{noAddIsser: yes, customJWKSEndpoint: "/v1/jwks"},
		},
		{
			Name:         "custom JWKS endpoint with prefetch",
			Expect:       http.StatusOK,
			ExpectCounts: map[string]int{jwksCalls: 1},
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
			Actions:    map[string]string{noAddIsser: yes, customJWKSEndpoint: "/v1/jwks"},
			Wait:       "1s",
		},
		{
			Name:         "inline JWKS",
			Expect:       http.StatusOK,
			ExpectCounts: map[string]int{jwksCalls: 0},
			Config: `
				skipPrefetch: true
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
			Actions:    map[string]string{noAddIsser: yes, inlineJWKS: yes},
		},
		{
			Name:   "trusted iss naming another trusted issuer is accepted by default",
			Expect: http.StatusOK,
			Config: `
				issuers:
					- issuer: https://b.example.com
					  jwks: '{"keys":[]}'`,
			Claims:     `{"iss": "https://b.example.com"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
			Actions:    map[string]string{noAddIsser: yes, inlineJWKS: "https://a.example.com"},
			Wait:       "1s",
		},
		{
			Name:   "strictIssuer rejects trusted iss naming another trusted issuer",
			Expect: http.StatusUnauthorized,
			Config: `
				strictIssuer: true
				issuers:
					- issuer: https://b.example.com
					  jwks: '{"keys":[]}'`,
			Claims:     `{"iss": "https://b.example.com"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
			Actions:    map[string]string{noAddIsser: yes, inlineJWKS: "https://a.example.com"},
			Wait:       "1s",
		},
		{
			Name:   "strictIssuer rejects trusted iss naming another trusted issuer when require restricts iss",
			Expect: http.StatusUnauthorized,
			Config: `
				strictIssuer: true
				issuers:
					- issuer: https://b.example.com
					  jwks: '{"keys":[]}'
				require:
					iss: https://b.example.com`,
			Claims:     `{"iss": "https://b.example.com"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
			Actions:    map[string]string{noAddIsser: yes, inlineJWKS: "https://a.example.com"},
			Wait:       "1s",
		},
		{
			Name:   "trusted iss naming its own signing issuer is accepted",
			Expect: http.StatusOK,
			Config: `
				issuers:
					- issuer: https://b.example.com
					  jwks: '{"keys":[]}'`,
			Claims:     `{"iss": "https://a.example.com"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
			Actions:    map[string]string{noAddIsser: yes, inlineJWKS: "https://a.example.com"},
			Wait:       "1s",
		},
		{
			Name:   "wildcard iss naming another matching issuer is accepted by default",
			Expect: http.StatusOK,
			Config: `
				issuers:
					- https://*.example.com`,
			Claims:     `{"iss": "https://dummy.example.com"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
			Actions:    map[string]string{noAddIsser: yes, inlineJWKS: "https://a.example.com"},
			Wait:       "1s",
		},
		{
			Name:   "strictIssuer rejects wildcard iss naming another matching issuer",
			Expect: http.StatusUnauthorized,
			Config: `
				strictIssuer: true
				issuers:
					- https://*.example.com`,
			Claims:     `{"iss": "https://dummy.example.com"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
			Actions:    map[string]string{noAddIsser: yes, inlineJWKS: "https://a.example.com"},
			Wait:       "1s",
		},
		{
			Name:   "strictIssuer rejects iss naming a wildcard issuer's pattern",
			Expect: http.StatusUnauthorized,
			Config: `
				strictIssuer: true
				require:
					iss: https://a.example.com`,
			Claims:     `{"iss": "https://*.example.com"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
			Actions:    map[string]string{noAddIsser: yes, inlineJWKS: "https://*.example.com"},
			Wait:       "1s",
		},
		{
			Name:   "token without iss can use any trusted issuer's key",
			Expect: http.StatusOK,
			Config: `
				issuers:
					- issuer: https://b.example.com
					  jwks: '{"keys":[]}'`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
			Actions:    map[string]string{noAddIsser: yes, excludeIss: yes, inlineJWKS: "https://a.example.com"},
			Wait:       "1s",
		},
		{
			Name:   "token with non-string iss can use any trusted issuer's key",
			Expect: http.StatusOK,
			Config: `
				issuers:
					- issuer: https://b.example.com
					  jwks: '{"keys":[]}'`,
			Claims:     `{"iss": 12345}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
			Actions:    map[string]string{noAddIsser: yes, inlineJWKS: "https://a.example.com"},
			Wait:       "1s",
		},
		{
			Name:   "token with untrusted iss can use any trusted issuer's key",
			Expect: http.StatusOK,
			Config: `
				issuers:
					- issuer: https://b.example.com
					  jwks: '{"keys":[]}'`,
			Claims:     `{"iss": "https://unknown.com"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
			Actions:    map[string]string{noAddIsser: yes, inlineJWKS: "https://a.example.com"},
			Wait:       "1s",
		},
		{
			Name:   "trusted iss with unknown kid falls back to secret",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				issuers:
					- issuer: https://b.example.com
					  jwks: '{"keys":[]}'`,
			Claims:     `{"iss": "https://b.example.com"}`,
			Method:     jwt.SigningMethodHS256,
			Kid:        "unknown",
			HeaderName: "Authorization",
			Actions:    map[string]string{noAddIsser: yes},
		},
		{
			Name:   "strictIssuer rejects token without iss signed by a trusted issuer's key",
			Expect: http.StatusUnauthorized,
			Config: `
				strictIssuer: true
				issuers:
					- issuer: https://b.example.com
					  jwks: '{"keys":[]}'`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
			Actions:    map[string]string{noAddIsser: yes, excludeIss: yes, inlineJWKS: "https://a.example.com"},
			Wait:       "1s",
		},
		{
			Name:   "strictIssuer rejects token with non-string iss signed by a trusted issuer's key",
			Expect: http.StatusUnauthorized,
			Config: `
				strictIssuer: true
				issuers:
					- issuer: https://b.example.com
					  jwks: '{"keys":[]}'`,
			Claims:     `{"iss": 12345}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
			Actions:    map[string]string{noAddIsser: yes, inlineJWKS: "https://a.example.com"},
			Wait:       "1s",
		},
		{
			Name:   "strictIssuer rejects token with untrusted iss signed by a trusted issuer's key",
			Expect: http.StatusUnauthorized,
			Config: `
				strictIssuer: true
				issuers:
					- issuer: https://b.example.com
					  jwks: '{"keys":[]}'`,
			Claims:     `{"iss": "https://unknown.com"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
			Actions:    map[string]string{noAddIsser: yes, inlineJWKS: "https://a.example.com"},
			Wait:       "1s",
		},
		{
			Name:   "strictIssuer accepts token with iss naming its own signing issuer",
			Expect: http.StatusOK,
			Config: `
				strictIssuer: true
				issuers:
					- issuer: https://b.example.com
					  jwks: '{"keys":[]}'`,
			Claims:     `{"iss": "https://a.example.com"}`,
			Method:     jwt.SigningMethodRS256,
			HeaderName: "Authorization",
			Actions:    map[string]string{noAddIsser: yes, inlineJWKS: "https://a.example.com"},
			Wait:       "1s",
		},
		{
			Name:   "strictIssuer accepts token whose kid matches a fixed secret whatever its iss",
			Expect: http.StatusOK,
			Config: `
				secrets:
					fixed: kid secret
				strictIssuer: true
				issuers:
					- issuer: https://b.example.com
					  jwks: '{"keys":[]}'`,
			Claims:     `{"iss": "https://unknown.com"}`,
			Method:     jwt.SigningMethodHS256,
			Secret:     "kid secret",
			Kid:        "fixed",
			HeaderName: "Authorization",
			Actions:    map[string]string{noAddIsser: yes},
		},
		{
			Name:   "strictIssuer token with untrusted iss and unknown kid falls back to secret",
			Expect: http.StatusOK,
			Config: `
				secret: fixed secret
				strictIssuer: true
				issuers:
					- issuer: https://b.example.com
					  jwks: '{"keys":[]}'`,
			Claims:     `{"iss": "https://unknown.com"}`,
			Method:     jwt.SigningMethodHS256,
			Kid:        "unknown",
			HeaderName: "Authorization",
			Actions:    map[string]string{noAddIsser: yes},
		},
		{
			Name:              "malformed inline JWKS is a config error",
			ExpectPluginError: `issuer "https://example.com/": invalid inline JWKS JSON`,
			Config: `
				issuers:
					- issuer: https://example.com
					  jwks: '{"keys":'
				require:
					aud: test`,
			Actions: map[string]string{noAddIsser: yes},
		},
		{
			Name:              "inline JWKS without keys is a config error",
			ExpectPluginError: `issuer "https://example.com/": inline JWKS "keys" must be an array`,
			Config: `
				issuers:
					- issuer: https://example.com
					  jwks: '{"foo":"bar"}'`,
			Actions: map[string]string{noAddIsser: yes},
		},
		{
			Name:              "inline JWKS with null keys is a config error",
			ExpectPluginError: `issuer "https://example.com/": inline JWKS "keys" must be an array`,
			Config: `
				issuers:
					- issuer: https://example.com
					  jwks: '{"keys":null}'`,
			Actions: map[string]string{noAddIsser: yes},
		},
		{
			Name:              "inline JWKS with non-array keys is a config error",
			ExpectPluginError: `issuer "https://example.com/": inline JWKS "keys" must be an array`,
			Config: `
				issuers:
					- issuer: https://example.com
					  jwks: '{"keys":{}}'`,
			Actions: map[string]string{noAddIsser: yes},
		},
		{
			Name:              "issuer map entry missing issuer key is a config error",
			ExpectPluginError: `issuer map entry is missing a valid "issuer" key`,
			Config: `
				require:
					aud: test`,
			Actions: map[string]string{noAddIsser: yes, customJWKSEndpoint: noIssuerKey},
		},
		{
			Name:              "invalid base64 encoded secret",
			ExpectPluginError: "illegal base64 data at input byte 14",
			Config: `
				secret: invalid-base64!
				secretBase64Encoded: true
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Secret:     "gJhi9UQPUVB4GdkPibMLdNVqj1Y6t4ZYHGAnZhUkVoA=",
			Method:     jwt.SigningMethodHS256,
			CookieName: "Authorization",
		},
		{
			Name:        "algorithm confusion with RSA public key",
			Expect:      http.StatusUnauthorized,
			ExpectError: "token signature is invalid: key is of invalid type: HMAC verify expects []byte",
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
			Actions:    map[string]string{useFixedSecret: yes, noAddIsser: yes, algorithmConfusion: "RSA"},
		},
		{
			Name:        "algorithm confusion with EC public key",
			Expect:      http.StatusUnauthorized,
			ExpectError: "token signature is invalid: key is of invalid type: HMAC verify expects []byte",
			Config: `
				require:
					aud: test`,
			Claims:     `{"aud": "test"}`,
			Method:     jwt.SigningMethodHS256,
			HeaderName: "Authorization",
			Actions:    map[string]string{useFixedSecret: yes, noAddIsser: yes, algorithmConfusion: "EC"},
		},
	}

	// The stores of earlier cases outlive them in the process-wide keystore, so no case may reuse an earlier
	// case's port, and so its issuer, while the earlier store's fetch holds back refetches (in cases that set refetchCooldown):
	// every server stays open until all the cases have run. Later tests start without these stores.
	tester.Cleanup(func() {
		keystore.lock.Lock()
		defer keystore.lock.Unlock()
		clear(keystore.stores)
	})
	parent := tester
	for _, test := range tests {
		tester.Run(test.Name, func(tester *testing.T) {
			plugin, request, server, err := setup(&test)
			if err != nil {
				tester.Fatal(err)
			}
			if plugin == nil {
				return
			}
			parent.Cleanup(server.Close)

			// Set up response
			response := httptest.NewRecorder()

			// Run the request
			if test.Wait != "" {
				duration, err := time.ParseDuration(test.Wait)
				if err != nil {
					panic(err)
				}
				time.Sleep(duration)
			}
			plugin.ServeHTTP(response, request)

			// Check expectations
			if response.Code != test.Expect {
				tester.Fatalf("incorrect result code: got:%d expected:%d body: %s", response.Code, test.Expect, response.Body.String())
			}

			if test.ExpectError != "" && strings.TrimSpace(response.Body.String()) != test.ExpectError {
				tester.Fatalf("expected error containing %q but got %q", test.ExpectError, response.Body.String())
			}

			expectAllow := !expectDisallow(&test)
			if test.Allowed != expectAllow {
				tester.Fatalf("incorrect allowed/denied: was allowed:%t should allow:%t", test.Allowed, expectAllow)
			}

			if test.ExpectRedirect != "" {
				location := html.UnescapeString(response.Header().Get("Location"))
				if test.ExpectRedirect != location {
					tester.Fatalf("Expected redirect of %s but got %s", test.ExpectRedirect, location)
				}
			}

			if test.ExpectHeaders != nil {
				for key, value := range test.ExpectHeaders {
					if request.Header.Get(key) != value {
						tester.Fatalf("Expected header %s=%s in %v", key, value, request.Header)
					}
				}
			}

			if test.ExpectResponseHeaders != nil {
				for key, value := range test.ExpectResponseHeaders {
					if response.Result().Header.Get(key) != value {
						tester.Fatalf("Expected response header %s=%s in %v", key, value, request.Header)
					}
				}
			}

			if test.ExpectCookies != nil {
				for key, value := range test.ExpectCookies {
					if cookie, err := request.Cookie(key); err != nil {
						tester.Fatalf("Expected cookie %s=%s in %v", key, value, request.Cookies())
					} else if cookie.Value != value {
						tester.Fatalf("Expected cookie %s=%s in %v", key, value, request.Cookies())
					}
				}
			}

			if test.ExpectCounts != nil {
				for key, value := range test.ExpectCounts {
					if test.Counts[key] != value {
						tester.Fatalf("Expected count of %d for %s but got %d (%v)", value, key, test.Counts[key], test.Counts)
					}
				}
			}
		})
	}
}

// expectDisallow returns true if the test is expected to disallow the request
func expectDisallow(test *Test) bool {
	// If the test is expected to return a non-200 status code, it should not be allowed
	if test.Expect != http.StatusOK {
		return true
	}

	// GRPC status codes 16 and 7 are unauthenticated and forbidden
	if test.ExpectResponseHeaders != nil {
		status := test.ExpectResponseHeaders["grpc-status"]
		if status == "16" || status == "7" {
			return true
		}
	}

	return false
}

// TestConfigZeroValuesSurviveJSON checks that an explicit zero value for an option whose default is not
// its zero value is kept when the Config is serialized to JSON and loaded back over the defaults.
func TestConfigZeroValuesSurviveJSON(tester *testing.T) {
	payload, err := json.Marshal(Config{})
	if err != nil {
		tester.Fatal(err)
	}
	result := CreateConfig()
	err = json.Unmarshal(payload, result)
	if err != nil {
		tester.Fatal(err)
	}
	// validMethods is the exception: nil would turn off the algorithm check, so it keeps its default
	expected := Config{ValidMethods: CreateConfig().ValidMethods}
	if !reflect.DeepEqual(*result, expected) {
		tester.Fatalf("zero values were replaced by defaults: %s gave %+v", payload, *result)
	}
}

// createConfig creates a configuration from a YAML string using the same method traefik uses
func createConfig(text string) (*Config, error) {
	var config map[string]any
	err := yaml.Unmarshal([]byte(strings.ReplaceAll(text, "\t", "    ")), &config)
	if err != nil {
		return nil, err
	}

	result := CreateConfig()
	if len(config) == 0 {
		return result, nil
	}

	decoder, err := mapstructure.NewDecoder(&mapstructure.DecoderConfig{
		DecodeHook:       mapstructure.StringToSliceHookFunc(","),
		WeaklyTypedInput: true,
		Result:           result,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create configuration decoder: %w", err)
	}

	err = decoder.Decode(config)
	if err != nil {
		return nil, fmt.Errorf("failed to decode configuration: %w", err)
	}
	return result, nil
}

// newPlugin creates the plugin under test; _yaegi replaces it to run the plugin interpreted by yaegi.
var newPlugin = New

func setup(test *Test) (http.Handler, *http.Request, *httptest.Server, error) {
	// Set up test record
	if test.ClaimsMap == nil {
		if test.Claims == "" {
			test.Claims = "{}"
		}
		err := json.Unmarshal([]byte(test.Claims), &test.ClaimsMap)
		if err != nil {
			return nil, nil, nil, err
		}
	}

	// Set up the config
	config, err := createConfig(test.Config)
	if err != nil {
		return nil, nil, nil, err
	}

	if test.Secret == "" {
		test.Secret = config.Secret
	}

	if test.RequestMethod == "" {
		test.RequestMethod = http.MethodGet
	}

	context := context.Background()

	// Create the request
	request, err := http.NewRequestWithContext(context, test.RequestMethod, "https://app.example.com/home?id=1&other=2", nil)
	if err != nil {
		return nil, nil, nil, err
	}

	// Set cookie in the request
	for key, value := range test.Cookies {
		request.AddCookie(&http.Cookie{Name: key, Value: value})
	}

	// Set headers in the request
	for key, value := range test.Headers {
		request.Header.Add(key, value)
	}

	if test.Actions[useFixedSecret] == yes {
		addTokenToRequest(test, config, request)
	}

	// Set up the environment
	if test.Environment != nil {
		for key, value := range test.Environment {
			os.Setenv(key, value) //nolint:errcheck
		}
		defer func() {
			for key := range test.Environment {
				os.Unsetenv(key) //nolint:errcheck
			}
		}()
	}

	test.Counts = make(map[string]int)

	// Run a test server to provide the key(s)
	var lock sync.Mutex // to synchronize access to the keys
	mux := http.NewServeMux()
	jwksHandler := func(response http.ResponseWriter, request *http.Request) {
		lock.Lock()
		defer lock.Unlock()
		test.Counts[jwksCalls]++

		if _, present := test.Actions[keysBadBody]; present {
			response.Header().Add("Content-Length", "1")
			return
		}
		if status, present := test.Actions[keysServerStatus]; present {
			status, err := strconv.Atoi(status)
			if err != nil {
				panic(err)
			}
			response.WriteHeader(status)
			return
		} else {
			response.WriteHeader(http.StatusOK)
		}
		payload, err := json.Marshal(test.Keys)
		if err != nil {
			panic(err)
		}
		if test.Actions != nil {
			payload, err = jsonActions(test.Actions, payload)
			if err != nil {
				panic(err)
			}
		}
		fmt.Fprintln(response, string(payload)) //nolint:errcheck
	}
	if jwksPath, present := test.Actions[customJWKSEndpoint]; present && strings.HasPrefix(jwksPath, "/") {
		mux.HandleFunc(jwksPath, jwksHandler)
	}
	mux.HandleFunc("/.well-known/jwks.json", jwksHandler)
	configHandler := func(response http.ResponseWriter, request *http.Request) {
		if _, present := test.Actions[configBadBody]; present {
			response.Header().Add("Content-Length", "1")
			return
		}
		if status, present := test.Actions[configServerStatus]; present {
			status, err := strconv.Atoi(status)
			if err != nil {
				panic(err)
			}
			response.WriteHeader(status)
			return
		} else {
			response.WriteHeader(http.StatusOK)
		}
		var url string
		if _, present := test.Actions[keysBadURL]; present {
			url = "https://dummy.example.com"
		} else {
			url = test.URL
		}
		config := OpenIDConfiguration{
			JWKSURI: url + "/.well-known/jwks.json",
		}
		payload, err := json.Marshal(config)
		if err != nil {
			panic(err)
		}
		fmt.Fprintln(response, string(payload)) //nolint:errcheck
	}
	mux.HandleFunc("/.well-known/openid-configuration", configHandler)
	server := httptest.NewServer(mux)
	test.URL = server.URL
	if suffix, present := test.Actions[spoofIssuer]; present {
		// A discovery URL built from a spoofed issuer loses its path to the query or fragment,
		// so the attacker serves the OpenID configuration from the root
		mux.HandleFunc("/", configHandler)
		test.ClaimsMap["iss"] = server.URL + suffix
	}

	if _, present := test.Actions[noAddIsser]; !present {
		config.Issuers = append(config.Issuers, server.URL)
	} else if jwksPath, present := test.Actions[customJWKSEndpoint]; present {
		var entry map[string]any
		switch jwksPath {
		case noIssuerKey:
			entry = map[string]any{"jwks": server.URL + "/v1/jwks"}
		default:
			entry = map[string]any{"issuer": server.URL, "jwks": server.URL + jwksPath}
		}
		config.Issuers = append(config.Issuers, entry)
	}

	if test.ClaimsMap["iss"] == nil && test.Actions[excludeIss] == "" {
		test.ClaimsMap["iss"] = server.URL
	}

	if test.Actions[useFixedSecret] != yes {
		addTokenToRequest(test, config, request)
	}
	if issuer, present := test.Actions[inlineJWKS]; present {
		data, err := json.Marshal(test.Keys)
		if err != nil {
			return nil, nil, nil, err
		}
		if issuer == yes {
			issuer = server.URL
		}
		config.Issuers = append(config.Issuers, map[string]any{"issuer": issuer, "jwks": string(data)})
	}

	// Create the plugin
	next := http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) { test.Allowed = true })
	plugin, err := newPlugin(context, next, config, "test-jwt-middleware")
	if err != nil {
		if err.Error() == test.ExpectPluginError {
			return nil, nil, nil, nil
		}
		return nil, nil, nil, err
	}

	if _, present := test.Actions[rotateKey]; present {
		// Similate a key rotation by ...
		plugin.ServeHTTP(httptest.NewRecorder(), request) // causing the plugin to fetch the existing key
		lock.Lock()
		test.Keys.Keys = nil                     // removing it from the server
		addTokenToRequest(test, config, request) // adding a new key to the server and updating the token
		lock.Unlock()
		test.Allowed = false // only the request under test counts
	}

	return plugin, request, server, nil
}

func addTokenToRequest(test *Test, config *Config, request *http.Request) {
	// Set up request
	if _, present := test.Actions[traefikURL]; present {
		request.URL.Host = ""
	}

	// Set the token in the request
	token := createTokenAndSaveKey(test, config)
	if token != "" {
		if test.CookieName != "" {
			request.AddCookie(&http.Cookie{Name: test.CookieName, Value: token})
		} else if test.HeaderName != "" {
			if test.BearerPrefix {
				token = "Bearer " + token
			}
			request.Header[test.HeaderName] = []string{token}
		} else if test.ParameterName != "" {
			query := request.URL.Query()
			query.Set(test.ParameterName, token)
			request.URL.RawQuery = query.Encode()
		}
	}
}

// jsonActions manipulates the JSON keys to test the middleware.
func jsonActions(actions map[string]string, keys []byte) ([]byte, error) {
	var data map[string]any
	err := json.Unmarshal(keys, &data)
	if err != nil {
		return nil, err
	}
	if data["keys"] != nil {
		for _, key := range data["keys"].([]any) {
			key := key.(map[string]any)
			for action, value := range actions {
				if strings.HasPrefix(action, "set:") {
					key[action[4:]] = value
				}
			}
		}
	}
	keys, err = json.Marshal(data)
	if err != nil {
		return nil, err
	}
	if value, ok := actions[invalidJSON]; ok {
		keys = []byte(value)
	}
	return keys, nil
}

// createTokenAndSaveKey creates a token, a key pair as needed, signs the token and saves the key in the test.
func createTokenAndSaveKey(test *Test, config *Config) string {
	method := test.Method
	if method == nil {
		return ""
	}

	// Create a token from the claims
	token := jwt.NewWithClaims(method, test.ClaimsMap)

	// Generate or use a key pair based on the method and test mode
	var private any
	var public any
	var publicPEM string
	var err error
	switch method {
	case jwt.SigningMethodHS256, jwt.SigningMethodHS384, jwt.SigningMethodHS512:
		if confusionType, present := test.Actions[algorithmConfusion]; present {
			// Algorithm confusion attack: generate asymmetric key pair, set public key as fixed secret,
			// but sign with the public key bytes as HMAC secret
			switch confusionType {
			case "RSA":
				// Generate RSA key pair
				secret, err := rsa.GenerateKey(rand.Reader, 2048)
				if err != nil {
					panic(err)
				}
				public = &secret.PublicKey
				publicPEM = string(pem.EncodeToMemory(&pem.Block{
					Type:  "RSA PUBLIC KEY",
					Bytes: x509.MarshalPKCS1PublicKey(&secret.PublicKey),
				}))
				// Sign with the public key bytes as HMAC secret (the attack)
				private = []byte(publicPEM)
			case "EC":
				// Generate EC key pair
				curve := elliptic.P256()
				secret, err := ecdsa.GenerateKey(curve, rand.Reader)
				if err != nil {
					panic(err)
				}
				public = &secret.PublicKey
				der, err := x509.MarshalPKIXPublicKey(&secret.PublicKey)
				if err != nil {
					panic(err)
				}
				publicPEM = string(pem.EncodeToMemory(&pem.Block{
					Type:  "PUBLIC KEY",
					Bytes: der,
				}))
				// Sign with the public key bytes as HMAC secret (the attack)
				private = []byte(publicPEM)
			default:
				panic(fmt.Errorf("unsupported algorithm confusion type: %s", confusionType))
			}
		} else {
			// Normal HMAC - use the provided key from the config Secret
			if test.Secret == "" {
				panic(fmt.Errorf("Secret is required for %s", method.Alg()))
			}
			if config.SecretBase64Encoded {
				private, err = base64.URLEncoding.DecodeString(test.Secret)
				if err != nil {
					panic(err)
				}
			} else {
				private = []byte(test.Secret)
			}
		}
	case jwt.SigningMethodRS256, jwt.SigningMethodRS384, jwt.SigningMethodRS512:
		// RSA
		if test.Private == "" {
			// Generate a test RSA key pair
			secret, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				panic(err)
			}
			private = secret
			public = &secret.PublicKey
			publicPEM = string(pem.EncodeToMemory(&pem.Block{
				Type:  "RSA PUBLIC KEY",
				Bytes: x509.MarshalPKCS1PublicKey(&secret.PublicKey),
			}))
		} else {
			// Use the provided private key
			private, err = jwt.ParseRSAPrivateKeyFromPEM([]byte(trimLines(test.Private)))
			if err != nil {
				panic(err)
			}
		}
	case jwt.SigningMethodES256, jwt.SigningMethodES384, jwt.SigningMethodES512:
		// ECDSA
		if test.Private == "" {
			// Generate a test EC key pair
			var curve elliptic.Curve
			switch method {
			case jwt.SigningMethodES256:
				curve = elliptic.P256()
			case jwt.SigningMethodES384:
				curve = elliptic.P384()
			case jwt.SigningMethodES512:
				curve = elliptic.P521()
			}
			secret, err := ecdsa.GenerateKey(curve, rand.Reader)
			if err != nil {
				panic(err)
			}
			private = secret
			public = &secret.PublicKey
			der, err := x509.MarshalPKIXPublicKey(&secret.PublicKey)
			if err != nil {
				panic(err)
			}
			publicPEM = string(pem.EncodeToMemory(&pem.Block{
				Type:  "PUBLIC KEY",
				Bytes: der,
			}))
		} else {
			// Use the provided private key
			switch method {
			case jwt.SigningMethodES256:
				private, err = jwt.ParseECPrivateKeyFromPEM([]byte(trimLines(test.Private)))
			case jwt.SigningMethodRS256:
				private, err = jwt.ParseRSAPrivateKeyFromPEM([]byte(trimLines(test.Private)))
			default:
				panic("Unsupported signing method for test")
			}

			if err != nil {
				panic(err)
			}
		}
	case jwt.SigningMethodEdDSA:
		// Ed25519 / EdDSA
		public, private, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			panic(err)
		}
		der, err := x509.MarshalPKIXPublicKey(public)
		if err != nil {
			panic(err)
		}
		publicPEM = string(pem.EncodeToMemory(&pem.Block{
			Type:  "PUBLIC KEY",
			Bytes: der,
		}))
	default:
		panic("Unsupported signing method")
	}

	// Choose how to use the public key and/or kid based on the test type
	if test.Actions[useFixedSecret] == yes {
		// Take the generated public key to the fixed Secret
		config.Secret = publicPEM
	} else if public != nil {
		// Add the public key to the key set and set the kid in the token
		jwk, kid := convertKeyToJWKWithKID(public, method.Alg())
		test.Keys.Keys = append(test.Keys.Keys, jwk)
		token.Header["kid"] = kid
	} else if test.Kid != "" {
		// Using a provided private key (and corresponding public key in the test config) or a shared secret so just set the kid
		token.Header["kid"] = test.Kid
	} else if test.Private != "" {
		panic("Kid is required for test with Private set")
	}

	// Sign with the private key and return the token
	signed, err := token.SignedString(private)
	if err != nil {
		panic(err)
	}
	return signed
}

// convertKeyToJWKWithKID converts a RSA key to a JWK JSON string
func convertKeyToJWKWithKID(key any, algorithm string) (jose.JSONWebKey, string) {
	jwk := jose.JSONWebKey{
		Key:       key,
		Algorithm: algorithm,
		Use:       "sig",
	}
	bytes, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		panic(err)
	}
	jwk.KeyID = base64.RawURLEncoding.EncodeToString(bytes)
	return jwk, jwk.KeyID
}

func TestParseIssuers(tester *testing.T) {
	tests := []struct {
		Name              string
		raw               []any
		expectedIssuers   []string
		expectedEndpoints map[string]string
		expectedError     string
	}{
		{
			Name:              "plain strings",
			raw:               []any{"https://example.com", "https://other.com/"},
			expectedIssuers:   []string{"https://example.com/", "https://other.com/"},
			expectedEndpoints: map[string]string{},
		},
		{
			Name: "map entry with issuer and jwks",
			raw: []any{map[string]any{
				"issuer": "https://firebaseappcheck.googleapis.com/123456",
				"jwks":   "https://firebaseappcheck.googleapis.com/v1/jwks",
			}},
			expectedIssuers:   []string{"https://firebaseappcheck.googleapis.com/123456/"},
			expectedEndpoints: map[string]string{"https://firebaseappcheck.googleapis.com/123456/": "https://firebaseappcheck.googleapis.com/v1/jwks"},
		},
		{
			Name: "map entry with issuer only (no jwks)",
			raw: []any{map[string]any{
				"issuer": "https://example.com",
			}},
			expectedIssuers:   []string{"https://example.com/"},
			expectedEndpoints: map[string]string{},
		},
		{
			Name: "mixed plain string and map entry",
			raw: []any{
				"https://standard.example.com",
				map[string]any{
					"issuer": "https://custom.example.com",
					"jwks":   "https://custom.example.com/v1/jwks",
				},
			},
			expectedIssuers:   []string{"https://standard.example.com/", "https://custom.example.com/"},
			expectedEndpoints: map[string]string{"https://custom.example.com/": "https://custom.example.com/v1/jwks"},
		},
		{
			Name:              "empty list",
			raw:               []any{},
			expectedIssuers:   []string{},
			expectedEndpoints: map[string]string{},
		},
		{
			Name: "map entry with empty issuer is a config error",
			raw: []any{map[string]any{
				"issuer": "",
				"jwks":   "https://example.com/jwks",
			}},
			expectedError: `issuer map entry is missing a valid "issuer" key`,
		},
		{
			Name:          "map entry with missing issuer key is a config error",
			raw:           []any{map[string]any{"jwks": "https://example.com/jwks"}},
			expectedError: `issuer map entry is missing a valid "issuer" key`,
		},
	}
	for _, test := range tests {
		tester.Run(test.Name, func(tester *testing.T) {
			issuers, endpoints, err := parseIssuers(test.raw)
			if test.expectedError != "" {
				if err == nil || err.Error() != test.expectedError {
					tester.Errorf("expected error %q, got: %v", test.expectedError, err)
				}
				return
			}
			if err != nil {
				tester.Fatalf("unexpected error: %v", err)
			}
			if !reflect.DeepEqual(issuers, test.expectedIssuers) {
				tester.Errorf("issuers: got %v expected %v", issuers, test.expectedIssuers)
			}
			if !reflect.DeepEqual(endpoints, test.expectedEndpoints) {
				tester.Errorf("endpoints: got %v expected %v", endpoints, test.expectedEndpoints)
			}
		})
	}
}

func TestCanonicalizeDomains(tester *testing.T) {
	tests := []struct {
		Name     string
		domains  []string
		expected []string
	}{
		{
			Name:     "Default",
			domains:  []string{"https://example.com", "example.org/"},
			expected: []string{"https://example.com/", "example.org/"},
		},
	}
	for _, test := range tests {
		tester.Run(test.Name, func(tester *testing.T) {
			result := canonicalizeDomains(test.domains)
			if !reflect.DeepEqual(result, test.expected) {
				tester.Errorf("got: %s expected: %s", result, test.expected)
			}
		})
	}
}

func TestHostname(tester *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"https://example.com", "example.com"},
		{"https://example.com/", "example.com"},
		{"https://test.example.com/", "test.example.com"},
		{"https://example.com:8080", "example.com"},
		{"https://example.com:8080/", "example.com"},
		{"https://example.com:8080/path", "example.com"},
		{"https://example.com:8080/path/", "example.com"},
		{"https://example.com:8080/path?query", "example.com"},
		{"https://example.\x00com", ""},
	}
	for _, test := range tests {
		tester.Run(test.input, func(tester *testing.T) {
			result := hostname(test.input)
			if result != test.expected {
				tester.Errorf("got: %s expected: %s", result, test.expected)
			}
		})
	}
}

func TestCreateDefaultClient(tester *testing.T) {
	pems := []string{
		`\
-----BEGIN CERTIFICATE-----
MIIDJzCCAg+gAwIBAgIUDDYN8pGCpUC6tsqDW4meIXsmN04wDQYJKoZIhvcNAQEL
BQAwIzELMAkGA1UEBhMCVUsxFDASBgNVBAoMC0FnaWxlIFplYnJhMB4XDTI1MDMx
MTE0MTU1MloXDTM1MDMwOTE0MTU1MlowIzELMAkGA1UEBhMCVUsxFDASBgNVBAoM
C0FnaWxlIFplYnJhMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA70Gs
A3QEKB94Eqyt+V07qDNtykhlyOLSiGIRk1/Slr5B1mTY8Mt88gg8MFldyVukjze+
/5GT/lZ3plMMiA7wnpJ683iWqMVOzQTtYlgcMknnrRJhHuDIGmcdakudXl484emE
9iz+cWgl2cw1rb0rtNC1koQ90MohcTqW+5By0TUaulf80ZcJbGFG8LTqVKVJatET
QedgrYR3tIR6VRtj7pnFZ1w9gZhpPL26mrMg3Wk3GHf/j48jebHVYbeuuSoBXJX8
rGmfCtwzMWqyZvMU9MRP6KpPu20UIOuzau6JyD22RhlLSrX/1eI9Et0IMqEF/iM/
EGpTGDJTeX3bJavzAQIDAQABo1MwUTAdBgNVHQ4EFgQUwR3igK8QvKXQ3JuGlYUc
1jHwBqUwHwYDVR0jBBgwFoAUwR3igK8QvKXQ3JuGlYUc1jHwBqUwDwYDVR0TAQH/
BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAoEgu6gQTf8Br0Id7Jp6Oht6XSG0o
RtYJ4SwWD0U1acJpWKgtTkBA9cfGMYngFzUe9Xmxt1iBSCJtbQ/SQj5x0vcXsoR0
zWBnihf3XERnJOyLWR7cUCfVYEu0xFCNrc1m5Wzj4IG2NJBTtiIiAdnTbEcBd7hk
f7Vy+al187qn3HQcwdRfMatjFrrM92tHvd79VJsZcgj8Yl3QcgZFIQ2O+PtrXxLR
2auMwVTxdRe0QUT6zvtZGf1niNH5s8DBVeDWqBArlC7M/HuLj6QOIMDEI2aC3yS1
LT12fZ0MWBjfGc90EEJ9z4/CRUWMdtlOaLnXinyrvOH+SSTJD8xfwKqH6g==
-----END CERTIFICATE-----`,
	}
	tester.Run("Default", func(tester *testing.T) {
		client := NewDefaultClient(nil, true, 0)
		if client == nil {
			tester.Error("client is nil")
		}
		client = NewDefaultClient(pems, true, 0)
		if client == nil {
			tester.Error("client is nil")
		}
		client = NewDefaultClient(pems, false, 0)
		if client == nil {
			tester.Error("client is nil")
		}
	})
	tester.Run("Timeout", func(tester *testing.T) {
		for _, timeout := range []time.Duration{0, 3 * time.Second} {
			clients := map[string]*http.Client{
				"nil pems":         NewDefaultClient(nil, true, timeout),
				"pems with system": NewDefaultClient(pems, true, timeout),
				"pems only":        NewDefaultClient(pems, false, timeout),
			}
			for issuer, client := range NewClients([]string{"https://one.example.com", "https://two.example.com"}, timeout) {
				clients[issuer] = client
			}
			for name, client := range clients {
				if client.Timeout != timeout {
					tester.Errorf("%s: expected timeout %v, got %v", name, timeout, client.Timeout)
				}
			}
		}
	})
}

func TestFetchTimeout(tester *testing.T) {
	release := make(chan struct{})
	stall := func(request *http.Request) {
		select {
		case <-release:
		case <-request.Context().Done():
		}
	}
	// Each server stalls at a different point: before sending headers, or part way through the body.
	servers := map[string]*httptest.Server{
		"headers": httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
			stall(request)
		})),
		"body": httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
			response.WriteHeader(http.StatusOK)
			response.Write([]byte(`{"keys":`)) //nolint:errcheck
			response.(http.Flusher).Flush()
			stall(request)
		})),
	}
	for _, server := range servers {
		defer server.Close()
	}
	// Deferred after the servers' Close, so it runs first: Close waits for the stalled handlers to return
	defer close(release)

	client := NewDefaultClient(nil, true, 50*time.Millisecond)

	fetches := map[string]func(url string) error{
		"JWKS": func(url string) error {
			_, err := FetchJWKS(url+"/jwks.json", client)
			return err
		},
		"OpenID configuration": func(url string) error {
			_, err := FetchOpenIDConfiguration(url+"/.well-known/openid-configuration", client)
			return err
		},
	}
	for fetchName, fetch := range fetches {
		for serverName, server := range servers {
			tester.Run(fetchName+" stalled in "+serverName, func(tester *testing.T) {
				result := make(chan error, 1)
				go func() { result <- fetch(server.URL) }()
				select {
				case err := <-result:
					var timeout interface{ Timeout() bool }
					if !errors.As(err, &timeout) || !timeout.Timeout() {
						tester.Errorf("expected a timeout error, got %v", err)
					}
				case <-time.After(5 * time.Second):
					tester.Fatal("fetch did not time out")
				}
			})
		}
	}
}

func BenchmarkServeHTTP(benchmark *testing.B) {
	test := Test{
		Name:   "SigningMethodRS256 passes",
		Expect: http.StatusOK,
		Method: jwt.SigningMethodRS256,
		Config: `
			require:
				aud: test`,
		Claims:     `{"aud": "test"}`,
		HeaderName: "Authorization",
	}

	plugin, request, server, err := setup(&test)
	if err != nil {
		benchmark.Fatal(err)
	}
	if plugin == nil {
		return
	}
	defer server.Close()

	// Set up response
	response := httptest.NewRecorder()

	// Run one the request first to ensure the key is cached (as our test setup deliberately doens't)
	plugin.ServeHTTP(response, request)
	benchmark.ResetTimer()

	for count := 0; count < benchmark.N; count++ {
		// Run the request
		plugin.ServeHTTP(response, request)
	}
}

// trimLines trims leading and trailing spaces from all lines in a string
func trimLines(text string) string {
	lines := strings.Split(text, "\n")
	for index, line := range lines {
		lines[index] = strings.TrimSpace(line)
	}
	return strings.Join(lines, "\n")
}

// The following tests are taken from net/http/header_test.go
// We've added the + character to the token boundaries.
func TestHasToken(tester *testing.T) {
	tests := []struct {
		header string
		token  string
		expect bool
	}{
		{"", "", false},
		{"", "foo", false},
		{"foo", "foo", true},
		{"foo ", "foo", true},
		{" foo", "foo", true},
		{" foo ", "foo", true},
		{"foo,bar", "foo", true},
		{"bar,foo", "foo", true},
		{"bar, foo", "foo", true},
		{"bar,foo, baz", "foo", true},
		{"bar, foo,baz", "foo", true},
		{"bar,foo, baz", "foo", true},
		{"bar, foo, baz", "foo", true},
		{"FOO", "foo", true},
		{"FOO ", "foo", true},
		{" FOO", "foo", true},
		{" FOO ", "foo", true},
		{"FOO,BAR", "foo", true},
		{"BAR,FOO", "foo", true},
		{"BAR, FOO", "foo", true},
		{"BAR,FOO, baz", "foo", true},
		{"BAR, FOO,BAZ", "foo", true},
		{"BAR,FOO, BAZ", "foo", true},
		{"BAR, FOO, BAZ", "foo", true},
		{"foobar", "foo", false},
		{"barfoo ", "foo", false},
		{"foo+bar", "foo", true},
	}

	for _, test := range tests {
		result := hasToken(test.header, test.token)
		if result != test.expect {
			tester.Errorf("hasToken(%q, %q) = %v; expect %v", test.header, test.token, result, test.expect)
		}
	}
}

func TestGetKey(tester *testing.T) {
	plugin := &JWTPlugin{
		keys: map[string]any{"some-kid": "some-key"},
	}
	token := &jwt.Token{
		Header: map[string]any{"kid": 12345},
		Claims: jwt.MapClaims{},
	}

	key, err := plugin.getKey(token)
	if key != nil {
		tester.Errorf("getKey() key = %v; expect nil", key)
	}
	if err == nil {
		tester.Fatal("getKey() err = nil; expect error")
	}
	if expect := "invalid kid: expected string, got int"; err.Error() != expect {
		tester.Errorf("getKey() err = %q; expect %q", err.Error(), expect)
	}
}

// TestGetKeyIssuerNotFound verifies that with strictIssuer set, a key ID missing from a trusted issuer's
// keys is reported against that issuer.
func TestGetKeyIssuerNotFound(tester *testing.T) {
	config, err := createConfig(`
		skipPrefetch: true
		strictIssuer: true
		issuers:
			- issuer: https://b.example.com
			  jwks: '{"keys":[]}'`)
	if err != nil {
		tester.Fatal(err)
	}
	handler, err := New(context.Background(), nil, config, "test-jwt-middleware")
	if err != nil {
		tester.Fatal(err)
	}
	plugin := handler.(*JWTPlugin)
	token := &jwt.Token{
		Header: map[string]any{"kid": "missing"},
		Claims: jwt.MapClaims{"iss": "https://b.example.com"},
	}

	key, err := plugin.getKey(token)
	if key != nil {
		tester.Errorf("getKey() key = %v; expect nil", key)
	}
	if err == nil {
		tester.Fatal("getKey() err = nil; expect error")
	}
	if expect := "key missing not found for issuer https://b.example.com/"; err.Error() != expect {
		tester.Errorf("getKey() err = %q; expect %q", err.Error(), expect)
	}
}

// TestGetKeyStrictIssuer verifies that with strictIssuer set, a token without a trusted iss claim is
// not looked up among the keys fetched from trusted issuers, and that the error explains why.
func TestGetKeyStrictIssuer(tester *testing.T) {
	config, err := createConfig(`
		skipPrefetch: true
		strictIssuer: true
		issuers:
			- issuer: https://b.example.com
			  jwks: '{"keys":[]}'`)
	if err != nil {
		tester.Fatal(err)
	}
	handler, err := New(context.Background(), nil, config, "test-jwt-middleware")
	if err != nil {
		tester.Fatal(err)
	}
	plugin := handler.(*JWTPlugin)

	tests := []struct {
		name   string
		claims jwt.MapClaims
		expect string
	}{
		{name: "no iss", claims: jwt.MapClaims{}, expect: "token has no valid iss claim"},
		{name: "non-string iss", claims: jwt.MapClaims{"iss": 12345}, expect: "token has no valid iss claim"},
		{name: "untrusted iss", claims: jwt.MapClaims{"iss": "https://unknown.com"}, expect: "issuer https://unknown.com/ is not valid"},
	}
	for _, test := range tests {
		tester.Run(test.name, func(tester *testing.T) {
			token := &jwt.Token{Header: map[string]any{"kid": "missing"}, Claims: test.claims}
			key, err := plugin.getKey(token)
			if key != nil {
				tester.Errorf("getKey() key = %v; expect nil", key)
			}
			if err == nil {
				tester.Fatal("getKey() err = nil; expect error")
			}
			if err.Error() != test.expect {
				tester.Errorf("getKey() err = %q; expect %q", err.Error(), test.expect)
			}
		})
	}
}

// TestGetKeyBindsTrustedIssuer verifies, with one trusted issuer's key already in the shared store, that by
// default the key verifies a token whatever its iss, and that with strictIssuer set it only verifies a token
// naming that issuer.
func TestGetKeyBindsTrustedIssuer(tester *testing.T) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tester.Fatal(err)
	}
	jwk, kid := convertKeyToJWKWithKID(&private.PublicKey, jwt.SigningMethodES256.Alg())
	data, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}})
	if err != nil {
		tester.Fatal(err)
	}

	plugins := map[bool]*JWTPlugin{}
	for _, strict := range []bool{false, true} {
		config, err := createConfig(fmt.Sprintf(`
			skipPrefetch: true
			strictIssuer: %t
			issuers:
				- issuer: https://a.example.com
				  jwks: '%s'
				- issuer: https://b.example.com
				  jwks: '{"keys":[]}'`, strict, data))
		if err != nil {
			tester.Fatal(err)
		}
		handler, err := New(context.Background(), nil, config, "test-jwt-middleware")
		if err != nil {
			tester.Fatal(err)
		}
		plugin := handler.(*JWTPlugin)
		if err := plugin.store("https://a.example.com/").fetch(); err != nil {
			tester.Fatal(err)
		}
		plugins[strict] = plugin
	}

	notFound := fmt.Sprintf("key %s not found for issuer https://b.example.com/", kid)
	tests := []struct {
		name   string
		strict bool
		claims jwt.MapClaims
		expect string // the expected error, or empty if the key should be returned
	}{
		{name: "other trusted iss", claims: jwt.MapClaims{"iss": "https://b.example.com"}},
		{name: "other trusted iss strict", strict: true, claims: jwt.MapClaims{"iss": "https://b.example.com"}, expect: notFound},
		{name: "own trusted iss", claims: jwt.MapClaims{"iss": "https://a.example.com"}},
		{name: "own trusted iss strict", strict: true, claims: jwt.MapClaims{"iss": "https://a.example.com"}},
		{name: "no iss", claims: jwt.MapClaims{}},
		{name: "no iss strict", strict: true, claims: jwt.MapClaims{}, expect: "token has no valid iss claim"},
		{name: "non-string iss", claims: jwt.MapClaims{"iss": []any{"https://b.example.com"}}},
		{name: "non-string iss strict", strict: true, claims: jwt.MapClaims{"iss": []any{"https://b.example.com"}}, expect: "token has no valid iss claim"},
		{name: "untrusted iss", claims: jwt.MapClaims{"iss": "https://unknown.com"}},
		{name: "untrusted iss strict", strict: true, claims: jwt.MapClaims{"iss": "https://unknown.com"}, expect: "issuer https://unknown.com/ is not valid"},
	}
	for _, test := range tests {
		tester.Run(test.name, func(tester *testing.T) {
			token := &jwt.Token{Header: map[string]any{"kid": kid}, Claims: test.claims}
			key, err := plugins[test.strict].getKey(token)
			if test.expect == "" {
				if err != nil {
					tester.Fatalf("getKey() err = %v; expect nil", err)
				}
				if !reflect.DeepEqual(key, &private.PublicKey) {
					tester.Errorf("getKey() key = %v; expect the trusted issuer's key", key)
				}
				return
			}
			if key != nil {
				tester.Errorf("getKey() key = %v; expect nil", key)
			}
			if err == nil || err.Error() != test.expect {
				tester.Errorf("getKey() err = %v; expect %q", err, test.expect)
			}
		})
	}
}

// TestIsValidIssuerWildcard verifies that a wildcard issuer is matched per URL
// path segment: '*' must not cross '/', so a foreign host cannot spoof a trusted
// issuer by embedding it in the URL path.
func TestIsValidIssuerWildcard(tester *testing.T) {
	raw := []any{
		"https://auth.other.org/path/main", // exact issuer, distinct domain
		"https://*.example.com/path/*",     // multitenancy wildcard
	}
	issuers, _, err := parseIssuers(raw)
	if err != nil {
		tester.Fatalf("parseIssuers: %v", err)
	}
	plugin := &JWTPlugin{issuers: issuers}

	// iss claim -> expected validity
	cases := map[string]bool{
		"https://auth.other.org/path/main":              true,
		"https://auth.other.org/path/other":             false,
		"https://tenant1.example.com/path/foo":          true,
		"https://a.b.example.com/path/foo":              true,
		"https://evil.com/path/foo":                     false,
		"https://example.com/path/foo":                  false,
		"https://tenant1.example.com.evil.com/path/foo": false,
		// '*' must not cross '/': foreign host embedding the trusted string in its path.
		"https://evil.com/x.example.com/path/y": false,
		"https://tenant1.example.com/path/a/b":  false,
		// A port, real or apparent, is not covered by a pattern without one.
		"https://evil.com:443.example.com/path/foo":          false,
		"https://tenant1.example.com:8443/path/foo":          false,
		"https://tenant1.example.com:8443.evil.com/path/foo": false,
	}

	for iss, want := range cases {
		got := plugin.isValidIssuer(canonicalizeDomain(iss))
		if got != want {
			tester.Errorf("isValidIssuer(%q) = %v, want %v", iss, got, want)
		}
	}
}

// TestIsValidIssuerHostname verifies that a wildcard pattern must also match the hostname of the
// issuer as a URL parser sees it, so that '*' spanning a ':' cannot make the host that discovery
// would fetch from differ from the host the pattern appears to trust.
func TestIsValidIssuerHostname(tester *testing.T) {
	tests := []struct {
		name     string
		patterns []any
		cases    map[string]bool // iss claim -> expected validity
	}{
		{
			name:     "pattern without port",
			patterns: []any{"https://*.example.com"},
			cases: map[string]bool{
				"https://tenant.example.com/":        true,
				"https://tenant.example.com:8443/":   false,
				"https://evil.com:443.example.com/":  false,
				"https://evil.com:443/.example.com/": false,
			},
		},
		{
			name:     "pattern with port",
			patterns: []any{"https://*.example.com:8443"},
			cases: map[string]bool{
				"https://tenant.example.com:8443/": true,
				"https://tenant.example.com/":      false,
				"https://tenant.example.com:443/":  false,
				// The whole string matches, with '*' spanning the first port, but the hostname is evil.com.
				"https://evil.com:8443.example.com:8443/": false,
			},
		},
		{
			name:     "wildcard spanning host and port",
			patterns: []any{"https://tenant.example.*"},
			cases: map[string]bool{
				"https://tenant.example.com/":      true,
				"https://tenant.example.com:8443/": true,
			},
		},
		{
			name:     "wildcard port",
			patterns: []any{"https://tenant.example.com:*"},
			cases: map[string]bool{
				"https://tenant.example.com:8443/": true,
				"https://tenant.example.com/":      false,
				"https://other.example.com:8443/":  false,
			},
		},
		{
			name:     "wildcard port still requires a real hostname",
			patterns: []any{"https://*.example.com:*", "http*://*.example.com:8443"},
			cases: map[string]bool{
				"https://tenant.example.com:8443/": true,
				"http://tenant.example.com:8443/":  true,
				// The whole string matches, with '*' spanning the first port.
				"https://evil.com:1.example.com:8443/":   false,
				"http://evil.com:8443.example.com:8443/": false,
				// Matches as a string, but does not parse.
				"https://%zz.example.com:8443/": false,
			},
		},
		{
			name:     "exact pattern",
			patterns: []any{"https://tenant.example.com:8443"},
			cases: map[string]bool{
				"https://tenant.example.com:8443/": true,
				"https://tenant.example.com/":      false,
			},
		},
		{
			name:     "pattern that is not a URL",
			patterns: []any{"*.other.org*", "*.other.org/*/"},
			cases: map[string]bool{
				// The issuer is not a URL, so only the whole-string match decides.
				"tenant.other.org/":      true,
				"tenant.other.org:8443/": true,
				"tenant.other.org/one/":  true,
				// Does not parse as a URL, but is not a URL, so it is not parsed.
				"tenant.other.org/%zz/": true,
			},
		},
		{
			name:     "single-character wildcard in the hostname",
			patterns: []any{"https://tenant?.example.com/realms/*", "https://a?8443.example.com:8443"},
			cases: map[string]bool{
				"https://tenant1.example.com/realms/one/":  true,
				"https://tenant12.example.com/realms/one/": false,
				// The whole string matches, with '?' matching the first ':', but the hostname is a.
				"https://a:8443.example.com:8443/": false,
			},
		},
		{
			name:     "IPv6 literal",
			patterns: []any{"http://*:8080"},
			cases: map[string]bool{
				// The ':' inside the brackets is part of the hostname.
				"http://[fe80::1]:8080/": true,
				// A zone is free text, so a zone-scoped host never matches a wildcard.
				"http://[fe80::1%25eth0]:8080/": false,
				"http://[fe80::1]/":             false,
				"http://evil.com:1:8080/":       false,
			},
		},
	}

	for _, test := range tests {
		tester.Run(test.name, func(tester *testing.T) {
			issuers, _, err := parseIssuers(test.patterns)
			if err != nil {
				tester.Fatalf("parseIssuers: %v", err)
			}
			plugin := &JWTPlugin{issuers: issuers}
			for issuer, expected := range test.cases {
				if actual := plugin.isValidIssuer(issuer); actual != expected {
					tester.Errorf("isValidIssuer(%q) = %v, want %v", issuer, actual, expected)
				}
			}
		})
	}
}

// TestIsValidIssuerPlainURL verifies that an issuer which is not a plain scheme://host[:port][/path]
// URL is rejected before any pattern matching, so that the host a wildcard appears to match
// cannot differ from the host that discovery would fetch from.
func TestIsValidIssuerPlainURL(tester *testing.T) {
	raw := []any{
		"https://*.example.com/",          // multitenancy wildcard
		"https://*.example.com/realms/*/", // multitenancy wildcard with path
		"auth.example.com",                // exact issuer that is not a URL
		"*.other.org",                     // wildcard issuer that is not a URL
		"https://login.example.com/%z?",   // single-character wildcard, which has no hostname check
		"1abc:de?",                        // as above, for an issuer that is not a URL
		"2abc:*",                          // multi-character wildcard issuer that is not a URL
		// Exact issuers are trusted as written, whatever they contain.
		"service@project.example.com",
		"my issuer",
		"https://login.example.com/?tenant=one",
		"http://[fe80::1%25eth0]:8080",
	}
	issuers, _, err := parseIssuers(raw)
	if err != nil {
		tester.Fatalf("parseIssuers: %v", err)
	}
	plugin := &JWTPlugin{issuers: issuers}

	// iss claim -> expected validity
	cases := map[string]bool{
		"https://tenant.example.com/":            true,
		"https://tenant.example.com/realms/one/": true,
		"auth.example.com/":                      true,
		"tenant.other.org/":                      true,
		// Not a URL, so not parsed: url.Parse rejects a colon in the first path segment.
		"1abc:def/": true,
		// Not a URL either, so a '*' match is not subject to the hostname check, which would parse it.
		"2abc:def/":            true,
		"tenant%zz.other.org/": true,
		// Exact matches of configured issuers that are not plain URLs.
		"service@project.example.com/":           true,
		"my issuer/":                             true,
		"https://login.example.com/?tenant=one/": true,
		"http://[fe80::1%25eth0]:8080/":          true,
		// A wildcard pattern's own text is not an issuer, by exact or pattern match.
		"https://*.example.com/":          false,
		"https://*.example.com/realms/*/": false,
		"*.other.org/":                    false,
		"2abc:*/":                         false,
		// Near misses of those exact issuers get no such exemption.
		"other@project.example.com/":             false,
		"https://login.example.com/?tenant=two/": false,
		// The trusted suffix hidden in a query, fragment or path behind userinfo.
		"https://attacker.com?.example.com/":      false,
		"https://attacker.com#.example.com/":      false,
		"https://user@attacker.com/.example.com/": false,
		"https://attacker.com\\.example.com/":     false,
		"https://attacker.com@.example.com/":      false,
		// A query on an otherwise trusted host.
		"https://a.example.com/?x=1": false,
		"https://a.example.com/?":    false,
		// Unparseable URL.
		"https://%zz.example.com/":       false,
		"https://login.example.com/%zz/": false,
		// Whitespace and control characters.
		"https://attacker.com .example.com/":      false,
		"https://attacker.com\t.example.com/":     false,
		"https://attacker.com\r\n.example.com/":   false,
		"https://attacker.com\x00.example.com/":   false,
		"https://attacker.com\x7f.example.com/":   false,
		"https://attacker.com\u0080.example.com/": false,
		"https://attacker.com\u00a0.example.com/": false,
		"https://attacker.com\u2028.example.com/": false,
		// The same characters are forbidden in issuers that are not URLs.
		"attacker.com?.other.org/":  false,
		"attacker.com#.other.org/":  false,
		"attacker.com@.other.org/":  false,
		"attacker.com\\.other.org/": false,
		"attacker.com .other.org/":  false,
	}

	for iss, want := range cases {
		got := plugin.isValidIssuer(iss)
		if got != want {
			tester.Errorf("isValidIssuer(%q) = %v, want %v", iss, got, want)
		}
	}
}

func TestFingerprint(tester *testing.T) {
	base := fingerprint([]string{"a.example.com", "b.example.com"}, []string{"pem-one", "pem-two"})
	if len(base) != 64 {
		tester.Fatalf("expected a hex SHA-256 digest, got %q", base)
	}
	tests := []struct {
		Name               string
		InsecureSkipVerify []string
		RootCAs            []string
		Equal              bool
	}{
		{Name: "identical", InsecureSkipVerify: []string{"a.example.com", "b.example.com"}, RootCAs: []string{"pem-one", "pem-two"}, Equal: true},
		{Name: "reordered", InsecureSkipVerify: []string{"b.example.com", "a.example.com"}, RootCAs: []string{"pem-two", "pem-one"}, Equal: true},
		{Name: "changed insecureSkipVerify", InsecureSkipVerify: []string{"a.example.com"}, RootCAs: []string{"pem-one", "pem-two"}, Equal: false},
		{Name: "changed rootCAs", InsecureSkipVerify: []string{"a.example.com", "b.example.com"}, RootCAs: []string{"pem-one"}, Equal: false},
		{Name: "entry moved between lists", InsecureSkipVerify: []string{"a.example.com"}, RootCAs: []string{"b.example.com", "pem-one", "pem-two"}, Equal: false},
		{Name: "entries joined", InsecureSkipVerify: []string{"a.example.comb.example.com"}, RootCAs: []string{"pem-one", "pem-two"}, Equal: false},
		{Name: "empty", Equal: false},
	}
	for _, test := range tests {
		tester.Run(test.Name, func(tester *testing.T) {
			if result := fingerprint(test.InsecureSkipVerify, test.RootCAs); (result == base) != test.Equal {
				tester.Errorf("expected equal=%v, got %q vs %q", test.Equal, result, base)
			}
		})
	}

	// Sorting must not reorder the caller's configuration
	hosts := []string{"b.example.com", "a.example.com"}
	fingerprint(hosts, nil)
	if hosts[0] != "b.example.com" {
		tester.Errorf("fingerprint modified its input: %v", hosts)
	}
}

func TestPluginFingerprintUsesRootCAContent(tester *testing.T) {
	content := "-----BEGIN CERTIFICATE-----\nfingerprint\n-----END CERTIFICATE-----\n"
	path := tester.TempDir() + "/root.pem"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		tester.Fatal(err)
	}
	build := func(rootCA string) *JWTPlugin {
		config := CreateConfig()
		config.SkipPrefetch = true
		config.InsecureSkipVerify = []string{"insecure.example.com"}
		config.RootCAs = []string{rootCA}
		handler, err := New(context.Background(), nil, config, "fingerprint")
		if err != nil {
			tester.Fatal(err)
		}
		return handler.(*JWTPlugin)
	}
	fromPath := build(path)
	fromContent := build(content)
	expected := fingerprint([]string{"insecure.example.com"}, []string{content})
	if fromPath.fingerprint != expected || fromContent.fingerprint != expected {
		tester.Errorf("expected %q for both, got %q (path) and %q (content)", expected, fromPath.fingerprint, fromContent.fingerprint)
	}
}
