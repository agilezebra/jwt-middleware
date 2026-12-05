// Runs TestServeHTTP against the plugin interpreted by yaegi, loaded the way traefik loads it.
// Only the plugin is interpreted: the tests are compiled Go as usual, as traefik is in production.
// Run from the repository root:
//
//	go test -mod=mod -modfile=_yaegi/go.mod -overlay=_yaegi/overlay.json -count=1 -run '^TestServeHTTP$' .
//
// The overlay adds this file to the root package. Keeping it in _yaegi keeps yaegi out of the plugin's go.mod and vendor/.
package jwt_middleware

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/mitchellh/mapstructure"
	"github.com/traefik/yaegi/interp"
	"github.com/traefik/yaegi/stdlib"
)

const importPath = "github.com/agilezebra/jwt-middleware"

func TestMain(main *testing.M) {
	code, err := runInterpreted(main)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		code = 1
	}
	os.Exit(code)
}

// runInterpreted loads the plugin source into yaegi from a GOPATH, as traefik does, and runs the tests against it.
func runInterpreted(main *testing.M) (int, error) {
	source, err := os.Getwd()
	if err != nil {
		return 0, err
	}
	goPath, err := os.MkdirTemp("", "yaegi")
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(goPath) //nolint:errcheck
	link := filepath.Join(goPath, "src", filepath.FromSlash(importPath))
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		return 0, err
	}
	if err := os.Symlink(source, link); err != nil {
		return 0, err
	}

	interpreter := interp.New(interp.Options{GoPath: goPath, Env: os.Environ()})
	if err := interpreter.Use(stdlib.Symbols); err != nil {
		return 0, err
	}
	if _, err := interpreter.Eval(`import ("os"; "` + importPath + `")`); err != nil {
		return 0, err
	}
	symbols := make(map[string]reflect.Value)
	for _, name := range []string{"jwt_middleware.CreateConfig", "jwt_middleware.New", "os.Clearenv", "os.Setenv"} {
		if symbols[name], err = interpreter.Eval(name); err != nil {
			return 0, fmt.Errorf("%s: %w", name, err)
		}
	}

	newPlugin = func(ctx context.Context, next http.Handler, config *Config, name string) (http.Handler, error) {
		// The interpreter has its own copy of the environment, which traefik fills at startup; tests change it per case.
		symbols["os.Clearenv"].Call(nil)
		for _, entry := range os.Environ() {
			key, value, _ := strings.Cut(entry, "=")
			symbols["os.Setenv"].Call([]reflect.Value{reflect.ValueOf(key), reflect.ValueOf(value)})
		}

		// Decode into the interpreted Config with the decoder settings traefik uses.
		var values map[string]any
		if err := mapstructure.Decode(config, &values); err != nil {
			return nil, err
		}
		interpreted := symbols["jwt_middleware.CreateConfig"].Call(nil)[0]
		decoder, err := mapstructure.NewDecoder(&mapstructure.DecoderConfig{
			DecodeHook:       mapstructure.StringToSliceHookFunc(","),
			WeaklyTypedInput: true,
			Result:           interpreted.Interface(),
		})
		if err != nil {
			return nil, err
		}
		if err := decoder.Decode(values); err != nil {
			return nil, err
		}

		results := symbols["jwt_middleware.New"].Call([]reflect.Value{reflect.ValueOf(ctx), reflect.ValueOf(next), interpreted, reflect.ValueOf(name)})
		if err, failed := results[1].Interface().(error); failed {
			return nil, err
		}
		return results[0].Interface().(http.Handler), nil
	}
	return main.Run(), nil
}
