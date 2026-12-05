# Contributing

If you require some different behaviour, please do raise an issue in the first instance and we'll try to accommodate it promptly.

## Tests

Please ensure tests are added or updated for every change and that coverage remains at 100%:

```
go test -race -cover -count=1 ./...
```

### Testing under yaegi

Traefik does not compile the plugin. It interprets the source with [yaegi](https://github.com/traefik/yaegi), which does not always behave the same as compiled Go, so code can pass the tests above and still fail in Traefik. After any change to non-test code, please also run `TestServeHTTP` against the interpreted plugin, from the repository root:

```
go test -mod=mod -modfile=_yaegi/go.mod -overlay=_yaegi/overlay.json -count=1 -run TestServeHTTP .
```

This loads the plugin into yaegi the way Traefik does. Only the plugin is interpreted; the tests are compiled as usual. The run reports no useful coverage, because coverage cannot see interpreted code.

The harness is in `_yaegi/`, which keeps yaegi out of the plugin's `go.mod` and `vendor/`. `_yaegi/go.mod` repeats the requirements of the root `go.mod`, so a dependency change needs making in both.

## Code style

Please respect the existing code style, especially that all identifiers are descriptive and unabbreviated (sorry Rob P):

* Use complete English words. Common initialisms (`JWT`, `TCP`, `JWKS`) are allowed. Contractions (`recv`, `sock`) and single-letter names are not, except Go's ubiquitous `ctx` and `err`.
* Keep identifiers as short as possible while remaining clear and unambiguous. Use multiple words if necessary to avoid ambiguity but prefer fewer.
