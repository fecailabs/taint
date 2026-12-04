# Contributing

Contributions are welcome. Please open an issue to discuss significant changes before
sending a pull request.

## Development

```bash
go build ./...
go test ./...
go vet ./...
gofmt -l .
```

`gofmt -l .` must print nothing and `go vet ./...` must pass before a pull request.

## Structure

- `internal/cli` parses flags, files, standard input and targets.
- `internal/httpx` is the HTTP client with JSON POST and GET helpers.
- `internal/payload` builds the prototype-pollution bodies and query vectors for each gadget.
- `internal/scan` pollutes, probes and confirms via the status-override, json-spaces and
  reflected-property gadgets.
- `internal/output` renders human-readable and JSON findings.

Add a prototype-pollution gadget in `internal/payload` and its detection in `internal/scan`
with a test.

## Scope

taint is for authorised security testing and research. The gadgets change server state
(a polluted prototype) for the session; only test applications you own or are explicitly
permitted to assess, and restart the target if needed afterwards.
