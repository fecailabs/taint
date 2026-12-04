# taint

A fast, dependency-free server-side prototype pollution scanner. taint pollutes a target's
`Object.prototype` through JSON request bodies and then confirms the effect with
behaviour-change gadgets, so a finding reflects an observed change rather than a guess.

## Features

- **Status-override gadget**: pollutes `Object.prototype.status` with a rare code and
  confirms a later response adopts it.
- **JSON-spaces gadget**: pollutes the Express `json spaces` setting and confirms the JSON
  response is reformatted with the injected indentation.
- **Reflected-property gadget**: pollutes a unique prototype property and confirms it
  surfaces in a later response.
- Both `__proto__` and `constructor.prototype` pollution shapes, sent as JSON bodies (and
  query vectors for reflected testing).
- Severity reflects evidence strength: the status-override and json-spaces gadgets report
  high, reflected-property reports medium.
- Targets from arguments, a list file (`-l`) or standard input.
- Repeatable headers, cookies, proxy, insecure TLS and concurrency.
- Human-readable and JSON output.
- A single static binary with no third-party dependencies.

## Install

```bash
go install github.com/fecailabs/taint@latest
```

Or build from source:

```bash
git clone https://github.com/fecailabs/taint
cd taint
go build -o taint .
```

## Usage

```bash
taint https://api.target.example/profile
```

From a list or a pipeline:

```bash
taint -l endpoints.txt
cat endpoints.txt | taint -json
```

### Options

| Flag | Description |
| --- | --- |
| `-l` | File with one URL per line |
| `-H` | Custom header, repeatable |
| `-b` | Cookie header |
| `-status` | Rare status code used by the status-override gadget (default 510) |
| `-c` | Concurrent requests (default 20) |
| `-t` | Per-request timeout in seconds (default 10) |
| `-k` | Skip TLS certificate verification |
| `-proxy` | HTTP or SOCKS proxy URL |
| `-a` | User-Agent |
| `-json` | Write results as JSON |
| `-o` | Write output to a file |
| `-nc` | Disable coloured output |
| `-q` | Suppress the banner |
| `-version` | Print the version and exit |

## How it works

Each gadget sends a JSON body that, if merged into a shared object by a vulnerable server,
sets a property on `Object.prototype`. A follow-up request then checks for the resulting
behaviour change — a changed status code, reformatted JSON, or a leaked property value.
Because the gadgets alter server-side state for the session, use taint only against systems
you are authorised to test.

## Scope

taint is for authorised security testing and research. Only test applications you own or are
explicitly permitted to assess.

## License

MIT, see [LICENSE](LICENSE).
