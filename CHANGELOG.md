# Changelog

## 0.3.0

- Added the options/head gadget: polluting `Object.prototype.head` removes HEAD from the
  OPTIONS Allow header, a fully blind confirmation.
- Added a `-body` JSON template so pollution is merged into a real request shape, letting it
  reach update-endpoint merge sinks that require their existing fields.
- Added a form-encoded body pollution channel alongside the JSON and query-string channels.

## 0.2.0

- Added the exposed-headers gadget: polluting `Object.prototype.exposedHeaders` adds an
  `Access-Control-Expose-Headers` response header, a fully blind, non-breaking signal
  confirmed by a unique canary.
- Fixed the status-override gadget, which only fires on the error path: it now triggers an
  error with a malformed body and confirms the changed status over two distinct codes. It is
  disruptive, so it is gated behind `-aggressive` and runs last.
- Non-breaking gadgets now run first and the json-spaces gadget uses a distinctive width
  with a two-value confirmation, removing false positives on already-indented JSON.
- Added sink/probe decoupling with `-sink`, so pollution can be delivered to an update
  endpoint and observed on the target.
- Wired the previously unused query-string pollution channel for Express query-parser sinks.
- Every finding now states that a positive means global prototype state was altered and
  persists until the process restarts.

## 0.1.0

Initial release.

- Server-side prototype pollution detection through behaviour-change gadgets.
- Status-override gadget: pollute `Object.prototype.status` with a rare code and confirm the
  response status changes.
- JSON-spaces gadget: pollute `json spaces` and confirm the JSON response is reformatted.
- Reflected-property gadget: pollute a unique prototype property and confirm it surfaces in a
  later response.
- Both `__proto__` and `constructor.prototype` pollution shapes, as JSON bodies and query
  vectors.
- Targets from arguments, a list file or standard input.
- Repeatable headers, cookies, proxy, insecure TLS and concurrency.
- Human-readable and JSON output.
