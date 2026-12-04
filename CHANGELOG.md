# Changelog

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
