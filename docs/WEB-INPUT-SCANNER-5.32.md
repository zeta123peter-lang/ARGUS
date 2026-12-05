# Web Input Scanner — 5.32.0

The scanner is intentionally conservative. It inspects only query-string parameters and issues GET requests. For each of up to five parameters it sends (1) a single apostrophe perturbation and (2) an inert random alphanumeric reflection marker. It first records a baseline response so pre-existing SQL error text is not attributed to the probe.

A SQL error signature is a **suspected server-side error disclosure**, not a confirmed SQL injection. A raw marker in a `text/html` response is a **reflected-input candidate**, not a confirmed XSS: HTML context, DOM sinks, encoding and browser behavior still require validation.

Controls: HTTP/HTTPS only; URL credentials rejected; redirect following disabled; response body cap 16 KiB by default (hard maximum 32 KiB); timeout bounded to 300 ms–10 s; scope guard rechecked before and after each request; cancellation polled; no response body or marker value is written to findings.

Not implemented: POST forms, JSON bodies, authenticated workflows, blind SQLi, time-delay probes, SSRF callback testing, directory traversal payloads, browser automation or exploit execution.

Run `ctest --test-dir build --output-on-failure` after a successful Qt6 build. The loopback test uses a local fixture only.
