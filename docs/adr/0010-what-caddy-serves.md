# What Caddy Serves for a Managed Zone

## Context

ADR-0007 fixes how Caddy configuration is applied, but not its content. The specification leaves TLS modes to Milestone 5, although Zones already default to `internal` and Caddy would turn to public certificate authorities for a `.test` name without a `tls` directive. It also promises wildcard Routes that cover all deeper names, which one wildcard certificate cannot do.

## Decision

1. **TLS.** `internal` renders `tls internal`, and HTTP redirects to HTTPS. `http-only` renders plain HTTP sites. `custom` waits for Milestone 5, as does installing trust, so browsers warn about `internal` Zones until then.
2. **Certificates.** Names one level below the Zone share the Zone's wildcard certificate, so a new Route there does not wait for one of its own. If a wildcard site of the user takes that place, the certificate would be theirs, often of a public authority that gives none for a `.test` name, so each name below it gets its own (`tls force_automate`). Certificates are never issued on demand.
3. **Wildcard Routes.** They cover the hostname and exactly one level below it. For deeper names, register another wildcard Route. The most specific Route wins.
4. **Names without a Route.** The Zone's own name can be registered like any other. Until then it answers with the "no such route" page and status 404, as do unknown names one level below the Zone and Reserved Hosts that have no content yet. The page lists nothing. Deeper unknown names get a connection error over HTTPS.
5. **Upstream does not answer.** Caddy answers with its own status 502, 503, or 504 and a small page that names the hostname and the Upstream. Error responses of the Upstream itself pass through unchanged.
6. **Headers.** The Upstream gets the original `Host`, unless `host_header` is set. This is always rendered, because Caddy sends the address of an HTTPS Upstream otherwise. Caddy's `X-Forwarded-*` defaults stay.
7. **Access.** Every generated site drops requests from outside Caddy's `private_ranges`. The user's own sites are not affected.
8. **Global options.** Bootstrap adds only the import line. Global options must come first in the Caddyfile, so the imported file cannot hold any, and the daemon does without them.
9. **Open WebSockets.** Every Route sets `stream_close_delay 1h`. Without it, each reload closes the WebSocket connections of all Routes, so registering one Route would interrupt live reload in every other app.

10. **Redirects under a plain HTTP wildcard.** Caddy adds no redirect to HTTPS for a name that a plain HTTP site of the file also matches, such as the name of an `internal` Zone one level below an `http-only` Zone. The daemon adds that redirect itself, as a site `http://<name>` with status 308.

## Considered Options

- **Serving `internal` Zones over HTTP too:** avoids certificate warnings for now, but apps behave differently per scheme, and Milestone 5 would change it again.
- **Certificates on demand for deeper names:** any device on the network could make Caddy issue certificates without limit, and Caddy warns about it.
- **Leaving access to the firewall:** Caddy also listens on IPv6, where a host often has a public address. Development apps would be open to anyone who guesses a hostname.
- **Bootstrap adding `skip_install_trust`:** means editing the global block of the user's Caddyfile, which is hard to undo safely.

## Consequences

- After a Route is changed or removed, WebSocket connections that are already open can reach the old Upstream for up to an hour.
- This narrows FR-5 and moves the `internal` and `http-only` modes of FR-39 to Milestone 2.
- The redirects from HTTP to HTTPS that Caddy adds by itself are not covered by the access rule: a public client gets the 308, and is dropped only on the HTTPS request that follows. That the rule drops a request therefore has to be tried over HTTPS. The redirects of §10 are covered.
- Clients in `100.64.0.0/10`, such as those on Tailscale, are dropped. Other devices on the same local network are not.
- Caddy may try to install its certificate authority into the system trust store at start. The service user should lack the rights for that. The implementation has to confirm that this only leaves a log message.
- Redirects, wildcard depth, precedence, both pages, the `Host` header, and open WebSockets were tried with Caddy 2.11.7. The access rule was only tried with a simulated range, not from a public address.
