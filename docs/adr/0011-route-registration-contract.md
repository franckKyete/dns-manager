# What a Route Registration Promises

## Context

FR-12 says that registration returns once the Route is applied and verified, or fails with a reason. It does not say what remains after a failure, what "verified" means while the app is not running, or how to follow up on an asynchronous request. Health probes only arrive in Milestone 3, but scripts depend on this contract from Milestone 2 on.

## Decision

1. **Refused.** Invalid input and conflicts (`name-taken`, `name-reserved`, `site-conflict`, and the like) are reported before anything is stored.
2. **Success.** `register` returns once Caddy serves this version of the Route, by default within 10 seconds. Whether the app answers does not matter.
3. **Late failure.** If applying fails or takes too long, the command fails with `apply-failed` or `timeout`, and says that the Route is stored. The daemon keeps trying until the Route works or is unregistered. After a failed update the new version stays the desired one, and after a rollback Caddy serves the old one until the new one works.
   Registering a `failed` Route again unchanged saves nothing, but asks for another run of the proxy and answers with what that run finds, since what made it fail may be gone.
4. **State.** `applied` tells whether Caddy serves the stored version of the Route. `state` is separate from it:
   - `pending`: the health is not known. Every Route that has not failed reports this in Milestone 2.
   - `failed`: the Route was left out, or the last attempt to apply it failed. The error is reported with it.
   - `healthy` and `unhealthy` arrive with the health probes.
5. **`--no-wait`.** Returns once the Route is stored, with its revision and `applied: false`. The caller follows up with `get <hostname>`. There are no request identifiers to look up.
6. **`unregister`.** Returns once Caddy no longer serves the Route. If that fails, the Route is still deleted from the state, and the error says that Caddy may serve it a little longer. Unregistering an unknown name succeeds.
7. **Proof.** The generated Caddy file holds a test page that only this host can open and that names the version of the file. All Routes are in that file, so one request proves all of them, and no app ever receives test traffic.
8. **Timing.** Changes that arrive together share one reload (200 ms quiet, 500 ms at most). Reloads of Caddy are at least 1 second apart. The 5 seconds for dnsmasq exist because systemd limits how often a unit may start, which does not count reloads.

## Considered Options

- **Undoing a failed registration:** a failure would mean that nothing changed, but every script would have to retry after a short outage of Caddy.
- **One connection attempt to the app at registration:** its result is soon out of date, and nothing refreshes it before Milestone 3.
- **Request identifiers:** need an endpoint of their own, and the daemon would have to remember requests and decide when to forget them.

## Consequences

- This replaces the request identifier of FR-12, and FR-32's request to each changed Route.
- A script that does not want a failed Route to come up later has to unregister it.
- Reloading Caddy 2.11.7 directly took 0.2 s with 5 Routes and 0.5 s with 500. The 2-second goal of NFR-1 has to be confirmed through systemd.
