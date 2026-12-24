# dns-manager

Background daemon and CLI for Arch Linux that automatically manages local DNS (dnsmasq) and reverse proxying (Caddy) for development hostnames across LAN IP changes.

## Language

**Zone**:
A base domain managed by the daemon (e.g. `myapp.test`), under which all names are answered by DNS.
_Avoid_: Domain, root domain, TLD

**Route**:
A mapping from a hostname inside a managed zone to an upstream destination.
_Avoid_: Proxy rule, mapping, virtual host

**Upstream**:
The destination of a route: scheme, host, and port.
_Avoid_: Target, backend, endpoint

**DNS Upstream**:
A resolver that dnsmasq forwards queries to for names outside the managed zones, set with `dns.upstreams`.
_Avoid_: Upstream (that is the destination of a route), forwarder, nameserver

**Owner**:
The caller identity that registered a route: its uid together with its label.
_Avoid_: Creator, author, user

**Binding**:
A condition tying a route's lifetime to a process (PID), a filesystem path, or a lease (TTL).
_Avoid_: Attachment, trigger, hook

**Advertised Address**:
The primary LAN IP address that a zone's DNS answers with.
_Avoid_: Host IP, server IP, listen address

**Desired State**:
The single source of truth in the daemon representing configured zones, routes, bindings, and network facts.
_Avoid_: Target state, intended state

**Applied State**:
The configuration currently rendered and active in dnsmasq, Caddy, and the host resolver.
_Avoid_: Running state, actual state

**Reconciler**:
The single-writer convergence loop that diffs desired state against applied state and repairs differences.
_Avoid_: Sync engine, updater

**Managed Artifact**:
A file, unit drop-in, or resolver setting generated and owned by the daemon.
_Avoid_: Generated file, config snippet

**Managed Directory**:
A directory that only the daemon writes to, holding its Managed Artifacts for one service.
_Avoid_: Drop-in directory, sites directory

**Reserved Host**:
A hostname inside a managed zone that the daemon owns and callers cannot register, such as `ca.<zone>`.
_Avoid_: Built-in name, system host

**Root Certificate**:
The public certificate of the local certificate authority used for managed HTTPS routes.
_Avoid_: CA cert, server cert, trust file

**Trust Anchor**:
A root certificate as installed into a system or browser trust store.
_Avoid_: Installed cert, CA bundle

**Trust Store**:
A system or per-user certificate store that clients consult when validating TLS.
_Avoid_: Cert database, key store
