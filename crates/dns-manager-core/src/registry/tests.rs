//! The rules of the registry, on a state in memory.

use serde_json::Map;

use super::*;
use crate::domain::route::Route;
use crate::domain::upstream::Scheme;
use crate::error::ErrorCode;
use crate::state::ZoneRecord;

const ALICE: Caller = Caller {
    uid: 1000,
    admin: false,
};
const BOB: Caller = Caller {
    uid: 1001,
    admin: false,
};
const ROOT: Caller = Caller {
    uid: 0,
    admin: true,
};
/// Alice with the admin role.
const ADMIN_ALICE: Caller = Caller {
    uid: 1000,
    admin: true,
};

struct Registry {
    config: Config,
    state: State,
    user_sites: UserSites,
    listening: BTreeSet<u16>,
}

fn upstream(host: &str, port: u16) -> Upstream {
    Upstream {
        scheme: Scheme::Http,
        host: host.into(),
        port,
        extra: Map::new(),
    }
}

fn registration(hostname: &str) -> Registration {
    Registration::new(hostname, upstream("localhost", 3000))
}

fn remote(hostname: &str) -> Registration {
    Registration::new(hostname, upstream("example.com", 3000))
}

impl Registry {
    fn new() -> Self {
        let config = "[[zones]]\nname = \"a.test\"\n\
                      [[zones]]\nname = \"plain.test\"\ntls = \"http-only\"\n";
        let mut state = State::new("host");
        state.node.advertised_address = Some("192.168.1.20".parse().unwrap());
        Self {
            config: crate::config::parse(config).unwrap(),
            state,
            user_sites: UserSites::default(),
            listening: BTreeSet::new(),
        }
    }

    /// Adopts the new state, as the Reconciler does, and tells whether there was one.
    fn apply(&mut self, caller: Caller, request: &Request) -> Result<bool> {
        let context = Context {
            config: &self.config,
            caller,
            user_sites: &self.user_sites,
            revision: self.state.revision + 1,
            now: Timestamp::now(),
            listening: &self.listening,
        };
        let outcome = apply(&self.state, &context, request)?;
        let changed = outcome.state.is_some();
        if let Some(state) = outcome.state {
            self.state = state;
            self.state.revision = context.revision;
        }
        Ok(changed)
    }

    fn register(&mut self, caller: Caller, registration: &Registration) -> Result<bool> {
        self.apply(caller, &Request::Register(registration.clone()))
    }

    fn unregister(&mut self, caller: Caller, hostname: &str) -> Result<bool> {
        self.apply(caller, &Request::Unregister(hostname.into()))
    }

    fn refused(&mut self, caller: Caller, registration: &Registration) -> ErrorCode {
        let before = self.state.clone();
        let error = self.register(caller, registration).unwrap_err();
        assert_eq!(self.state, before);
        error.code
    }

    fn route(&self, hostname: &str) -> &Route {
        &self.state.routes[&hostname.parse::<Hostname>().unwrap()]
    }
}

#[test]
fn a_new_route_has_what_was_asked_for() {
    let mut registry = Registry::new();
    let request = Registration {
        wildcard: true,
        insecure_upstream_tls: true,
        host_header: Some("app.internal".into()),
        ..registration("API.a.test")
    };
    assert_eq!(registry.register(ALICE, &request), Ok(true));
    let route = registry.route("api.a.test");
    assert_eq!(route.owner_node, registry.state.node.id);
    assert_eq!(
        (route.owner.uid, route.owner.label.as_str()),
        (1000, "default")
    );
    assert_eq!(route.upstream, upstream("localhost", 3000));
    assert!(route.options.wildcard && route.options.insecure_upstream_tls);
    assert!(!route.options.allow_remote_upstream);
    assert_eq!(route.options.host_header.as_deref(), Some("app.internal"));
    assert_eq!(route.revision, 1);
    assert_eq!(route.created_at, route.updated_at);
    assert!(!route.pinned && route.bindings.is_empty());
}

#[test]
fn a_hostname_has_to_be_valid_and_in_a_managed_zone() {
    let mut registry = Registry::new();
    for (hostname, code) in [
        ("a_b.a.test", ErrorCode::InvalidHostname),
        ("*.a.test", ErrorCode::InvalidHostname),
        ("api.b.test", ErrorCode::ZoneNotManaged),
        ("xa.test", ErrorCode::ZoneNotManaged),
    ] {
        assert_eq!(
            registry.refused(ALICE, &registration(hostname)),
            code,
            "{hostname}"
        );
    }
    for hostname in ["a.test", "x.y.a.test", "web.plain.test"] {
        assert_eq!(
            registry.register(ALICE, &registration(hostname)),
            Ok(true),
            "{hostname}"
        );
    }
    // A Zone that was added at runtime.
    let zone = serde_json::from_str(r#"{"tls":"internal","settings":{}}"#).unwrap();
    registry.state.zones.insert("b.test".parse().unwrap(), zone);
    assert_eq!(
        registry.register(ALICE, &registration("api.b.test")),
        Ok(true)
    );
}

#[test]
fn bindings_and_pinning_are_unsupported() {
    let mut registry = Registry::new();
    for request in [
        Registration {
            bindings: true,
            ..registration("api.a.test")
        },
        Registration {
            pinned: true,
            ..registration("api.a.test")
        },
    ] {
        assert_eq!(registry.refused(ALICE, &request), ErrorCode::Unsupported);
    }
}

#[test]
fn reserved_hosts_cannot_be_registered_even_by_an_admin() {
    let mut registry = Registry::new();
    for hostname in ["ca.a.test", "Status.a.test", "ca.plain.test"] {
        let request = Registration {
            override_owner: true,
            ..registration(hostname)
        };
        assert_eq!(
            registry.refused(ROOT, &request),
            ErrorCode::NameReserved,
            "{hostname}"
        );
    }
    assert_eq!(
        registry.register(ALICE, &registration("x.ca.a.test")),
        Ok(true)
    );
}

#[test]
fn a_name_that_the_user_serves_cannot_be_registered() {
    let mut registry = Registry::new();
    registry.user_sites = [
        ("api.a.test", 443),
        ("*.web.a.test", 443),
        ("http.a.test", 80),
        ("api.plain.test", 80),
        ("tls.plain.test", 443),
    ]
    .into_iter()
    .collect();
    for hostname in ["api.a.test", "api.plain.test"] {
        let code = registry.refused(ROOT, &registration(hostname));
        assert_eq!(code, ErrorCode::SiteConflict, "{hostname}");
    }
    // Another port is another site, and the wildcard only matters to a wildcard Route.
    for hostname in ["web.a.test", "http.a.test", "tls.plain.test"] {
        assert_eq!(
            registry.register(ALICE, &registration(hostname)),
            Ok(true),
            "{hostname}"
        );
    }
    let wildcard = Registration {
        wildcard: true,
        ..registration("web.a.test")
    };
    assert_eq!(registry.refused(ALICE, &wildcard), ErrorCode::SiteConflict);
}

#[test]
fn another_owner_needs_an_override_and_another_user_an_admin() {
    let mut registry = Registry::new();
    registry
        .register(ALICE, &registration("api.a.test"))
        .unwrap();

    let other_label = Registration {
        label: Some("branch".into()),
        ..registration("api.a.test")
    };
    let take = |request: &Registration| Registration {
        override_owner: true,
        ..request.clone()
    };
    assert_eq!(registry.refused(ALICE, &other_label), ErrorCode::NameTaken);
    assert_eq!(
        registry.refused(BOB, &registration("api.a.test")),
        ErrorCode::NameTaken
    );
    assert_eq!(
        registry.refused(BOB, &take(&registration("api.a.test"))),
        ErrorCode::Forbidden
    );
    // Without the override, not even an admin takes it.
    assert_eq!(
        registry.refused(ROOT, &registration("api.a.test")),
        ErrorCode::NameTaken
    );

    assert_eq!(registry.register(ALICE, &take(&other_label)), Ok(true));
    assert_eq!(registry.route("api.a.test").owner.label, "branch");
    assert_eq!(
        registry.register(ROOT, &take(&registration("api.a.test"))),
        Ok(true)
    );
    assert_eq!(registry.route("api.a.test").owner.uid, 0);
}

#[test]
fn a_route_of_another_node_belongs_to_another_owner() {
    let mut registry = Registry::new();
    let request = registration("api.a.test");
    registry.register(ALICE, &request).unwrap();
    registry
        .state
        .routes
        .values_mut()
        .next()
        .unwrap()
        .owner_node = crate::ids::NodeId::generate();
    assert_eq!(registry.refused(ALICE, &request), ErrorCode::NameTaken);
}

#[test]
fn an_override_gives_a_new_id_and_inherits_nothing() {
    let mut registry = Registry::new();
    let request = Registration {
        allow_remote_upstream: true,
        ..remote("api.a.test")
    };
    registry.register(ADMIN_ALICE, &request).unwrap();
    let route = registry.state.routes.values_mut().next().unwrap();
    route.pinned = true;
    route.extra.insert("note".into(), 1.into());
    route.created_at = serde_json::from_str("\"2020-01-01T00:00:00Z\"").unwrap();
    let old = route.clone();

    // Another user, and the same remote Upstream: the grant is not inherited.
    let taken = Registration {
        override_owner: true,
        ..remote("api.a.test")
    };
    assert_eq!(
        registry.refused(Caller { admin: true, ..BOB }, &taken),
        ErrorCode::UpstreamForbidden
    );
    let taken = Registration {
        override_owner: true,
        ..registration("api.a.test")
    };
    assert_eq!(
        registry.register(Caller { admin: true, ..BOB }, &taken),
        Ok(true)
    );
    let new = registry.route("api.a.test");
    assert_ne!(new.id, old.id);
    assert!(new.created_at > old.created_at);
    assert!(!new.pinned && !new.options.allow_remote_upstream);
    assert!(new.extra.is_empty());
}

#[test]
fn an_override_of_the_own_route_only_updates_it() {
    let mut registry = Registry::new();
    registry
        .register(ALICE, &registration("api.a.test"))
        .unwrap();
    let id = registry.route("api.a.test").id;
    let again = Registration {
        override_owner: true,
        ..registration("api.a.test")
    };
    assert_eq!(registry.register(ALICE, &again), Ok(false));
    assert_eq!(registry.route("api.a.test").id, id);
}

#[test]
fn the_same_request_again_changes_nothing() {
    let mut registry = Registry::new();
    let request = Registration {
        label: Some("main".into()),
        host_header: Some("app".into()),
        ..registration("api.a.test")
    };
    registry.register(ALICE, &request).unwrap();
    let route = registry.route("api.a.test").clone();
    assert_eq!(registry.register(ALICE, &request), Ok(false));
    assert_eq!(registry.route("api.a.test"), &route);
}

#[test]
fn the_same_owner_updates_its_route() {
    let mut registry = Registry::new();
    registry
        .register(ALICE, &registration("api.a.test"))
        .unwrap();
    let first = registry.route("api.a.test").clone();
    let changes = [
        Registration::new("api.a.test", upstream("localhost", 3001)),
        Registration::new("api.a.test", upstream("127.0.0.1", 3001)),
        Registration {
            wildcard: true,
            ..Registration::new("api.a.test", upstream("127.0.0.1", 3001))
        },
    ];
    for (revision, request) in (2..).zip(changes) {
        assert_eq!(registry.register(ALICE, &request), Ok(true), "{revision}");
        let route = registry.route("api.a.test");
        assert_eq!((route.id, route.created_at), (first.id, first.created_at));
        assert_eq!(route.revision, revision);
        assert_eq!(route.upstream, request.upstream);
        assert_eq!(route.options.wildcard, request.wildcard);
    }
}

#[test]
fn an_update_keeps_what_a_later_version_stored() {
    let mut registry = Registry::new();
    registry
        .register(ALICE, &registration("api.a.test"))
        .unwrap();
    let route = registry.state.routes.values_mut().next().unwrap();
    route.upstream.extra.insert("note".into(), 1.into());
    let elsewhere = Registration::new("api.a.test", upstream("localhost", 3001));
    assert_eq!(registry.register(ALICE, &elsewhere), Ok(true));
    let upstream = &registry.route("api.a.test").upstream;
    assert_eq!(upstream.port, 3001);
    assert_eq!(upstream.extra["note"], 1);
}

#[test]
fn only_an_admin_grants_a_remote_upstream() {
    let mut registry = Registry::new();
    assert_eq!(
        registry.refused(ALICE, &remote("api.a.test")),
        ErrorCode::UpstreamForbidden
    );
    for request in [
        Registration {
            allow_remote_upstream: true,
            ..remote("api.a.test")
        },
        Registration {
            allow_remote_upstream: true,
            ..registration("api.a.test")
        },
    ] {
        assert_eq!(registry.refused(ALICE, &request), ErrorCode::Forbidden);
    }
    // An admin without the flag does not grant it either.
    assert_eq!(
        registry.refused(ADMIN_ALICE, &remote("api.a.test")),
        ErrorCode::UpstreamForbidden
    );
}

#[test]
fn a_grant_stays_with_the_upstream_it_was_given_for() {
    let mut registry = Registry::new();
    let granted = Registration {
        allow_remote_upstream: true,
        ..remote("api.a.test")
    };
    registry.register(ADMIN_ALICE, &granted).unwrap();

    // The owner changes something else, and keeps the grant.
    let wildcard = Registration {
        wildcard: true,
        ..remote("api.a.test")
    };
    assert_eq!(registry.register(ALICE, &wildcard), Ok(true));
    assert!(registry.route("api.a.test").options.allow_remote_upstream);

    // Another remote Upstream is not what was granted.
    let elsewhere = Registration::new("api.a.test", upstream("example.com", 3001));
    assert_eq!(
        registry.refused(ALICE, &elsewhere),
        ErrorCode::UpstreamForbidden
    );

    // A normal user who changes the Upstream clears the grant.
    assert_eq!(
        registry.register(ALICE, &registration("api.a.test")),
        Ok(true)
    );
    assert!(!registry.route("api.a.test").options.allow_remote_upstream);
    assert_eq!(
        registry.refused(ALICE, &remote("api.a.test")),
        ErrorCode::UpstreamForbidden
    );
}

#[test]
fn a_label_is_short_and_printable() {
    let mut registry = Registry::new();
    for label in [String::new(), "a\nb".into(), "x".repeat(65)] {
        let request = Registration {
            label: Some(label),
            ..registration("api.a.test")
        };
        assert_eq!(registry.refused(ALICE, &request), ErrorCode::InvalidRequest);
    }
}

#[test]
fn the_first_failing_check_gives_the_error() {
    let mut registry = Registry::new();
    registry.user_sites = [("ca.a.test", 443), ("used.a.test", 443)]
        .into_iter()
        .collect();
    registry
        .register(ALICE, &registration("api.a.test"))
        .unwrap();
    // Every request is wrong in every later way, too.
    let faulty = |hostname: &str| Registration {
        bindings: true,
        ..remote(hostname)
    };
    let code = |registry: &mut Registry, request| registry.refused(BOB, &request);
    assert_eq!(
        code(&mut registry, faulty("a_b")),
        ErrorCode::InvalidHostname
    );
    assert_eq!(
        code(&mut registry, faulty("ca.b.test")),
        ErrorCode::ZoneNotManaged
    );
    assert_eq!(
        code(&mut registry, faulty("ca.a.test")),
        ErrorCode::Unsupported
    );
    assert_eq!(
        code(&mut registry, remote("ca.a.test")),
        ErrorCode::NameReserved
    );
    assert_eq!(
        code(&mut registry, remote("used.a.test")),
        ErrorCode::SiteConflict
    );
    assert_eq!(
        code(&mut registry, remote("api.a.test")),
        ErrorCode::NameTaken
    );
    assert_eq!(
        code(&mut registry, remote("new.a.test")),
        ErrorCode::UpstreamForbidden
    );
}

#[test]
fn unregister_checks_the_uid_alone() {
    let mut registry = Registry::new();
    let request = Registration {
        label: Some("branch".into()),
        ..registration("api.a.test")
    };
    registry.register(ALICE, &request).unwrap();
    assert_eq!(
        registry.unregister(BOB, "api.a.test").unwrap_err().code,
        ErrorCode::Forbidden
    );
    assert_eq!(registry.unregister(ALICE, "API.a.test"), Ok(true));
    assert!(registry.state.routes.is_empty());

    registry.register(ALICE, &request).unwrap();
    assert_eq!(registry.unregister(ROOT, "api.a.test"), Ok(true));
}

#[test]
fn unregistering_an_unknown_name_succeeds_without_a_change() {
    let mut registry = Registry::new();
    for hostname in ["api.a.test", "api.elsewhere.test"] {
        assert_eq!(registry.unregister(BOB, hostname), Ok(false), "{hostname}");
    }
    assert_eq!(
        registry.unregister(BOB, "a b").unwrap_err().code,
        ErrorCode::InvalidHostname
    );
}

#[test]
fn a_route_of_a_removed_zone_can_still_be_unregistered() {
    let mut registry = Registry::new();
    registry
        .register(ALICE, &registration("api.a.test"))
        .unwrap();
    registry.config.zones.clear();
    assert_eq!(registry.unregister(ALICE, "api.a.test"), Ok(true));
}

fn allocate(hostname: Option<&str>) -> Request {
    Request::AllocatePort {
        hostname: hostname.map(Into::into),
        label: None,
    }
}

fn allocating(hostname: &str) -> Registration {
    Registration {
        allocate_port: true,
        ..Registration::new(hostname, upstream("localhost", 0))
    }
}

fn on_port(hostname: &str, port: u16) -> Registration {
    Registration::new(hostname, upstream("localhost", port))
}

impl Registry {
    /// The port that the request reserved, released, or kept.
    fn port(&mut self, caller: Caller, request: &Request) -> Result<u16> {
        let context = Context {
            config: &self.config,
            caller,
            user_sites: &self.user_sites,
            revision: self.state.revision + 1,
            now: Timestamp::now(),
            listening: &self.listening,
        };
        let outcome = apply(&self.state, &context, request)?;
        if let Some(state) = outcome.state {
            self.state = state;
            self.state.revision = context.revision;
        }
        Ok(outcome.port.expect("a port"))
    }

    fn reserved(&self) -> Vec<u16> {
        self.state.port_allocations.keys().copied().collect()
    }
}

#[test]
fn the_same_owner_and_name_get_the_same_port_again() {
    let mut registry = Registry::new();
    let request = allocate(Some("api.a.test"));
    let port = registry.port(ALICE, &request).unwrap();
    assert!((3000..=3999).contains(&port));
    // Also while the app of the Owner listens on it.
    registry.listening.insert(port);
    assert_eq!(registry.port(ALICE, &request).unwrap(), port);
    assert_eq!(registry.reserved(), [port]);
    assert_ne!(registry.port(BOB, &request).unwrap(), port);

    // The place to start from comes from the name alone.
    let mut other = Registry::new();
    assert_eq!(other.port(BOB, &request).unwrap(), port);
}

#[test]
fn a_port_in_use_reserved_or_excluded_is_never_handed_out() {
    let mut registry = Registry::new();
    registry.config.ports.range = [4000, 4005];
    registry.config.ports.reserved = vec![4000];
    registry.listening.insert(4001);
    registry
        .register(ALICE, &on_port("web.a.test", 4002))
        .unwrap();
    // A port of another machine is free here.
    let mut elsewhere = remote("nas.a.test");
    elsewhere.upstream.port = 4003;
    registry
        .register(
            ADMIN_ALICE,
            &Registration {
                allow_remote_upstream: true,
                ..elsewhere
            },
        )
        .unwrap();
    let ports: Vec<u16> = (0..3)
        .map(|_| registry.port(ALICE, &allocate(None)).unwrap())
        .collect();
    assert_eq!(ports, [4003, 4004, 4005]);
    let error = registry.port(ALICE, &allocate(None)).unwrap_err();
    assert_eq!(error.code, ErrorCode::PortUnavailable);
    let full = registry.refused(ALICE, &allocating("api.a.test"));
    assert_eq!(full, ErrorCode::PortUnavailable);
}

#[test]
fn a_registration_reserves_its_port_and_the_last_route_releases_it() {
    let mut registry = Registry::new();
    let port = registry
        .port(ALICE, &Request::Register(allocating("api.a.test")))
        .unwrap();
    let route = registry.route("api.a.test");
    assert_eq!(
        (route.upstream.host.as_str(), route.upstream.port),
        ("localhost", port)
    );
    let id = route.id;
    assert_eq!(registry.state.port_allocations[&port].route_id, Some(id));
    // Again: nothing changes.
    assert!(!registry.register(ALICE, &allocating("api.a.test")).unwrap());

    // Another Route of anyone may send to the port as well, and then holds it.
    registry
        .register(ALICE, &on_port("web.a.test", port))
        .unwrap();
    registry.unregister(ALICE, "api.a.test").unwrap();
    let held = registry.state.port_allocations[&port].route_id;
    assert_eq!(held, Some(registry.route("web.a.test").id));
    registry
        .register(ALICE, &on_port("web.a.test", 5000))
        .unwrap();
    assert!(registry.reserved().is_empty());
}

#[test]
fn a_port_of_another_owner_is_refused() {
    let mut registry = Registry::new();
    let port = registry.port(ALICE, &allocate(None)).unwrap();
    let request = on_port("api.a.test", port);
    assert_eq!(registry.refused(BOB, &request), ErrorCode::PortConflict);
    let other_label = Registration {
        label: Some("ci".into()),
        ..request.clone()
    };
    assert_eq!(
        registry.refused(ALICE, &other_label),
        ErrorCode::PortConflict
    );
    // Two Routes share it: the Owner's, and after that no new reservation gets in the way.
    registry.register(ALICE, &request).unwrap();
    registry
        .register(ALICE, &on_port("web.a.test", port))
        .unwrap();
    assert!(registry.state.port_allocations[&port].route_id.is_some());

    // Routes of two Owners share a port that nobody reserved.
    registry
        .register(ALICE, &on_port("one.a.test", 5000))
        .unwrap();
    registry
        .register(BOB, &on_port("two.a.test", 5000))
        .unwrap();
}

#[test]
fn a_name_keeps_the_reserved_port_it_already_uses() {
    let mut registry = Registry::new();
    let port = registry.port(ALICE, &allocate(None)).unwrap();
    registry
        .register(ALICE, &on_port("api.a.test", port))
        .unwrap();
    assert!(!registry.register(ALICE, &allocating("api.a.test")).unwrap());
}

#[test]
fn a_port_is_released_by_its_user_or_an_admin_once_no_route_uses_it() {
    let mut registry = Registry::new();
    let port = registry.port(ALICE, &allocate(None)).unwrap();
    let release = Request::ReleasePort(port);
    let code = |result: Result<u16>| result.unwrap_err().code;
    assert_eq!(code(registry.port(BOB, &release)), ErrorCode::Forbidden);
    registry
        .register(ALICE, &on_port("api.a.test", port))
        .unwrap();
    assert_eq!(code(registry.port(ROOT, &release)), ErrorCode::PortConflict);
    registry.unregister(ALICE, "api.a.test").unwrap();

    let port = registry.port(ALICE, &allocate(None)).unwrap();
    registry.port(ROOT, &Request::ReleasePort(port)).unwrap();
    assert!(registry.reserved().is_empty());
    // Not reserved: nothing to do.
    assert!(!registry.apply(BOB, &release).unwrap());
}

#[test]
fn only_unused_reservations_older_than_an_hour_are_released() {
    let mut registry = Registry::new();
    let unused = registry.port(ALICE, &allocate(None)).unwrap();
    let used = registry
        .port(ALICE, &Request::Register(allocating("api.a.test")))
        .unwrap();
    let now = Timestamp::now();
    let nothing = BTreeSet::new();
    assert_eq!(release_unused(&registry.state, now, &nothing), None);

    let long_ago = serde_json::from_value("2026-01-01T00:00:00Z".into()).unwrap();
    for allocation in registry.state.port_allocations.values_mut() {
        allocation.created_at = long_ago;
    }
    let listened = BTreeSet::from([unused]);
    assert_eq!(release_unused(&registry.state, now, &listened), None);
    let state = release_unused(&registry.state, now, &nothing).unwrap();
    let kept: Vec<u16> = state.port_allocations.into_keys().collect();
    assert_eq!(kept, [used]);
}

#[test]
fn allocate_and_register_agree_on_the_port_of_a_name() {
    let mut registry = Registry::new();
    let other = registry.port(ALICE, &allocate(None)).unwrap();
    registry
        .register(ALICE, &on_port("api.a.test", other))
        .unwrap();
    let named = registry.port(ALICE, &allocate(Some("api.a.test"))).unwrap();
    assert_ne!(named, other);
    let request = Request::Register(allocating("api.a.test"));
    assert_eq!(registry.port(ALICE, &request).unwrap(), named);
    assert_eq!(registry.route("api.a.test").upstream.port, named);
}

#[test]
fn an_override_takes_the_reservation_that_only_its_route_used() {
    let mut registry = Registry::new();
    let port = registry
        .port(ALICE, &Request::Register(allocating("api.a.test")))
        .unwrap();
    let request = Registration {
        override_owner: true,
        ..on_port("api.a.test", port)
    };
    registry
        .register(ALICE, &on_port("web.a.test", port))
        .unwrap();
    // Another Route of the Owner still uses it.
    assert_eq!(registry.refused(ROOT, &request), ErrorCode::PortConflict);
    registry.unregister(ALICE, "web.a.test").unwrap();
    registry.register(ROOT, &request).unwrap();
    assert!(registry.reserved().is_empty());
}

#[test]
fn a_user_holds_at_most_64_reservations_without_a_route() {
    let mut registry = Registry::new();
    for _ in 0..64 {
        registry.port(ALICE, &allocate(None)).unwrap();
    }
    let error = registry.port(ALICE, &allocate(None)).unwrap_err();
    assert_eq!(error.code, ErrorCode::PortUnavailable);
    assert!(error.hint.unwrap().contains("port release"));
    // Others still get theirs, and a reservation that comes with a Route does not count.
    registry.port(BOB, &allocate(None)).unwrap();
    registry.register(ALICE, &allocating("api.a.test")).unwrap();
}

fn add_zone(registry: &mut Registry, name: &str, tls: TlsMode) -> Result<bool> {
    let name = name.into();
    registry.apply(ROOT, &Request::AddZone { name, tls })
}

fn remove_zone(registry: &mut Registry, name: &str) -> Result<bool> {
    registry.apply(ROOT, &Request::RemoveZone(name.into()))
}

#[test]
fn only_an_admin_adds_and_removes_zones() {
    let mut registry = Registry::new();
    for request in [
        Request::AddZone {
            name: "new.test".into(),
            tls: TlsMode::Internal,
        },
        Request::RemoveZone("new.test".into()),
    ] {
        let error = registry.apply(ALICE, &request).unwrap_err();
        assert_eq!(error.code, ErrorCode::Forbidden);
    }
    assert!(registry.state.zones.is_empty());
}

#[test]
fn an_added_zone_takes_routes_until_it_is_removed() {
    let mut registry = Registry::new();
    assert!(add_zone(&mut registry, "New.Test", TlsMode::Internal).unwrap());
    assert!(!add_zone(&mut registry, "new.test", TlsMode::Internal).unwrap());
    registry
        .register(ALICE, &registration("api.new.test"))
        .unwrap();

    // Another mode changes it, and what a later version stored stays.
    let zone = registry.state.zones.values_mut().next().unwrap();
    zone.extra.insert("later".into(), 1.into());
    assert!(add_zone(&mut registry, "new.test", TlsMode::HttpOnly).unwrap());
    let zone = registry.state.zones.values().next().unwrap();
    assert_eq!(
        (zone.tls, &zone.extra["later"]),
        (TlsMode::HttpOnly, &1.into())
    );

    assert!(remove_zone(&mut registry, "new.test").unwrap());
    assert!(!remove_zone(&mut registry, "new.test").unwrap());
    assert!(registry.state.zones.is_empty());
    // The Route stays.
    assert_eq!(registry.state.routes.len(), 1);
    let error = registry.register(ALICE, &registration("api.new.test"));
    assert_eq!(error.unwrap_err().code, ErrorCode::ZoneNotManaged);
}

#[test]
fn a_zone_of_config_toml_is_left_to_the_file() {
    let mut registry = Registry::new();
    let error = remove_zone(&mut registry, "A.test").unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidRequest);
    assert!(error.hint.unwrap().contains("config.toml"));

    // Adding it as it is declared is already so. Anything else would have no effect.
    assert!(!add_zone(&mut registry, "a.test", TlsMode::Internal).unwrap());
    let error = add_zone(&mut registry, "a.test", TlsMode::HttpOnly).unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidRequest);
    assert!(error.hint.unwrap().contains("config.toml"));
    assert!(registry.state.zones.is_empty());

    // Also if the state holds the name too, from before the file did.
    let record = ZoneRecord {
        tls: TlsMode::HttpOnly,
        settings: Map::new(),
        extra: Map::new(),
    };
    let name = "a.test".parse().unwrap();
    registry.state.zones.insert(name, record);
    let error = remove_zone(&mut registry, "a.test").unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidRequest);
    assert_eq!(registry.state.zones.len(), 1);
}

#[test]
fn a_zone_needs_a_valid_name_that_is_not_the_daemons() {
    let mut registry = Registry::new();
    let long = format!("{}test", "abcdefg.".repeat(31));
    for (name, code) in [
        ("test", ErrorCode::InvalidHostname),
        ("a_b.test", ErrorCode::InvalidHostname),
        (long.as_str(), ErrorCode::InvalidHostname),
        ("ca.a.test", ErrorCode::NameReserved),
        ("status.a.test", ErrorCode::NameReserved),
        ("dns-manager.invalid", ErrorCode::NameReserved),
    ] {
        let error = add_zone(&mut registry, name, TlsMode::Internal).unwrap_err();
        assert_eq!(error.code, code, "{name}");
    }
    // One Zone may be inside another.
    assert!(add_zone(&mut registry, "deep.a.test", TlsMode::HttpOnly).unwrap());
}

/// As with an edit of config.toml, the Zone is added, and the Route is then left out when the
/// Caddy file is rendered.
#[test]
fn a_zone_may_make_a_stored_route_a_reserved_host() {
    let mut registry = Registry::new();
    registry
        .register(ALICE, &registration("ca.b.a.test"))
        .unwrap();
    assert!(add_zone(&mut registry, "b.a.test", TlsMode::Internal).unwrap());
    let error = registry.register(ALICE, &registration("ca.b.a.test"));
    assert_eq!(error.unwrap_err().code, ErrorCode::NameReserved);
    assert!(registry.unregister(ALICE, "ca.b.a.test").unwrap());
}

#[test]
fn a_name_that_caddy_cannot_load_is_refused() {
    let mut registry = Registry::new();
    for name in ["xn--zzzzzzzz.a.test", "api.xn--zzzzzzzz.a.test"] {
        let error = registry.register(ALICE, &registration(name));
        assert_eq!(
            error.unwrap_err().code,
            ErrorCode::InvalidHostname,
            "{name}"
        );
    }
    let error = add_zone(&mut registry, "xn--zzzzzzzz.test", TlsMode::Internal);
    assert_eq!(error.unwrap_err().code, ErrorCode::InvalidHostname);
    assert!(add_zone(&mut registry, "xn--mnchen-3ya.test", TlsMode::Internal).unwrap());
    assert!(registry.state.routes.is_empty());
}

#[test]
fn an_added_zone_stays_addable_after_its_name_became_a_reserved_host() {
    let mut registry = Registry::new();
    assert!(add_zone(&mut registry, "ca.new.test", TlsMode::Internal).unwrap());
    assert!(add_zone(&mut registry, "new.test", TlsMode::Internal).unwrap());
    assert!(!add_zone(&mut registry, "ca.new.test", TlsMode::Internal).unwrap());
    assert!(add_zone(&mut registry, "ca.new.test", TlsMode::HttpOnly).unwrap());
}

#[test]
fn a_name_under_the_wildcard_route_of_another_owner_needs_an_override() {
    let mut registry = Registry::new();
    let wildcard = |hostname: &str| Registration {
        wildcard: true,
        ..registration(hostname)
    };
    registry.register(ALICE, &wildcard("api.a.test")).unwrap();
    let covered = registration("tenant.api.a.test");
    let error = registry.register(BOB, &covered).unwrap_err();
    assert_eq!(error.code, ErrorCode::NameTaken);
    assert!(
        error.message.contains("wildcard Route `api.a.test`"),
        "{error}"
    );
    assert_eq!(
        registry.refused(BOB, &wildcard("tenant.api.a.test")),
        ErrorCode::NameTaken
    );
    let forced = Registration {
        override_owner: true,
        ..covered.clone()
    };
    assert_eq!(registry.refused(BOB, &forced), ErrorCode::Forbidden);
    // Two levels below is not covered.
    registry
        .register(BOB, &registration("x.tenant.api.a.test"))
        .unwrap();
    registry.register(ALICE, &covered).unwrap();
    registry
        .register(
            ROOT,
            &Registration {
                override_owner: true,
                ..registration("other.api.a.test")
            },
        )
        .unwrap();
    // Another label of the same user is another Owner, who needs no administrator.
    let labelled = Registration {
        label: Some("ci".into()),
        ..registration("mine.api.a.test")
    };
    assert_eq!(registry.refused(ALICE, &labelled), ErrorCode::NameTaken);
    let labelled = Registration {
        override_owner: true,
        ..labelled
    };
    registry.register(ALICE, &labelled).unwrap();
}

#[test]
fn a_wildcard_route_on_the_name_of_a_zone_yields() {
    let mut registry = Registry::new();
    let zone = Registration {
        wildcard: true,
        ..registration("a.test")
    };
    registry.register(ALICE, &zone).unwrap();
    registry.register(BOB, &registration("api.a.test")).unwrap();
}

#[test]
fn a_user_who_is_no_administrator_holds_at_most_256_routes() {
    let mut registry = Registry::new();
    for number in 0..256 {
        let name = format!("r{number}.a.test");
        registry.register(ALICE, &registration(&name)).unwrap();
    }
    let one_more = registration("more.a.test");
    assert_eq!(registry.refused(ALICE, &one_more), ErrorCode::Forbidden);
    // An update, another user, and an administrator are not held back.
    let update = Registration::new("r0.a.test", upstream("localhost", 4000));
    registry.register(ALICE, &update).unwrap();
    registry.register(BOB, &one_more).unwrap();
    registry
        .register(ADMIN_ALICE, &registration("admin.a.test"))
        .unwrap();
}
