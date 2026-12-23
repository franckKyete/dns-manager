//! `config.toml` as an administrator writes it.

use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::time::Duration;

use dns_manager_core::config::{self, Config, ConfigError, LogLevel, Upstreams};
use dns_manager_core::domain::zone::TlsMode;
use dns_manager_core::error::{DaemonError, ErrorCode};

fn rejection(text: &str) -> String {
    config::parse(text)
        .expect_err("the configuration is rejected")
        .to_string()
}

#[test]
fn an_empty_file_gives_the_defaults() {
    let config = config::parse("").unwrap();
    assert_eq!(config, Config::default());
    assert_eq!(config.network.debounce_interval, Duration::from_secs(2));
    assert_eq!(config.network.exclude_interfaces.len(), 8);
    assert_eq!(config.dns.record_ttl, 30);
    assert_eq!(config.access.admin_group, "wheel");
    assert!(config.zones.is_empty());
}

#[test]
fn the_packaged_file_spells_out_the_defaults() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/config.toml");
    assert_eq!(config::load(&path).unwrap(), Config::default());
}

#[test]
fn every_section_can_be_overridden() {
    let config = config::parse(
        r#"
        [daemon]
        log_level = "debug"
        [network]
        advertised_address = "192.168.1.42"
        advertised_interface = "enp3s0"
        include_interfaces = ["br-lan"]
        exclude_interfaces = []
        debounce_interval = "500ms"
        min_apply_interval = "2s"
        safety_poll_interval = "1m"
        [dns]
        upstreams = ["10.0.0.1", "2606:4700:4700::1111"]
        record_ttl = 5
        [lifecycle]
        audit_interval = "60s"
        apply_timeout = "3s"
        [access]
        socket_group = "devs"
        admin_group = "admins"
        [[zones]]
        name = "MyApp.Test"
        [[zones]]
        name = "plain.test"
        tls = "http-only"
        "#,
    )
    .unwrap();

    assert_eq!(config.daemon.log_level, LogLevel::Debug);
    assert_eq!(
        config.network.advertised_address,
        Some(Ipv4Addr::new(192, 168, 1, 42))
    );
    assert_eq!(
        config.network.advertised_interface.as_deref(),
        Some("enp3s0")
    );
    assert_eq!(config.network.include_interfaces, ["br-lan"]);
    assert!(config.network.exclude_interfaces.is_empty());
    assert_eq!(config.network.debounce_interval, Duration::from_millis(500));
    assert_eq!(config.network.min_apply_interval, Duration::from_secs(2));
    assert_eq!(config.network.safety_poll_interval, Duration::from_secs(60));
    let servers: [IpAddr; 2] = [
        "10.0.0.1".parse().unwrap(),
        "2606:4700:4700::1111".parse().unwrap(),
    ];
    assert_eq!(config.dns.upstreams, Upstreams::Servers(servers.to_vec()));
    assert_eq!(config.dns.record_ttl, 5);
    assert_eq!(config.lifecycle.audit_interval, Duration::from_secs(60));
    assert_eq!(config.lifecycle.apply_timeout, Duration::from_secs(3));
    assert_eq!(config.access.socket_group, "devs");
    assert_eq!(config.access.admin_group, "admins");
    assert_eq!(config.zones[0].name.as_str(), "myapp.test");
    assert_eq!(config.zones[0].tls, TlsMode::Internal);
    assert_eq!(config.zones[1].tls, TlsMode::HttpOnly);
}

#[test]
fn upstreams_can_be_inherited() {
    let config = config::parse("dns.upstreams = \"inherit\"").unwrap();
    assert_eq!(config.dns.upstreams, Upstreams::Inherit);
}

#[test]
fn a_rejected_value_is_reported_under_its_key() {
    for (text, key) in [
        ("[[zones]]\nname = \"bad_name.test\"", "zones[0].name: "),
        ("[[zones]]\nname = \"test\"", "zones[0].name: "),
        (
            "[[zones]]\nname = \"a.test\"\n[[zones]]\nname = \"A.test\"",
            "zones[1].name: ",
        ),
        (
            "[[zones]]\nname = \"a.test\"\ntls = \"maybe\"",
            "zones[0].tls: ",
        ),
        (
            "[[zones]]\ntls = \"internal\"",
            "zones[0]: missing field `name`",
        ),
        ("daemon.log_level = \"loud\"", "daemon.log_level: "),
        (
            "network.advertised_address = \"fe80::1\"",
            "network.advertised_address: ",
        ),
        (
            "network.advertised_address = \"0.0.0.0\"",
            "network.advertised_address: ",
        ),
        (
            "network.advertised_address = \"224.0.0.1\"",
            "network.advertised_address: ",
        ),
        (
            "network.advertised_address = \"255.255.255.255\"",
            "network.advertised_address: ",
        ),
        (
            "network.advertised_interface = \"eth0/../x\"",
            "network.advertised_interface: ",
        ),
        (
            "network.advertised_interface = \"much-too-long-name\"",
            "network.advertised_interface: ",
        ),
        (
            "network.include_interfaces = [\"\"]",
            "network.include_interfaces[0]: ",
        ),
        (
            "network.exclude_interfaces = [\"a*\", \"[\"]",
            "network.exclude_interfaces[1]: ",
        ),
        (
            "network.debounce_interval = \"soon\"",
            "network.debounce_interval: ",
        ),
        (
            "network.debounce_interval = 2",
            "network.debounce_interval: ",
        ),
        (
            "network.debounce_interval = \"11s\"",
            "network.debounce_interval: ",
        ),
        (
            "network.min_apply_interval = \"0s\"",
            "network.min_apply_interval: ",
        ),
        (
            "network.safety_poll_interval = \"0s\"",
            "network.safety_poll_interval: ",
        ),
        ("dns.upstreams = []", "dns.upstreams: "),
        ("dns.upstreams = \"auto\"", "dns.upstreams: "),
        ("dns.upstreams = 1", "dns.upstreams: "),
        (
            "dns.upstreams = [\"1.1.1.1\", \"dns.test\"]",
            "dns.upstreams[1]: ",
        ),
        ("dns.upstreams = [\"127.0.0.1\"]", "dns.upstreams[0]: "),
        ("dns.upstreams = [\"::1\"]", "dns.upstreams[0]: "),
        ("dns.upstreams = [\"0.0.0.0\"]", "dns.upstreams[0]: "),
        ("dns.record_ttl = -1", "dns.record_ttl: "),
        ("dns.record_ttl = 4294967295", "dns.record_ttl: "),
        (
            "lifecycle.audit_interval = \"0s\"",
            "lifecycle.audit_interval: ",
        ),
        (
            "lifecycle.apply_timeout = \"0s\"",
            "lifecycle.apply_timeout: ",
        ),
        ("access.socket_group = \"\"", "access.socket_group: "),
        ("access.admin_group = \"no spaces\"", "access.admin_group: "),
        ("dns.record_tll = 5", "dns.record_tll: unknown field"),
        ("surprise = 5", "surprise: unknown field"),
    ] {
        let message = rejection(text);
        assert!(message.starts_with(key), "{text:?} gave {message:?}");
    }
}

#[test]
fn oversized_values_are_rejected() {
    let glob = "[!a]".repeat(17);
    let message = rejection(&format!("network.include_interfaces = [\"{glob}\"]"));
    assert!(
        message.starts_with("network.include_interfaces[0]: "),
        "{message}"
    );

    // 247 characters: a valid hostname, but `status.<zone>` would not be one.
    let zone = format!("{}{}", "abcdefg.".repeat(30), "abcdefg");
    let message = rejection(&format!("[[zones]]\nname = \"{zone}\""));
    assert!(message.starts_with("zones[0].name: "), "{message}");
}

#[test]
fn every_validation_problem_is_reported_at_once() {
    let message = rejection("dns.upstreams = []\nlifecycle.audit_interval = \"0s\"");
    assert_eq!(message.lines().count(), 2, "{message}");
}

#[test]
fn malformed_toml_is_located() {
    let message = rejection("[dns\n");
    assert!(message.contains("line 1"), "{message}");
}

#[test]
fn a_missing_file_is_named() {
    let error = config::load(Path::new("/nonexistent/config.toml")).unwrap_err();
    assert!(matches!(error, ConfigError::Read { .. }));
    let error = DaemonError::from(error);
    assert_eq!(error.code, ErrorCode::InvalidConfig);
    assert!(error.message.contains("/nonexistent/config.toml"));
}
