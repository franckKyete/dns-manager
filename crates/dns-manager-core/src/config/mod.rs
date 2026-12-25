//! The `config.toml` model, loader, and validation.

mod load;
mod model;
mod validate;

pub use load::{ConfigError, Problem, load, parse};
pub use model::{
    AccessConfig, Config, DaemonConfig, DnsConfig, LifecycleConfig, LogLevel, NetworkConfig,
    Upstreams, ZoneConfig,
};
pub(crate) use validate::MAX_ZONE_NAME;
