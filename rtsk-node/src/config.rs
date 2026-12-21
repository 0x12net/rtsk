//! Strict YAML settings and selection of addresses to publish.
use crate::{keys, mqtt};
use serde::Deserialize;
use std::{
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Log {
    pub level: String,
    pub format: String,
}
impl Default for Log {
    fn default() -> Self {
        Self {
            level: "info".into(),
            format: "text".into(),
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "key")]
    pub key: PathBuf,
    #[serde(default = "data")]
    pub data: PathBuf,
    #[serde(default)]
    pub bootstrap: Vec<SocketAddr>,
    #[serde(default = "listen")]
    pub listen: Vec<SocketAddr>,
    #[serde(default)]
    pub advertise: Vec<SocketAddr>,
    /// Removed: every datagram is authenticated; named only to refuse it.
    #[serde(default, deserialize_with = "present")]
    plain_network: bool,
    #[serde(default = "period", deserialize_with = "duration")]
    pub snapshot_period: Duration,
    #[serde(default)]
    pub mqtt: mqtt::Config,
    #[serde(default)]
    pub log: Log,
}
fn key() -> PathBuf {
    "node.key".into()
}
fn data() -> PathBuf {
    "data".into()
}
fn listen() -> Vec<SocketAddr> {
    vec!["[::]:7400".parse().unwrap()]
}
fn period() -> Duration {
    Duration::from_secs(300)
}
fn duration<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Duration, D::Error> {
    let s = String::deserialize(d)?;
    let n = s
        .strip_suffix('s')
        .and_then(|s| s.parse().ok())
        .or_else(|| s.strip_suffix('m')?.parse::<u64>().ok()?.checked_mul(60))
        .or_else(|| s.strip_suffix('h')?.parse::<u64>().ok()?.checked_mul(3600));
    n.filter(|n| *n > 0 && *n <= u32::MAX as u64)
        .map(Duration::from_secs)
        .ok_or_else(|| serde::de::Error::custom("expected positive duration in s, m or h"))
}
/// True for any value, null included: naming the setting is enough.
fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    serde::de::IgnoredAny::deserialize(d)?;
    Ok(true)
}
/// An interface address a wildcard listener publishes: not loopback, not
/// link-local.
fn publishable(ip: IpAddr) -> bool {
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !match ip {
            IpAddr::V4(x) => x.is_link_local(),
            IpAddr::V6(x) => x.is_unicast_link_local(),
        }
}
impl Config {
    pub fn dual_stack(&self, addr: SocketAddr) -> bool {
        addr.is_ipv6()
            && addr.ip().is_unspecified()
            && !self
                .listen
                .iter()
                .any(|a| a.is_ipv4() && a.port() == addr.port())
    }
    fn accepts_family(&self, addr: SocketAddr, ip: IpAddr) -> bool {
        addr.is_ipv4() == ip.is_ipv4() || self.dual_stack(addr)
    }
    pub fn addrs(&self) -> Result<Vec<SocketAddr>, String> {
        if !self.advertise.is_empty() {
            return Ok(self.advertise.clone());
        }
        let mut out = vec![];
        for a in &self.listen {
            if !a.ip().is_unspecified() {
                out.push(*a);
                continue;
            }
            for i in if_addrs::get_if_addrs().map_err(|e| e.to_string())? {
                let ip = i.ip();
                if self.accepts_family(*a, ip) && publishable(ip) {
                    out.push(SocketAddr::new(ip, a.port()));
                }
            }
        }
        if out.is_empty() {
            return Err("no address to advertise".into());
        }
        Ok(out)
    }
}
fn parse(bytes: &[u8]) -> Result<Config, String> {
    if bytes.len() > 1024 * 1024 {
        return Err("config too large".into());
    }
    let c: Config = serde_path_to_error::deserialize(yaml_serde::Deserializer::from_slice(bytes))
        .map_err(|e| e.to_string())?;
    if c.plain_network {
        return Err(
            "plain_network was removed: rtsk authenticates every datagram, remove the setting"
                .into(),
        );
    }
    if c.listen.is_empty() {
        return Err("listen is empty".into());
    }
    if c.bootstrap
        .iter()
        .chain(&c.advertise)
        .any(|a| a.ip().is_unspecified())
    {
        return Err("unspecified bootstrap or advertise".into());
    }
    if !matches!(c.log.level.as_str(), "debug" | "info" | "warn" | "error")
        || !matches!(c.log.format.as_str(), "text" | "json")
    {
        return Err("invalid log settings".into());
    }
    c.mqtt.validate()?;
    Ok(c)
}
pub fn load(p: &Path) -> Result<Config, String> {
    let c = parse(&keys::limited(p, 1024 * 1024)?).map_err(|e| format!("{}: {e}", p.display()))?;
    keys::read(&c.key)?;
    Ok(c)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wildcard_matches_socket_families() {
        let mut c: Config = serde_json::from_str("{}").unwrap();
        let wildcard = c.listen[0];
        let v4 = "10.0.0.1".parse().unwrap();
        assert!(c.accepts_family(wildcard, v4));
        c.listen.push("127.0.0.1:7400".parse().unwrap());
        assert!(!c.accepts_family(wildcard, v4));
        assert!(c.accepts_family(wildcard, "::1".parse().unwrap()));
    }
    #[test]
    fn strict() {
        let good = "log: {level: info}\n";
        assert!(parse(good.as_bytes()).is_ok());
        for bad in [
            "unknown: true",
            "listen: []",
            "advertise: ['0.0.0.0:1']",
            "snapshot_period: 2d",
            "log: {format: XML}",
            "plain_network: false",
            "plain_network:",
        ] {
            assert!(parse(format!("{good}{bad}").as_bytes()).is_err(), "{bad}");
        }
        let removed = parse(format!("{good}plain_network: true\n").as_bytes());
        assert!(removed.is_err_and(|e| e.starts_with("plain_network was removed")));
        // The datagram size comes from the route MTU.
        let mtu = parse(format!("{good}mtu: 1200\n").as_bytes());
        assert!(mtu.is_err_and(|e| e.contains("unknown field `mtu`")));
        let prefer = parse(format!("{good}prefer: ['10.0.0.0/8']\n").as_bytes());
        assert!(prefer.is_err_and(|e| e.contains("unknown field `prefer`")));
        // The trusted roots live in the trust file only.
        let roots = parse(format!("{good}root_keys: ['{}']\n", "ab".repeat(32)).as_bytes());
        assert!(roots.is_err_and(|e| e.contains("unknown field `root_keys`")));
    }
    #[test]
    fn wildcard_skips_loopback_and_link_local() {
        for ip in [
            "127.0.0.1",
            "169.254.1.1",
            "::1",
            "fe80::1",
            "0.0.0.0",
            "::",
        ] {
            assert!(!publishable(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["10.0.0.1", "192.0.2.1", "fd00::1", "2001:db8::1"] {
            assert!(publishable(ip.parse().unwrap()), "{ip}");
        }
    }
    proptest::proptest! {#[test]fn arbitrary(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(),0..4096)){let _=parse(&bytes);}}
}
