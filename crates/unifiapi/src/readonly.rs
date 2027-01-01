// SPDX-License-Identifier: GPL-2.0-or-later

use base::{bail, err, json, Dur, Error, Result};
use http::{Dial, Roots};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};

pub struct Client {
    base: String,
    key: String,
    http: http::Client,
}

pub fn key_from_secrets() -> Result<String> {
    let var = |name| std::env::var(name).unwrap_or_default();
    key_from(&var("UNIFI_API_KEY"), &var("UNIFI_API_KEY_FILE"))
}

fn key_from(key: &str, path: &str) -> Result<String> {
    if !key.is_empty() {
        return Ok(key.into());
    }
    if path.is_empty() {
        bail!("UNIFI_API_KEY not set (set it, or UNIFI_API_KEY_FILE to a file holding UNIFI_API_KEY=...)")
    }
    let file = File::open(path).map_err(|e| Error::io("open", path, &e))?;
    read_key(BufReader::new(file), path)
}

// The file is data, never sourced. A line has a limit, so a wrong file is not
// read into memory.
fn read_key(mut reader: impl BufRead, path: &str) -> Result<String> {
    const LINE: u64 = 64 << 10;
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = reader.by_ref().take(LINE).read_until(b'\n', &mut buf)?;
        if n == 0 {
            break;
        }
        if u64::try_from(n) == Ok(LINE) && !buf.ends_with(b"\n") {
            bail!("bufio.Scanner: token too long")
        }
        let text = String::from_utf8_lossy(&buf);
        let line = text.trim();
        let line = line.strip_prefix("export ").unwrap_or(line);
        if let Some(value) = line.strip_prefix("UNIFI_API_KEY=") {
            return Ok(value.trim_matches(['"', '\'']).into());
        }
    }
    bail!("UNIFI_API_KEY not found in {path}")
}

impl Client {
    pub fn new(console_host: &str, site: &str, key: &str, ca_file: &str) -> Result<Self> {
        Self::with_dial(console_host, site, key, ca_file, Box::new(http::dial))
    }

    fn with_dial(host: &str, site: &str, key: &str, ca_file: &str, dial: Dial) -> Result<Self> {
        let roots = if ca_file.is_empty() {
            Roots::system()
        } else {
            let pem = std::fs::read(ca_file)
                .map_err(|e| Error::io("open", ca_file, &e).context("read console CA bundle"))?;
            Roots::from_pem(&pem)
                .ok_or_else(|| err!("console CA bundle {ca_file} contains no certificates"))?
        };
        let mut http = http::Client::new(Dur::secs(10), dial, roots);
        // Never forward the key to another origin or downgrade to HTTP.
        http.redirects = false;
        Ok(Self { base: format!("https://{host}/proxy/network/api/s/{site}"), key: key.into(), http })
    }

    // The only request this package can make.
    fn get<T: json::FromJson>(&self, path: &str) -> Result<(Dur, Vec<T>)> {
        let response =
            self.http.get(&format!("{}{path}", self.base), &[("X-API-KEY", &self.key)], 32 << 20)?;
        if let Some(e) = response.body_err {
            return Err(e);
        }
        if response.status != 200 {
            bail!("GET {path}: HTTP {}", response.status)
        }
        Ok((response.latency, rows(&response.body)?))
    }

    pub fn health(&self) -> Result<Health> {
        let (latency, sys) = self.get::<System>("/stat/sysinfo")?;
        let System { version, uptime } = sys.into_iter().next().unwrap_or_default();
        let devices = self.devices()?.len();
        let (_, status) = self.get::<Status>("/stat/health")?;
        let ok = status.into_iter().map(|s| (s.subsystem, s.status == "ok")).collect();
        Ok(Health { latency, version, uptime, devices, ok })
    }

    pub fn devices(&self) -> Result<Vec<Device>> {
        Ok(self.get("/stat/device")?.1)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Health {
    pub latency: Dur,
    pub version: String,
    pub uptime: i64,
    pub devices: usize,
    pub ok: BTreeMap<String, bool>,
}

impl Health {
    pub fn lost(&self, h0: &Health) -> Vec<String> {
        h0.ok
            .iter()
            .filter(|(k, was_ok)| **was_ok && self.ok.get(*k) != Some(&true))
            .map(|(k, _)| k.clone())
            .collect()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Device {
    pub mac: String,
    pub model: String,
    pub r#type: String,
    pub name: String,
    pub state: i64,
    pub adopted: bool,
    pub ip: String,
    pub version: String,
}

#[derive(Default)]
struct System {
    version: String,
    uptime: i64,
}
#[derive(Default)]
struct Status {
    subsystem: String,
    status: String,
}

impl json::FromJson for System {
    fn read(&mut self, row: &json::Field<'_>) -> Result<()> {
        for f in row.object()? {
            match f.name.to_ascii_lowercase().as_str() {
                "version" => f.set(&mut self.version)?,
                "uptime" => f.set(&mut self.uptime)?,
                _ => {}
            }
        }
        Ok(())
    }
}

impl json::FromJson for Status {
    fn read(&mut self, row: &json::Field<'_>) -> Result<()> {
        for f in row.object()? {
            match f.name.to_ascii_lowercase().as_str() {
                "subsystem" => f.set(&mut self.subsystem)?,
                "status" => f.set(&mut self.status)?,
                _ => {}
            }
        }
        Ok(())
    }
}

impl json::FromJson for Device {
    fn read(&mut self, row: &json::Field<'_>) -> Result<()> {
        for f in row.object()? {
            match f.name.to_ascii_lowercase().as_str() {
                "mac" => f.set(&mut self.mac)?,
                "model" => f.set(&mut self.model)?,
                "type" => f.set(&mut self.r#type)?,
                "name" => f.set(&mut self.name)?,
                "state" => f.set(&mut self.state)?,
                "adopted" => f.set(&mut self.adopted)?,
                "ip" => f.set(&mut self.ip)?,
                "version" => f.set(&mut self.version)?,
                _ => {}
            }
        }
        Ok(())
    }
}

// Read only fields the checks need. In particular a device's full
// configuration and radio statistics need not be materialized as JSON trees.
fn rows<T: json::FromJson>(body: &[u8]) -> Result<Vec<T>> {
    let mut out = Vec::new();
    for f in json::object(&json::repair(body), "Response")? {
        if f.is("data") {
            if f.raw == "null" {
                out.clear();
            } else {
                f.set(&mut out)?;
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
#[path = "readonly_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "robust_tests.rs"]
mod robust_tests;
