// SPDX-License-Identifier: GPL-2.0-or-later

use base::{bail, Error, Result};
use std::io::Read;
use std::path::Path;

/// The largest body the inform decoder will decompress. Never authorize a
/// login or plan against only the beginning of a file.
pub fn read_settings(path: &Path) -> Result<Vec<u8>> {
    const LIMIT: u64 = 40 << 20;
    let f = std::fs::File::open(path).map_err(|e| Error::io("open", path, &e))?;
    let mut bytes = Vec::new();
    f.take(LIMIT + 1).read_to_end(&mut bytes).map_err(|e| Error::io("read", path, &e))?;
    if bytes.len() as u64 > LIMIT {
        bail!("read {}: file too large", path.display());
    }
    Ok(bytes)
}
