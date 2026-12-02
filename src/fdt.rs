//! Minimal flattened device tree (FDT / DTB) reader and writer.
//!
//! The reader is defensive: every offset is bounds checked and malformed
//! input yields an error instead of a panic. The writer exists so tests (and
//! users) can synthesize small DTBs and FIT images without external tools.

use anyhow::{Result, anyhow, bail};
use std::collections::HashMap;

pub const FDT_MAGIC: u32 = 0xd00d_feed;
const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_NOP: u32 = 4;
const FDT_END: u32 = 9;
const MAX_DEPTH: usize = 64;

/// A device tree node with its properties (in file order) and children.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Node {
    pub name: String,
    pub props: Vec<(String, Vec<u8>)>,
    pub children: Vec<Node>,
    /// Labels attached in DTS source (empty for binary input).
    pub labels: Vec<String>,
}

impl Node {
    pub fn new(name: impl Into<String>) -> Self {
        Node {
            name: name.into(),
            ..Default::default()
        }
    }

    /// Builder helper: add a raw property.
    pub fn prop(mut self, name: &str, value: impl Into<Vec<u8>>) -> Self {
        self.set_prop(name, value.into());
        self
    }

    /// Builder helper: add a NUL-terminated string property.
    pub fn prop_str(self, name: &str, value: &str) -> Self {
        let mut v = value.as_bytes().to_vec();
        v.push(0);
        self.prop(name, v)
    }

    /// Builder helper: add a string-list property.
    pub fn prop_strs(self, name: &str, values: &[&str]) -> Self {
        let mut v = Vec::new();
        for s in values {
            v.extend_from_slice(s.as_bytes());
            v.push(0);
        }
        self.prop(name, v)
    }

    /// Builder helper: add a big-endian u32 property.
    pub fn prop_u32(self, name: &str, value: u32) -> Self {
        self.prop(name, value.to_be_bytes().to_vec())
    }

    /// Builder helper: add a child node.
    pub fn child(mut self, child: Node) -> Self {
        self.children.push(child);
        self
    }

    pub fn set_prop(&mut self, name: &str, value: Vec<u8>) {
        if let Some(p) = self.props.iter_mut().find(|(n, _)| n == name) {
            p.1 = value;
        } else {
            self.props.push((name.to_string(), value));
        }
    }

    pub fn raw(&self, name: &str) -> Option<&[u8]> {
        self.props
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_slice())
    }

    pub fn has(&self, name: &str) -> bool {
        self.raw(name).is_some()
    }

    /// First string of a string or string-list property.
    pub fn str(&self, name: &str) -> Option<String> {
        self.strs(name).and_then(|v| v.into_iter().next())
    }

    /// All strings of a string-list property.
    pub fn strs(&self, name: &str) -> Option<Vec<String>> {
        let raw = self.raw(name)?;
        let raw = raw.strip_suffix(&[0]).unwrap_or(raw);
        if raw.is_empty() {
            return Some(Vec::new());
        }
        Some(
            raw.split(|b| *b == 0)
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .collect(),
        )
    }

    pub fn u32(&self, name: &str) -> Option<u32> {
        let raw = self.raw(name)?;
        let b: [u8; 4] = raw.get(..4)?.try_into().ok()?;
        Some(u32::from_be_bytes(b))
    }

    pub fn child_named(&self, name: &str) -> Option<&Node> {
        self.children.iter().find(|c| c.name == name)
    }

    /// Look up a node by absolute path like `/images/kernel`.
    pub fn find(&self, path: &str) -> Option<&Node> {
        let mut cur = self;
        for part in path.split('/').filter(|p| !p.is_empty()) {
            cur = cur.child_named(part)?;
        }
        Some(cur)
    }

    /// Node name without the unit address.
    pub fn base_name(&self) -> &str {
        self.name.split('@').next().unwrap_or(&self.name)
    }

    /// Visit every node depth-first together with its absolute path.
    pub fn walk<'a>(&'a self, f: &mut dyn FnMut(&str, &'a Node)) {
        fn go<'a>(n: &'a Node, path: &str, f: &mut dyn FnMut(&str, &'a Node)) {
            f(path, n);
            for c in &n.children {
                let p = if path == "/" {
                    format!("/{}", c.name)
                } else {
                    format!("{path}/{}", c.name)
                };
                go(c, &p, f);
            }
        }
        go(self, "/", f);
    }
}

fn be32(data: &[u8], off: usize) -> Result<u32> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| anyhow!("offset overflow"))?;
    let b: [u8; 4] = data
        .get(off..end)
        .ok_or_else(|| anyhow!("truncated FDT at offset {off:#x}"))?
        .try_into()?;
    Ok(u32::from_be_bytes(b))
}

fn align4(v: usize) -> usize {
    (v + 3) & !3
}

/// Returns true if `data` starts with the FDT magic.
pub fn is_fdt(data: &[u8]) -> bool {
    data.len() >= 40 && be32(data, 0).ok() == Some(FDT_MAGIC)
}

/// Parse a DTB / FIT blob into a node tree.
pub fn parse(data: &[u8]) -> Result<Node> {
    if be32(data, 0)? != FDT_MAGIC {
        bail!("not a flattened device tree (bad magic)");
    }
    let total = be32(data, 4)? as usize;
    if total > data.len() {
        bail!(
            "FDT header claims {total} bytes but only {} available",
            data.len()
        );
    }
    let data = &data[..total];
    let off_struct = be32(data, 8)? as usize;
    let off_strings = be32(data, 12)? as usize;
    let version = be32(data, 20)?;
    if version < 16 {
        bail!("unsupported FDT version {version}");
    }
    let strings = data
        .get(off_strings..)
        .ok_or_else(|| anyhow!("strings block out of range"))?;

    let mut pos = off_struct;
    let mut stack: Vec<Node> = Vec::new();
    let mut root: Option<Node> = None;

    loop {
        let tok = be32(data, pos)?;
        pos += 4;
        match tok {
            FDT_BEGIN_NODE => {
                let rest = data
                    .get(pos..)
                    .ok_or_else(|| anyhow!("node name out of range"))?;
                let nul = rest
                    .iter()
                    .position(|b| *b == 0)
                    .ok_or_else(|| anyhow!("unterminated node name"))?;
                let name = String::from_utf8_lossy(&rest[..nul]).into_owned();
                pos = align4(pos + nul + 1);
                if stack.len() >= MAX_DEPTH {
                    bail!("FDT nesting too deep");
                }
                if root.is_some() {
                    bail!("multiple root nodes");
                }
                stack.push(Node::new(name));
            }
            FDT_END_NODE => {
                let node = stack.pop().ok_or_else(|| anyhow!("unbalanced END_NODE"))?;
                match stack.last_mut() {
                    Some(parent) => parent.children.push(node),
                    None => root = Some(node),
                }
            }
            FDT_PROP => {
                let len = be32(data, pos)? as usize;
                let nameoff = be32(data, pos + 4)? as usize;
                pos += 8;
                let end = pos
                    .checked_add(len)
                    .ok_or_else(|| anyhow!("property length overflow"))?;
                let value = data
                    .get(pos..end)
                    .ok_or_else(|| anyhow!("property value out of range"))?
                    .to_vec();
                pos = align4(end);
                let name_bytes = strings
                    .get(nameoff..)
                    .ok_or_else(|| anyhow!("property name offset out of range"))?;
                let nul = name_bytes
                    .iter()
                    .position(|b| *b == 0)
                    .ok_or_else(|| anyhow!("unterminated property name"))?;
                let name = String::from_utf8_lossy(&name_bytes[..nul]).into_owned();
                let node = stack
                    .last_mut()
                    .ok_or_else(|| anyhow!("property outside of a node"))?;
                node.props.push((name, value));
            }
            FDT_NOP => {}
            FDT_END => break,
            other => bail!("unknown FDT token {other:#x} at offset {:#x}", pos - 4),
        }
    }
    if !stack.is_empty() {
        bail!("FDT ended inside a node");
    }
    let mut root = root.ok_or_else(|| anyhow!("FDT has no root node"))?;
    root.name = "/".to_string();
    Ok(root)
}

/// Serialize a node tree to a version 17 DTB.
pub fn write(root: &Node) -> Vec<u8> {
    let mut strct: Vec<u8> = Vec::new();
    let mut strings: Vec<u8> = Vec::new();
    let mut string_offsets: HashMap<String, u32> = HashMap::new();

    fn pad(v: &mut Vec<u8>) {
        while !v.len().is_multiple_of(4) {
            v.push(0);
        }
    }

    fn emit(
        n: &Node,
        is_root: bool,
        strct: &mut Vec<u8>,
        strings: &mut Vec<u8>,
        offs: &mut HashMap<String, u32>,
    ) {
        strct.extend_from_slice(&FDT_BEGIN_NODE.to_be_bytes());
        if !is_root {
            strct.extend_from_slice(n.name.as_bytes());
        }
        strct.push(0);
        pad(strct);
        for (name, value) in &n.props {
            let off = *offs.entry(name.clone()).or_insert_with(|| {
                let o = strings.len() as u32;
                strings.extend_from_slice(name.as_bytes());
                strings.push(0);
                o
            });
            strct.extend_from_slice(&FDT_PROP.to_be_bytes());
            strct.extend_from_slice(&(value.len() as u32).to_be_bytes());
            strct.extend_from_slice(&off.to_be_bytes());
            strct.extend_from_slice(value);
            pad(strct);
        }
        for c in &n.children {
            emit(c, false, strct, strings, offs);
        }
        strct.extend_from_slice(&FDT_END_NODE.to_be_bytes());
    }

    emit(root, true, &mut strct, &mut strings, &mut string_offsets);
    strct.extend_from_slice(&FDT_END.to_be_bytes());

    let header_len = 40usize;
    let rsvmap_len = 16usize; // single terminating entry
    let off_rsvmap = header_len;
    let off_struct = off_rsvmap + rsvmap_len;
    let off_strings = off_struct + strct.len();
    let total = off_strings + strings.len();

    let mut out = Vec::with_capacity(total);
    for v in [
        FDT_MAGIC,
        total as u32,
        off_struct as u32,
        off_strings as u32,
        off_rsvmap as u32,
        17,
        16,
        0,
        strings.len() as u32,
        strct.len() as u32,
    ] {
        out.extend_from_slice(&v.to_be_bytes());
    }
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&strct);
    out.extend_from_slice(&strings);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Node {
        Node::new("/")
            .prop_str("compatible", "acme,board")
            .child(
                Node::new("serial@1000")
                    .prop_str("status", "okay")
                    .prop_u32("reg", 0x1000),
            )
            .child(Node::new("chosen").prop_strs("list", &["a", "bc"]))
    }

    #[test]
    fn roundtrip_preserves_tree() {
        let tree = sample();
        let blob = write(&tree);
        assert!(is_fdt(&blob));
        let parsed = parse(&blob).unwrap();
        assert_eq!(parsed, tree);
        let serial = parsed.find("/serial@1000").unwrap();
        assert_eq!(serial.u32("reg"), Some(0x1000));
        assert_eq!(serial.str("status").as_deref(), Some("okay"));
        assert_eq!(serial.base_name(), "serial");
        assert_eq!(
            parsed.find("/chosen").unwrap().strs("list").unwrap(),
            vec!["a", "bc"]
        );
    }

    #[test]
    fn truncated_blob_is_an_error_not_a_panic() {
        let blob = write(&sample());
        for cut in [0, 8, 39, 41, 60, blob.len() - 1] {
            let mut b = blob[..cut].to_vec();
            if b.len() >= 8 {
                // keep header consistent with the truncated length
                b[4..8].copy_from_slice(&(cut as u32).to_be_bytes());
            }
            assert!(parse(&b).is_err(), "cut at {cut} should fail");
        }
    }

    #[test]
    fn garbage_tokens_are_rejected() {
        let mut blob = write(&sample());
        let off_struct = u32::from_be_bytes(blob[8..12].try_into().unwrap()) as usize;
        blob[off_struct..off_struct + 4].copy_from_slice(&0x77u32.to_be_bytes());
        assert!(parse(&blob).is_err());
    }

    #[test]
    fn walk_reports_paths() {
        let tree = sample();
        let mut paths = Vec::new();
        tree.walk(&mut |p, _| paths.push(p.to_string()));
        assert_eq!(paths, vec!["/", "/serial@1000", "/chosen"]);
    }
}
