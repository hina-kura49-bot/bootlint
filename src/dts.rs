//! Best-effort device tree source (.dts / .its) parser.
//!
//! Supports the subset needed for auditing: nodes, labels, string / cell /
//! byte-string properties, `&label { ... }` overlays and comments. Preprocessor
//! macros are not expanded: unknown identifiers inside `< >` become 0, and
//! `/incbin/` data becomes empty. `#include` lines are ignored.

use crate::fdt::Node;
use anyhow::{Result, anyhow, bail};

struct Parser<'a> {
    s: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn err(&self, msg: &str) -> anyhow::Error {
        let line = self.s[..self.pos.min(self.s.len())]
            .iter()
            .filter(|b| **b == b'\n')
            .count()
            + 1;
        anyhow!("DTS parse error at line {line}: {msg}")
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        loop {
            match self.peek() {
                Some(c) if c.is_ascii_whitespace() => self.pos += 1,
                Some(b'/') if self.s.get(self.pos + 1) == Some(&b'/') => {
                    while let Some(c) = self.peek() {
                        if c == b'\n' {
                            break;
                        }
                        self.pos += 1;
                    }
                }
                Some(b'/') if self.s.get(self.pos + 1) == Some(&b'*') => {
                    self.pos += 2;
                    while self.pos < self.s.len() && !self.s[self.pos..].starts_with(b"*/") {
                        self.pos += 1;
                    }
                    self.pos = (self.pos + 2).min(self.s.len());
                }
                // Preprocessor lines (#include, #define, #if...) but not
                // properties such as #address-cells, which never start a line
                // followed by a letter-only directive and a space.
                Some(b'#') if self.at_line_start() && self.is_directive() => {
                    while let Some(c) = self.peek() {
                        if c == b'\n' {
                            break;
                        }
                        self.pos += 1;
                    }
                }
                _ => break,
            }
        }
    }

    fn at_line_start(&self) -> bool {
        let mut i = self.pos;
        while i > 0 {
            i -= 1;
            match self.s[i] {
                b'\n' => return true,
                b' ' | b'\t' => continue,
                _ => return false,
            }
        }
        true
    }

    fn is_directive(&self) -> bool {
        let rest = &self.s[self.pos + 1..];
        [
            "include", "define", "undef", "if", "ifdef", "ifndef", "else", "elif", "endif",
            "pragma", "error",
        ]
        .iter()
        .any(|d| {
            rest.starts_with(d.as_bytes())
                && rest
                    .get(d.len())
                    .is_none_or(|c| c.is_ascii_whitespace() || *c == b'<' || *c == b'"')
        })
    }

    fn eat(&mut self, c: u8) -> bool {
        self.skip_ws();
        if self.peek() == Some(c) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, c: u8) -> Result<()> {
        if self.eat(c) {
            Ok(())
        } else {
            Err(self.err(&format!("expected '{}'", c as char)))
        }
    }

    fn is_name_char(c: u8) -> bool {
        c.is_ascii_alphanumeric() || b",._+-?#@".contains(&c)
    }

    fn word(&mut self) -> String {
        self.skip_ws();
        let start = self.pos;
        while let Some(c) = self.peek() {
            if Self::is_name_char(c) {
                self.pos += 1;
            } else {
                break;
            }
        }
        String::from_utf8_lossy(&self.s[start..self.pos]).into_owned()
    }

    /// Skip a `/keyword/ ... ;` statement.
    fn skip_statement(&mut self) {
        while let Some(c) = self.peek() {
            self.pos += 1;
            if c == b';' {
                break;
            }
        }
    }

    fn directive(&mut self) -> Option<String> {
        self.skip_ws();
        if self.peek() != Some(b'/') {
            return None;
        }
        let rest = &self.s[self.pos + 1..];
        let end = rest.iter().position(|c| *c == b'/')?;
        let kw = &rest[..end];
        if kw.is_empty() || !kw.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-') {
            return None;
        }
        let kw = String::from_utf8_lossy(kw).into_owned();
        self.pos += end + 2;
        Some(kw)
    }

    fn parse_file(&mut self) -> Result<Node> {
        let mut root = Node::new("/");
        let mut overlays: Vec<(String, Node)> = Vec::new();
        loop {
            self.skip_ws();
            if self.peek().is_none() {
                break;
            }
            let save = self.pos;
            if let Some(kw) = self.directive() {
                match kw.as_str() {
                    "dts-v1" | "plugin" | "memreserve" | "delete-node" | "omit-if-no-ref" => {
                        self.skip_statement();
                        continue;
                    }
                    "include" => {
                        self.skip_ws();
                        self.string()?;
                        continue;
                    }
                    _ => {
                        self.pos = save;
                    }
                }
            }
            self.skip_ws();
            if self.peek() == Some(b'&') {
                self.pos += 1;
                let label = if self.eat(b'{') {
                    // &{/path} form
                    let start = self.pos;
                    while self.peek().is_some_and(|c| c != b'}') {
                        self.pos += 1;
                    }
                    let p = String::from_utf8_lossy(&self.s[start..self.pos]).into_owned();
                    self.pos += 1;
                    p
                } else {
                    self.word()
                };
                self.expect(b'{')?;
                let mut n = Node::new(label.clone());
                self.parse_body(&mut n, 1)?;
                overlays.push((label, n));
                continue;
            }
            let labels = self.labels();
            if self.eat(b'/') {
                self.expect(b'{')?;
                let mut n = Node::new("/");
                self.parse_body(&mut n, 1)?;
                root.labels.extend(labels);
                merge(&mut root, n);
                continue;
            }
            bail!(self.err("unexpected token at top level"));
        }
        for (label, n) in overlays {
            if label.starts_with('/') {
                if let Some(t) = find_path_mut(&mut root, &label) {
                    merge(t, n);
                }
            } else if let Some(t) = find_label_mut(&mut root, &label) {
                merge(t, n);
            } else {
                // Unresolved reference: keep it so its properties are still audited.
                root.children.push(n);
            }
        }
        Ok(root)
    }

    fn labels(&mut self) -> Vec<String> {
        let mut labels = Vec::new();
        loop {
            self.skip_ws();
            let save = self.pos;
            let w = self.word();
            if !w.is_empty() && self.peek() == Some(b':') {
                self.pos += 1;
                labels.push(w);
            } else {
                self.pos = save;
                break;
            }
        }
        labels
    }

    /// Parse node contents after `{` up to and including `};`.
    fn parse_body(&mut self, node: &mut Node, depth: usize) -> Result<()> {
        if depth > 64 {
            bail!(self.err("nesting too deep"));
        }
        loop {
            self.skip_ws();
            match self.peek() {
                None => bail!(self.err("unexpected end of file inside node")),
                Some(b'}') => {
                    self.pos += 1;
                    self.eat(b';');
                    return Ok(());
                }
                _ => {}
            }
            let save = self.pos;
            if let Some(kw) = self.directive() {
                match kw.as_str() {
                    "delete-property" | "delete-node" | "omit-if-no-ref" => {
                        self.skip_statement();
                        continue;
                    }
                    _ => self.pos = save,
                }
            }
            let labels = self.labels();
            let name = self.word();
            if name.is_empty() {
                bail!(self.err("expected property or node name"));
            }
            self.skip_ws();
            match self.peek() {
                Some(b'{') => {
                    self.pos += 1;
                    let mut child = Node::new(name);
                    child.labels = labels;
                    self.parse_body(&mut child, depth + 1)?;
                    if let Some(existing) = node.children.iter_mut().find(|c| c.name == child.name)
                    {
                        merge(existing, child);
                    } else {
                        node.children.push(child);
                    }
                }
                Some(b';') => {
                    self.pos += 1;
                    node.set_prop(&name, Vec::new());
                }
                Some(b'=') => {
                    self.pos += 1;
                    let value = self.value()?;
                    self.expect(b';')?;
                    node.set_prop(&name, value);
                }
                _ => bail!(self.err(&format!("unexpected character after '{name}'"))),
            }
        }
    }

    fn string(&mut self) -> Result<Vec<u8>> {
        self.skip_ws();
        if self.peek() != Some(b'"') {
            bail!(self.err("expected string"));
        }
        self.pos += 1;
        let mut out = Vec::new();
        loop {
            match self.peek() {
                None => bail!(self.err("unterminated string")),
                Some(b'"') => {
                    self.pos += 1;
                    break;
                }
                Some(b'\\') => {
                    self.pos += 1;
                    let c = self.peek().ok_or_else(|| self.err("bad escape"))?;
                    self.pos += 1;
                    out.push(match c {
                        b'n' => b'\n',
                        b't' => b'\t',
                        b'r' => b'\r',
                        b'0' => 0,
                        other => other,
                    });
                }
                Some(c) => {
                    self.pos += 1;
                    out.push(c);
                }
            }
        }
        Ok(out)
    }

    fn value(&mut self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            self.labels();
            self.skip_ws();
            match self.peek() {
                Some(b'"') => {
                    out.extend(self.string()?);
                    out.push(0);
                }
                Some(b'<') => {
                    self.pos += 1;
                    loop {
                        self.skip_ws();
                        match self.peek() {
                            Some(b'>') => {
                                self.pos += 1;
                                break;
                            }
                            None => bail!(self.err("unterminated cell list")),
                            Some(b'(') => {
                                let mut lvl = 0;
                                while let Some(c) = self.peek() {
                                    self.pos += 1;
                                    if c == b'(' {
                                        lvl += 1;
                                    } else if c == b')' {
                                        lvl -= 1;
                                        if lvl == 0 {
                                            break;
                                        }
                                    }
                                }
                                out.extend_from_slice(&0u32.to_be_bytes());
                            }
                            Some(b'&') => {
                                self.pos += 1;
                                if self.eat(b'{') {
                                    while self.peek().is_some_and(|c| c != b'}') {
                                        self.pos += 1;
                                    }
                                    self.pos += 1;
                                } else {
                                    self.word();
                                }
                                out.extend_from_slice(&0u32.to_be_bytes());
                            }
                            Some(_) => {
                                let w = self.word();
                                if w.is_empty() {
                                    bail!(self.err("bad cell value"));
                                }
                                out.extend_from_slice(&parse_int(&w).unwrap_or(0).to_be_bytes());
                            }
                        }
                    }
                }
                Some(b'[') => {
                    self.pos += 1;
                    let mut hex = String::new();
                    loop {
                        match self.peek() {
                            Some(b']') => {
                                self.pos += 1;
                                break;
                            }
                            None => bail!(self.err("unterminated byte string")),
                            Some(c) => {
                                self.pos += 1;
                                if c.is_ascii_hexdigit() {
                                    hex.push(c as char);
                                }
                            }
                        }
                    }
                    let bytes = hex.as_bytes();
                    for pair in bytes.chunks(2) {
                        let s = std::str::from_utf8(pair).unwrap_or("0");
                        out.push(u8::from_str_radix(s, 16).unwrap_or(0));
                    }
                }
                Some(b'&') => {
                    // path reference: store the label name as a string
                    self.pos += 1;
                    let w = self.word();
                    out.extend_from_slice(w.as_bytes());
                    out.push(0);
                }
                Some(b'/') => {
                    // /incbin/("file") or /bits/ n <...>
                    if let Some(kw) = self.directive() {
                        if kw == "bits" {
                            self.word();
                            continue;
                        }
                        self.skip_ws();
                        if self.eat(b'(') {
                            while self.peek().is_some_and(|c| c != b')') {
                                self.pos += 1;
                            }
                            self.pos += 1;
                        }
                    } else {
                        bail!(self.err("unexpected '/' in value"));
                    }
                }
                _ => bail!(self.err("expected property value")),
            }
            if !self.eat(b',') {
                break;
            }
        }
        Ok(out)
    }
}

fn parse_int(w: &str) -> Option<u32> {
    let w = w.trim_end_matches(['U', 'L', 'u', 'l']);
    if let Some(h) = w.strip_prefix("0x").or_else(|| w.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).ok().map(|v| v as u32)
    } else {
        w.parse::<u64>().ok().map(|v| v as u32)
    }
}

fn merge(dst: &mut Node, src: Node) {
    for (k, v) in src.props {
        dst.set_prop(&k, v);
    }
    dst.labels.extend(src.labels);
    for c in src.children {
        if let Some(e) = dst.children.iter_mut().find(|e| e.name == c.name) {
            merge(e, c);
        } else {
            dst.children.push(c);
        }
    }
}

fn find_label_mut<'a>(n: &'a mut Node, label: &str) -> Option<&'a mut Node> {
    if n.labels.iter().any(|l| l == label) {
        return Some(n);
    }
    for c in n.children.iter_mut() {
        if let Some(f) = find_label_mut(c, label) {
            return Some(f);
        }
    }
    None
}

fn find_path_mut<'a>(n: &'a mut Node, path: &str) -> Option<&'a mut Node> {
    let mut cur = n;
    for part in path.split('/').filter(|p| !p.is_empty()) {
        cur = cur.children.iter_mut().find(|c| c.name == part)?;
    }
    Some(cur)
}

/// Returns true if the text looks like device tree source.
pub fn looks_like_dts(text: &str) -> bool {
    let t = text.trim_start();
    t.starts_with("/dts-v1/")
        || (t.contains("/ {") && (t.contains("compatible") || t.contains("images")))
}

/// Parse DTS text into a node tree.
pub fn parse(text: &str) -> Result<Node> {
    let mut p = Parser {
        s: text.as_bytes(),
        pos: 0,
    };
    p.parse_file()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
/dts-v1/;
#include <dt-bindings/gpio/gpio.h>
/* block comment */
/ {
    #address-cells = <1>;
    compatible = "acme,board", "acme,soc";
    model = "Test \"board\"";
    chosen {
        bootargs = "console=ttyS0,115200 root=/dev/mmcblk0p2";
        stdout-path = &uart0;
    };
    uart0: serial@1000 {
        compatible = "ns16550a";
        reg = <0x1000 0x100>;
        interrupts = <GIC_SPI 5 (4 | 1)>;
        status = "disabled";
    };
    data = [de ad be ef];
    flag;
};

&uart0 {
    status = "okay";
};
"#;

    #[test]
    fn parses_common_constructs() {
        let root = parse(SAMPLE).unwrap();
        assert_eq!(
            root.strs("compatible").unwrap(),
            vec!["acme,board", "acme,soc"]
        );
        assert_eq!(root.str("model").unwrap(), "Test \"board\"");
        assert_eq!(root.u32("#address-cells"), Some(1));
        assert_eq!(root.raw("data").unwrap(), &[0xde, 0xad, 0xbe, 0xef]);
        assert!(root.has("flag"));
        let uart = root.find("/serial@1000").unwrap();
        assert_eq!(uart.str("status").unwrap(), "okay", "overlay applied");
        assert_eq!(uart.raw("reg").unwrap().len(), 8);
        assert_eq!(uart.raw("interrupts").unwrap().len(), 12);
        assert_eq!(
            root.find("/chosen").unwrap().str("stdout-path").unwrap(),
            "uart0"
        );
    }

    #[test]
    fn reports_errors_with_line_numbers() {
        let err = parse("/dts-v1/;\n/ {\n  foo = ;\n};").unwrap_err();
        assert!(err.to_string().contains("line 3"), "{err}");
        assert!(parse("/ { a {").is_err());
    }

    #[test]
    fn detects_dts_text() {
        assert!(looks_like_dts(SAMPLE));
        assert!(!looks_like_dts("bootdelay=3\nbootcmd=run x\n"));
    }
}
