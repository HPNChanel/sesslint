//! Minimal stdlib-only TOML 1.0 parser for `config.rs`.
//!
//! Produces [`OrderedMap<ConfigValue>`] preserving insertion order. Rejects
//! invalid UTF-8, duplicate keys, table redefinitions, and syntax errors.
//! Valid TOML integers outside `i64` become [`ConfigValue::UnboundedInt`].

use std::collections::BTreeSet;
use std::fmt;

use crate::config::ConfigValue;
use crate::profile::OrderedMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TomlError {
    message: String,
}

impl TomlError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for TomlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

pub(crate) fn parse_toml_bytes(bytes: &[u8]) -> Result<OrderedMap<ConfigValue>, TomlError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|err| TomlError::new(format!("Invalid UTF-8: {err}")))?;
    parse_toml_str(text)
}

pub(crate) fn parse_toml_str(input: &str) -> Result<OrderedMap<ConfigValue>, TomlError> {
    let mut parser = Parser::new(input);
    parser.parse_document()
}

const MAX_NESTING_DEPTH: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TableKind {
    ExplicitHeader,
    ImplicitHeader,
    DottedKey,
    Inline,
    ArrayOfTables,
}

struct Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    depth: usize,
    root: OrderedMap<ConfigValue>,
    table_kinds: std::collections::BTreeMap<Vec<String>, TableKind>,
    aot_lengths: std::collections::BTreeMap<Vec<String>, usize>,
    current_path: Vec<String>,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            line: 1,
            depth: 0,
            root: OrderedMap::new(),
            table_kinds: std::collections::BTreeMap::new(),
            aot_lengths: std::collections::BTreeMap::new(),
            current_path: Vec::new(),
        }
    }

    fn err(&self, msg: impl Into<String>) -> TomlError {
        TomlError::new(format!("{} (at line {})", msg.into(), self.line))
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if b == b' ' || b == b'\t' {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), TomlError> {
        loop {
            self.skip_ws();
            if self.peek() == Some(b'#') {
                self.skip_comment()?;
            }
            if self.consume_newline()? {
                continue;
            }
            break;
        }
        Ok(())
    }

    fn skip_comment(&mut self) -> Result<(), TomlError> {
        // Consume '#'
        self.pos += 1;
        while let Some(b) = self.peek() {
            if b == b'\n' {
                break;
            }
            if b == b'\r' {
                if self.bytes.get(self.pos + 1) == Some(&b'\n') {
                    break;
                }
                return Err(self.err("Bare carriage return in comment"));
            }
            if b < 0x20 && b != b'\t' || b == 0x7f {
                return Err(self.err("Control character in comment"));
            }
            self.pos += 1;
        }
        Ok(())
    }

    fn consume_newline(&mut self) -> Result<bool, TomlError> {
        match self.peek() {
            Some(b'\n') => {
                self.pos += 1;
                self.line += 1;
                Ok(true)
            }
            Some(b'\r') => {
                if self.bytes.get(self.pos + 1) == Some(&b'\n') {
                    self.pos += 2;
                    self.line += 1;
                    Ok(true)
                } else {
                    Err(self.err("Bare carriage return"))
                }
            }
            _ => Ok(false),
        }
    }

    fn expect_line_end(&mut self) -> Result<(), TomlError> {
        self.skip_ws();
        if self.peek() == Some(b'#') {
            self.skip_comment()?;
        }
        match self.peek() {
            None => Ok(()),
            Some(b'\n' | b'\r') => {
                let _ = self.consume_newline()?;
                Ok(())
            }
            Some(_) => Err(self.err("Expected newline or comment")),
        }
    }

    fn parse_document(&mut self) -> Result<OrderedMap<ConfigValue>, TomlError> {
        loop {
            self.skip_ws_and_comments()?;
            let Some(b) = self.peek() else {
                break;
            };
            if b == b'[' {
                self.parse_table_header()?;
            } else {
                let path = self.parse_dotted_key()?;
                self.skip_ws();
                if self.peek() != Some(b'=') {
                    return Err(self.err("Expected '=' after key"));
                }
                self.pos += 1;
                self.skip_ws();
                let val = self.parse_value()?;
                self.expect_line_end()?;
                let base = self.current_path.clone();
                self.insert_dotted_key(&base, &path, val)?;
            }
        }
        Ok(std::mem::take(&mut self.root))
    }

    fn parse_table_header(&mut self) -> Result<(), TomlError> {
        self.pos += 1; // consume '['
        let is_aot = if self.peek() == Some(b'[') {
            self.pos += 1;
            true
        } else {
            false
        };
        self.skip_ws();
        let keys = self.parse_dotted_key()?;
        self.skip_ws();
        if is_aot {
            if !self.rest().starts_with("]]") {
                return Err(self.err("Expected ']]' closing array of tables"));
            }
            self.pos += 2;
        } else if self.peek() == Some(b']') {
            self.pos += 1;
        } else {
            return Err(self.err("Expected ']' closing table header"));
        }
        self.expect_line_end()?;

        if is_aot {
            self.open_array_of_tables(&keys)?;
        } else {
            self.open_standard_table(&keys)?;
        }
        Ok(())
    }

    fn target_key(&self, logical_path: &[String]) -> Vec<String> {
        // Disambiguate ancestor segments passing through active array-of-tables
        // elements, without suffixing the leaf key itself so `[a]` and `[[a]]`
        // resolve to the same namespace entry.
        let mut out = Vec::with_capacity(logical_path.len() * 2);
        let Some((last, ancestors)) = logical_path.split_last() else {
            return out;
        };
        let mut prefix = Vec::new();
        for seg in ancestors {
            prefix.push(seg.clone());
            out.push(seg.clone());
            if let Some(&len) = self.aot_lengths.get(&prefix) {
                let idx = len.saturating_sub(1);
                out.push(format!("#{idx}"));
            }
        }
        out.push(last.clone());
        out
    }

    fn open_standard_table(&mut self, keys: &[String]) -> Result<(), TomlError> {
        let mut prefix = Vec::new();
        for (idx, seg) in keys.iter().enumerate() {
            prefix.push(seg.clone());
            let is_last = idx + 1 == keys.len();
            let cpath = self.target_key(&prefix);
            if is_last {
                if let Some(existing) = self.table_kinds.get(&cpath) {
                    match existing {
                        TableKind::ImplicitHeader => {}
                        TableKind::ExplicitHeader
                        | TableKind::DottedKey
                        | TableKind::Inline
                        | TableKind::ArrayOfTables => {
                            return Err(
                                self.err(format!("Cannot redefine table {}", keys.join(".")))
                            );
                        }
                    }
                }
                self.table_kinds.insert(cpath, TableKind::ExplicitHeader);
            } else if let Some(existing) = self.table_kinds.get(&cpath) {
                if *existing == TableKind::Inline {
                    return Err(self.err("Cannot extend inline table"));
                }
            } else {
                self.table_kinds.insert(cpath, TableKind::ImplicitHeader);
            }
        }
        self.ensure_table_path(keys)?;
        self.current_path = keys.to_vec();
        Ok(())
    }

    fn open_array_of_tables(&mut self, keys: &[String]) -> Result<(), TomlError> {
        if let Some((last, parent)) = keys.split_last() {
            if !parent.is_empty() {
                let mut prefix = Vec::new();
                for seg in parent {
                    prefix.push(seg.clone());
                    let cpath = self.target_key(&prefix);
                    if let Some(existing) = self.table_kinds.get(&cpath) {
                        if *existing == TableKind::Inline {
                            return Err(self.err("Cannot extend inline table"));
                        }
                    } else {
                        self.table_kinds.insert(cpath, TableKind::ImplicitHeader);
                    }
                }
                self.ensure_table_path(parent)?;
            }
            let full = keys.to_vec();
            let cpath = self.target_key(&full);
            let existing_kind = self.table_kinds.get(&cpath).copied();
            if matches!(
                existing_kind,
                Some(
                    TableKind::ExplicitHeader
                        | TableKind::ImplicitHeader
                        | TableKind::DottedKey
                        | TableKind::Inline
                )
            ) {
                return Err(self.err(format!(
                    "Cannot redefine table as array: {}",
                    keys.join(".")
                )));
            }
            let err_line = self.line;
            let parent_map = navigate_map_mut(&mut self.root, parent, &self.aot_lengths)
                .ok_or_else(|| {
                    TomlError::new(format!("Parent path is not a table (at line {err_line})"))
                })?;
            let new_len = match get_mut_in_ordered(parent_map, last) {
                Some(ConfigValue::List(items))
                    if existing_kind == Some(TableKind::ArrayOfTables) =>
                {
                    items.push(ConfigValue::Map(OrderedMap::new()));
                    items.len()
                }
                Some(_) => {
                    return Err(TomlError::new(format!(
                        "Cannot redefine existing key '{last}' as array of tables (at line {err_line})"
                    )));
                }
                None => {
                    parent_map.insert(
                        last.clone(),
                        ConfigValue::List(vec![ConfigValue::Map(OrderedMap::new())]),
                    );
                    1
                }
            };
            self.table_kinds.insert(cpath, TableKind::ArrayOfTables);
            self.aot_lengths.insert(full.clone(), new_len);
            // Reset nested AOT lengths under this new element.
            self.aot_lengths
                .retain(|k, _| !(k.len() > full.len() && k.starts_with(&full)));
            self.current_path = full;
        }
        Ok(())
    }

    fn ensure_table_path(&mut self, keys: &[String]) -> Result<(), TomlError> {
        let mut cur = &mut self.root;
        let mut prefix = Vec::new();
        for seg in keys {
            prefix.push(seg.clone());
            if let Some(&len) = self.aot_lengths.get(&prefix) {
                let idx = len.saturating_sub(1);
                let Some(ConfigValue::List(items)) = get_mut_in_ordered(cur, seg) else {
                    return Err(self.err(format!("Expected array of tables at '{seg}'")));
                };
                let Some(ConfigValue::Map(next_map)) = items.get_mut(idx) else {
                    return Err(self.err("Array of tables element missing"));
                };
                cur = next_map;
                continue;
            }
            if get_mut_in_ordered(cur, seg).is_none() {
                cur.insert(seg.clone(), ConfigValue::Map(OrderedMap::new()));
            }
            match get_mut_in_ordered(cur, seg) {
                Some(ConfigValue::Map(next_map)) => cur = next_map,
                _ => return Err(self.err(format!("Key '{seg}' is not a table"))),
            }
        }
        Ok(())
    }

    fn insert_dotted_key(
        &mut self,
        base: &[String],
        path: &[String],
        val: ConfigValue,
    ) -> Result<(), TomlError> {
        let (last, parents) = path
            .split_last()
            .ok_or_else(|| self.err("Empty key path"))?;
        let mut logical = base.to_vec();
        for seg in parents {
            logical.push(seg.clone());
            let cpath = self.target_key(&logical);
            match self.table_kinds.get(&cpath) {
                Some(TableKind::ExplicitHeader | TableKind::Inline | TableKind::ArrayOfTables) => {
                    return Err(self.err(format!(
                        "Cannot add dotted key under sealed table '{}'",
                        logical.join(".")
                    )));
                }
                Some(TableKind::DottedKey | TableKind::ImplicitHeader) => {}
                None => {
                    self.table_kinds.insert(cpath, TableKind::DottedKey);
                }
            }
        }
        let mut target_path = base.to_vec();
        target_path.extend(parents.iter().cloned());
        self.ensure_table_path(&target_path)?;
        let inline_cpath = if matches!(&val, ConfigValue::Map(_)) {
            let mut full = target_path.clone();
            full.push(last.clone());
            Some(self.target_key(&full))
        } else {
            None
        };
        let err_line = self.line;
        let target_map = navigate_map_mut(&mut self.root, &target_path, &self.aot_lengths)
            .ok_or_else(|| TomlError::new(format!("Target is not a table (at line {err_line})")))?;
        if target_map.get(last).is_some() {
            return Err(TomlError::new(format!(
                "Duplicate key '{last}' (at line {err_line})"
            )));
        }
        target_map.insert(last.clone(), val);
        if let Some(cpath) = inline_cpath {
            self.table_kinds.insert(cpath, TableKind::Inline);
        }
        Ok(())
    }

    fn parse_dotted_key(&mut self) -> Result<Vec<String>, TomlError> {
        let mut keys = vec![self.parse_simple_key()?];
        loop {
            self.skip_ws();
            if self.peek() != Some(b'.') {
                break;
            }
            self.pos += 1;
            self.skip_ws();
            if keys.len() >= MAX_NESTING_DEPTH {
                return Err(self.err("TOML key nesting depth exceeded"));
            }
            keys.push(self.parse_simple_key()?);
        }
        Ok(keys)
    }

    fn parse_simple_key(&mut self) -> Result<String, TomlError> {
        match self.peek() {
            Some(b'"') => self.parse_basic_string_single_line(),
            Some(b'\'') => self.parse_literal_string_single_line(),
            Some(b) if is_bare_key_byte(b) => {
                let start = self.pos;
                while let Some(next) = self.peek() {
                    if is_bare_key_byte(next) {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                Ok(self.src[start..self.pos].to_owned())
            }
            _ => Err(self.err("Expected key")),
        }
    }

    fn parse_value(&mut self) -> Result<ConfigValue, TomlError> {
        let Some(b) = self.peek() else {
            return Err(self.err("Unexpected end of input while expecting value"));
        };
        match b {
            b'"' => {
                if self.rest().starts_with("\"\"\"") {
                    self.parse_multiline_basic_string().map(ConfigValue::Str)
                } else {
                    self.parse_basic_string_single_line().map(ConfigValue::Str)
                }
            }
            b'\'' => {
                if self.rest().starts_with("'''") {
                    self.parse_multiline_literal_string().map(ConfigValue::Str)
                } else {
                    self.parse_literal_string_single_line()
                        .map(ConfigValue::Str)
                }
            }
            b'[' => self.parse_array(),
            b'{' => self.parse_inline_table(),
            b't' => {
                if self.rest().starts_with("true") && is_value_delim(self.bytes.get(self.pos + 4)) {
                    self.pos += 4;
                    Ok(ConfigValue::Bool(true))
                } else {
                    Err(self.err("Invalid value"))
                }
            }
            b'f' => {
                if self.rest().starts_with("false") && is_value_delim(self.bytes.get(self.pos + 5))
                {
                    self.pos += 5;
                    Ok(ConfigValue::Bool(false))
                } else {
                    Err(self.err("Invalid value"))
                }
            }
            b'i' | b'n' | b'+' | b'-' | b'0'..=b'9' => self.parse_number_or_datetime(),
            _ => Err(self.err(format!("Unexpected character '{}'", char::from(b)))),
        }
    }

    fn parse_basic_string_single_line(&mut self) -> Result<String, TomlError> {
        self.pos += 1; // opening '"'
        let mut out = String::new();
        loop {
            let Some(ch) = self.next_char() else {
                return Err(self.err("Unterminated string"));
            };
            match ch {
                '"' => return Ok(out),
                '\\' => out.push(self.parse_escape(false)?),
                '\n' | '\r' => return Err(self.err("Newline in single-line string")),
                c if (c as u32) < 0x20 && c != '\t' || c == '\u{7f}' => {
                    return Err(self.err("Control character in string"));
                }
                c => out.push(c),
            }
        }
    }

    fn parse_multiline_basic_string(&mut self) -> Result<String, TomlError> {
        self.pos += 3; // opening '"""'
        let _ = self.consume_newline()?;
        let mut out = String::new();
        loop {
            if self.rest().starts_with("\"\"\"") {
                self.pos += 3;
                let mut extra = 0usize;
                while self.peek() == Some(b'"') && extra < 2 {
                    self.pos += 1;
                    out.push('"');
                    extra += 1;
                }
                if self.peek() == Some(b'"') {
                    return Err(self.err("Too many quotes at end of multiline basic string"));
                }
                return Ok(out);
            }
            let Some(ch) = self.next_char() else {
                return Err(self.err("Unterminated multiline basic string"));
            };
            match ch {
                '\\' => {
                    if self.is_line_ending_backslash() {
                        while let Some(b) = self.peek() {
                            if b == b' ' || b == b'\t' {
                                self.pos += 1;
                            } else if !self.consume_newline()? {
                                break;
                            }
                        }
                    } else {
                        out.push(self.parse_escape(true)?);
                    }
                }
                '\n' => {
                    self.line += 1;
                    out.push('\n');
                }
                '\r' => {
                    if self.peek() == Some(b'\n') {
                        self.pos += 1;
                        self.line += 1;
                        out.push('\n');
                    } else {
                        return Err(self.err("Bare carriage return in multiline string"));
                    }
                }
                c if (c as u32) < 0x20 && c != '\t' || c == '\u{7f}' => {
                    return Err(self.err("Control character in multiline string"));
                }
                c => out.push(c),
            }
        }
    }

    fn is_line_ending_backslash(&self) -> bool {
        let mut idx = self.pos;
        while let Some(&b) = self.bytes.get(idx) {
            match b {
                b' ' | b'\t' => idx += 1,
                b'\n' => return true,
                b'\r' => return self.bytes.get(idx + 1) == Some(&b'\n'),
                _ => return false,
            }
        }
        false
    }

    fn parse_escape(&mut self, _multiline: bool) -> Result<char, TomlError> {
        let Some(esc) = self.next_char() else {
            return Err(self.err("Incomplete escape sequence"));
        };
        match esc {
            'b' => Ok('\u{0008}'),
            't' => Ok('\t'),
            'n' => Ok('\n'),
            'f' => Ok('\u{000c}'),
            'r' => Ok('\r'),
            '"' => Ok('"'),
            '\\' => Ok('\\'),
            'u' => self.parse_unicode_escape(4),
            'U' => self.parse_unicode_escape(8),
            other => Err(self.err(format!("Invalid escape '\\{other}'"))),
        }
    }

    fn parse_unicode_escape(&mut self, digits: usize) -> Result<char, TomlError> {
        let mut hex = String::with_capacity(digits);
        for _ in 0..digits {
            let Some(ch) = self.next_char() else {
                return Err(self.err("Incomplete unicode escape"));
            };
            if !ch.is_ascii_hexdigit() {
                return Err(self.err("Invalid hex digit in unicode escape"));
            }
            hex.push(ch);
        }
        let code =
            u32::from_str_radix(&hex, 16).map_err(|_| self.err("Invalid unicode scalar value"))?;
        char::from_u32(code).ok_or_else(|| self.err("Invalid unicode scalar value"))
    }

    fn parse_literal_string_single_line(&mut self) -> Result<String, TomlError> {
        self.pos += 1; // opening '\''
        let mut out = String::new();
        loop {
            let Some(ch) = self.next_char() else {
                return Err(self.err("Unterminated literal string"));
            };
            match ch {
                '\'' => return Ok(out),
                '\n' | '\r' => return Err(self.err("Newline in literal string")),
                c if (c as u32) < 0x20 && c != '\t' || c == '\u{7f}' => {
                    return Err(self.err("Control character in literal string"));
                }
                c => out.push(c),
            }
        }
    }

    fn parse_multiline_literal_string(&mut self) -> Result<String, TomlError> {
        self.pos += 3; // opening "'''"
        let _ = self.consume_newline()?;
        let mut out = String::new();
        loop {
            if self.rest().starts_with("'''") {
                self.pos += 3;
                let mut extra = 0usize;
                while self.peek() == Some(b'\'') && extra < 2 {
                    self.pos += 1;
                    out.push('\'');
                    extra += 1;
                }
                if self.peek() == Some(b'\'') {
                    return Err(self.err("Too many quotes at end of multiline literal string"));
                }
                return Ok(out);
            }
            let Some(ch) = self.next_char() else {
                return Err(self.err("Unterminated multiline literal string"));
            };
            match ch {
                '\n' => {
                    self.line += 1;
                    out.push('\n');
                }
                '\r' => {
                    if self.peek() == Some(b'\n') {
                        self.pos += 1;
                        self.line += 1;
                        out.push('\n');
                    } else {
                        return Err(self.err("Bare carriage return in multiline literal string"));
                    }
                }
                c if (c as u32) < 0x20 && c != '\t' || c == '\u{7f}' => {
                    return Err(self.err("Control character in multiline literal string"));
                }
                c => out.push(c),
            }
        }
    }

    fn next_char(&mut self) -> Option<char> {
        let ch = self.rest().chars().next()?;
        self.pos += ch.len_utf8();
        Some(ch)
    }

    fn parse_array(&mut self) -> Result<ConfigValue, TomlError> {
        if self.depth >= MAX_NESTING_DEPTH {
            return Err(self.err("TOML nesting depth exceeded"));
        }
        self.depth += 1;
        self.pos += 1; // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                self.depth -= 1;
                return Ok(ConfigValue::List(items));
            }
            items.push(self.parse_value()?);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(ConfigValue::List(items));
                }
                _ => return Err(self.err("Expected ',' or ']' in array")),
            }
        }
    }

    fn parse_inline_table(&mut self) -> Result<ConfigValue, TomlError> {
        if self.depth >= MAX_NESTING_DEPTH {
            return Err(self.err("TOML nesting depth exceeded"));
        }
        self.depth += 1;
        self.pos += 1; // '{'
        let mut map = OrderedMap::new();
        let mut sealed_inline: BTreeSet<Vec<String>> = BTreeSet::new();
        let mut dotted_tables: BTreeSet<Vec<String>> = BTreeSet::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(ConfigValue::Map(map));
        }
        loop {
            self.skip_ws();
            let path = self.parse_dotted_key()?;
            self.skip_ws();
            if self.peek() != Some(b'=') {
                return Err(self.err("Expected '=' in inline table"));
            }
            self.pos += 1;
            self.skip_ws();
            let val = self.parse_value()?;
            insert_inline_dotted(&mut map, &path, val, &mut sealed_inline, &mut dotted_tables)
                .map_err(|msg| self.err(msg))?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(b'}') {
                        return Err(self.err("Trailing comma not allowed in inline table"));
                    }
                }
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(ConfigValue::Map(map));
                }
                _ => return Err(self.err("Expected ',' or '}' in inline table")),
            }
        }
    }

    fn parse_number_or_datetime(&mut self) -> Result<ConfigValue, TomlError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if is_value_delim(Some(&b)) {
                break;
            }
            self.pos += 1;
        }
        let first_end = self.pos;
        let token = &self.src[start..first_end];
        if token.is_empty() {
            return Err(self.err("Empty number"));
        }
        // TOML 1.0 permits a single ASCII space between local-date and time.
        if is_valid_toml_date(token) && self.peek() == Some(b' ') {
            let after_space = self.pos + 1;
            if looks_like_time_prefix(&self.bytes[after_space..]) {
                self.pos = after_space;
                while let Some(b) = self.peek() {
                    if is_value_delim(Some(&b)) {
                        break;
                    }
                    self.pos += 1;
                }
                let full = &self.src[start..self.pos];
                if is_valid_toml_datetime_or_time(full) {
                    return Ok(ConfigValue::DateTime(full.to_owned()));
                }
                return Err(self.err(format!("Invalid TOML datetime {full:?}")));
            }
        }
        if is_valid_toml_datetime_or_time(token) {
            return Ok(ConfigValue::DateTime(token.to_owned()));
        }
        parse_toml_number_token(token).map_err(|msg| self.err(msg))
    }
}

fn insert_inline_dotted(
    root: &mut OrderedMap<ConfigValue>,
    path: &[String],
    val: ConfigValue,
    sealed_inline: &mut BTreeSet<Vec<String>>,
    dotted_tables: &mut BTreeSet<Vec<String>>,
) -> Result<(), String> {
    let (last, parents) = path.split_last().ok_or("Empty key path")?;
    let mut cur = root;
    let mut prefix = Vec::new();
    for seg in parents {
        prefix.push(seg.clone());
        if sealed_inline.contains(&prefix) {
            return Err(format!(
                "Cannot modify sealed inline table '{}'",
                prefix.join(".")
            ));
        }
        dotted_tables.insert(prefix.clone());
        if get_mut_in_ordered(cur, seg).is_none() {
            cur.insert(seg.clone(), ConfigValue::Map(OrderedMap::new()));
        }
        match get_mut_in_ordered(cur, seg) {
            Some(ConfigValue::Map(next)) => cur = next,
            _ => return Err(format!("Key '{seg}' is not a table")),
        }
    }
    if cur.get(last).is_some() {
        return Err(format!("Duplicate key '{last}' in inline table"));
    }
    if matches!(&val, ConfigValue::Map(_)) {
        let mut full = prefix;
        full.push(last.clone());
        sealed_inline.insert(full);
    }
    cur.insert(last.clone(), val);
    Ok(())
}

fn navigate_map_mut<'a>(
    root: &'a mut OrderedMap<ConfigValue>,
    path: &[String],
    aot_lengths: &std::collections::BTreeMap<Vec<String>, usize>,
) -> Option<&'a mut OrderedMap<ConfigValue>> {
    let mut cur = root;
    let mut prefix = Vec::new();
    for seg in path {
        prefix.push(seg.clone());
        if let Some(&len) = aot_lengths.get(&prefix) {
            let idx = len.saturating_sub(1);
            let ConfigValue::List(items) = get_mut_in_ordered(cur, seg)? else {
                return None;
            };
            let ConfigValue::Map(next) = items.get_mut(idx)? else {
                return None;
            };
            cur = next;
        } else {
            let ConfigValue::Map(next) = get_mut_in_ordered(cur, seg)? else {
                return None;
            };
            cur = next;
        }
    }
    Some(cur)
}

/// Look up a mutable value in `OrderedMap` using public `insert` replacement?
/// Wait: `OrderedMap` doesn't expose `entries_mut` yet, so we expose a `pub(crate)`
/// helper on `OrderedMap` in `profile.rs` (or `get_mut`).
fn get_mut_in_ordered<'a>(
    map: &'a mut OrderedMap<ConfigValue>,
    key: &str,
) -> Option<&'a mut ConfigValue> {
    map.get_mut(key)
}

fn is_bare_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_value_delim(b: Option<&u8>) -> bool {
    matches!(
        b,
        None | Some(b' ' | b'\t' | b'\n' | b'\r' | b'#' | b',' | b']' | b'}')
    )
}

fn parse_toml_number_token(token: &str) -> Result<ConfigValue, String> {
    match token {
        "inf" | "+inf" => return Ok(ConfigValue::Float(f64::INFINITY)),
        "-inf" => return Ok(ConfigValue::Float(f64::NEG_INFINITY)),
        "nan" | "+nan" | "-nan" => return Ok(ConfigValue::Float(f64::NAN)),
        _ => {}
    }

    if let Some(hex) = token.strip_prefix("0x") {
        return parse_radix_int(hex, 16);
    }
    if let Some(oct) = token.strip_prefix("0o") {
        return parse_radix_int(oct, 8);
    }
    if let Some(bin) = token.strip_prefix("0b") {
        return parse_radix_int(bin, 2);
    }

    let is_float = token.contains('.') || token.contains('e') || token.contains('E');
    if is_float {
        return parse_float(token);
    }
    parse_dec_int(token)
}

fn strip_underscores_checked(digits: &str, radix: u32) -> Result<String, String> {
    if digits.is_empty()
        || digits.starts_with('_')
        || digits.ends_with('_')
        || digits.contains("__")
    {
        return Err(format!("Invalid underscores in number {digits:?}"));
    }
    let mut clean = String::with_capacity(digits.len());
    for ch in digits.chars() {
        if ch == '_' {
            continue;
        }
        if !ch.is_digit(radix) {
            return Err(format!("Invalid digit {ch:?} in base-{radix} number"));
        }
        clean.push(ch);
    }
    if clean.is_empty() {
        return Err("Empty digit sequence".to_owned());
    }
    Ok(clean)
}

fn parse_radix_int(digits: &str, radix: u32) -> Result<ConfigValue, String> {
    let clean = strip_underscores_checked(digits, radix)?;
    match i64::from_str_radix(&clean, radix) {
        Ok(n) => Ok(ConfigValue::Int(n)),
        Err(_) => Ok(ConfigValue::UnboundedInt),
    }
}

fn parse_dec_int(token: &str) -> Result<ConfigValue, String> {
    let (neg, body) = if let Some(rest) = token.strip_prefix('+') {
        (false, rest)
    } else if let Some(rest) = token.strip_prefix('-') {
        (true, rest)
    } else {
        (false, token)
    };
    let clean = strip_underscores_checked(body, 10)?;
    if clean.len() > 1 && clean.starts_with('0') {
        return Err(format!(
            "Leading zeros not allowed in TOML integer {token:?}"
        ));
    }
    let signed = if neg { format!("-{clean}") } else { clean };
    match signed.parse::<i64>() {
        Ok(n) => Ok(ConfigValue::Int(n)),
        Err(_) => Ok(ConfigValue::UnboundedInt),
    }
}

fn parse_float(token: &str) -> Result<ConfigValue, String> {
    let (sign, rest) = if let Some(r) = token.strip_prefix('+') {
        ("+", r)
    } else if let Some(r) = token.strip_prefix('-') {
        ("-", r)
    } else {
        ("", token)
    };

    let (mantissa, exp_part) = match rest.find(['e', 'E']) {
        Some(idx) => (&rest[..idx], Some(&rest[idx + 1..])),
        None => (rest, None),
    };

    let clean_mantissa = match mantissa.split_once('.') {
        Some((int_part, frac_part)) => {
            let clean_int = strip_underscores_checked(int_part, 10)?;
            if clean_int.len() > 1 && clean_int.starts_with('0') {
                return Err(format!("Leading zeros not allowed in TOML float {token:?}"));
            }
            let clean_frac = strip_underscores_checked(frac_part, 10)?;
            format!("{clean_int}.{clean_frac}")
        }
        None => {
            let clean_int = strip_underscores_checked(mantissa, 10)?;
            if clean_int.len() > 1 && clean_int.starts_with('0') {
                return Err(format!("Leading zeros not allowed in TOML float {token:?}"));
            }
            clean_int
        }
    };

    let normalized = if let Some(exp) = exp_part {
        let (exp_sign, exp_digits) = if let Some(r) = exp.strip_prefix('+') {
            ("+", r)
        } else if let Some(r) = exp.strip_prefix('-') {
            ("-", r)
        } else {
            ("", exp)
        };
        let clean_exp = strip_underscores_checked(exp_digits, 10)?;
        format!("{sign}{clean_mantissa}e{exp_sign}{clean_exp}")
    } else {
        format!("{sign}{clean_mantissa}")
    };

    normalized
        .parse::<f64>()
        .map(ConfigValue::Float)
        .map_err(|err| format!("Invalid float {token:?}: {err}"))
}

fn parse_ascii_digits(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut acc = 0_u32;
    for &b in bytes {
        acc = acc.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(acc)
}

fn is_valid_toml_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let (Some(year), Some(month), Some(day)) = (
        parse_ascii_digits(&b[0..4]),
        parse_ascii_digits(&b[5..7]),
        parse_ascii_digits(&b[8..10]),
    ) else {
        return false;
    };
    if year == 0 || !(1..=12).contains(&month) {
        return false;
    }
    let is_leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=max_day).contains(&day)
}

fn looks_like_time_prefix(bytes: &[u8]) -> bool {
    bytes.len() >= 5
        && bytes[0].is_ascii_digit()
        && bytes[1].is_ascii_digit()
        && bytes[2] == b':'
        && bytes[3].is_ascii_digit()
        && bytes[4].is_ascii_digit()
}

fn is_valid_toml_time(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 8 || b[2] != b':' || b[5] != b':' {
        return false;
    }
    let (Some(hour), Some(minute), Some(second)) = (
        parse_ascii_digits(&b[0..2]),
        parse_ascii_digits(&b[3..5]),
        parse_ascii_digits(&b[6..8]),
    ) else {
        return false;
    };
    if hour > 23 || minute > 59 || second > 59 {
        return false;
    }
    let rest = &b[8..];
    if rest.is_empty() {
        return true;
    }
    rest[0] == b'.' && rest.len() >= 2 && rest[1..].iter().all(u8::is_ascii_digit)
}

fn is_valid_toml_offset(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() == 1 && matches!(b[0], b'Z' | b'z') {
        return true;
    }
    if b.len() == 6 && matches!(b[0], b'+' | b'-') && b[3] == b':' {
        let (Some(hh), Some(mm)) = (parse_ascii_digits(&b[1..3]), parse_ascii_digits(&b[4..6]))
        else {
            return false;
        };
        return hh <= 23 && mm <= 59;
    }
    false
}

fn is_valid_toml_datetime_or_time(s: &str) -> bool {
    if is_valid_toml_date(s) || is_valid_toml_time(s) {
        return true;
    }
    let b = s.as_bytes();
    if b.len() < 19 || !matches!(b[10], b'T' | b't' | b' ') {
        return false;
    }
    if !is_valid_toml_date(&s[..10]) {
        return false;
    }
    let time_and_off = &s[11..];
    if is_valid_toml_time(time_and_off) {
        return true;
    }
    if let Some(stripped) = time_and_off
        .strip_suffix('Z')
        .or_else(|| time_and_off.strip_suffix('z'))
    {
        return is_valid_toml_time(stripped);
    }
    if time_and_off.len() >= 14 {
        let split = time_and_off.len() - 6;
        if time_and_off.is_char_boundary(split) {
            return is_valid_toml_time(&time_and_off[..split])
                && is_valid_toml_offset(&time_and_off[split..]);
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tables_dotted_keys_and_aot() {
        let src = br#"
# comment
[tool.sesslint]
profile = "strict"
strict = true
limit = 1_000
hex = 0xdead_beef
oct = 0o755
bin = 0b1010_0101
ratio = 1.25e-2
inline = { a = 1, b = 'lit\' }
"quoted.key".sub = 42

[[items]]
name = "one"

[[items]]
name = "two"
"#;
        let map = parse_toml_bytes(src).unwrap();
        let ConfigValue::Map(tool) = map.get("tool").unwrap() else {
            panic!("expected tool map");
        };
        let ConfigValue::Map(sl) = tool.get("sesslint").unwrap() else {
            panic!("expected sesslint map");
        };
        assert_eq!(sl.get("profile"), Some(&ConfigValue::Str("strict".into())));
        assert_eq!(sl.get("strict"), Some(&ConfigValue::Bool(true)));
        assert_eq!(sl.get("limit"), Some(&ConfigValue::Int(1000)));
        assert_eq!(sl.get("hex"), Some(&ConfigValue::Int(0xdead_beef)));
        assert_eq!(sl.get("oct"), Some(&ConfigValue::Int(0o755)));
        assert_eq!(sl.get("bin"), Some(&ConfigValue::Int(0b1010_0101)));
        assert_eq!(sl.get("ratio"), Some(&ConfigValue::Float(0.0125)));
        let ConfigValue::Map(inline) = sl.get("inline").unwrap() else {
            panic!("expected inline map");
        };
        assert_eq!(inline.get("b"), Some(&ConfigValue::Str(r"lit\".into())));
        let ConfigValue::Map(quoted) = sl.get("quoted.key").unwrap() else {
            panic!("expected quoted key map");
        };
        assert_eq!(quoted.get("sub"), Some(&ConfigValue::Int(42)));
        let ConfigValue::List(items) = map.get("items").unwrap() else {
            panic!("expected items list");
        };
        assert_eq!(items.len(), 2);
    }

    #[test]
    fn multiline_strings_and_unbounded_int() {
        let src = br#"
ml_basic = """
hello \
  world"""
ml_lit = '''
raw\n'''
huge = 999999999999999999999999999999
"#;
        let map = parse_toml_bytes(src).unwrap();
        assert_eq!(
            map.get("ml_basic"),
            Some(&ConfigValue::Str("hello world".into()))
        );
        assert_eq!(map.get("ml_lit"), Some(&ConfigValue::Str("raw\\n".into())));
        assert_eq!(map.get("huge"), Some(&ConfigValue::UnboundedInt));
    }

    #[test]
    fn rejects_invalid_utf8_and_duplicate_keys() {
        assert!(parse_toml_bytes(&[0xff, 0xfe]).is_err());
        assert!(parse_toml_bytes(b"a = 1\na = 2\n").is_err());
        assert!(parse_toml_bytes(b"[a]\nb = 1\n[a]\nc = 2\n").is_err());
        assert!(parse_toml_bytes(b"x = 01\n").is_err());
        assert!(parse_toml_bytes(b"x = 1__0\n").is_err());
    }

    #[test]
    fn rejects_hostile_nesting_depth_without_stack_overflow() {
        let deep_array = format!("a = {}{}\n", "[".repeat(512), "]".repeat(512));
        assert!(parse_toml_str(&deep_array).is_err());

        let deep_inline = format!("a = {}1{}\n", "{k = ".repeat(512), "}".repeat(512));
        assert!(parse_toml_str(&deep_inline).is_err());

        let deep_dotted = format!("{} = 1\n", vec!["k"; 200].join("."));
        assert!(parse_toml_str(&deep_dotted).is_err());
    }

    #[test]
    fn parses_toml_dates_times_datetimes_and_pyproject_with_dates() {
        let src = br#"
[project]
name = "demo"
released = 2026-11-23
utc = 2026-11-23T10:00:00Z
lower = 2026-11-23t10:00:00z
spaced = 2026-11-23 10:00:00+07:00
local_dt = 2026-11-23 10:00:00
local_time = 10:20:30.123456
leap = 2024-02-29

[tool.sesslint]
profile = "neutral"
"#;
        let map = parse_toml_bytes(src).unwrap();
        let ConfigValue::Map(proj) = map.get("project").unwrap() else {
            panic!("expected project table");
        };
        assert_eq!(
            proj.get("released"),
            Some(&ConfigValue::DateTime("2026-11-23".into()))
        );
        assert_eq!(
            proj.get("spaced"),
            Some(&ConfigValue::DateTime("2026-11-23 10:00:00+07:00".into()))
        );
        let ConfigValue::Map(tool) = map.get("tool").unwrap() else {
            panic!("expected tool table");
        };
        let ConfigValue::Map(sl) = tool.get("sesslint").unwrap() else {
            panic!("expected sesslint table");
        };
        assert_eq!(sl.get("profile"), Some(&ConfigValue::Str("neutral".into())));

        // Invalid dates/times must fail closed like Python tomllib.
        assert!(parse_toml_str("d = 0000-01-01\n").is_err());
        assert!(parse_toml_str("d = 2025-02-29\n").is_err());
        assert!(parse_toml_str("t = 12:00:60\n").is_err());
        assert!(parse_toml_str("t = 12:00\n").is_err());
        assert!(parse_toml_str("d = 2026-11-23T10:00:00+24:00\n").is_err());
        assert!(parse_toml_str("d = 2026-11-23 foo\n").is_err());

        // Datetime inside [tool.sesslint] fails key type validation, not TOML parse.
        let mut bad_cfg = OrderedMap::new();
        bad_cfg.insert("profile", ConfigValue::DateTime("2026-11-23".into()));
        let err = crate::config::validate_keys(&bad_cfg, std::path::Path::new("sesslint.toml"))
            .unwrap_err();
        assert!(err.to_string().contains("must be a non-empty string"));
    }

    #[test]
    fn enforces_toml_aot_and_table_redefinition_rules() {
        // Static array cannot be appended to by [[a]].
        assert!(parse_toml_str("a = [{ x = 1 }]\n[[a]]\nx = 2\n").is_err());
        assert!(parse_toml_str("a = [1, 2]\n[[a]]\nx = 3\n").is_err());
        // [[a]] cannot be reopened by [a].
        assert!(parse_toml_str("[[a]]\nx = 1\n[a]\ny = 2\n").is_err());
        // Duplicate subtable inside the same AOT element is forbidden.
        assert!(parse_toml_str("[[a]]\n[a.b]\nx = 1\n[a.b]\ny = 2\n").is_err());
        // Same subtable name across distinct AOT elements is valid.
        let ok = parse_toml_str("[[a]]\n[a.b]\nx = 1\n[[a]]\n[a.b]\nx = 2\n").unwrap();
        let ConfigValue::List(items) = ok.get("a").unwrap() else {
            panic!("expected aot list");
        };
        assert_eq!(items.len(), 2);
        // Nested AOT resets cleanly per outer element.
        let nested =
            parse_toml_str("[[a]]\n[[a.b]]\nx = 1\n[[a.b]]\nx = 2\n[[a]]\n[[a.b]]\nx = 3\n")
                .unwrap();
        let ConfigValue::List(outer) = nested.get("a").unwrap() else {
            panic!("expected outer aot");
        };
        assert_eq!(outer.len(), 2);
        let ConfigValue::Map(first) = &outer[0] else {
            panic!("expected first map");
        };
        let ConfigValue::List(first_b) = first.get("b").unwrap() else {
            panic!("expected first.b list");
        };
        assert_eq!(first_b.len(), 2);
        let ConfigValue::Map(second) = &outer[1] else {
            panic!("expected second map");
        };
        let ConfigValue::List(second_b) = second.get("b").unwrap() else {
            panic!("expected second.b list");
        };
        assert_eq!(second_b.len(), 1);
    }
}
