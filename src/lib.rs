//! File type identification from leading bytes and file names.
//!
//! [`identify`] names the type of a file from its first bytes (pass at most [`SNIFF_LEN`])
//! and, as a hint or fallback, its file name's extension. It answers with a short type name
//! (`png`), the MIME type (`image/png`), the canonical extension (`png`) and how it decided.
//!
//! ```
//! use filetypes::{identify, Method};
//!
//! let m = identify(b"\x89PNG\r\n\x1a\n", "photo.jpg");
//! assert_eq!((m.name, m.mime, m.method), ("png", "image/png", Method::Magic));
//! ```
//!
//! The library does no I/O: reading files is up to the caller.

mod json;
mod magic;
mod types;

use std::fmt;

pub use magic::{looks_like_text, sniff, SNIFF_LEN};
pub use types::{all, by_extension, by_name, extension_of, FileType};

/// How [`identify`] decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Method {
    /// The bytes matched a magic signature; the extension was absent, unknown or disagreed.
    Magic,
    /// The file name's extension alone, because no signature matched.
    Extension,
    /// A magic signature and the extension agreed, or the extension refined the signature
    /// (a ZIP named `.docx`, text named `.json`).
    Both,
    /// No signature or known extension: the content looked like text, binary, or was empty.
    Fallback,
}

impl Method {
    /// The method's lowercase name: `magic`, `extension`, `both` or `fallback`.
    pub fn label(self) -> &'static str {
        match self {
            Method::Magic => "magic",
            Method::Extension => "extension",
            Method::Both => "both",
            Method::Fallback => "fallback",
        }
    }
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// The answer from [`identify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Match {
    /// Short type name, such as `png`; see [`all`].
    pub name: &'static str,
    /// MIME type, such as `image/png`.
    pub mime: &'static str,
    /// Canonical extension without the dot, or `""` when the type has none.
    pub ext: &'static str,
    /// How the type was decided.
    pub method: Method,
}

impl Match {
    fn of(t: &FileType, method: Method) -> Match {
        Match {
            name: t.name,
            mime: t.mime,
            ext: t.ext,
            method,
        }
    }

    /// The type named `name` from the table. Every name [`sniff`] returns and every fallback
    /// is in the table; a missing one would be a bug, answered as `binary`.
    fn named(name: &str, method: Method) -> Match {
        const BINARY: FileType = FileType {
            name: "binary",
            mime: "application/octet-stream",
            ext: "bin",
            exts: &[],
            parent: "",
            magic: false,
            description: "",
        };
        Match::of(by_name(name).unwrap_or(&BINARY), method)
    }
}

/// Identifies a file from `head`, its leading bytes, and `file_name`, which may be `""` or a
/// path; only its extension is used. Bytes past [`SNIFF_LEN`] are ignored.
///
/// A magic signature wins over a disagreeing extension. An extension is used alone when no
/// signature matches. Empty input is `empty`; anything else unknown is `text` or `binary`.
pub fn identify(head: &[u8], file_name: &str) -> Match {
    let d = &head[..head.len().min(SNIFF_LEN)];
    if d.is_empty() {
        return Match::named("empty", Method::Fallback);
    }
    let magic = sniff(d);
    let by_ext = by_extension(&extension_of(file_name));
    if !magic.is_empty() {
        if let Some(t) = by_ext {
            if t.name == magic || t.parent == magic || (magic == "xml" && t.parent == "text") {
                return Match::of(t, Method::Both);
            }
        }
        return Match::named(magic, Method::Magic);
    }
    let text = looks_like_text(d);
    match by_ext {
        // Text named `.json` or `.csv` is that format; both checks agree.
        Some(t) if text && (t.parent == "text" || t.name == "text") => Match::of(t, Method::Both),
        Some(t) => Match::of(t, Method::Extension),
        None if text => Match::named("text", Method::Fallback),
        None => Match::named("binary", Method::Fallback),
    }
}

/// Identifies `head` with no file name: magic signatures and the text check only.
pub fn identify_bytes(head: &[u8]) -> Match {
    identify(head, "")
}

/// Runs the Rust examples in README.md as doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
