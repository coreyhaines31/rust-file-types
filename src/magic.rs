//! Magic-signature detection. Each check below is written from the format's public
//! specification (see `filetypes/NOTICE`); none is copied from libmagic or shared-mime-info.

/// How many leading bytes [`identify`](crate::identify) looks at, at most. Most signatures
/// sit in the first 16 bytes; tar needs offset 257, and telling ZIP-based formats apart walks
/// the first local file headers, which usually fit well inside this window.
pub const SNIFF_LEN: usize = 65536;

/// Whether `d` holds `sig` at offset `at`.
fn has(d: &[u8], at: usize, sig: &[u8]) -> bool {
    d.get(at..).is_some_and(|rest| rest.starts_with(sig))
}

fn u16_le(d: &[u8], at: usize) -> usize {
    usize::from(d[at]) | (usize::from(d[at + 1]) << 8)
}

fn u32_le(d: &[u8], at: usize) -> u64 {
    u64::from(u32::from_le_bytes([d[at], d[at + 1], d[at + 2], d[at + 3]]))
}

fn u32_be(d: &[u8], at: usize) -> u64 {
    u64::from(u32::from_be_bytes([d[at], d[at + 1], d[at + 2], d[at + 3]]))
}

/// A `u64` offset as a `usize`, saturating where `usize` is narrower; such an offset is past
/// any window anyway.
fn offset(v: u64) -> usize {
    usize::try_from(v).unwrap_or(usize::MAX)
}

/// The offset of the first `needle` that lies wholly inside `d[from..to]`, or `to` when there
/// is none (also when `from > to`).
fn find(d: &[u8], from: usize, to: usize, needle: &[u8]) -> usize {
    if from > to {
        return to;
    }
    d[from..to]
        .windows(needle.len())
        .position(|w| w == needle)
        .map_or(to, |i| from + i)
}

/// The name of the type whose magic signature `d` starts with, or `""` when no signature
/// matches. `d` is the start of a file; it may be shorter than the file.
pub fn sniff(d: &[u8]) -> &'static str {
    let n = d.len();
    if n == 0 {
        return "";
    }
    // Images
    if has(d, 0, b"\x89PNG\r\n\x1a\n") {
        return "png";
    }
    if has(d, 0, b"\xff\xd8\xff") {
        return "jpeg";
    }
    if has(d, 0, b"GIF87a") || has(d, 0, b"GIF89a") {
        return "gif";
    }
    if has(d, 0, b"II*\x00") || has(d, 0, b"MM\x00*") {
        return "tiff";
    }
    if has(d, 0, b"8BPS") {
        return "psd";
    }
    if is_bmp(d) {
        return "bmp";
    }
    if has(d, 0, b"\x00\x00\x01\x00") && n >= 6 && u16_le(d, 4) > 0 {
        return "ico";
    }
    if has(d, 0, b"\x00\x00\x02\x00") && n >= 6 && u16_le(d, 4) > 0 {
        return "cur";
    }
    // RIFF containers: WebP, WAVE, AVI
    if has(d, 0, b"RIFF") {
        if has(d, 8, b"WEBP") {
            return "webp";
        }
        if has(d, 8, b"WAVE") {
            return "wav";
        }
        if has(d, 8, b"AVI ") {
            return "avi";
        }
    }
    // Documents
    if is_pdf(d) {
        return "pdf";
    }
    if has(d, 0, b"{\\rtf") {
        return "rtf";
    }
    // Archives and compression
    if has(d, 0, b"PK\x03\x04") {
        return zip_kind(d);
    }
    if has(d, 0, b"PK\x05\x06") || has(d, 0, b"PK\x07\x08") {
        return "zip";
    }
    if has(d, 0, b"\x1f\x8b\x08") {
        return "gzip";
    }
    if has(d, 0, b"BZh") && n >= 4 && (b'1'..=b'9').contains(&d[3]) {
        return "bzip2";
    }
    if has(d, 0, b"\xfd7zXZ\x00") {
        return "xz";
    }
    if has(d, 0, b"\x28\xb5\x2f\xfd") {
        return "zstd";
    }
    if has(d, 0, b"7z\xbc\xaf\x27\x1c") {
        return "7z";
    }
    if has(d, 0, b"Rar!\x1a\x07\x00") || has(d, 0, b"Rar!\x1a\x07\x01\x00") {
        return "rar";
    }
    if has(d, 257, b"ustar\x00") || has(d, 257, b"ustar  \x00") {
        return "tar";
    }
    // Audio
    if has(d, 0, b"fLaC") {
        return "flac";
    }
    if has(d, 0, b"OggS") {
        return ogg_kind(d);
    }
    if has(d, 0, b"ID3") {
        return id3_kind(d);
    }
    if is_mp3_frame(d, 0) {
        return "mp3";
    }
    if n >= 2 && d[0] == 0xff && (d[1] & 0xf6) == 0xf0 {
        return "aac";
    }
    // ISO base media (MP4 family) and QuickTime
    if has(d, 4, b"ftyp") {
        return ftyp_kind(d);
    }
    if has(d, 4, b"moov") || has(d, 4, b"mdat") || has(d, 4, b"wide") {
        return "mov";
    }
    // Matroska and WebM
    if has(d, 0, b"\x1a\x45\xdf\xa3") {
        return ebml_kind(d);
    }
    // Fonts
    if has(d, 0, b"wOFF") {
        return "woff";
    }
    if has(d, 0, b"wOF2") {
        return "woff2";
    }
    if has(d, 0, b"OTTO") {
        return "otf";
    }
    if has(d, 0, b"\x00\x01\x00\x00") && n >= 12 {
        return "ttf";
    }
    // Executables and databases
    if has(d, 0, b"\x00asm") {
        return "wasm";
    }
    if has(d, 0, b"\x7fELF") {
        return "elf";
    }
    const MACHO: [&[u8]; 4] = [
        b"\xfe\xed\xfa\xce",
        b"\xfe\xed\xfa\xcf",
        b"\xce\xfa\xed\xfe",
        b"\xcf\xfa\xed\xfe",
    ];
    if MACHO.iter().any(|sig| has(d, 0, sig)) {
        return "macho";
    }
    if has(d, 0, b"\xca\xfe\xba\xbe") && n >= 8 {
        // Java class files and Mach-O universal binaries share this magic. A class file's
        // next word is its version (major >= 45); a universal binary's is its small arch count.
        return if u32_be(d, 4) < 45 { "macho" } else { "class" };
    }
    if is_pe(d) {
        return "exe";
    }
    if has(d, 0, b"SQLite format 3\x00") {
        return "sqlite";
    }
    // Markup with a recognizable start
    markup_kind(d)
}

/// BMP: `BM`, then a DIB header whose size is one the format defines.
fn is_bmp(d: &[u8]) -> bool {
    if !has(d, 0, b"BM") || d.len() < 18 {
        return false;
    }
    matches!(u32_le(d, 14), 12 | 40 | 52 | 56 | 64 | 108 | 124)
}

/// PDF: `%PDF-` at the start, or within the first 1024 bytes as readers allow.
fn is_pdf(d: &[u8]) -> bool {
    let limit = d.len().min(1024);
    find(d, 0, limit, b"%PDF-") < limit
}

/// PE: `MZ`, then `PE\0\0` at the offset stored at 0x3C, when that offset is in the window.
fn is_pe(d: &[u8]) -> bool {
    if !has(d, 0, b"MZ") || d.len() < 64 {
        return false;
    }
    has(d, offset(u32_le(d, 60)), b"PE\x00\x00")
}

/// MPEG audio layer III frame header at `at`: 11 sync bits, a defined version, layer III,
/// and a bitrate and sample rate index that are not reserved.
fn is_mp3_frame(d: &[u8], at: usize) -> bool {
    if at + 3 > d.len() || d[at] != 0xff || (d[at + 1] & 0xe0) != 0xe0 {
        return false;
    }
    let version = (d[at + 1] >> 3) & 3;
    let layer = (d[at + 1] >> 1) & 3;
    let bitrate = d[at + 2] >> 4;
    let rate = (d[at + 2] >> 2) & 3;
    version != 1 && layer == 1 && bitrate != 15 && rate != 3
}

/// An ID3v2 tag: usually MP3, but FLAC files may also carry one. The tag size is four
/// 7-bit bytes at offset 6, plus a 10-byte header (and a 10-byte footer when flagged).
fn id3_kind(d: &[u8]) -> &'static str {
    if d.len() < 10 {
        return "mp3";
    }
    let size = d[6..10]
        .iter()
        .fold(0usize, |acc, &b| (acc << 7) | usize::from(b));
    let footer = if d[5] & 0x10 != 0 { 10 } else { 0 };
    if has(d, 10 + size + footer, b"fLaC") {
        "flac"
    } else {
        "mp3"
    }
}

/// Ogg: the codec's identification header starts the first page's payload (offset 28 for a
/// first page with one segment).
fn ogg_kind(d: &[u8]) -> &'static str {
    if has(d, 28, b"OpusHead") {
        "opus"
    } else if has(d, 28, b"\x80theora") {
        "ogv"
    } else {
        "ogg"
    }
}

/// ISO base media file: the major brand at offset 8, then the compatible brands, names the
/// profile.
fn ftyp_kind(d: &[u8]) -> &'static str {
    if d.len() < 12 {
        return "mp4";
    }
    let box_len = offset(u32_be(d, 0)).min(d.len());
    if let Some(kind) = brand_kind(d, 8) {
        return kind;
    }
    // Compatible brands run from offset 16 to the end of the ftyp box. Only image brands
    // override the generic answer here.
    (16..)
        .step_by(4)
        .take_while(|at| at + 4 <= box_len)
        .filter_map(|at| brand_kind(d, at))
        .find(|k| *k == "avif" || *k == "heic")
        .unwrap_or("mp4")
}

fn brand_kind(d: &[u8], at: usize) -> Option<&'static str> {
    let any = |brands: &[&[u8]]| brands.iter().any(|b| has(d, at, b));
    if any(&[b"qt  "]) {
        Some("mov")
    } else if any(&[b"M4A ", b"M4B ", b"M4P "]) {
        Some("m4a")
    } else if any(&[b"avif", b"avis"]) {
        Some("avif")
    } else if any(&[b"heic", b"heix", b"heim", b"heis", b"hevc", b"hevx"]) {
        Some("heic")
    } else if any(&[b"3gp", b"3g2"]) {
        Some("3gp")
    } else {
        None
    }
}

/// EBML: the DocType element (ID 0x4282) in the header says `webm` or `matroska`.
fn ebml_kind(d: &[u8]) -> &'static str {
    let limit = d.len().min(4096);
    let at = find(d, 4, limit, b"\x42\x82");
    // A one-byte EBML size has its top bit set; the doctype follows it.
    if at + 3 > limit || d[at + 2] & 0x80 == 0 {
        return "mkv";
    }
    if has(d, at + 3, b"webm") {
        "webm"
    } else {
        "mkv"
    }
}

/// A ZIP archive whose first local file headers name a known ZIP-based format. Walks local
/// headers inside `d` only; stops at the first one it cannot follow.
fn zip_kind(d: &[u8]) -> &'static str {
    let n = d.len();
    let mut seen_content_types = false;
    let mut seen_meta_manifest = false;
    let mut at = 0usize;
    for count in 0..64 {
        if at.saturating_add(30) > n || !has(d, at, b"PK\x03\x04") {
            break;
        }
        let flags = u16_le(d, at + 6);
        let method = u16_le(d, at + 8);
        let csize = offset(u32_le(d, at + 18));
        let name_len = u16_le(d, at + 26);
        let extra_len = u16_le(d, at + 28);
        let name_at = at + 30;
        if name_at + name_len > n {
            break;
        }
        let name = &d[name_at..name_at + name_len];
        let data_at = name_at + name_len + extra_len;
        // OpenDocument and EPUB put an uncompressed `mimetype` entry first.
        if count == 0 && name == b"mimetype" && method == 0 {
            if let Some(kind) = mimetype_kind(d, data_at, csize) {
                return kind;
            }
        }
        if name == b"AndroidManifest.xml" || name == b"classes.dex" {
            return "apk";
        }
        if name.starts_with(b"word/") {
            return "docx";
        }
        if name.starts_with(b"xl/") {
            return "xlsx";
        }
        if name.starts_with(b"ppt/") {
            return "pptx";
        }
        if name == b"[Content_Types].xml" {
            seen_content_types = true;
        }
        if name == b"META-INF/MANIFEST.MF" || name.ends_with(b".class") {
            seen_meta_manifest = true;
        }
        // With a data descriptor (flag bit 3) the sizes here are zero: search for the next
        // local header instead of skipping by size.
        at = if flags & 8 != 0 {
            find(d, data_at, n, b"PK\x03\x04")
        } else {
            data_at.saturating_add(csize)
        };
    }
    if seen_meta_manifest && !seen_content_types {
        "jar"
    } else {
        "zip"
    }
}

fn mimetype_kind(d: &[u8], at: usize, len: usize) -> Option<&'static str> {
    if len > 128 || at + len > d.len() {
        return None;
    }
    match &d[at..at + len] {
        b"application/epub+zip" => Some("epub"),
        b"application/vnd.oasis.opendocument.text" => Some("odt"),
        b"application/vnd.oasis.opendocument.spreadsheet" => Some("ods"),
        b"application/vnd.oasis.opendocument.presentation" => Some("odp"),
        _ => None,
    }
}

/// SVG, HTML and XML: text that starts (after a UTF-8 byte order mark and whitespace) with a
/// recognizable tag.
fn markup_kind(d: &[u8]) -> &'static str {
    let n = d.len();
    let bom = if has(d, 0, b"\xef\xbb\xbf") { 3 } else { 0 };
    let start = d[bom..]
        .iter()
        .position(|c| !matches!(c, b' ' | b'\t' | b'\n' | b'\r'))
        .map_or(n, |i| bom + i);
    if start >= n || d[start] != b'<' {
        return "";
    }
    let limit = n.min(4096);
    let has_svg = find(d, start, limit, b"<svg") < limit;
    let starts = |lit: &str| starts_ci(d, start, lit);
    if starts("<svg") {
        "svg"
    } else if starts("<!doctype html") || starts("<html") {
        "html"
    } else if starts("<?xml") || starts("<!--") || starts("<!doctype svg") {
        if has_svg {
            "svg"
        } else if starts("<?xml") {
            "xml"
        } else {
            ""
        }
    } else {
        ""
    }
}

fn starts_ci(d: &[u8], at: usize, lit: &str) -> bool {
    d.get(at..at + lit.len())
        .is_some_and(|s| s.eq_ignore_ascii_case(lit.as_bytes()))
}

/// The end of `d` without a trailing multibyte UTF-8 lead that the window may have cut off:
/// a last byte of 0xC0 or more, a second-to-last of 0xE0 or more, or a third-to-last of 0xF0
/// or more. Only lead-byte thresholds are checked.
fn rewind_incomplete(d: &[u8]) -> usize {
    let n = d.len();
    if n >= 1 && d[n - 1] >= 0xc0 {
        n - 1
    } else if n >= 2 && d[n - 2] >= 0xe0 {
        n - 2
    } else if n >= 3 && d[n - 3] >= 0xf0 {
        n - 3
    } else {
        n
    }
}

/// Whether `d` looks like text: UTF-16 with a byte order mark, or UTF-8 with no NUL bytes and
/// almost no control characters. A multibyte character cut off at the end of `d` is allowed,
/// since `d` may be only the start of a file.
pub fn looks_like_text(d: &[u8]) -> bool {
    if d.is_empty() {
        return false;
    }
    if has(d, 0, b"\xff\xfe") || has(d, 0, b"\xfe\xff") {
        return true;
    }
    let body = &d[..rewind_incomplete(d)];
    if std::str::from_utf8(body).is_err() || body.contains(&0) {
        return false;
    }
    let controls = body
        .iter()
        .filter(|&&b| (b < 32 && !matches!(b, b'\t' | b'\n' | b'\r' | 12 | 27)) || b == 127)
        .count();
    // Allow a stray control character or two in real text, but no more than 1 in 100.
    controls * 100 <= body.len()
}
