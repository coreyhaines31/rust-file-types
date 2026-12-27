//! The table of file types this library knows. Every signature is encoded by hand from the
//! format's public specification; see `filetypes/NOTICE` for the list of sources.

use crate::json;

/// One file type: a short name, its MIME type, its canonical extension and the other
/// extensions it goes by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileType {
    /// Short stable name, such as `png` or `docx`.
    pub name: &'static str,
    /// MIME type, such as `image/png`.
    pub mime: &'static str,
    /// Canonical extension without the dot, or `""` when the type has none.
    pub ext: &'static str,
    /// Every extension that maps to this type, canonical one first.
    pub exts: &'static [&'static str],
    /// The container this type refines, such as `zip` for `docx` or `text` for `json`;
    /// `""` when none. A file whose magic says `parent` and whose extension says this type
    /// is reported as this type.
    pub parent: &'static str,
    /// Whether this type has a magic signature, so it can be found from bytes alone.
    pub magic: bool,
    /// A human description.
    pub description: &'static str,
}

impl FileType {
    /// This type as a JSON object with the fields in declaration order, as
    /// `filetype list --json` prints it.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(160);
        out.push_str("{\"name\":");
        json::push_str(&mut out, self.name);
        out.push_str(",\"mime\":");
        json::push_str(&mut out, self.mime);
        out.push_str(",\"ext\":");
        json::push_str(&mut out, self.ext);
        out.push_str(",\"exts\":[");
        for (i, e) in self.exts.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            json::push_str(&mut out, e);
        }
        out.push_str("],\"parent\":");
        json::push_str(&mut out, self.parent);
        out.push_str(",\"magic\":");
        out.push_str(if self.magic { "true" } else { "false" });
        out.push_str(",\"description\":");
        json::push_str(&mut out, self.description);
        out.push('}');
        out
    }
}

const fn ft(
    name: &'static str,
    mime: &'static str,
    ext: &'static str,
    exts: &'static [&'static str],
    parent: &'static str,
    magic: bool,
    description: &'static str,
) -> FileType {
    FileType {
        name,
        mime,
        ext,
        exts,
        parent,
        magic,
        description,
    }
}

static TYPES: &[FileType] = &[
    // Images
    ft(
        "png",
        "image/png",
        "png",
        &["png"],
        "",
        true,
        "Portable Network Graphics",
    ),
    ft(
        "jpeg",
        "image/jpeg",
        "jpg",
        &["jpg", "jpeg", "jpe", "jfif"],
        "",
        true,
        "JPEG image",
    ),
    ft(
        "gif",
        "image/gif",
        "gif",
        &["gif"],
        "",
        true,
        "Graphics Interchange Format",
    ),
    ft(
        "webp",
        "image/webp",
        "webp",
        &["webp"],
        "",
        true,
        "WebP image",
    ),
    ft(
        "bmp",
        "image/bmp",
        "bmp",
        &["bmp", "dib"],
        "",
        true,
        "Windows bitmap",
    ),
    ft(
        "tiff",
        "image/tiff",
        "tif",
        &["tif", "tiff"],
        "",
        true,
        "Tagged Image File Format",
    ),
    ft(
        "ico",
        "image/vnd.microsoft.icon",
        "ico",
        &["ico"],
        "",
        true,
        "Windows icon",
    ),
    ft(
        "cur",
        "image/x-win-bitmap",
        "cur",
        &["cur"],
        "",
        true,
        "Windows cursor",
    ),
    ft(
        "avif",
        "image/avif",
        "avif",
        &["avif"],
        "",
        true,
        "AV1 Image File Format",
    ),
    ft(
        "heic",
        "image/heic",
        "heic",
        &["heic", "heif"],
        "",
        true,
        "High Efficiency Image File Format",
    ),
    ft(
        "psd",
        "image/vnd.adobe.photoshop",
        "psd",
        &["psd"],
        "",
        true,
        "Adobe Photoshop document",
    ),
    ft(
        "svg",
        "image/svg+xml",
        "svg",
        &["svg"],
        "xml",
        true,
        "Scalable Vector Graphics (text)",
    ),
    // Documents
    ft(
        "pdf",
        "application/pdf",
        "pdf",
        &["pdf"],
        "",
        true,
        "Portable Document Format",
    ),
    ft(
        "rtf",
        "application/rtf",
        "rtf",
        &["rtf"],
        "text",
        true,
        "Rich Text Format",
    ),
    ft(
        "docx",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "docx",
        &["docx", "docm", "dotx"],
        "zip",
        true,
        "Word document (Office Open XML)",
    ),
    ft(
        "xlsx",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "xlsx",
        &["xlsx", "xlsm", "xltx"],
        "zip",
        true,
        "Excel workbook (Office Open XML)",
    ),
    ft(
        "pptx",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "pptx",
        &["pptx", "pptm", "potx"],
        "zip",
        true,
        "PowerPoint presentation (Office Open XML)",
    ),
    ft(
        "odt",
        "application/vnd.oasis.opendocument.text",
        "odt",
        &["odt"],
        "zip",
        true,
        "OpenDocument text",
    ),
    ft(
        "ods",
        "application/vnd.oasis.opendocument.spreadsheet",
        "ods",
        &["ods"],
        "zip",
        true,
        "OpenDocument spreadsheet",
    ),
    ft(
        "odp",
        "application/vnd.oasis.opendocument.presentation",
        "odp",
        &["odp"],
        "zip",
        true,
        "OpenDocument presentation",
    ),
    ft(
        "epub",
        "application/epub+zip",
        "epub",
        &["epub"],
        "zip",
        true,
        "EPUB e-book",
    ),
    // Archives and compression
    ft(
        "zip",
        "application/zip",
        "zip",
        &["zip"],
        "",
        true,
        "ZIP archive",
    ),
    ft(
        "jar",
        "application/java-archive",
        "jar",
        &["jar", "war", "ear"],
        "zip",
        true,
        "Java archive",
    ),
    ft(
        "apk",
        "application/vnd.android.package-archive",
        "apk",
        &["apk"],
        "zip",
        true,
        "Android package",
    ),
    ft(
        "gzip",
        "application/gzip",
        "gz",
        &["gz", "tgz"],
        "",
        true,
        "gzip compressed data",
    ),
    ft(
        "bzip2",
        "application/x-bzip2",
        "bz2",
        &["bz2", "tbz2"],
        "",
        true,
        "bzip2 compressed data",
    ),
    ft(
        "xz",
        "application/x-xz",
        "xz",
        &["xz", "txz"],
        "",
        true,
        "XZ compressed data",
    ),
    ft(
        "zstd",
        "application/zstd",
        "zst",
        &["zst"],
        "",
        true,
        "Zstandard compressed data",
    ),
    ft(
        "tar",
        "application/x-tar",
        "tar",
        &["tar"],
        "",
        true,
        "tar archive (POSIX ustar or GNU)",
    ),
    ft(
        "7z",
        "application/x-7z-compressed",
        "7z",
        &["7z"],
        "",
        true,
        "7-Zip archive",
    ),
    ft(
        "rar",
        "application/vnd.rar",
        "rar",
        &["rar"],
        "",
        true,
        "RAR archive (v4 or v5)",
    ),
    // Audio
    ft(
        "mp3",
        "audio/mpeg",
        "mp3",
        &["mp3"],
        "",
        true,
        "MPEG audio layer III (ID3 tag or frame sync)",
    ),
    ft(
        "aac",
        "audio/aac",
        "aac",
        &["aac"],
        "",
        true,
        "AAC audio in ADTS frames",
    ),
    ft("wav", "audio/wav", "wav", &["wav"], "", true, "WAVE audio"),
    ft(
        "flac",
        "audio/flac",
        "flac",
        &["flac"],
        "",
        true,
        "Free Lossless Audio Codec",
    ),
    ft(
        "ogg",
        "audio/ogg",
        "ogg",
        &["ogg", "oga"],
        "",
        true,
        "Ogg container (Vorbis or other audio)",
    ),
    ft(
        "opus",
        "audio/opus",
        "opus",
        &["opus"],
        "ogg",
        true,
        "Opus audio in Ogg",
    ),
    ft(
        "m4a",
        "audio/mp4",
        "m4a",
        &["m4a", "m4b"],
        "mp4",
        true,
        "MPEG-4 audio",
    ),
    // Video
    ft(
        "mp4",
        "video/mp4",
        "mp4",
        &["mp4", "m4v"],
        "",
        true,
        "MPEG-4 (ISO base media file)",
    ),
    ft(
        "mov",
        "video/quicktime",
        "mov",
        &["mov", "qt"],
        "mp4",
        true,
        "QuickTime movie",
    ),
    ft(
        "3gp",
        "video/3gpp",
        "3gp",
        &["3gp", "3g2"],
        "mp4",
        true,
        "3GPP multimedia",
    ),
    ft(
        "webm",
        "video/webm",
        "webm",
        &["webm"],
        "mkv",
        true,
        "WebM (Matroska profile)",
    ),
    ft(
        "mkv",
        "video/x-matroska",
        "mkv",
        &["mkv", "mka", "mk3d"],
        "",
        true,
        "Matroska",
    ),
    ft(
        "avi",
        "video/x-msvideo",
        "avi",
        &["avi"],
        "",
        true,
        "Audio Video Interleave",
    ),
    ft(
        "ogv",
        "video/ogg",
        "ogv",
        &["ogv"],
        "ogg",
        true,
        "Theora video in Ogg",
    ),
    // Fonts
    ft(
        "woff",
        "font/woff",
        "woff",
        &["woff"],
        "",
        true,
        "Web Open Font Format",
    ),
    ft(
        "woff2",
        "font/woff2",
        "woff2",
        &["woff2"],
        "",
        true,
        "Web Open Font Format 2",
    ),
    ft(
        "ttf",
        "font/ttf",
        "ttf",
        &["ttf"],
        "",
        true,
        "TrueType font",
    ),
    ft(
        "otf",
        "font/otf",
        "otf",
        &["otf"],
        "",
        true,
        "OpenType font (CFF outlines)",
    ),
    // Executables and databases
    ft(
        "wasm",
        "application/wasm",
        "wasm",
        &["wasm"],
        "",
        true,
        "WebAssembly binary module",
    ),
    ft(
        "elf",
        "application/x-elf",
        "",
        &["elf", "so", "o"],
        "",
        true,
        "ELF executable or object",
    ),
    ft(
        "macho",
        "application/x-mach-binary",
        "",
        &["dylib"],
        "",
        true,
        "Mach-O executable or object",
    ),
    ft(
        "exe",
        "application/vnd.microsoft.portable-executable",
        "exe",
        &["exe", "dll"],
        "",
        true,
        "Windows PE executable",
    ),
    ft(
        "class",
        "application/java-vm",
        "class",
        &["class"],
        "",
        true,
        "Java class file",
    ),
    ft(
        "sqlite",
        "application/vnd.sqlite3",
        "sqlite",
        &["sqlite", "sqlite3", "db"],
        "",
        true,
        "SQLite 3 database",
    ),
    // Text formats
    ft(
        "html",
        "text/html",
        "html",
        &["html", "htm"],
        "text",
        true,
        "HTML document",
    ),
    ft(
        "xml",
        "application/xml",
        "xml",
        &["xml"],
        "text",
        true,
        "XML document",
    ),
    ft(
        "json",
        "application/json",
        "json",
        &["json"],
        "text",
        false,
        "JSON (by extension)",
    ),
    ft(
        "csv",
        "text/csv",
        "csv",
        &["csv"],
        "text",
        false,
        "Comma-separated values (by extension)",
    ),
    ft(
        "markdown",
        "text/markdown",
        "md",
        &["md", "markdown"],
        "text",
        false,
        "Markdown (by extension)",
    ),
    ft(
        "css",
        "text/css",
        "css",
        &["css"],
        "text",
        false,
        "CSS stylesheet (by extension)",
    ),
    ft(
        "javascript",
        "text/javascript",
        "js",
        &["js", "mjs", "cjs"],
        "text",
        false,
        "JavaScript (by extension)",
    ),
    ft(
        "yaml",
        "application/yaml",
        "yaml",
        &["yaml", "yml"],
        "text",
        false,
        "YAML (by extension)",
    ),
    ft(
        "toml",
        "application/toml",
        "toml",
        &["toml"],
        "text",
        false,
        "TOML (by extension)",
    ),
    // Fallbacks
    ft(
        "text",
        "text/plain",
        "txt",
        &["txt", "text", "log"],
        "",
        false,
        "Plain text (UTF-8 or UTF-16 with BOM)",
    ),
    ft(
        "binary",
        "application/octet-stream",
        "bin",
        &["bin"],
        "",
        false,
        "Unrecognized binary data",
    ),
    ft(
        "empty",
        "application/x-empty",
        "",
        &[],
        "",
        false,
        "Empty input (zero bytes)",
    ),
];

/// Every file type this library knows, in the order `filetype list` prints them.
pub fn all() -> &'static [FileType] {
    TYPES
}

/// The type named `name` (such as `png`), or `None` when this library has no such type.
pub fn by_name(name: &str) -> Option<&'static FileType> {
    TYPES.iter().find(|t| t.name == name)
}

/// The type whose extensions include `ext` (without the dot, any ASCII case), or `None`.
pub fn by_extension(ext: &str) -> Option<&'static FileType> {
    if ext.is_empty() {
        return None;
    }
    TYPES
        .iter()
        .find(|t| t.exts.iter().any(|e| e.eq_ignore_ascii_case(ext)))
}

/// The extension of `file_name`, ASCII-lowercased and without the dot: the text after the
/// last `.` of the last path component (split at `/` or `\`). `""` when there is none, and
/// for dotfiles such as `.bashrc`.
pub fn extension_of(file_name: &str) -> String {
    let start = file_name.rfind(['/', '\\']).map_or(0, |i| i + 1);
    let last = &file_name[start..];
    match last.rfind('.') {
        Some(dot) if dot > 0 && dot + 1 < last.len() => last[dot + 1..].to_ascii_lowercase(),
        _ => String::new(),
    }
}
