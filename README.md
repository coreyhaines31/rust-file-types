# rust-file-types

Rust library and CLI that identifies a file from its leading bytes and extension and returns the MIME type.

This is the Rust version of [blood-file-types](https://github.com/coreyhaines31/blood-file-types), with the same type table, decision rules, CLI and output. There is also a Go version, [go-file-types](https://github.com/coreyhaines31/go-file-types).

Give it the first bytes of a file and, optionally, the file's name. It answers with a short type name (`png`), the MIME type (`image/png`), the canonical extension (`png`), and how it decided: `magic` (a byte signature matched), `extension` (only the name said), `both` (they agreed, or the name refined the signature, such as a ZIP named `.docx`), or `fallback` (no signature or known extension; the content looked like text, binary, or was empty).

It is a library other Rust code depends on (the `filetypes` crate), plus a small command, `filetype`. There is no service, no account, no analytics, and no network access at runtime. It never executes input and never reads more than the first 64 KiB of a file.

## Supported types

Run `filetype list` (or `filetype list --json`) for the full table with every extension. Types found by magic signature:

| Group | Types (short name) |
| --- | --- |
| Images | PNG (`png`), JPEG (`jpeg`), GIF (`gif`), WebP (`webp`), BMP (`bmp`), TIFF (`tiff`), ICO (`ico`), CUR (`cur`), AVIF (`avif`), HEIC/HEIF (`heic`), Photoshop (`psd`), SVG as text (`svg`) |
| Documents | PDF (`pdf`), RTF (`rtf`), Word (`docx`), Excel (`xlsx`), PowerPoint (`pptx`), OpenDocument text, spreadsheet and presentation (`odt`, `ods`, `odp`), EPUB (`epub`) |
| Archives | ZIP (`zip`), Java archive (`jar`), Android package (`apk`), gzip (`gzip`), bzip2 (`bzip2`), XZ (`xz`), Zstandard (`zstd`), tar, POSIX ustar or GNU (`tar`), 7z (`7z`), RAR 4 and 5 (`rar`) |
| Audio | MP3, from an ID3 tag or a layer III frame sync (`mp3`), AAC in ADTS (`aac`), WAV (`wav`), FLAC, also behind an ID3 tag (`flac`), Ogg (`ogg`), Opus (`opus`), M4A (`m4a`) |
| Video | MP4 (`mp4`), QuickTime MOV (`mov`), 3GP (`3gp`), WebM (`webm`), Matroska (`mkv`), AVI (`avi`), Ogg Theora (`ogv`) |
| Fonts | WOFF (`woff`), WOFF2 (`woff2`), TrueType (`ttf`), OpenType CFF (`otf`) |
| Programs and data | WebAssembly (`wasm`), ELF (`elf`), Mach-O (`macho`), Windows PE (`exe`), Java class (`class`), SQLite 3 (`sqlite`) |
| Markup | HTML (`html`), XML (`xml`) |

Found by extension only, since they have no signature: JSON, CSV, Markdown, CSS, JavaScript, YAML and TOML. When no signature and no known extension match, the answer is `text` (`text/plain`, valid UTF-8 without NUL bytes, or UTF-16 with a byte order mark), `binary` (`application/octet-stream`), or `empty` (`application/x-empty`, for zero bytes).

### How it decides

1. Empty input is `empty`, whatever its name.
2. A magic signature wins. If the extension names the same type, the method is `both`. If the extension names a type built on the detected one (a ZIP named `.docx`, an XML file named `.svg`), that type is used and the method is `both`. A disagreeing extension is ignored: a PNG named `photo.jpg` is `png` by `magic`.
3. Without a signature, a known extension decides (`extension`). Text content with a text-format extension, such as `data.json`, is `both`.
4. Otherwise the content check answers `text` or `binary` (`fallback`).

ZIP-based formats are told apart by walking the archive's first local file headers: the stored `mimetype` entry of EPUB and OpenDocument, the `word/`, `xl/` and `ppt/` folders of Office Open XML, `META-INF/MANIFEST.MF` for JAR, and `AndroidManifest.xml` or `classes.dex` for APK.

## Build

You need Rust 1.85 or newer. The crate uses only the standard library: it has no dependencies, at runtime or for tests.

```sh
git clone https://github.com/coreyhaines31/rust-file-types
cd rust-file-types
cargo test
cargo build --release
sh tools/smoke.sh target/release/filetype
```

The binary is `target/release/filetype`. `cargo install --path .` puts `filetype` on your `PATH`.

## CLI

```sh
filetype photo.jpg
# photo.jpg: image/jpeg (jpeg, .jpg, both)

filetype --json archive.bin
# [{"path":"archive.bin","name":"gzip","mime":"application/gzip","ext":"gz","method":"magic","bytes_read":8192}]

cat file | filetype -
# -: application/pdf (pdf, .pdf, magic)

cat data | filetype --name data.csv -
# -: text/csv (csv, .csv, both)

filetype list
filetype list --json
filetype --help
```

Pass several files to identify each. `-` reads stdin; `--name NAME` gives stdin a file name for the extension hint. To identify a file literally named `list`, write `filetype -- list` or `filetype ./list`.

Exit status: `0` when every input was identified, `1` when an input could not be read (a missing file, a directory, no permission; the other inputs are still reported), and `2` for bad usage, such as an unknown option or no input. With `--json`, an unreadable input becomes `{"path": "...", "error": "no such file"}` in the output array.

## Library

Add the crate to your `Cargo.toml`. Until there is a release tag, pin a commit:

```toml
[dependencies]
filetypes = { git = "https://github.com/coreyhaines31/rust-file-types", rev = "<commit-sha>" }
```

Then call it:

```rust
fn describe(head: &[u8], file_name: &str) -> String {
    let m = filetypes::identify(head, file_name);
    format!("{} {} {}", m.name, m.mime, m.method.label())
}

// Magic wins over the name.
assert_eq!(describe(b"\x89PNG\r\n\x1a\n", "photo.jpg"), "png image/png magic");
```

The API:

- `filetypes::identify(head: &[u8], file_name: &str) -> filetypes::Match`: `file_name` may be `""` or a path; only its extension is used. Pass at most `filetypes::SNIFF_LEN` (65536) leading bytes; bytes past it are ignored, and most types need only the first 16.
- `filetypes::identify_bytes(head: &[u8]) -> filetypes::Match`: the same with no name.
- `filetypes::Match { name, mime, ext, method }`, where `method` is `filetypes::Method` (`Magic`, `Extension`, `Both`, `Fallback`) and `method.label()` (or `to_string()`) gives its lowercase name.
- `filetypes::all() -> &'static [filetypes::FileType]`: the whole table. `FileType` has `name`, `mime`, `ext`, `exts`, `parent`, `magic` and `description`; `to_json()` renders one entry as `filetype list --json` prints it.
- `filetypes::by_name(&str)`, `filetypes::by_extension(&str)` (any case, no dot), both returning `Option<&'static FileType>`, and `filetypes::extension_of(file_name) -> String`.
- `filetypes::sniff(head) -> &'static str`: just the magic signature check, `""` when none matches; `filetypes::looks_like_text(head) -> bool`: just the text check.

The library does no I/O, so reading files is up to you. The CLI reads at most the first 64 KiB of each file with positioned reads, so file size does not matter.

## Limits of v1

- ZIP-based formats are recognized only from entries whose local headers fall inside the first 64 KiB. Past that, a ZIP is `zip` unless its extension says `docx`, `jar` and so on. A ZIP named `.docx` is reported as `docx` without checking its contents further.
- Legacy Microsoft Office files (`.doc`, `.xls`, `.ppt`, Compound File Binary), old pre-POSIX tar archives without the `ustar` magic, and MPEG-4 sub-profiles beyond the major and compatible brands listed above are not distinguished.
- An ID3 tag is read as MP3 unless FLAC follows it.
- JSON, CSV, Markdown and the other text formats are known only by extension. Text detection accepts UTF-8 and UTF-16 with a byte order mark; Latin-1 and other legacy encodings with high bytes are reported as `binary`.
- An extension is trusted when no signature matches: four random bytes named `song.mp3` are reported as `mp3` by `extension`, which the method makes visible.
- Tested on Linux x86-64. The code uses only portable standard library APIs, but it has not been run on macOS or Windows.

## Data source and license

The signature table is not third-party data: it is code written for this project from the formats' public specifications, and MIME types follow the IANA Media Types registry. Nothing is copied from libmagic or shared-mime-info. [filetypes/NOTICE](filetypes/NOTICE) lists the specification consulted for each format. The table holds the same records as the one in blood-file-types, and a test checks `filetype list` and `filetype list --json` byte for byte against the Blood build's output.

The project is MIT licensed; see [LICENSE](LICENSE).

## Other Rust base libraries

- [rust-currency](https://github.com/coreyhaines31/rust-currency): looks up ISO 4217 currencies and their minor units, and rounds and formats an amount for a locale
- [rust-countries](https://github.com/coreyhaines31/rust-countries): normalizes country names and codes to ISO 3166 codes and lists states and provinces
- [rust-language-tags](https://github.com/coreyhaines31/rust-language-tags): parses and canonicalizes BCP 47 language tags and reports the language and script
- [rust-units](https://github.com/coreyhaines31/rust-units): converts and formats length, mass, volume, temperature, and data sizes
- [rust-holidays](https://github.com/coreyhaines31/rust-holidays): checks public holidays and business days for a country and adds a number of business days
- [rust-recurrence](https://github.com/coreyhaines31/rust-recurrence): parses an iCalendar RRULE and lists the dates it produces
- [rust-slugs](https://github.com/coreyhaines31/rust-slugs): turns a title into a URL slug, including accents and non-Latin scripts
- [rust-cron](https://github.com/coreyhaines31/rust-cron): parses a cron expression and returns the next run times
- [rust-test-data](https://github.com/coreyhaines31/rust-test-data): generates fake names, emails, addresses, and dates from a seed
