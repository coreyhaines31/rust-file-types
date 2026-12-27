//! Library tests, ported from blood-file-types `filetypes/lib_tests.blood`, plus regression
//! tests for inputs the Rust version must answer without panicking.

use std::collections::HashSet;

use filetypes::{
    all, by_extension, by_name, extension_of, identify, identify_bytes, looks_like_text, sniff,
    Method, SNIFF_LEN,
};

/// `name/method` for `d` named `file`.
fn how(d: &[u8], file: &str) -> String {
    let m = identify(d, file);
    format!("{}/{}", m.name, m.method)
}

/// The type name for `d` with no file name.
fn kind(d: &[u8]) -> &'static str {
    identify(d, "").name
}

/// `len` zero bytes with `sig` written at offset `at`.
fn at_offset(sig: &[u8], at: usize, len: usize) -> Vec<u8> {
    let mut b = vec![0; at];
    b.extend_from_slice(sig);
    if b.len() < len {
        b.resize(len, 0);
    }
    b
}

/// Appends one stored (uncompressed) ZIP local file entry.
fn zip_entry(b: &mut Vec<u8>, name: &str, data: &str) {
    b.extend_from_slice(b"PK\x03\x04");
    b.extend_from_slice(&20u16.to_le_bytes()); // version needed
    b.extend_from_slice(&0u16.to_le_bytes()); // flags
    b.extend_from_slice(&0u16.to_le_bytes()); // method: stored
    b.extend_from_slice(&0u32.to_le_bytes()); // time and date
    b.extend_from_slice(&0u32.to_le_bytes()); // crc-32
    b.extend_from_slice(&(data.len() as u32).to_le_bytes());
    b.extend_from_slice(&(data.len() as u32).to_le_bytes());
    b.extend_from_slice(&(name.len() as u16).to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes()); // extra length
    b.extend_from_slice(name.as_bytes());
    b.extend_from_slice(data.as_bytes());
}

/// A ZIP archive holding stored entries with these names (each holding `x`), except that a
/// first entry named `mimetype` holds `mimetype`.
fn zip_of(names: &[&str], mimetype: &str) -> Vec<u8> {
    let mut b = Vec::new();
    if !mimetype.is_empty() {
        zip_entry(&mut b, "mimetype", mimetype);
    }
    for n in names {
        zip_entry(&mut b, n, "x");
    }
    b.extend_from_slice(b"PK\x01\x02");
    b
}

/// A 64-byte Ogg page whose first packet, at offset 28, starts with `packet`.
fn ogg_page(packet: &[u8]) -> Vec<u8> {
    let mut page = at_offset(packet, 28, 64);
    page[..4].copy_from_slice(b"OggS");
    page
}

#[test]
fn images_by_magic() {
    assert_eq!(kind(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"), "png");
    assert_eq!(kind(b"\xff\xd8\xff\xe0\x00\x10JFIF\x00"), "jpeg");
    assert_eq!(kind(b"\xff\xd8\xff\xdb\x00\x43"), "jpeg");
    assert_eq!(kind(b"GIF87a\x01\x00\x01\x00"), "gif");
    assert_eq!(kind(b"GIF89a\x01\x00\x01\x00"), "gif");
    assert_eq!(kind(b"RIFF\x1a\x00\x00\x00WEBPVP8 "), "webp");
    assert_eq!(
        kind(b"BM\x3a\x00\x00\x00\x00\x00\x00\x00\x36\x00\x00\x00\x28\x00\x00\x00"),
        "bmp"
    );
    assert_eq!(kind(b"II*\x00\x08\x00\x00\x00"), "tiff");
    assert_eq!(kind(b"MM\x00*\x00\x00\x00\x08"), "tiff");
    assert_eq!(kind(b"\x00\x00\x01\x00\x01\x00\x10\x10"), "ico");
    assert_eq!(kind(b"\x00\x00\x02\x00\x01\x00\x10\x10"), "cur");
    assert_eq!(kind(b"8BPS\x00\x01"), "psd");
    assert_eq!(
        kind(b"\x00\x00\x00\x1cftypavif\x00\x00\x00\x00avifmif1"),
        "avif"
    );
    assert_eq!(
        kind(b"\x00\x00\x00\x18ftypheic\x00\x00\x00\x00mif1heic"),
        "heic"
    );
    assert_eq!(
        kind(b"\x00\x00\x00\x18ftypmif1\x00\x00\x00\x00mif1heic"),
        "heic"
    );
}

#[test]
fn weak_image_signatures_need_their_details() {
    // BMP needs a DIB header size the format defines; ICO and CUR need a nonzero image count.
    assert_eq!(
        kind(b"BM\x3a\x00\x00\x00\x00\x00\x00\x00\x36\x00\x00\x00\x29\x00\x00\x00"),
        "binary"
    );
    assert_eq!(kind(b"\x00\x00\x01\x00\x00\x00\x10\x10"), "binary");
    // An image brand among the compatible brands only counts inside the ftyp box.
    assert_eq!(
        kind(b"\x00\x00\x00\x14ftypmif1\x00\x00\x00\x00mif1heic"),
        "mp4"
    );
}

#[test]
fn svg_html_and_xml_are_text_with_markup() {
    assert_eq!(
        kind(b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>"),
        "svg"
    );
    assert_eq!(
        kind(b"\xef\xbb\xbf\n  <?xml version=\"1.0\"?>\n<!-- c -->\n<svg width=\"1\"/>"),
        "svg"
    );
    assert_eq!(
        kind(b"<!DOCTYPE svg PUBLIC \"-//W3C//DTD SVG 1.1//EN\">\n<svg/>"),
        "svg"
    );
    assert_eq!(
        kind(b"<?xml version=\"1.0\"?><note><to>a</to></note>"),
        "xml"
    );
    assert_eq!(
        kind(b"<!doctype html>\n<html><body>hi</body></html>"),
        "html"
    );
    assert_eq!(kind(b"<HTML><BODY>hi</BODY></HTML>"), "html");
    assert_eq!(identify(b"<svg/>", "").mime, "image/svg+xml");
    // A comment without an SVG element after it is plain text, not XML.
    assert_eq!(kind(b"<!-- just a comment -->\n"), "text");
}

#[test]
fn xml_takes_any_text_format_extension() {
    assert_eq!(how(b"<?xml version=\"1.0\"?><a/>", "feed.xml"), "xml/both");
    assert_eq!(
        how(b"<?xml version=\"1.0\"?><a/>", "drawing.svg"),
        "svg/both"
    );
    assert_eq!(how(b"<?xml version=\"1.0\"?><a/>", "odd.json"), "json/both");
    // HTML is not refined that way: a disagreeing extension is ignored.
    assert_eq!(how(b"<!doctype html><p>", "page.json"), "html/magic");
}

#[test]
fn documents_and_rtf() {
    assert_eq!(kind(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"), "pdf");
    assert_eq!(kind(b"\n\n%PDF-1.4\n"), "pdf");
    assert_eq!(kind(b"{\\rtf1\\ansi hello}"), "rtf");
    // `%PDF-` must start within the first 1024 bytes.
    let mut late = vec![b' '; 1020];
    late.extend_from_slice(b"%PDF-1.4\n");
    assert_eq!(kind(&late), "text");
}

#[test]
fn archives_and_compression() {
    assert_eq!(
        kind(b"PK\x05\x06\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"),
        "zip"
    );
    assert_eq!(kind(&zip_of(&["hello.txt", "b/c.txt"], "")), "zip");
    assert_eq!(kind(b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03"), "gzip");
    assert_eq!(kind(b"BZh91AY&SY"), "bzip2");
    assert_eq!(kind(b"\xfd7zXZ\x00\x00\x04"), "xz");
    assert_eq!(kind(b"\x28\xb5\x2f\xfd\x04\x00"), "zstd");
    assert_eq!(kind(b"7z\xbc\xaf\x27\x1c\x00\x04"), "7z");
    assert_eq!(kind(b"Rar!\x1a\x07\x00\xcf\x90"), "rar");
    assert_eq!(kind(b"Rar!\x1a\x07\x01\x00\x33\x92"), "rar");
    assert_eq!(kind(&at_offset(b"ustar\x0000", 257, 512)), "tar");
    assert_eq!(kind(&at_offset(b"ustar  \x00", 257, 512)), "tar");
}

#[test]
fn tar_needs_its_magic_at_offset_257_exactly() {
    // 512 zero bytes with the magic one byte late is not tar; it is binary.
    assert_eq!(kind(&at_offset(b"ustar\x0000", 258, 512)), "binary");
    // A file too short to reach offset 257 is not tar either.
    assert_eq!(kind(b"ustar\x00"), "binary");
}

#[test]
fn zip_based_formats() {
    let ooxml = |part: &str| zip_of(&["[Content_Types].xml", "_rels/.rels", part], "");
    assert_eq!(kind(&ooxml("word/document.xml")), "docx");
    assert_eq!(kind(&ooxml("xl/workbook.xml")), "xlsx");
    assert_eq!(kind(&ooxml("ppt/presentation.xml")), "pptx");
    assert_eq!(
        kind(&zip_of(
            &["META-INF/container.xml", "OEBPS/content.opf"],
            "application/epub+zip"
        )),
        "epub"
    );
    assert_eq!(
        kind(&zip_of(
            &["content.xml"],
            "application/vnd.oasis.opendocument.text"
        )),
        "odt"
    );
    assert_eq!(
        kind(&zip_of(
            &["content.xml"],
            "application/vnd.oasis.opendocument.spreadsheet"
        )),
        "ods"
    );
    assert_eq!(
        kind(&zip_of(
            &["content.xml"],
            "application/vnd.oasis.opendocument.presentation"
        )),
        "odp"
    );
    assert_eq!(
        kind(&zip_of(
            &["META-INF/MANIFEST.MF", "com/example/Main.class"],
            ""
        )),
        "jar"
    );
    assert_eq!(
        kind(&zip_of(
            &["AndroidManifest.xml", "META-INF/MANIFEST.MF", "classes.dex"],
            ""
        )),
        "apk"
    );
    assert_eq!(
        identify(&zip_of(&["word/document.xml"], ""), "").mime,
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    );
}

#[test]
fn zip_details() {
    // A `mimetype` entry counts only when it comes first.
    let mut late = Vec::new();
    zip_entry(&mut late, "a.txt", "x");
    zip_entry(&mut late, "mimetype", "application/epub+zip");
    assert_eq!(kind(&late), "zip");
    // Class files with an OOXML content types part are not a JAR.
    assert_eq!(
        kind(&zip_of(&["a/B.class", "[Content_Types].xml"], "")),
        "zip"
    );
    // A data descriptor (flag bit 3) makes the walk search for the next local header.
    let mut z = Vec::new();
    zip_entry(&mut z, "a.txt", "hello");
    z[6] = 8;
    z[18..26].fill(0);
    z.extend_from_slice(b"PK\x07\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00");
    zip_entry(&mut z, "word/document.xml", "x");
    assert_eq!(kind(&z), "docx");
}

#[test]
fn zip_refined_by_extension_when_entries_do_not_say() {
    // An OOXML file whose part folders sit past what we read: the extension decides.
    let z = zip_of(&["[Content_Types].xml"], "");
    assert_eq!(how(&z, "report.docx"), "docx/both");
    assert_eq!(how(&z, "report.xlsx"), "xlsx/both");
    assert_eq!(how(&z, "report.zip"), "zip/both");
    assert_eq!(how(&z, "report.png"), "zip/magic");
    assert_eq!(how(&z, ""), "zip/magic");
}

#[test]
fn audio() {
    assert_eq!(
        kind(b"ID3\x04\x00\x00\x00\x00\x00\x00\xff\xfb\x90\x64"),
        "mp3"
    );
    assert_eq!(kind(b"\xff\xfb\x90\x64\x00\x00\x00\x00"), "mp3");
    assert_eq!(kind(b"\xff\xf3\x48\xc4\x00\x00"), "mp3");
    assert_eq!(kind(b"\xff\xf1\x50\x80\x02\x1f\xfc"), "aac");
    assert_eq!(kind(b"RIFF\x24\x00\x00\x00WAVEfmt "), "wav");
    assert_eq!(kind(b"fLaC\x00\x00\x00\x22"), "flac");
    // FLAC with an ID3v2 tag in front: a 4-byte tag body, then `fLaC`.
    assert_eq!(kind(b"ID3\x03\x00\x00\x00\x00\x00\x04abcdfLaC\x00"), "flac");
    // With the footer flag set, `fLaC` sits 10 bytes further on.
    let mut footer = b"ID3\x04\x00\x10\x00\x00\x00\x04abcd".to_vec();
    footer.extend_from_slice(&[0; 10]);
    footer.extend_from_slice(b"fLaC");
    assert_eq!(kind(&footer), "flac");
    assert_eq!(kind(&ogg_page(b"\x01vorbis")), "ogg");
    assert_eq!(kind(&ogg_page(b"OpusHead")), "opus");
    assert_eq!(kind(&ogg_page(b"\x80theora")), "ogv");
    assert_eq!(
        kind(b"\x00\x00\x00\x20ftypM4A \x00\x00\x00\x00M4A mp42isom"),
        "m4a"
    );
}

#[test]
fn mp3_frame_sync_rejects_reserved_fields() {
    // Layer II (not III) and a reserved sample rate are not MP3 frames.
    assert_ne!(kind(b"\xff\xfd\x90\x64\x00\x00"), "mp3");
    assert_ne!(kind(b"\xff\xfb\x9c\x64\x00\x00"), "mp3");
}

#[test]
fn video() {
    assert_eq!(
        kind(b"\x00\x00\x00\x20ftypisom\x00\x00\x02\x00isomiso2avc1mp41"),
        "mp4"
    );
    assert_eq!(
        kind(b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom"),
        "mp4"
    );
    assert_eq!(kind(b"\x00\x00\x00\x14ftypqt  \x00\x00\x02\x00qt  "), "mov");
    assert_eq!(kind(b"\x00\x00\x00\x08moov\x00\x00"), "mov");
    assert_eq!(kind(b"\x00\x00\x00\x14ftyp3gp4\x00\x00\x00\x003gp4"), "3gp");
    assert_eq!(
        kind(b"\x1a\x45\xdf\xa3\x9f\x42\x86\x81\x01\x42\xf7\x81\x01\x42\x82\x84webm\x42\x87"),
        "webm"
    );
    assert_eq!(
        kind(b"\x1a\x45\xdf\xa3\xa3\x42\x86\x81\x01\x42\x82\x88matroska\x42\x87"),
        "mkv"
    );
    assert_eq!(kind(b"RIFF\x00\x00\x00\x00AVI LIST"), "avi");
    // A DocType size without the one-byte marker bit is not read: Matroska.
    assert_eq!(kind(b"\x1a\x45\xdf\xa3\x42\x82\x04webm"), "mkv");
}

#[test]
fn fonts_executables_and_databases() {
    assert_eq!(kind(b"wOFF\x00\x01\x00\x00"), "woff");
    assert_eq!(kind(b"wOF2\x00\x01\x00\x00"), "woff2");
    assert_eq!(kind(b"OTTO\x00\x0a\x00\x80"), "otf");
    assert_eq!(
        kind(b"\x00\x01\x00\x00\x00\x0f\x00\x80\x00\x03\x00\x70"),
        "ttf"
    );
    assert_eq!(kind(b"\x00asm\x01\x00\x00\x00"), "wasm");
    assert_eq!(kind(b"\x7fELF\x02\x01\x01\x00"), "elf");
    assert_eq!(kind(b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01"), "macho");
    assert_eq!(kind(b"\xca\xfe\xba\xbe\x00\x00\x00\x02"), "macho");
    assert_eq!(kind(b"\xca\xfe\xba\xbe\x00\x00\x00\x34"), "class");
    assert_eq!(kind(b"SQLite format 3\x00\x10\x00\x01\x01"), "sqlite");
    let mut pe = at_offset(b"PE\x00\x00", 128, 256);
    pe[0] = b'M';
    pe[1] = b'Z';
    pe[60] = 128;
    assert_eq!(kind(&pe), "exe");
    // `MZ` without a PE header at the stored offset is not an executable.
    let mut dos = vec![0; 256];
    dos[0] = b'M';
    dos[1] = b'Z';
    assert_eq!(kind(&dos), "binary");
}

#[test]
fn extension_fallback_when_magic_is_absent() {
    assert_eq!(how(b"\x00\x01\x02\x03", "song.mp3"), "mp3/extension");
    assert_eq!(how(b"\x00\x01\x02\x03", "dir/PHOTO.JPG"), "jpeg/extension");
    assert_eq!(identify(b"\x00\x01\x02\x03", "dir/PHOTO.JPG").ext, "jpg");
    assert_eq!(how(b"{\"a\": 1}\n", "data.json"), "json/both");
    assert_eq!(how(b"a,b\n1,2\n", "table.csv"), "csv/both");
    assert_eq!(how(b"hello\n", "notes.txt"), "text/both");
    assert_eq!(how(b"# Title\n", "README.md"), "markdown/both");
    // Binary content named as a text format is still that format, by extension only.
    assert_eq!(how(b"\x00\x01\x02\x03", "data.json"), "json/extension");
    // Text named as a binary format is that format, by extension only.
    assert_eq!(how(b"hello\n", "photo.png"), "png/extension");
}

#[test]
fn magic_wins_over_a_wrong_extension() {
    let png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
    assert_eq!(how(png, "photo.jpg"), "png/magic");
    assert_eq!(how(png, "photo.png"), "png/both");
    assert_eq!(how(png, "PHOTO.PNG"), "png/both");
    assert_eq!(how(png, "photo"), "png/magic");
    assert_eq!(how(b"%PDF-1.4\n", "invoice.docx"), "pdf/magic");
    assert_eq!(identify(png, "photo.jpg").mime, "image/png");
    assert_eq!(identify(png, "photo.jpg").ext, "png");
}

#[test]
fn empty_input() {
    let m = identify(b"", "");
    assert_eq!(m.name, "empty");
    assert_eq!(m.mime, "application/x-empty");
    assert_eq!(m.ext, "");
    assert_eq!(m.method, Method::Fallback);
    // An empty file is empty whatever its name says.
    assert_eq!(how(b"", "photo.png"), "empty/fallback");
}

#[test]
fn unknown_binary_and_plain_text() {
    let blob = b"\x00\x13\x37\xbe\xef\x00\x01";
    assert_eq!(how(blob, ""), "binary/fallback");
    assert_eq!(identify(blob, "").mime, "application/octet-stream");
    assert_eq!(how(blob, "blob.unknownext"), "binary/fallback");
    assert_eq!(how(b"hello, world\n", ""), "text/fallback");
    assert_eq!(how(b"hello, world\n", "file.weird"), "text/fallback");
    assert_eq!(identify(b"hello\n", "").mime, "text/plain");
    assert_eq!(kind(b"caf\xc3\xa9 \xe6\x97\xa5\xe6\x9c\xac\n"), "text");
    // A multibyte character cut off by the sniff window is still text.
    assert_eq!(kind(b"caf\xc3"), "text");
    assert_eq!(kind(b"caf\xe6\x97"), "text");
    // Invalid UTF-8 and NUL bytes are binary.
    assert_eq!(kind(b"caf\xc3\x28 bad"), "binary");
    assert_eq!(kind(b"abc\x00def"), "binary");
    // UTF-16 with a byte order mark is text.
    assert_eq!(kind(b"\xff\xfeh\x00i\x00"), "text");
    // Text that merely starts like a weak signature stays text.
    assert_eq!(kind(b"BMW makes cars\n"), "text");
    assert_eq!(kind(b"MZ is a prefix\n"), "text");
}

#[test]
fn text_allows_one_control_character_in_a_hundred() {
    let mut text = vec![b'a'; 99];
    text.push(0x01);
    assert!(looks_like_text(&text));
    text[0] = 0x02;
    assert!(!looks_like_text(&text));
    // Tab, newline, carriage return, form feed and escape are not counted.
    assert!(looks_like_text(b"\t\n\r\x0c\x1b"));
    assert!(!looks_like_text(b"\x7f"));
    assert!(!looks_like_text(b""));
}

#[test]
fn only_the_sniff_window_is_read() {
    let mut b = Vec::with_capacity(SNIFF_LEN + 100);
    while b.len() < SNIFF_LEN {
        b.extend_from_slice(b"plain text line\n");
    }
    b.extend_from_slice(b"\x00\x00\x00\x00");
    assert_eq!(kind(&b), "text");
}

#[test]
fn extensions_come_from_the_last_path_component() {
    assert_eq!(extension_of("photo.JPG"), "jpg");
    assert_eq!(extension_of("a/b/archive.tar.gz"), "gz");
    assert_eq!(extension_of("C:\\docs\\report.Docx"), "docx");
    assert_eq!(extension_of(".bashrc"), "");
    assert_eq!(extension_of("dir.d/Makefile"), "");
    assert_eq!(extension_of("dir/.hidden"), "");
    assert_eq!(extension_of("trailing."), "");
    assert_eq!(extension_of(""), "");
    assert_eq!(extension_of("-"), "");
    assert_eq!(extension_of("caf\u{e9}.\u{c9}T\u{c9}"), "\u{c9}t\u{c9}");
}

#[test]
fn table_lookups() {
    assert_eq!(by_name("png").map(|t| t.mime), Some("image/png"));
    assert!(by_name("nope").is_none());
    assert_eq!(by_extension("JPEG").map(|t| t.name), Some("jpeg"));
    assert_eq!(by_extension("tgz").map(|t| t.name), Some("gzip"));
    assert!(by_extension("").is_none());
    assert!(by_extension("zzz").is_none());
}

#[test]
fn every_extension_maps_back_to_its_own_type() {
    let mut names = HashSet::new();
    for t in all() {
        assert!(names.insert(t.name), "duplicate type {}", t.name);
        assert!(t.ext.is_empty() || t.exts.contains(&t.ext), "{}", t.name);
        for e in t.exts {
            assert_eq!(by_extension(e).map(|b| b.name), Some(t.name));
        }
        if !t.parent.is_empty() {
            assert!(by_name(t.parent).is_some() || t.parent == "text");
        }
    }
}

#[test]
fn identify_bytes_and_sniff_agree_with_identify() {
    let gz = b"\x1f\x8b\x08\x00";
    assert_eq!(identify_bytes(gz), identify(gz, ""));
    assert_eq!(sniff(gz), "gzip");
    assert_eq!(sniff(b"hello"), "");
    assert_eq!(sniff(b""), "");
    assert_eq!(Method::Both.label(), "both");
    assert_eq!(Method::Extension.to_string(), "extension");
}

#[test]
fn every_sniffed_name_is_in_the_table() {
    // `identify` would answer `binary` for a sniffed name missing from the table.
    let samples: &[&[u8]] = &[
        b"\x89PNG\r\n\x1a\n",
        b"<svg/>",
        b"<!doctype html>",
        b"<?xml?>",
        b"{\\rtf1",
        b"\x00\x00\x00\x08wide",
        b"\x00\x00\x00\x0cftypM4B ",
        b"\x00\x00\x00\x0cftyp3g2a",
    ];
    for s in samples {
        let name = sniff(s);
        assert!(by_name(name).is_some(), "{name}");
        assert_eq!(identify(s, "").method, Method::Magic);
    }
}

// Inputs that made the Blood reference trap (exit 101) on a contract check in its byte
// search. The Rust version answers them.

#[test]
fn long_leading_whitespace_before_markup() {
    let mut svg = vec![b' '; 5000];
    svg.extend_from_slice(b"<svg/>");
    assert_eq!(kind(&svg), "svg");
    let mut xml = vec![b'\n'; 5000];
    xml.extend_from_slice(b"<?xml version=\"1.0\"?><svg/>");
    assert_eq!(kind(&xml), "xml");
}

#[test]
fn zip_data_descriptor_with_extra_field_past_the_window() {
    let mut z = b"PK\x03\x04\x14\x00\x08\x00\x00\x00".to_vec();
    z.extend_from_slice(&[0; 16]);
    z.extend_from_slice(&4u16.to_le_bytes());
    z.extend_from_slice(&60000u16.to_le_bytes());
    z.extend_from_slice(b"abcd");
    assert_eq!(kind(&z), "zip");
}

#[test]
fn truncated_and_mutated_signatures_never_panic() {
    // Every prefix of every sample, and each byte flipped, through a cheap fixed-seed PRNG.
    let samples: Vec<Vec<u8>> = vec![
        zip_of(&["[Content_Types].xml", "word/document.xml"], ""),
        zip_of(&["content.xml"], "application/vnd.oasis.opendocument.text"),
        b"ID3\x03\x00\x10\x7f\x7f\x7f\x7fabcd".to_vec(),
        b"\x00\x00\xff\xffftypmp42\x00\x00\x00\x00mp42heic".to_vec(),
        b"\x1a\x45\xdf\xa3\x42\x82\x84webm".to_vec(),
        at_offset(b"PE\x00\x00", 60, 64),
        b"\xef\xbb\xbf  <?xml?><svg".to_vec(),
        b"caf\xe6\x97\xa5\xf0\x9f".to_vec(),
    ];
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    for s in &samples {
        for end in 0..=s.len() {
            let _ = identify(&s[..end], "x.docx");
        }
        for _ in 0..500 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let mut m = s.clone();
            let i = (seed % m.len() as u64) as usize;
            m[i] = (seed >> 32) as u8;
            let _ = identify(&m, "");
        }
    }
}
