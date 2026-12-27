//! `filetype`: identify files from their leading bytes and extension.

mod json;

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::process::ExitCode;

use filetypes::SNIFF_LEN;

const VERSION: &str = env!("CARGO_PKG_VERSION");

const USAGE: &str = "\
filetype: identify files from their leading bytes and extension

Usage:
  filetype [--json] [--name NAME] FILE...   identify each FILE (- reads stdin)
  filetype list [--json]                    list every type filetype knows
  filetype --help | --version

Options:
  --json         print JSON instead of text
  --name NAME    file name to use as the extension hint for stdin
  -h, --help     print this help
  -V, --version  print the version

Only the first 65536 bytes of each input are read. Nothing is executed or sent anywhere.

Exit status: 0 when every input was identified, 1 when an input could not be read,
2 for bad usage.
";

/// One command-line argument: `text` for parsing and printing, `raw` for opening the file.
struct Arg {
    text: String,
    raw: OsString,
}

/// What the command line asked for.
#[derive(Default)]
struct Request {
    help: bool,
    version: bool,
    list: bool,
    json: bool,
    name: String,
    paths: Vec<Arg>,
}

/// Parses `args` (without the program name), or answers the usage error to print.
fn parse(args: Vec<OsString>) -> Result<Request, String> {
    let mut r = Request::default();
    let mut options_done = false;
    let mut args = args.into_iter().map(|raw| Arg {
        text: raw.to_string_lossy().into_owned(),
        raw,
    });
    while let Some(a) = args.next() {
        let t = a.text.as_str();
        if options_done || t == "-" || !t.starts_with('-') {
            if r.paths.is_empty() && !r.list && t == "list" && !options_done {
                r.list = true;
            } else {
                r.paths.push(a);
            }
        } else if t == "--" {
            options_done = true;
        } else if t == "-h" || t == "--help" {
            r.help = true;
        } else if t == "-V" || t == "--version" {
            r.version = true;
        } else if t == "--json" {
            r.json = true;
        } else if t == "--name" {
            r.name = args.next().ok_or("--name needs a value")?.text;
        } else if let Some(v) = t.strip_prefix("--name=") {
            r.name = v.to_owned();
        } else {
            return Err(format!("unknown option: {t}"));
        }
    }
    Ok(r)
}

/// Runs `filetype` with `args` (without the program name) and answers the exit status.
fn run(args: Vec<OsString>) -> u8 {
    let r = match parse(args) {
        Ok(r) => r,
        Err(bad) => return usage_error(&bad),
    };
    if r.help {
        return write_out(USAGE);
    }
    if r.version {
        return write_out(&format!("filetype {VERSION}\n"));
    }
    if r.list {
        if !r.paths.is_empty() {
            return usage_error("list takes no files");
        }
        return write_out(&list_output(r.json));
    }
    if r.paths.is_empty() {
        return usage_error("no input files (use - for stdin)");
    }
    let mut status = 0;
    let mut out = String::new();
    let mut items = Vec::with_capacity(r.paths.len());
    for p in &r.paths {
        let path = p.text.as_str();
        let read = if path == "-" {
            read_stdin()
        } else {
            read_head(&p.raw)
        };
        let head = match read {
            Ok(head) => head,
            Err(e) => {
                let why = reason(&e);
                warn(&format!("{path}: {why}"));
                let mut item = String::from("{\"path\":");
                json::push_str(&mut item, path);
                item.push_str(",\"error\":");
                json::push_str(&mut item, why);
                item.push('}');
                items.push(item);
                status = 1;
                continue;
            }
        };
        let hint = if path == "-" { r.name.as_str() } else { path };
        let m = filetypes::identify(&head, hint);
        if r.json {
            let mut item = String::from("{\"path\":");
            json::push_str(&mut item, path);
            for (key, value) in [
                ("name", m.name),
                ("mime", m.mime),
                ("ext", m.ext),
                ("method", m.method.label()),
            ] {
                item.push_str(&format!(",\"{key}\":"));
                json::push_str(&mut item, value);
            }
            item.push_str(&format!(",\"bytes_read\":{}}}", head.len()));
            items.push(item);
        } else {
            let ext = if m.ext.is_empty() {
                String::new()
            } else {
                format!(".{}, ", m.ext)
            };
            out.push_str(&format!(
                "{path}: {} ({}, {ext}{})\n",
                m.mime, m.name, m.method
            ));
        }
    }
    if r.json {
        out = format!("[{}]\n", items.join(","));
    }
    if write_out(&out) != 0 {
        return 1;
    }
    status
}

fn usage_error(why: &str) -> u8 {
    warn(&format!("{why}\nTry 'filetype --help'."));
    2
}

/// Prints `filetype: msg` on stderr. A failure to write there is ignored, since there is
/// nowhere left to report it.
fn warn(msg: &str) {
    let _ = writeln!(io::stderr(), "filetype: {msg}");
}

/// Writes `s` to stdout and answers 0, or 1 when stdout cannot be written.
fn write_out(s: &str) -> u8 {
    let mut stdout = io::stdout().lock();
    match stdout.write_all(s.as_bytes()).and_then(|()| stdout.flush()) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

/// The short reason printed for an input that could not be read.
fn reason(e: &io::Error) -> &'static str {
    match e.kind() {
        io::ErrorKind::NotFound => "no such file",
        #[cfg(unix)]
        io::ErrorKind::PermissionDenied if e.raw_os_error() == Some(1) => "operation not permitted",
        io::ErrorKind::PermissionDenied => "permission denied",
        io::ErrorKind::IsADirectory => "is a directory",
        io::ErrorKind::NotADirectory => "a path component is not a directory",
        io::ErrorKind::InvalidInput => "not a regular file",
        _ => "cannot be read",
    }
}

/// The first `SNIFF_LEN` bytes of the file at `path`. Refuses directories and reads at most
/// the sniff window with positioned reads, so a huge file costs one small read. Like a
/// positioned read on a pipe, a FIFO is refused rather than waited on.
fn read_head(path: &OsString) -> io::Result<Vec<u8>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if std::fs::metadata(path)?.file_type().is_fifo() {
            return Err(io::Error::other("cannot seek on a pipe"));
        }
    }
    let file = File::open(path)?;
    let meta = file.metadata()?;
    if meta.is_dir() {
        return Err(io::ErrorKind::IsADirectory.into());
    }
    let mut head = vec![0; SNIFF_LEN];
    let mut len = 0;
    while len < SNIFF_LEN {
        let got = match read_at(&file, &mut head[len..], len as u64) {
            Ok(got) => got,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if got == 0 {
            break;
        }
        len += got;
    }
    head.truncate(len);
    Ok(head)
}

#[cfg(unix)]
fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    std::os::unix::fs::FileExt::read_at(file, buf, offset)
}

#[cfg(windows)]
fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    std::os::windows::fs::FileExt::seek_read(file, buf, offset)
}

#[cfg(not(any(unix, windows)))]
fn read_at(mut file: &File, buf: &mut [u8], _offset: u64) -> io::Result<usize> {
    file.read(buf)
}

/// Up to `SNIFF_LEN` bytes from stdin; stops reading once it has them.
fn read_stdin() -> io::Result<Vec<u8>> {
    let mut head = Vec::new();
    io::stdin()
        .lock()
        .take(SNIFF_LEN as u64)
        .read_to_end(&mut head)?;
    Ok(head)
}

fn list_output(json: bool) -> String {
    let types = filetypes::all();
    if json {
        let items: Vec<String> = types.iter().map(|t| t.to_json()).collect();
        return format!("[{}]\n", items.join(","));
    }
    let name_w = types.iter().map(|t| t.name.len()).max().unwrap_or(0) + 2;
    let mime_w = types.iter().map(|t| t.mime.len()).max().unwrap_or(0) + 2;
    let mut out = String::new();
    for t in types {
        out.push_str(&format!("{:name_w$}{:mime_w$}", t.name, t.mime));
        out.push_str(&t.exts.join(", "));
        out.push('\n');
    }
    out
}

fn main() -> ExitCode {
    ExitCode::from(run(std::env::args_os().skip(1).collect()))
}
