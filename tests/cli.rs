//! CLI tests, ported from blood-file-types `filetype/main_tests.blood`. They run the built
//! `filetype` binary in a scratch directory and check stdout, stderr and the exit status.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

/// A fresh, empty scratch directory for one test.
fn scratch() -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "cli-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Runs `filetype args` in `dir` with `stdin` as its standard input.
fn run_in(dir: &Path, args: &[&str], stdin: &[u8]) -> Run {
    let mut child = Command::new(env!("CARGO_BIN_EXE_filetype"))
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The CLI may exit before reading stdin; a broken pipe here is fine.
    let _ = child.stdin.take().unwrap().write_all(stdin);
    let out = child.wait_with_output().unwrap();
    Run {
        code: out.status.code().unwrap(),
        stdout: String::from_utf8(out.stdout).unwrap(),
        stderr: String::from_utf8(out.stderr).unwrap(),
    }
}

fn run(args: &[&str]) -> Run {
    run_in(&scratch(), args, b"")
}

#[test]
fn identifies_a_file_and_prints_text() {
    let dir = scratch();
    fs::write(dir.join("photo.jpg"), b"\xff\xd8\xff\xe0\x00\x10JFIF\x00").unwrap();
    let r = run_in(&dir, &["photo.jpg"], b"");
    assert_eq!(r.code, 0);
    assert_eq!(r.stdout, "photo.jpg: image/jpeg (jpeg, .jpg, both)\n");
    assert_eq!(r.stderr, "");
}

#[test]
fn magic_wins_over_the_name_and_json_lists_every_input() {
    let dir = scratch();
    fs::write(dir.join("archive.bin"), b"\x1f\x8b\x08\x00\x00\x00\x00\x00").unwrap();
    fs::write(dir.join("notes"), b"hello\n").unwrap();
    let r = run_in(&dir, &["--json", "archive.bin", "notes"], b"");
    assert_eq!(r.code, 0);
    assert_eq!(
        r.stdout,
        "[{\"path\":\"archive.bin\",\"name\":\"gzip\",\"mime\":\"application/gzip\",\"ext\":\"gz\",\"method\":\"magic\",\"bytes_read\":8},{\"path\":\"notes\",\"name\":\"text\",\"mime\":\"text/plain\",\"ext\":\"txt\",\"method\":\"fallback\",\"bytes_read\":6}]\n"
    );
}

#[test]
fn a_type_without_an_extension_prints_no_extension() {
    let dir = scratch();
    fs::write(dir.join("prog"), b"\x7fELF\x02\x01\x01\x00").unwrap();
    let r = run_in(&dir, &["prog"], b"");
    assert_eq!(r.stdout, "prog: application/x-elf (elf, magic)\n");
}

#[test]
fn reads_stdin_with_a_name_hint() {
    let r = run_in(&scratch(), &["--name", "table.csv", "-"], b"a,b\n1,2\n");
    assert_eq!(r.code, 0);
    assert_eq!(r.stdout, "-: text/csv (csv, .csv, both)\n");
    let r = run_in(
        &scratch(),
        &["--name=table.csv", "--json", "-"],
        b"a,b\n1,2\n",
    );
    assert_eq!(
        r.stdout,
        "[{\"path\":\"-\",\"name\":\"csv\",\"mime\":\"text/csv\",\"ext\":\"csv\",\"method\":\"both\",\"bytes_read\":8}]\n"
    );
}

#[test]
fn the_name_hint_applies_to_stdin_only() {
    let dir = scratch();
    fs::write(dir.join("notes"), b"hello\n").unwrap();
    let r = run_in(&dir, &["--name", "x.csv", "notes", "-"], b"a,b\n");
    assert_eq!(
        r.stdout,
        "notes: text/plain (text, .txt, fallback)\n-: text/csv (csv, .csv, both)\n"
    );
}

#[test]
fn stdin_reads_at_most_the_sniff_window() {
    let mut big = b"plain text line\n".repeat(8192);
    big.push(0);
    let r = run_in(&scratch(), &["--json", "-"], &big);
    assert_eq!(r.code, 0);
    assert!(r.stdout.contains("\"name\":\"text\""), "{}", r.stdout);
    assert!(r.stdout.contains("\"bytes_read\":65536"), "{}", r.stdout);
}

#[test]
fn files_are_read_up_to_the_sniff_window() {
    let dir = scratch();
    fs::write(dir.join("big"), vec![b'a'; 100_000]).unwrap();
    let r = run_in(&dir, &["--json", "big"], b"");
    assert!(r.stdout.contains("\"bytes_read\":65536"), "{}", r.stdout);
}

#[test]
fn empty_stdin_is_empty() {
    let r = run(&["-"]);
    assert_eq!(r.code, 0);
    assert_eq!(r.stdout, "-: application/x-empty (empty, fallback)\n");
}

#[test]
fn missing_file_exits_1_and_still_reports_the_others() {
    let dir = scratch();
    fs::write(dir.join("a.png"), b"\x89PNG\r\n\x1a\n").unwrap();
    let r = run_in(&dir, &["missing.bin", "a.png"], b"");
    assert_eq!(r.code, 1);
    assert_eq!(r.stdout, "a.png: image/png (png, .png, both)\n");
    assert_eq!(r.stderr, "filetype: missing.bin: no such file\n");
}

#[test]
fn missing_file_in_json_is_an_error_object() {
    let r = run(&["--json", "nope"]);
    assert_eq!(r.code, 1);
    assert_eq!(
        r.stdout,
        "[{\"path\":\"nope\",\"error\":\"no such file\"}]\n"
    );
    assert_eq!(r.stderr, "filetype: nope: no such file\n");
}

#[test]
fn a_directory_is_not_a_file() {
    let dir = scratch();
    fs::create_dir(dir.join("dir")).unwrap();
    let r = run_in(&dir, &["dir"], b"");
    assert_eq!(r.code, 1);
    assert_eq!(r.stdout, "");
    assert_eq!(r.stderr, "filetype: dir: is a directory\n");
}

#[test]
fn a_file_used_as_a_directory_is_reported() {
    let dir = scratch();
    fs::write(dir.join("a.png"), b"\x89PNG\r\n\x1a\n").unwrap();
    let r = run_in(&dir, &["a.png/x"], b"");
    assert_eq!(r.code, 1);
    assert_eq!(
        r.stderr,
        "filetype: a.png/x: a path component is not a directory\n"
    );
}

#[cfg(unix)]
#[test]
fn a_fifo_is_refused_without_waiting() {
    let dir = scratch();
    let made = Command::new("mkfifo")
        .arg(dir.join("fifo"))
        .status()
        .is_ok_and(|s| s.success());
    if !made {
        return; // No mkfifo on this system.
    }
    let r = run_in(&dir, &["--json", "fifo"], b"");
    assert_eq!(r.code, 1);
    assert_eq!(
        r.stdout,
        "[{\"path\":\"fifo\",\"error\":\"cannot be read\"}]\n"
    );
}

#[test]
fn json_escapes_paths() {
    let dir = scratch();
    let name = "we\"ird\\\t\u{1}\u{e9}.txt";
    fs::write(dir.join(name), b"hi\n").unwrap();
    let r = run_in(&dir, &["--json", name], b"");
    assert_eq!(
        r.stdout,
        "[{\"path\":\"we\\\"ird\\\\\\t\\u0001\u{e9}.txt\",\"name\":\"text\",\"mime\":\"text/plain\",\"ext\":\"txt\",\"method\":\"both\",\"bytes_read\":3}]\n"
    );
}

#[test]
fn bad_usage_exits_2() {
    for (args, why) in [
        (&[][..], "no input files (use - for stdin)"),
        (&["--json"][..], "no input files (use - for stdin)"),
        (&["--bogus", "x"][..], "unknown option: --bogus"),
        (&["-x"][..], "unknown option: -x"),
        (&["--help", "--bogus"][..], "unknown option: --bogus"),
        (&["--name"][..], "--name needs a value"),
        (&["list", "extra"][..], "list takes no files"),
        (&["list", "list"][..], "list takes no files"),
    ] {
        let r = run(args);
        assert_eq!(r.code, 2, "{args:?}");
        assert_eq!(r.stdout, "", "{args:?}");
        assert_eq!(
            r.stderr,
            format!("filetype: {why}\nTry 'filetype --help'.\n"),
            "{args:?}"
        );
    }
}

#[test]
fn help_and_version_exit_0() {
    let help = run(&["--help"]);
    assert_eq!(help.code, 0);
    assert_eq!(help.stdout, include_str!("fixtures/help.txt"));
    assert!(help.stdout.starts_with("filetype: identify files"));
    assert!(help.stdout.contains("filetype list [--json]"));
    assert_eq!(run(&["-h"]).stdout, help.stdout);
    // Help wins over list and version.
    assert_eq!(run(&["list", "--help", "-V"]).stdout, help.stdout);
    for flag in ["-V", "--version"] {
        let r = run(&[flag]);
        assert_eq!(r.code, 0);
        assert_eq!(r.stdout, "filetype 0.1.0\n");
    }
}

#[test]
fn list_prints_every_type() {
    let r = run(&["list"]);
    assert_eq!(r.code, 0);
    assert_eq!(r.stdout.lines().count(), filetypes::all().len());
    assert!(r.stdout.starts_with("png         image/png "));
    assert!(r.stdout.contains("\ndocx "));
}

#[test]
fn list_matches_the_blood_table() {
    // The fixtures are `filetype list` and `filetype list --json` from the Blood reference
    // build (blood-file-types 4249b97), so the embedded table must match it record for record.
    assert_eq!(run(&["list"]).stdout, include_str!("fixtures/list.txt"));
    assert_eq!(
        run(&["list", "--json"]).stdout,
        include_str!("fixtures/list.json")
    );
    let json: String = filetypes::all()
        .iter()
        .map(|t| t.to_json())
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(format!("[{json}]\n"), include_str!("fixtures/list.json"));
}

#[test]
fn a_file_named_list_after_dashes_is_a_file() {
    let dir = scratch();
    fs::write(dir.join("list"), b"hi\n").unwrap();
    let r = run_in(&dir, &["--", "list"], b"");
    assert_eq!(r.code, 0);
    assert_eq!(r.stdout, "list: text/plain (text, .txt, fallback)\n");
    let r = run_in(&dir, &["./list"], b"");
    assert_eq!(r.stdout, "./list: text/plain (text, .txt, fallback)\n");
    // `list` after a file is a file too.
    let r = run_in(&dir, &["./list", "list"], b"");
    assert_eq!(r.code, 0);
    assert_eq!(r.stdout.lines().count(), 2);
}

#[test]
fn options_after_dashes_are_files() {
    let r = run(&["--", "--json"]);
    assert_eq!(r.code, 1);
    assert_eq!(r.stderr, "filetype: --json: no such file\n");
}

#[cfg(target_os = "linux")]
#[test]
fn a_write_error_exits_1() {
    let full = fs::OpenOptions::new().write(true).open("/dev/full");
    let Ok(full) = full else { return };
    let status = Command::new(env!("CARGO_BIN_EXE_filetype"))
        .arg("--version")
        .stdout(full)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(1));
}
