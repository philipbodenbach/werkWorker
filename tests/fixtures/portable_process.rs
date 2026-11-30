//! Synthetic cross-platform command used by integration tests on Windows, where
//! the sandbox runs one workspace or System32 `.exe` and has no POSIX shell.
//! Build with `rustc --edition=2024 portable_process.rs -o <workspace>/test-probe.exe`.
use std::io::{Read, Write};

/// Evaluates `printf FORMAT ARG` as the body of the one-line shell function
/// `name() { printf FORMAT ARG; }` for the argument expressions the tests use:
/// `"$1"`, `"$(($1 + 1))"`, `"$((${1:-0} + 1))"` and literal words.
fn call_function(source: &str, name: &str, arg: &str) -> Result<String, String> {
    let header = format!("{name}() {{");
    let start = source
        .find(&header)
        .ok_or(format!("{name}: command not found"))?;
    let line = source[start + header.len()..].lines().next().unwrap_or("");
    let body = line
        .rsplit_once('}')
        .map_or("", |(body, _)| body)
        .trim()
        .trim_end_matches(';');
    let (format, expression) = match (body.strip_prefix("printf "), body.strip_prefix("echo ")) {
        (Some(rest), _) => rest.split_once(' ').ok_or("unsupported printf")?,
        (_, Some(expression)) => ("'%s\\n'", expression),
        _ => return Err("unsupported function body".into()),
    };
    let expression = expression.trim().trim_matches('"');
    let number = |text: &str| {
        text.trim()
            .parse::<i64>()
            .map_err(|e| format!("{text:?}: {e}"))
    };
    let value = match expression {
        "$1" => arg.to_owned(),
        "$(($1 + 1))" => (number(arg)? + 1).to_string(),
        "$((${1:-0} + 1))" => (if arg.is_empty() { 0 } else { number(arg)? } + 1).to_string(),
        literal if !literal.contains('$') => literal.to_owned(),
        other => return Err(format!("unsupported expression {other}")),
    };
    // The format string is shell source text, so a newline is a backslash and an n.
    Ok(if format.contains("\\n") {
        value + "\n"
    } else {
        value
    })
}

/// Cheap `sh -n` stand-in: the file exists with balanced braces and quotes.
fn balanced(source: &str) -> bool {
    let count = |c: char| source.matches(c).count();
    count('{') == count('}') && count('(') == count(')') && count('"') % 2 == 0
}

/// Runs the two-statement scripts the tests pipe to `sh`: `. ./FILE` followed by
/// `test "$(NAME ARG)" = EXPECTED`.
fn run_script(script: &str) -> i32 {
    let mut source = String::new();
    for line in script.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if let Some(file) = line.strip_prefix(". ") {
            source += &std::fs::read_to_string(file.trim()).unwrap_or_default();
        } else if let Some(test) = line.strip_prefix("test \"$(")
            && let Some((call, expected)) = test.split_once(")\" = ")
        {
            let (name, arg) = call.split_once(' ').unwrap_or((call, ""));
            return match call_function(&source, name, arg) {
                Ok(value) if value.trim_end_matches('\n') == expected => 0,
                Ok(_) => 1,
                Err(error) => {
                    eprintln!("{error}");
                    2
                }
            };
        } else {
            eprintln!("unsupported script line {line:?}");
            return 2;
        }
    }
    0
}

fn main() {
    // The engine classifies commands by program name, so the same binary is also
    // installed as `cat.exe` and `sh.exe` and behaves like those tools.
    let exe = std::env::current_exe()
        .ok()
        .and_then(|path| path.file_stem().map(|n| n.to_string_lossy().to_lowercase()))
        .unwrap_or_default();
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    match (exe.as_str(), args.first().map(String::as_str)) {
        ("cat", None) => args = vec!["cat-stdin".into()],
        ("cat", Some(_)) => args.insert(0, "cat".into()),
        ("sh", Some("-n")) => {
            args = vec!["syntax".into(), args.get(1).cloned().unwrap_or_default()]
        }
        ("sh", None) => args = vec!["script".into()],
        _ => {}
    }
    let text = |index: usize| args.get(index).cloned().unwrap_or_default();
    let read = |file: String| {
        std::fs::read_to_string(file).unwrap_or_else(|e| {
            eprintln!("cannot read: {e}");
            std::process::exit(2)
        })
    };
    match text(0).as_str() {
        // Exit 0 only when the file equals the text, ignoring trailing newlines.
        "eq" => std::process::exit(i32::from(
            read(text(1)).trim_end_matches(['\r', '\n']) != text(2),
        )),
        // `eq`, then print the numbers 1..=count.
        "eq-lines" => {
            if read(text(1)).trim_end_matches(['\r', '\n']) != text(2) {
                std::process::exit(1);
            }
            for n in 1..=text(3).parse::<u32>().unwrap_or(0) {
                println!("{n}");
            }
        }
        // Source `file`, call `function ARG`, compare its output with `expected`;
        // otherwise print `message` (`{}` is the actual value) to stderr and exit 1.
        "call" => {
            let source = read(text(1));
            let result = call_function(&source, &text(2), &text(3)).unwrap_or_else(|e| {
                eprintln!("{e}");
                std::process::exit(2)
            });
            let actual = result.trim_end_matches('\n');
            if actual != text(4) {
                eprintln!("{}", text(5).replace("{}", actual));
                std::process::exit(1);
            }
        }
        "script" => {
            let mut script = String::new();
            std::io::stdin().read_to_string(&mut script).unwrap();
            std::process::exit(run_script(&script))
        }
        "syntax" => {
            if !balanced(&read(text(1))) {
                eprintln!("syntax error");
                std::process::exit(2);
            }
        }
        "write" => std::fs::write(text(1), text(2)).unwrap_or_else(|e| {
            eprintln!("cannot write: {e}");
            std::process::exit(2)
        }),
        "mkdir" => std::fs::create_dir_all(text(1)).unwrap_or_else(|e| {
            eprintln!("cannot create directory: {e}");
            std::process::exit(2)
        }),
        // Print the first line of the file; exit 1 when it is a negative number.
        "print-nonnegative" => {
            let content = read(text(1));
            let value = content.trim_end_matches(['\r', '\n']);
            println!("{value}");
            std::process::exit(i32::from(value.parse::<i64>().is_ok_and(|n| n < 0)))
        }
        "print-plain" => print!("{}", text(1)),
        "print" => println!("{}", text(1)),
        "fail" => {
            eprintln!("{}", text(1));
            std::process::exit(1)
        }
        "cat" => print!("{}", read(text(1))),
        // Echo standard input until it closes.
        "cat-stdin" => {
            let mut input = Vec::new();
            std::io::stdin().read_to_end(&mut input).unwrap();
            std::io::stdout().write_all(&input).unwrap();
        }
        "sleep" => std::thread::sleep(std::time::Duration::from_secs_f64(text(1).parse().unwrap())),
        other => {
            eprintln!("unknown probe command {other:?}");
            std::process::exit(64)
        }
    }
}
