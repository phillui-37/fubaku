//! CLI.
//!
//! Password comes from the terminal, or from one stdin line when stdin is not a terminal.
//! Never from argv and never from the environment.

use std::env;
use std::fs;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use fubaku::{serve_tcp, serve_unix, AppState, ObjectId, Store};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

struct Args {
    data: Option<PathBuf>,
    cmd: Option<String>,
    rest: Vec<String>,
}

impl Args {
    fn parse() -> Result<Self, String> {
        let mut args = env::args().skip(1);
        let mut out = Args {
            data: None,
            cmd: None,
            rest: Vec::new(),
        };
        while let Some(a) = args.next() {
            if a == "--data" {
                out.data = Some(PathBuf::from(args.next().ok_or("missing --data path")?));
            } else if out.cmd.is_none() {
                out.cmd = Some(a);
            } else {
                out.rest.push(a);
            }
        }
        if out.cmd.is_none() {
            return Err("usage: fubaku --data DIR init|user|serve|put|get".into());
        }
        Ok(out)
    }

    fn data(&self) -> Result<&Path, String> {
        self.data.as_deref().ok_or_else(|| "missing --data DIR".into())
    }
}

fn run() -> Result<(), String> {
    let args = Args::parse()?;
    let data = args.data()?;
    match args.cmd.as_deref().unwrap_or("") {
        "init" => cmd_init(data),
        "user" => cmd_user(data, &args.rest),
        "serve" => cmd_serve(data, &args.rest),
        "put" => cmd_put(data, &args.rest),
        "get" => cmd_get(data, &args.rest),
        #[cfg(feature = "test-faults")]
        "test-crash-put" => cmd_crash(data, &args.rest),
        other => Err(format!("unknown command {other}")),
    }
}

fn cmd_init(data: &Path) -> Result<(), String> {
    let password = read_password("host password: ")?;
    let again = read_password("repeat password: ")?;
    if password != again {
        return Err("passwords do not match".into());
    }
    let init = Store::init(data, password.as_bytes()).map_err(|e| e.to_string())?;
    println!("Recovery key (shown once). Store it offline. It is not saved.");
    println!("{}", init.recovery_key);
    Ok(())
}

fn cmd_user(data: &Path, rest: &[String]) -> Result<(), String> {
    match rest.first().map(String::as_str) {
        Some("add") => {}
        _ => return Err("usage: user add --name NAME".into()),
    }
    let name = flag(rest, "--name").ok_or("user add needs --name")?;
    let host_pw = read_password("host password: ")?;
    let pw = read_password("new user password: ")?;
    let again = read_password("repeat: ")?;
    if pw != again {
        return Err("passwords do not match".into());
    }
    if pw.len() < 10 {
        return Err("user password must be at least 10 characters".into());
    }
    let mut store = Store::open(data, host_pw.as_bytes()).map_err(|e| e.to_string())?;
    let id = store.create_user(name, &pw).map_err(|e| e.to_string())?;
    println!("created user {name} id {id}");
    Ok(())
}

fn cmd_serve(data: &Path, rest: &[String]) -> Result<(), String> {
    let socket = flag(rest, "--socket");
    let tcp = flag(rest, "--tcp");
    if socket.is_some() == tcp.is_some() {
        return Err("serve needs exactly one of --socket PATH or --tcp ADDR".into());
    }
    let secure = rest.iter().any(|a| a == "--secure-cookie");
    let host_pw = read_password("host password: ")?;
    let store = Store::open(data, host_pw.as_bytes()).map_err(|e| e.to_string())?;
    let state = AppState::new(store, secure);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    if let Some(path) = socket {
        println!("listening on unix:{path}");
        runtime
            .block_on(serve_unix(state, Path::new(path)))
            .map_err(|e| e.to_string())
    } else {
        let addr: SocketAddr = tcp.unwrap().parse().map_err(|_| "bad --tcp address")?;
        println!("listening on tcp:{addr}");
        runtime
            .block_on(serve_tcp(state, addr))
            .map_err(|e| e.to_string())
    }
}

fn cmd_put(data: &Path, rest: &[String]) -> Result<(), String> {
    let from = flag(rest, "--from").ok_or("put needs --from FILE")?;
    let bytes = fs::read(from).map_err(|e| e.to_string())?;
    let password = read_password("host password: ")?;
    let mut store = Store::open(data, password.as_bytes()).map_err(|e| e.to_string())?;
    let id = store.put(&bytes).map_err(|e| e.to_string())?;
    println!("{}", id.to_string());
    Ok(())
}

fn cmd_get(data: &Path, rest: &[String]) -> Result<(), String> {
    let id_text = flag(rest, "--id").ok_or("get needs --id")?;
    let id = ObjectId::parse(id_text).map_err(|_| "bad object id")?;
    let password = read_password("host password: ")?;
    let store = Store::open(data, password.as_bytes()).map_err(|e| e.to_string())?;
    let bytes = store.get(&id).map_err(|e| e.to_string())?;
    io::stdout().write_all(&bytes).map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(feature = "test-faults")]
fn cmd_crash(data: &Path, rest: &[String]) -> Result<(), String> {
    let id_text = flag(rest, "--id").ok_or("test-crash-put needs --id")?;
    let id = ObjectId::parse(id_text).map_err(|_| "bad object id")?;
    let password = read_password("")?;
    let mut store = Store::open(data, password.as_bytes()).map_err(|e| e.to_string())?;
    let _ = store.put_crash_before_commit(id, b"new-should-not-commit");
    Err("crash hook returned".into())
}

fn flag<'a>(rest: &'a [String], name: &str) -> Option<&'a str> {
    rest.iter()
        .position(|s| s == name)
        .and_then(|i| rest.get(i + 1))
        .map(|s| s.as_str())
}

fn read_password(prompt: &str) -> Result<String, String> {
    if atty_stdin() && !prompt.is_empty() {
        rpassword::prompt_password(prompt).map_err(|e| e.to_string())
    } else {
        let mut line = String::new();
        io::stdin().read_line(&mut line).map_err(|e| e.to_string())?;
        if line.ends_with('\n') {
            line.pop();
            if line.ends_with('\r') {
                line.pop();
            }
        }
        Ok(line)
    }
}

fn atty_stdin() -> bool {
    unsafe { libc::isatty(0) == 1 }
}
