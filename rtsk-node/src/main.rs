//! Operator CLI. Passwords are read from the terminal, never from flags.
mod admin;
mod config;
mod invite;
mod keys;
mod mqtt;
mod runtime;
mod trust;
use base64::{Engine, engine::general_purpose::STANDARD};
use rtsk_core::id::{hex, id};
use std::{
    io::{BufRead, BufReader, Read, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::ExitCode,
};

struct Args(Vec<String>);
impl Args {
    fn take(&mut self) -> Result<String, String> {
        if self.0.first().is_none_or(|v| v.starts_with("--")) {
            Err("missing argument".into())
        } else {
            Ok(self.0.remove(0))
        }
    }
    fn flag(&mut self, key: &str) -> bool {
        if let Some(i) = self.0.iter().position(|v| v == key) {
            self.0.remove(i);
            true
        } else {
            false
        }
    }
    fn opt(&mut self, key: &str) -> Result<Option<String>, String> {
        if let Some(i) = self.0.iter().position(|v| v == key) {
            if self.0.get(i + 1).is_none_or(|v| v.starts_with("--")) {
                return Err(format!("missing value for {key}"));
            }
            self.0.remove(i);
            Ok(Some(self.0.remove(i)))
        } else {
            Ok(None)
        }
    }
    fn many(&mut self, key: &str) -> Result<Vec<String>, String> {
        let mut out = vec![];
        while let Some(i) = self.0.iter().position(|v| v == key) {
            out.push(self.opt(key)?.unwrap());
            while self.0.get(i).is_some_and(|s| !s.starts_with("--")) {
                out.push(self.0.remove(i))
            }
        }
        Ok(out)
    }
    fn req(&mut self, key: &str) -> Result<String, String> {
        self.opt(key)?.ok_or_else(|| format!("missing {key}"))
    }
    fn path(&mut self, key: &str, default: &str) -> Result<PathBuf, String> {
        Ok(self.opt(key)?.unwrap_or_else(|| default.to_owned()).into())
    }
    fn end(&self) -> Result<(), String> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err("unexpected arguments".into())
        }
    }
}
fn control(data: &Path, line: &str) -> Result<(), String> {
    let mut s = UnixStream::connect(data.join("control.sock")).map_err(|e| e.to_string())?;
    writeln!(s, "{line}").map_err(|e| e.to_string())?;
    let mut reply = String::new();
    BufReader::new(s.take(1024 * 1024))
        .read_line(&mut reply)
        .map_err(|e| e.to_string())?;
    if !reply.ends_with('\n') || !(reply.starts_with("ok ") || reply == "ok\n") {
        return Err(format!("control: {}", reply.trim_end()));
    }
    print!("{}", reply.strip_prefix("ok ").unwrap_or(&reply));
    Ok(())
}
const USAGE: &str = "usage: rtsk run|check|status|manifest load FILE|admin COMMAND|join FILE|id|keygen|passwd|version";
fn execute(mut args: Args) -> Result<(), String> {
    let cmd = if args.0.is_empty() {
        return Err(USAGE.into());
    } else {
        args.0.remove(0)
    };
    match cmd.as_str() {
        "version" | "--version" => {
            args.end()?;
            println!("{}", rtsk_node::version_line())
        }
        "--help" | "-h" => println!("{USAGE}"),
        "passwd" => {
            args.end()?;
            return mqtt::passwd();
        }
        "keygen" | "id" => {
            let path = args.path("--key", "node.key")?;
            args.end()?;
            let key = if cmd == "id" {
                keys::read(&path)?
            } else {
                keys::generate(&path)?
            };
            let pk = key.verifying_key().to_bytes();
            println!("pubkey {}\nnode_id {}", hex(&pk), hex(&id(&pk)));
        }
        "admin" => return admin::execute(args),
        "join" | "run" | "check" | "status" | "manifest" => {
            let file = args.path("--config", "rtsk.yaml")?;
            if cmd == "join" {
                let key = args.opt("--key")?.map(PathBuf::from);
                let input = args.take()?;
                args.end()?;
                return invite::join(Path::new(&input), &file, key);
            }
            let c = config::load(&file)?;
            let line = if cmd == "manifest" {
                if args.take()? != "load" {
                    return Err(USAGE.into());
                }
                format!(
                    "manifest-load {}",
                    STANDARD.encode(keys::limited(Path::new(&args.take()?), admin::SIGNED_MAX)?)
                )
            } else {
                "status".into()
            };
            args.end()?;
            match cmd.as_str() {
                "check" => {
                    c.addrs()?;
                    println!("ok")
                }
                "run" => return runtime::run(c),
                _ => return control(&c.data, &line),
            }
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}
fn main() -> ExitCode {
    match execute(Args(std::env::args().skip(1).collect())) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(if e == USAGE {
                2
            } else if e == runtime::EXCLUDED {
                3
            } else {
                1
            })
        }
    }
}
