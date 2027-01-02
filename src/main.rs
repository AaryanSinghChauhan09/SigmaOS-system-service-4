#![forbid(unsafe_code)]

// SPDX-License-Identifier: GPL-3.0-or-later
//! sigmaos-system-service-4 — unit file verify/lint CLI.

use std::path::PathBuf;
use std::process::ExitCode;
use system_service_4 as lib;

fn usage() -> ! {
    eprintln!("usage: sigmaos-system-service-4 <cmd> [args]");
    eprintln!("  verify <unit|file>     systemd-analyze verify diagnostics");
    eprintln!("  lint <file>             static lint rules on a unit file");
    eprintln!("  cat <unit>              systemctl cat merged config");
    eprintln!("  deps <file>             show dependency directives");
    eprintln!("  scan [dir...]           lint all unit files in dirs");
    std::process::exit(2);
}

fn resolve_unit(arg: &str) -> PathBuf {
    // accept a path or a unit name resolved against search dirs
    let p = PathBuf::from(arg);
    if p.exists() {
        return p;
    }
    for d in lib::default_unit_dirs() {
        let cand = d.join(arg);
        if cand.exists() {
            return cand;
        }
    }
    p
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
    }
    match args[0].as_str() {
        "verify" if args.len() == 2 => match lib::analyze_verify(&args[1]) {
            Ok(lines) => {
                if lines.is_empty() {
                    println!("ok");
                    ExitCode::SUCCESS
                } else {
                    for l in &lines {
                        println!("{l}");
                    }
                    ExitCode::FAILURE
                }
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        },
        "lint" if args.len() == 2 => {
            let p = resolve_unit(&args[1]);
            match lib::load_unit(&p) {
                Ok(u) => {
                    let f = lib::lint(&u);
                    for x in &f {
                        println!("{:<5} {:<18} {}", x.severity.label(), x.rule, x.message);
                    }
                    eprintln!("{} findings", f.len());
                    if f.iter().any(|x| x.severity == lib::Severity::Error) {
                        ExitCode::FAILURE
                    } else {
                        ExitCode::SUCCESS
                    }
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "cat" if args.len() == 2 => match lib::systemctl_cat(&args[1]) {
            Ok(t) => {
                print!("{t}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        },
        "deps" if args.len() == 2 => {
            let p = resolve_unit(&args[1]);
            match lib::load_unit(&p) {
                Ok(u) => {
                    for (kind, units) in u.deps() {
                        println!("{kind}: {}", units.join(" "));
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "scan" => {
            let dirs: Vec<PathBuf> = if args.len() > 1 {
                args[1..].iter().map(PathBuf::from).collect()
            } else {
                vec![PathBuf::from("/etc/systemd/system")]
            };
            let mut total = 0;
            let mut errs = 0;
            for d in dirs {
                let Ok(rd) = std::fs::read_dir(&d) else {
                    continue;
                };
                for ent in rd.flatten() {
                    let p = ent.path();
                    if p.extension().and_then(|s| s.to_str()).is_none() {
                        continue;
                    }
                    let Ok(u) = lib::load_unit(&p) else { continue };
                    for x in lib::lint(&u) {
                        total += 1;
                        if x.severity == lib::Severity::Error {
                            errs += 1;
                        }
                        println!("{:<5} {:<18} {}", x.severity.label(), x.rule, x.message);
                    }
                }
            }
            eprintln!("{total} findings ({errs} errors)");
            if errs > 0 {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        _ => usage(),
    }
}
