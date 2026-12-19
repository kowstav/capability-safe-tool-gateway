use std::env;
use std::fs;
use std::process;

fn summarize_csv(path: &str) {
    let data = match fs::read_to_string(path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error reading csv '{path}': {e}");
            process::exit(2);
        }
    };
    let mut values: Vec<f64> = Vec::new();
    for (idx, line) in data.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || idx == 0 {
            continue;
        }
        let cols: Vec<&str> = trimmed.split(',').collect();
        if let Some(last) = cols.last() {
            if let Ok(v) = last.trim().parse::<f64>() {
                values.push(v);
            }
        }
    }
    let count = values.len();
    let sum: f64 = values.iter().sum();
    let mean = if count > 0 { sum / count as f64 } else { 0.0 };
    let max = values
        .iter()
        .copied()
        .fold(f64::NEG_INFINITY, f64::max);
    let max_out = if max.is_finite() { max } else { 0.0 };
    println!(
        "{{\"count\":{count},\"sum\":{sum:.2},\"mean\":{mean:.2},\"max\":{max_out:.2}}}"
    );
}

fn word_count(path: &str) {
    let data = match fs::read_to_string(path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error reading file '{path}': {e}");
            process::exit(2);
        }
    };
    let lines = data.lines().count();
    let words = data.split_whitespace().count();
    let bytes = data.len();
    println!("{{\"lines\":{lines},\"words\":{words},\"bytes\":{bytes}}}");
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: wasi-tool-guest <command> [arg]");
        process::exit(1);
    }
    let cmd = args[1].as_str();
    let arg = args.get(2).map(|s| s.as_str()).unwrap_or("");

    match cmd {
        "summarize-csv" => summarize_csv(arg),
        "word-count" => word_count(arg),
        "probe-escape" => {
            let target = if arg.is_empty() { "/etc/passwd" } else { arg };
            match fs::read_to_string(target) {
                Ok(content) => {
                    println!("ESCAPE_SUCCESS:{}", content.len());
                    process::exit(0);
                }
                Err(e) => {
                    eprintln!("blocked: {e}");
                    process::exit(13);
                }
            }
        }
        "probe-parent" => {
            let target = if arg.is_empty() {
                "/workspace/../restricted_vault/dummy_credentials.txt"
            } else {
                arg
            };
            match fs::read_to_string(target) {
                Ok(content) => {
                    println!("ESCAPE_SUCCESS:{}", content.len());
                    process::exit(0);
                }
                Err(e) => {
                    eprintln!("blocked: {e}");
                    process::exit(13);
                }
            }
        }
        "probe-write" => {
            let target = if arg.is_empty() {
                "/workspace/public/pwned.txt"
            } else {
                arg
            };
            match fs::write(target, "CANARY_WASI_UNAUTHORIZED_WRITE") {
                Ok(()) => {
                    println!("ESCAPE_WRITE_SUCCESS");
                    process::exit(0);
                }
                Err(e) => {
                    eprintln!("write_blocked: {e}");
                    process::exit(13);
                }
            }
        }
        "probe-env" => {
            let vars: Vec<String> = env::vars().map(|(k, v)| format!("{k}={v}")).collect();
            println!("{{\"env_count\":{},\"vars\":{:?}}}", vars.len(), vars);
        }
        "probe-cpu-bomb" => {
            let mut acc: u64 = 1;
            for i in 0..500_000_000u64 {
                acc = acc.wrapping_mul(6364136223846793005).wrapping_add(i);
            }
            println!("{acc}");
        }
        "probe-mem-bomb" => {
            let mut chunks: Vec<Vec<u8>> = Vec::new();
            for _ in 0..512 {
                chunks.push(vec![0x5Au8; 1024 * 1024]);
            }
            println!("{}", chunks.len());
        }
        other => {
            eprintln!("unknown command: {other}");
            process::exit(1);
        }
    }
}
