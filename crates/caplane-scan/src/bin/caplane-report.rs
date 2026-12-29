#![forbid(unsafe_code)]
//! `caplane-report`: the same as `caplane-scan report`.

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match caplane_scan::report::run_cli(&args) {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    }
}
