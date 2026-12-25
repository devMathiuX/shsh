#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    shsh_client::run()
}
