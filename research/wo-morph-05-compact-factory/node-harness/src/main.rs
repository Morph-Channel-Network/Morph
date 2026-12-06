mod chain;
mod rpc;

fn main() {
    if let Err(error) = rpc::run_cli() {
        eprintln!("wo-morph-05: {error}");
        std::process::exit(1);
    }
}
