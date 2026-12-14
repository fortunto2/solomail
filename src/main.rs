use anyhow::Result;

fn main() -> Result<()> {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    match raw.first().map(String::as_str) {
        Some("--version" | "-V") => {
            println!("solomail {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("mcp") => tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?
            .block_on(solomail::mcp::serve()),
        _ => match solomail::cli::run(&raw) {
            Err(e) if e.is::<solomail::send::InvalidFrom>() => {
                eprintln!("Error: {e:#}");
                std::process::exit(2);
            }
            result => result,
        },
    }
}
