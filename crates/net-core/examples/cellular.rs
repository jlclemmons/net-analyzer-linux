//! Dumps everything `net_core::cellular::fetch()` sees, for checking the
//! oFono parsing against real hardware without needing a display to run the
//! GUI on. Cross-compile and run it on the device:
//!
//! ```sh
//! cargo build -p net-core --example cellular --target aarch64-unknown-linux-gnu
//! ```

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    println!("{:#?}", net_core::cellular::fetch().await?);
    Ok(())
}
