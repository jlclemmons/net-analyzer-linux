//! Runs the Internet probes and dumps the result — the same CLI check the
//! cellular example provides, for verifying behaviour on a device without
//! needing the GUI.

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    println!("{:#?}", net_core::internet::fetch().await?);
    Ok(())
}
