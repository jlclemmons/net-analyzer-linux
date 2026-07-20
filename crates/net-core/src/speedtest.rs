//! HTTP-based speed test against Cloudflare's public speed test endpoint —
//! the same one most open-source CLI speedtest tools use. Not iperf3-grade
//! (single stream, real-world HTTP overhead), but far more consistent than
//! downloading an arbitrary file: it's sized on request, not CDN-cached, and
//! well provisioned.

use std::time::{Duration, Instant};

use reqwest::Client;

const DOWNLOAD_URL: &str = "https://speed.cloudflare.com/__down";
const UPLOAD_URL: &str = "https://speed.cloudflare.com/__up";

const DOWNLOAD_BYTES: u64 = 50_000_000;
const UPLOAD_CHUNK_BYTES: usize = 2_000_000;
const UPLOAD_CHUNKS: usize = 8;

/// Caps how long either phase runs — on a slow link the byte target would
/// otherwise take unreasonably long; on a fast one it just means we call it
/// done once the number has stabilized.
const TEST_DURATION_CAP: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

/// Response chunks can arrive in the low tens of KB on a fast link, which
/// means thousands of them per second — reporting every single one would
/// flood the UI's event loop for no visible benefit. ~10 updates/sec is
/// plenty smooth.
const PROGRESS_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, Copy)]
pub struct SpeedResult {
    pub mbps: f64,
}

fn mbps(bytes: u64, elapsed: Duration) -> f64 {
    let secs = elapsed.as_secs_f64();
    if secs <= 0.0 {
        return 0.0;
    }
    (bytes as f64 * 8.0) / secs / 1_000_000.0
}

fn client() -> anyhow::Result<Client> {
    Ok(Client::builder().timeout(REQUEST_TIMEOUT).build()?)
}

/// Streams the download, calling `on_progress` with the running Mbps figure
/// after every chunk so callers can show a live-updating number.
pub async fn download(on_progress: impl Fn(f64) + Send) -> anyhow::Result<SpeedResult> {
    let url = format!("{DOWNLOAD_URL}?bytes={DOWNLOAD_BYTES}");
    let start = Instant::now();
    let mut response = client()?.get(&url).send().await?.error_for_status()?;

    let mut received = 0u64;
    let mut last_report = Instant::now() - PROGRESS_INTERVAL;
    while let Some(chunk) = response.chunk().await? {
        received += chunk.len() as u64;
        let elapsed = start.elapsed();
        if last_report.elapsed() >= PROGRESS_INTERVAL {
            on_progress(mbps(received, elapsed));
            last_report = Instant::now();
        }
        if elapsed >= TEST_DURATION_CAP {
            break;
        }
    }

    Ok(SpeedResult {
        mbps: mbps(received, start.elapsed()),
    })
}

/// Uploads fixed-size chunks as sequential POSTs (simpler and just as
/// representative as a single streamed body for this purpose), calling
/// `on_progress` after each chunk completes.
pub async fn upload(on_progress: impl Fn(f64) + Send) -> anyhow::Result<SpeedResult> {
    let client = client()?;
    let chunk = vec![0u8; UPLOAD_CHUNK_BYTES];

    let start = Instant::now();
    let mut sent = 0u64;
    for _ in 0..UPLOAD_CHUNKS {
        client
            .post(UPLOAD_URL)
            .body(chunk.clone())
            .send()
            .await?
            .error_for_status()?;
        sent += chunk.len() as u64;
        let elapsed = start.elapsed();
        on_progress(mbps(sent, elapsed));
        if elapsed >= TEST_DURATION_CAP {
            break;
        }
    }

    Ok(SpeedResult {
        mbps: mbps(sent, start.elapsed()),
    })
}
