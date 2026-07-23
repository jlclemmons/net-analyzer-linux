//! HTTP-based speed test against Cloudflare's public speed test endpoint —
//! the same one most open-source CLI speedtest tools use. Not iperf3-grade,
//! but reasonably accurate: multiple parallel streams (a single TCP
//! connection frequently can't fill a gigabit-class link on its own), a
//! duration-driven cutoff rather than a small fixed transfer size (so TCP
//! slow-start doesn't dominate the whole measurement on a fast link), and —
//! for upload — one continuously-streamed body per connection instead of
//! sequential stop-and-wait POSTs, which were the main reason upload numbers
//! were reading far below download.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::stream;
use reqwest::Client;
use tokio::task::JoinHandle;

const DOWNLOAD_URL: &str = "https://speed.cloudflare.com/__down";
const UPLOAD_URL: &str = "https://speed.cloudflare.com/__up";

const PARALLEL_STREAMS: usize = 4;

/// Cloudflare's __down endpoint rejects requests for 100_000_000 bytes or
/// more with a 403 (confirmed directly) — stay safely under that. Each
/// download stream issues fresh back-to-back requests over one kept-alive
/// connection for as long as the test window is open, rather than trying to
/// get everything from a single request.
const DOWNLOAD_REQUEST_BYTES: u64 = 90_000_000;
/// __up has no such cap in practice — it's driven entirely by our own
/// streamed body, which just stops yielding once the duration cap hits —
/// but this is a safety ceiling in case a connection somehow stays open
/// far longer than expected.
const UPLOAD_BYTES_PER_STREAM: u64 = 1_000_000_000;
const UPLOAD_CHUNK_BYTES: usize = 256 * 1024;

const TEST_DURATION_CAP: Duration = Duration::from_secs(12);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

/// ~10 updates/sec is plenty smooth without flooding the UI's event loop —
/// a single fast stream alone can otherwise report thousands of times/sec.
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

/// Turns a non-2xx response into an error, giving the rate-limit case its
/// own clear message instead of surfacing reqwest's raw "429 Too Many
/// Requests for url (...)" text.
fn check_status(response: reqwest::Response) -> anyhow::Result<reqwest::Response> {
    if response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
        anyhow::bail!("rate limited by the speed test server — wait a minute and try again");
    }
    Ok(response.error_for_status()?)
}

/// Runs `PARALLEL_STREAMS` concurrent downloads, each its own connection,
/// reporting aggregate throughput via `on_progress` as they run.
pub async fn download(on_progress: impl Fn(f64) + Send + 'static) -> anyhow::Result<SpeedResult> {
    let start = Instant::now();
    let total = Arc::new(AtomicU64::new(0));

    let mut tasks = Vec::with_capacity(PARALLEL_STREAMS);
    for _ in 0..PARALLEL_STREAMS {
        let total = Arc::clone(&total);
        tasks.push(tokio::spawn(async move {
            let http = client()?;
            let url = format!("{DOWNLOAD_URL}?bytes={DOWNLOAD_REQUEST_BYTES}");

            while start.elapsed() < TEST_DURATION_CAP {
                let mut response = check_status(http.get(&url).send().await?)?;
                while let Some(chunk) = response.chunk().await? {
                    total.fetch_add(chunk.len() as u64, Ordering::Relaxed);
                    if start.elapsed() >= TEST_DURATION_CAP {
                        break;
                    }
                }
            }
            Ok(())
        }));
    }

    join_with_progress(start, total, on_progress, tasks).await
}

/// Runs `PARALLEL_STREAMS` concurrent uploads, each a single request with a
/// continuously-streamed body (rather than many small complete requests) so
/// the connection stays busy instead of stalling on request/response
/// round-trips between chunks.
pub async fn upload(on_progress: impl Fn(f64) + Send + 'static) -> anyhow::Result<SpeedResult> {
    let start = Instant::now();
    let total = Arc::new(AtomicU64::new(0));
    let chunk = Bytes::from(vec![0u8; UPLOAD_CHUNK_BYTES]);

    let mut tasks = Vec::with_capacity(PARALLEL_STREAMS);
    for _ in 0..PARALLEL_STREAMS {
        let total = Arc::clone(&total);
        let chunk = chunk.clone();
        tasks.push(tokio::spawn(async move {
            let body_stream = stream::unfold(0u64, move |sent| {
                let chunk = chunk.clone();
                let total = Arc::clone(&total);
                async move {
                    if sent >= UPLOAD_BYTES_PER_STREAM || start.elapsed() >= TEST_DURATION_CAP {
                        return None;
                    }
                    total.fetch_add(chunk.len() as u64, Ordering::Relaxed);
                    Some((
                        Ok::<_, std::io::Error>(chunk.clone()),
                        sent + chunk.len() as u64,
                    ))
                }
            });

            let response = client()?
                .post(UPLOAD_URL)
                .body(reqwest::Body::wrap_stream(body_stream))
                .send()
                .await?;
            check_status(response)?;
            Ok(())
        }));
    }

    join_with_progress(start, total, on_progress, tasks).await
}

/// Shared tail end for both directions: ticks `on_progress` off the running
/// atomic total while the streams are in flight, then waits for them all to
/// finish (or, for whichever haven't, for the duration cap to have already
/// cut them off) and computes the final aggregate figure directly rather
/// than trusting the last tick.
async fn join_with_progress(
    start: Instant,
    total: Arc<AtomicU64>,
    on_progress: impl Fn(f64) + Send + 'static,
    tasks: Vec<JoinHandle<anyhow::Result<()>>>,
) -> anyhow::Result<SpeedResult> {
    let ticker_total = Arc::clone(&total);
    let ticker = tokio::spawn(async move {
        loop {
            tokio::time::sleep(PROGRESS_INTERVAL).await;
            on_progress(mbps(ticker_total.load(Ordering::Relaxed), start.elapsed()));
        }
    });

    let mut first_err = None;
    for task in tasks {
        let result = task
            .await
            .unwrap_or_else(|e| Err(anyhow::anyhow!("stream task failed: {e}")));
        if let Err(e) = result {
            first_err.get_or_insert(e);
        }
    }
    ticker.abort();

    let bytes = total.load(Ordering::Relaxed);
    if bytes == 0 {
        if let Some(e) = first_err {
            return Err(e);
        }
    }

    Ok(SpeedResult {
        mbps: mbps(bytes, start.elapsed()),
    })
}
