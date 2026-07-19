mod app;

use relm4::RelmApp;

const APP_ID: &str = "net.antisocialparadise.NetAnalyzer";

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "net_analyzer=info,warn".into()),
        )
        .init();

    let app = RelmApp::new(APP_ID);
    app.run::<app::AppModel>(());
}
