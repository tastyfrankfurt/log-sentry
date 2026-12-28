//! Runs the imitation by itself, to try log-sentry without a UniFi gateway.
#![forbid(unsafe_code)]

use std::{env, error::Error, net::TcpListener};

use log_sentry_unifi_sim::{Simulator, State};
use wiremock::MockServer;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let address = env::args().nth(1);
    let address = address.as_deref().unwrap_or("127.0.0.1:8443");
    let listener = TcpListener::bind(address)?;
    let server = MockServer::builder().listener(listener).start().await;
    let key = env::var("UNIFI_API_KEY").unwrap_or_else(|_| "imitation".into());
    let simulator = Simulator::on(server, &key, State::home()).await;
    println!("An imitation of a UniFi console is at {}", simulator.url());
    println!("Its API key is in UNIFI_API_KEY, or \"imitation\". Press Ctrl+C to stop.");
    tokio::signal::ctrl_c().await?;
    Ok(())
}
