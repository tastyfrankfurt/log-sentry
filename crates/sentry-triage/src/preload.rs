use std::time::Duration;

use sentry_core::{DigestCheck, DigestStore, NUM_CTX, StateError};
use thiserror::Error;
use tokio::time::Instant;
use tracing::{debug, error, info, warn};

use crate::{ClientError, LoadedModel, ModelClient};

#[derive(Debug, Error)]
pub enum PreloadError {
    #[error(transparent)]
    Client(#[from] ClientError),
    #[error(transparent)]
    State(#[from] StateError),
    #[error("the model server was not ready after {waited:?}")]
    NotReady {
        waited: Duration,
        source: ClientError,
    },
    #[error("{0} is not listed by the server after downloading it")]
    MissingAfterPull(String),
    #[error("the server accepted the load request, but {0} is not in memory")]
    NotLoaded(String),
}

/// A loaded model, and how its digest compares with the recorded one.
#[derive(Debug, Clone)]
pub struct Outcome {
    pub model: LoadedModel,
    pub digest: DigestCheck,
}

/// Waits for the server, downloads the model if it is missing, then loads it.
///
/// The first digest seen is recorded. A different one is reported each time
/// until `accept_digest` is set, which records it as the trusted one.
pub async fn preload(
    client: &ModelClient,
    digests: &DigestStore,
    wait: Duration,
    accept_digest: bool,
) -> Result<Outcome, PreloadError> {
    wait_until_ready(client, wait).await?;

    let digest = match client.installed_digest().await? {
        Some(digest) => digest,
        None => {
            info!(model = client.model(), "model is missing, downloading it");
            client.pull().await?;
            client
                .installed_digest()
                .await?
                .ok_or_else(|| PreloadError::MissingAfterPull(client.model().to_owned()))?
        }
    };

    let check = digests.check(client.model(), &digest)?;
    match &check {
        DigestCheck::Matches => {}
        DigestCheck::Unrecorded => {
            digests.record(client.model(), &digest)?;
            info!(%digest, "recorded the model digest");
        }
        DigestCheck::Changed { recorded } if accept_digest => {
            digests.record(client.model(), &digest)?;
            info!(%recorded, %digest, "accepted the new model digest");
        }
        DigestCheck::Changed { recorded } => {
            warn!(%recorded, %digest, "the model digest has changed");
        }
    }

    info!(
        model = client.model(),
        num_ctx = NUM_CTX,
        "loading the model"
    );
    client.load().await?;
    let model = client
        .loaded()
        .await?
        .ok_or_else(|| PreloadError::NotLoaded(client.model().to_owned()))?;
    if let Some(context) = model.context_length.filter(|context| *context != NUM_CTX) {
        warn!(
            context,
            expected = NUM_CTX,
            "the model has a different context size"
        );
    }
    Ok(Outcome {
        model,
        digest: check,
    })
}

/// Reports the model's state without changing anything.
pub async fn check_health(
    client: &ModelClient,
    digests: &DigestStore,
) -> Result<Option<Outcome>, PreloadError> {
    let Some(model) = client.loaded().await? else {
        return Ok(None);
    };
    let digest = digests.check(client.model(), &model.digest)?;
    Ok(Some(Outcome { model, digest }))
}

/// Checks every `interval` and loads the model again if it is gone, for
/// example after a server restart. Runs until it is cancelled.
pub async fn watch(
    client: &ModelClient,
    digests: &DigestStore,
    interval: Duration,
    wait: Duration,
) {
    loop {
        tokio::time::sleep(interval).await;
        match client.loaded().await {
            Ok(Some(model))
                if model
                    .context_length
                    .is_none_or(|context| context == NUM_CTX) =>
            {
                debug!("model is still loaded");
                continue;
            }
            Ok(_) => warn!("the model is not loaded as expected, loading it again"),
            Err(error) => warn!(%error, "the model server is not answering"),
        }
        match preload(client, digests, wait, false).await {
            Ok(outcome) => info!(size_vram = outcome.model.size_vram, "model is loaded again"),
            Err(error) => error!(
                error = &error as &dyn std::error::Error,
                "could not load the model, will try again"
            ),
        }
    }
}

async fn wait_until_ready(client: &ModelClient, limit: Duration) -> Result<(), PreloadError> {
    let started = Instant::now();
    let mut attempt = 1;
    loop {
        match client.version().await {
            Ok(version) => {
                info!(%version, "model server is ready");
                return Ok(());
            }
            Err(error) if !error.is_retryable() => return Err(error.into()),
            Err(source) => {
                let pause = client.options().retry.backoff(attempt);
                if started.elapsed() + pause >= limit {
                    return Err(PreloadError::NotReady {
                        waited: started.elapsed(),
                        source,
                    });
                }
                debug!(attempt, error = %source, "waiting for the model server");
                tokio::time::sleep(pause).await;
                attempt += 1;
            }
        }
    }
}
