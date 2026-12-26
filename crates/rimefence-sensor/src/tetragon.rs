//! Live event stream from Tetragon's gRPC API.

use tokio_stream::{Stream, StreamExt};

use crate::pb::fine_guidance_sensors_client::FineGuidanceSensorsClient;
use crate::pb::{GetEventsRequest, GetEventsResponse};

/// Tetragon's default gRPC address (`--server-address`).
pub const DEFAULT_ADDR: &str = "http://localhost:54321";

#[derive(Debug, thiserror::Error)]
pub enum StreamError {
    #[error("connect to Tetragon at {addr}: {source}")]
    Connect {
        addr: String,
        source: tonic::transport::Error,
    },
    #[error("Tetragon stream: {0}")]
    Status(#[from] tonic::Status),
}

/// Opens the event stream. The defender only reads; it adds no policies.
pub async fn events(
    addr: &str,
) -> Result<impl Stream<Item = Result<GetEventsResponse, StreamError>>, StreamError> {
    let mut client = FineGuidanceSensorsClient::connect(addr.to_string())
        .await
        .map_err(|source| StreamError::Connect {
            addr: addr.into(),
            source,
        })?;
    let stream = client
        .get_events(GetEventsRequest::default())
        .await?
        .into_inner();
    Ok(stream.map(|item| item.map_err(StreamError::from)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn connect_error_names_the_address() {
        let err = events("http://127.0.0.1:9")
            .await
            .err()
            .expect("nothing listens on port 9");
        assert!(err.to_string().contains("127.0.0.1:9"));
    }
}
