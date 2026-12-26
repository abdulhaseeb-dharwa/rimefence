//! The gRPC reader against a stand-in Tetragon serving recorded events.

use std::pin::Pin;

use rimefence_sensor::pb::fine_guidance_sensors_server::{
    FineGuidanceSensors, FineGuidanceSensorsServer,
};
use rimefence_sensor::pb::{GetEventsRequest, GetEventsResponse};
use rimefence_sensor::{map::map, record::read_all, tetragon};
use tokio_stream::{Stream, StreamExt, wrappers::TcpListenerStream};
use tonic::{Request, Response, Status};

const SAMPLE: &str = include_str!("fixtures/sample.jsonl");

struct FakeTetragon(Vec<GetEventsResponse>);

type EventStream = Pin<Box<dyn Stream<Item = Result<GetEventsResponse, Status>> + Send>>;

/// Only `get_events` is served; the other calls keep their default stubs.
#[tonic::async_trait]
impl FineGuidanceSensors for FakeTetragon {
    async fn get_events(
        &self,
        _req: Request<GetEventsRequest>,
    ) -> Result<Response<EventStream>, Status> {
        let items: Vec<_> = self.0.iter().cloned().map(Ok).collect();
        Ok(Response::new(Box::pin(tokio_stream::iter(items))))
    }
}

#[tokio::test]
async fn live_stream_maps_like_the_recording() {
    let recorded = read_all(SAMPLE.as_bytes()).expect("fixture");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = format!("http://{}", listener.local_addr().expect("addr"));
    let server = tonic::transport::Server::builder()
        .add_service(FineGuidanceSensorsServer::new(FakeTetragon(
            recorded.clone(),
        )))
        .serve_with_incoming(TcpListenerStream::new(listener));
    tokio::spawn(server);

    let stream = tetragon::events(&addr).await.expect("connect");
    let got: Vec<GetEventsResponse> = stream.map(|r| r.expect("event")).collect::<Vec<_>>().await;
    assert_eq!(got, recorded, "no event lost or changed on the wire");
    let mapped: Vec<_> = got.iter().filter_map(map).collect();
    assert_eq!(
        mapped.len(),
        4,
        "exec, file, connect, lsm; exit and host skipped"
    );
}
