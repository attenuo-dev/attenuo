//! `FakeMcpServer::without_recording` still answers every request but keeps none of them, so
//! the standalone `fake_mcp` used by `attenuo-bench` does not grow per request. With recording
//! on (the default), the same requests are kept.

use attenuo_proxy::testing::FakeMcpServer;
use serde_json::{json, Value};

async fn three_calls(fake: &FakeMcpServer) -> Vec<Value> {
    let spawned = fake.spawn().await.unwrap();
    let client = attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
        .build()
        .unwrap();
    let mut answers = Vec::new();
    for id in 1..=3 {
        let body = json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": "a.txt"}}
        });
        let r = client
            .post(spawned.url("/mcp"))
            .header("accept", "application/json, text/event-stream")
            .json(&body)
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success(), "status {}", r.status());
        answers.push(r.json::<Value>().await.unwrap());
    }
    answers
}

#[tokio::test]
async fn without_recording_answers_and_keeps_nothing() {
    let fake = FakeMcpServer::new(&["read_file"]).without_recording();
    let answers = three_calls(&fake).await;
    for (i, a) in answers.iter().enumerate() {
        assert_eq!(a["id"], json!(i + 1));
        assert!(a["result"]["content"].is_array(), "answer {a}");
    }
    assert!(fake.recorded_calls().is_empty());
    assert!(fake.recorded_methods().is_empty());
    assert!(fake.recorded_requests().is_empty());
}

#[tokio::test]
async fn recording_is_on_by_default() {
    let fake = FakeMcpServer::new(&["read_file"]);
    three_calls(&fake).await;
    assert_eq!(fake.recorded_calls().len(), 3);
    assert_eq!(fake.recorded_methods().len(), 3);
    assert_eq!(fake.recorded_requests().len(), 3);
}
