//! Smoke test: spawn the binary with --mock and exercise the OpenAI endpoints
//! over plain HTTP (no extra dev-dependencies).
use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command};
use std::time::Duration;

fn http(port: u16, req: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    let mut buf = String::new();
    let _ = s.read_to_string(&mut buf);
    buf
}

struct Guard(Child);
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
    }
}

#[test]
fn mock_endpoints() {
    let port = 18787u16;
    let child = Command::new(env!("CARGO_BIN_EXE_chat2api-rs"))
        .args(["serve", "--mock", "--bind", &format!("127.0.0.1:{port}")])
        .spawn()
        .expect("spawn server");
    let _guard = Guard(child);
    // wait for readiness
    for _ in 0..50 {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let models = http(port, "GET /v1/models HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    assert!(models.contains("200"), "models status: {models}");
    assert!(models.contains("gpt-4o"), "models body: {models}");

    let body = r#"{"model":"gpt-4o","messages":[{"role":"user","content":"hello"}]}"#;
    let req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let resp = http(port, &req);
    assert!(resp.contains("chat.completion"), "completion: {resp}");
    assert!(resp.contains("[mock]"), "mock reply: {resp}");

    let body = r#"{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"hi"}]}"#;
    let req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let resp = http(port, &req);
    assert!(resp.contains("chat.completion.chunk"), "stream chunk: {resp}");
    assert!(resp.contains("[DONE]"), "stream done: {resp}");

    // web_search switch reaches the backend (mock marks it).
    let body = r#"{"model":"chatgpt-web-search","messages":[{"role":"user","content":"today news"}]}"#;
    let req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let resp = http(port, &req);
    assert!(resp.contains("[web_search]"), "web_search marker: {resp}");
}
