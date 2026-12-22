//! DNS over HTTPS (RFC 8484): GET with `?dns=<base64url>` or POST with an
//! `application/dns-message` body, over HTTP/2 or HTTP/1.1.

use std::convert::Infallible;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use data_encoding::{BASE64URL, BASE64URL_NOPAD};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{CACHE_CONTROL, CONTENT_TYPE};
use hyper::{Method, Request, Response, StatusCode};
use rootward_proto::Message;
use rootward_proto::message::MAX_MESSAGE_LEN;

use crate::handler::{Handler, Transport};

pub const CONTENT_TYPE_DNS: &str = "application/dns-message";

fn plain(status: StatusCode, text: &'static str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/plain")
        .body(Full::new(Bytes::from_static(text.as_bytes())))
        .expect("valid response")
}

/// Handles one HTTP request.
pub async fn handle_request(
    req: Request<Incoming>,
    handler: Arc<Handler>,
    client: IpAddr,
    path: Arc<str>,
    body_timeout: Duration,
) -> Result<Response<Full<Bytes>>, Infallible> {
    if req.uri().path() != &*path {
        return Ok(plain(StatusCode::NOT_FOUND, "not found\n"));
    }
    let query = match *req.method() {
        Method::GET => {
            let param = req
                .uri()
                .query()
                .unwrap_or_default()
                .split('&')
                .find_map(|kv| kv.strip_prefix("dns="));
            let Some(encoded) = param else {
                return Ok(plain(StatusCode::BAD_REQUEST, "missing dns parameter\n"));
            };
            let decoded = BASE64URL_NOPAD
                .decode(encoded.as_bytes())
                .or_else(|_| BASE64URL.decode(encoded.as_bytes()));
            match decoded {
                Ok(bytes) => bytes,
                Err(_) => return Ok(plain(StatusCode::BAD_REQUEST, "invalid base64url\n")),
            }
        }
        Method::POST => {
            let is_dns = req
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| {
                    v.split(';')
                        .next()
                        .is_some_and(|t| t.trim().eq_ignore_ascii_case(CONTENT_TYPE_DNS))
                });
            if !is_dns {
                return Ok(plain(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "expected application/dns-message\n",
                ));
            }
            // A client that stops sending must not hold its connection forever.
            let body = Limited::new(req.into_body(), MAX_MESSAGE_LEN).collect();
            match tokio::time::timeout(body_timeout, body).await {
                Err(_) => return Ok(plain(StatusCode::REQUEST_TIMEOUT, "request timed out\n")),
                Ok(Ok(body)) => body.to_bytes().to_vec(),
                Ok(Err(_)) => {
                    return Ok(plain(StatusCode::PAYLOAD_TOO_LARGE, "message too large\n"));
                }
            }
        }
        _ => return Ok(plain(StatusCode::METHOD_NOT_ALLOWED, "use GET or POST\n")),
    };

    let Some(answer) = handler.handle(&query, client, Transport::Https).await else {
        return Ok(plain(StatusCode::BAD_REQUEST, "not a DNS query\n"));
    };
    // Cacheable for as long as the shortest TTL in the answer (RFC 8484
    // section 5.1).
    let max_age = Message::from_bytes(&answer)
        .ok()
        .and_then(|m| m.answers.iter().chain(&m.authorities).map(|r| r.ttl).min())
        .unwrap_or(0);
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, CONTENT_TYPE_DNS)
        .header(CACHE_CONTROL, format!("max-age={max_age}"))
        .body(Full::new(Bytes::from(answer)))
        .expect("valid response"))
}
