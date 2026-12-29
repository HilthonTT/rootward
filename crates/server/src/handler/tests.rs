use super::reply::question_name;
use super::*;

#[test]
fn resolution_failures_map_to_extended_errors() {
    let code = |e: &str| failure_ede(e).code;
    assert_eq!(code("timed out"), ExtendedError::NO_REACHABLE_AUTHORITY);
    assert_eq!(
        code("resolution failed: no reachable name servers for example."),
        ExtendedError::NO_REACHABLE_AUTHORITY
    );
    assert_eq!(code("i/o error: refused"), ExtendedError::NETWORK_ERROR);
    let other = failure_ede("resolution failed: query budget exhausted");
    assert_eq!(other.code, ExtendedError::OTHER);
    assert!(other.text.contains("budget"));
}

#[tokio::test]
async fn echoes_the_question_case() {
    let handler = Handler::new(ZoneSet::default(), None, Acl::default(), 1232);
    let mut req = Message::query(7, "www.example.com", RecordType::A, None)
        .to_bytes(MAX_MESSAGE_LEN)
        .unwrap();
    // "Www.ExAmple.com", as a client using DNS 0x20 might ask.
    for i in [14, 18, 20] {
        req[i] = req[i].to_ascii_uppercase();
    }
    let resp = handler
        .handle(&req, "192.0.2.1".parse().unwrap(), Transport::Udp)
        .await
        .unwrap();
    let name = question_name(&req).unwrap();
    assert_eq!(&resp[name.clone()], &req[name]);
    assert_eq!(Message::from_bytes(&resp).unwrap().header.id, 7);

    // Compressed or missing questions are left alone.
    let mut short = resp.clone();
    short[4..6].copy_from_slice(&[0, 0]);
    assert!(question_name(&short).is_none());
}

#[tokio::test]
async fn refusals_say_why() {
    let handler = Handler::new(ZoneSet::default(), None, Acl::default(), 1232);
    let mut req = Message::query(
        1,
        "example.com",
        RecordType::A,
        Some(Edns::new(1232, false)),
    );
    req.header.recursion_desired = true;
    let resp = handler.respond(&req, "192.0.2.1".parse().unwrap()).await;
    assert_eq!(resp.rcode(), Rcode::REFUSED);
    let edes = resp.edns.unwrap().extended_errors();
    assert_eq!(edes[0].code, ExtendedError::NOT_AUTHORITATIVE);

    // Clients without EDNS get no options.
    req.edns = None;
    let resp = handler.respond(&req, "192.0.2.1".parse().unwrap()).await;
    assert!(resp.edns.is_none());
}
