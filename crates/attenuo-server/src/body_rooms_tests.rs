use super::*;
use crate::telemetry::Carry;

/// The units of a largest body.
const LARGEST: u64 = 100;

fn room(parts: Parts) -> Arc<Room> {
    Arc::new(Room::new(parts, LARGEST, Metrics::new()))
}

fn rooms(max_values: usize) -> BodyRooms {
    BodyRooms::new(max_values, 1, &Metrics::new())
}

fn shed(room: &Room) -> u64 {
    let text = room.metrics.render();
    let line = text
        .lines()
        .find_map(|l| l.strip_prefix("attenuo_requests_shed_total "));
    line.unwrap().parse().unwrap()
}

/// One caller, one tenant, the tenants together and the server each have their part, and a
/// refusal takes nothing and is counted.
#[test]
fn a_caller_a_tenant_the_tenants_and_the_server_have_their_parts() {
    for parts in [KNOWN, UNKNOWN] {
        let room = room(parts);
        let of = |tenant: Option<&str>| BodyRooms::of(&room, tenant);
        // A caller, and another one of its name elsewhere is not the same.
        let mut held: Vec<_> = (0..parts.caller)
            .map(|_| of(None).take("a", LARGEST).unwrap())
            .collect();
        assert!(of(None).take("a", 1).is_none());
        held.push(of(Some("t0")).take("a", LARGEST).unwrap());
        drop(held);

        // A tenant.
        let mut held: Vec<Taken> = Vec::new();
        let mut fill = |tenant: Option<&str>, most: u64| {
            let n = u64::try_from(held.len()).unwrap();
            for i in 0..most {
                let caller = format!("c{}", n + i);
                held.push(of(tenant).take(&caller, LARGEST).unwrap());
            }
        };
        fill(Some("t1"), parts.tenant);
        assert!(of(Some("t1")).take("new", 1).is_none());
        // The tenants together, and then the default tenant still has the rest.
        fill(Some("t2"), parts.tenants - parts.tenant);
        assert!(of(Some("t3")).take("new", 1).is_none());
        fill(None, parts.server - parts.tenants);
        assert!(of(None).take("new", 1).is_none());
        assert_eq!(shed(&room), 4);

        // What was refused left nothing behind, and all of it comes back.
        drop(held);
        let now = room.lock();
        assert_eq!((now.server, now.tenants), (0, 0));
        assert!(now.tenant.is_empty() && now.caller.is_empty());
    }
}

/// The default tenant alone can use the whole room, and no count can wrap.
#[test]
fn the_default_tenant_alone_can_fill_the_room() {
    let room = room(KNOWN);
    let of = BodyRooms::of(&room, None);
    let held: Vec<_> = (0..KNOWN.server)
        .map(|i| of.take(&format!("c{i}"), LARGEST).unwrap())
        .collect();
    assert!(of.take("new", 1).is_none());
    assert!(of.take("new", u64::MAX).is_none());
    drop(held);
    assert!(of.take("new", LARGEST).is_some());
}

/// The largest body that the limits allow is counted with the longer of the two limits on bytes,
/// so a caller with nothing in progress always fits.
#[test]
fn the_rooms_are_sized_by_the_largest_body() {
    for (proxy, bytes) in [
        (1, REST_BODY_LIMIT),
        (4 << 20, 4 << 20),
        (64 << 20, 64 << 20),
    ] {
        let r = BodyRooms::new(5_000, proxy, &Metrics::new());
        let of_bytes = u64::try_from(bytes / request_body::BYTES_PER_UNIT).unwrap();
        let largest = 5_000 + 2 * 2_500 + of_bytes;
        assert_eq!(r.known.most.server, 4 * largest);
        assert_eq!(r.known.most.caller, largest);
        assert_eq!(r.unknown.most.server, 3 * largest);
        assert_eq!(r.unknown.most.caller, largest);
    }
}

fn known() -> Caller {
    Caller::Known("run".to_owned())
}

async fn read(rooms: &BodyRooms, text: String, caller: &Caller) -> Result<Bytes, ApiError> {
    rooms
        .read(&HeaderMap::new(), Body::from(text), None, caller)
        .await
}

fn list_of(n: usize) -> String {
    format!("[{}]", vec!["0"; n - 1].join(","))
}

/// What a body takes stays with its request's place, however soon its bytes are dropped, and as
/// long as work that the request handed on goes on. Without a place the bytes hold it.
#[tokio::test]
async fn the_room_is_held_with_the_place_of_the_request() {
    let rooms = rooms(5_000);
    for caller in [known(), Caller::Unknown("198.51.100.7".to_owned())] {
        let held = || match caller {
            Caller::Known(_) => rooms.held(),
            Caller::Unknown(_) => (rooms.held().1, rooms.held().0),
        };
        let carry = crate::place::holding((), async {
            read(&rooms, list_of(900), &caller).await.unwrap();
            assert_eq!(held(), (0, 0), "a short body is free");
            drop(read(&rooms, list_of(3_000), &caller).await.unwrap());
            assert_eq!(held(), (4_000, 0));
            Carry::capture()
        })
        .await;
        assert_eq!(held(), (4_000, 0), "its work is not over");
        carry.run(|| assert_eq!(held(), (4_000, 0)));
        assert_eq!(held(), (0, 0));

        let bytes = read(&rooms, list_of(3_000), &caller).await.unwrap();
        assert_eq!(bytes.len(), list_of(3_000).len());
        assert_eq!(held(), (4_000, 0));
        drop(bytes);
        assert_eq!(held(), (0, 0));
    }
}

/// A caller that is not known never takes the room of those who are, nor the reverse.
#[test]
fn the_two_rooms_are_apart() {
    let rooms = rooms(1_000);
    let largest = rooms.known.most.server / KNOWN.server;
    let unknown = |i: u64| Caller::Unknown(i.to_string());
    let held: Vec<_> = (0..UNKNOWN.server)
        .map(|i| rooms.take(&unknown(i), largest).unwrap())
        .collect();
    assert!(rooms.take(&unknown(9), 1).is_none());
    assert!(rooms.take(&known(), largest).is_some());
    drop(held);
    assert_eq!(rooms.held(), (0, 0));
}

/// The answers of the refusals.
#[tokio::test]
async fn the_refusals_say_what_to_do() {
    let rooms = rooms(1_000);
    let e = read(&rooms, list_of(1_001), &known()).await.unwrap_err();
    assert_eq!((e.status.as_u16(), &*e.code), (413, "request_too_large"));
    assert!(e.detail.contains("more than 1000 JSON values"), "{e:?}");
    let e = read(&rooms, " ".repeat(REST_BODY_LIMIT + 1), &known()).await;
    let e = e.unwrap_err();
    assert_eq!((e.status.as_u16(), &*e.code), (413, "request_too_large"));

    let _all = rooms.take(&known(), rooms.known.most.caller).unwrap();
    let e = read(&rooms, " ".repeat(200_000), &known()).await;
    let resp = axum::response::IntoResponse::into_response(e.unwrap_err());
    assert_eq!(resp.status(), 503);
    assert_eq!(resp.headers()["retry-after"], "1");
    let body = axum::body::to_bytes(resp.into_body(), 4_096).await.unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["error"], "temporarily_unavailable");
    assert_eq!(v["error_description"], OVERLOADED);
    assert!(read(&rooms, list_of(900), &known()).await.is_ok());
}

/// A request body is read in one place, [`attenuo_proxy::request_body::read`], which counts it
/// before anybody can parse it. A new way to one fails this test until it goes through there, or
/// says here why it need not.
#[test]
fn every_request_body_is_read_by_the_reader_that_counts() {
    // (file, what it does with a body, how often, why)
    const KNOWN_ONES: &[(&str, &str, usize, &str)] = &[
        (
            "proxy/request_body.rs",
            "into_data_stream(",
            1,
            "the reader",
        ),
        (
            "proxy/proxy.rs",
            "into_data_stream(",
            1,
            "an upstream's answer to `initialize`",
        ),
        ("proxy/testing.rs", ":Bytes)->", 2, "the upstream of tests"),
        (
            "proxy/guard.rs",
            ":Bytes)->",
            1,
            "the last event of a stream",
        ),
        (
            "tenancy/taken_out.rs",
            "into_data_stream(",
            1,
            "an answer to a client",
        ),
        (
            "tenancy/access.rs",
            ":Bytes)->",
            1,
            "called with a body that was read",
        ),
        (
            "routes/extract.rs",
            "FromRequest<",
            1,
            "the extractor of the routes, on the reader",
        ),
        (
            "routes/extract.rs",
            "into_data_stream(",
            1,
            "a body of a refused request, thrown away frame by frame: no parse, nothing kept",
        ),
        (
            "routes/extract.rs",
            "BytesRejection",
            2,
            "the answer to a body that the reader refused",
        ),
        (
            "scim/body.rs",
            "into_data_stream(",
            1,
            "the identity provider's listener: bounds of its own",
        ),
        (
            "scim/users.rs",
            "Bytes::from_request(",
            1,
            "the same: at most 64 KiB, and 64 calls at once",
        ),
        ("scim/mod.rs", "body::to_bytes(", 1, "an answer to a client"),
        (
            "connect/mod.rs",
            "body::to_bytes(",
            1,
            "a form of the sign-in pages: at most 4 KiB, less than a free body may have",
        ),
    ];
    const WAYS: &[&str] = &[
        "into_data_stream(",
        "body::to_bytes(",
        "Bytes::from_request(",
        "String::from_request(",
        "Json::from_request(",
        "FromRequest<",
        "BodyExt",
        "Multipart",
        "RawForm",
        "Form<",
        "):Json<",
        "):axum::Json<",
        ":Bytes)->",
        "BytesRejection",
        "StringRejection",
        ",body:String,",
    ];
    let mut sources = crate::cluster::sources(true);
    sources.extend(crate::cluster::proxy_sources(true));
    assert!(sources.len() > 100, "the sources are read");
    for (name, code) in &sources {
        let code = code.replace(",)", ")");
        for way in WAYS {
            let found = code.matches(way).count();
            let known = KNOWN_ONES
                .iter()
                .find(|(file, what, ..)| file == name && what == way)
                .map_or(0, |(_, _, n, _)| *n);
            assert_eq!(found, known, "{name}: `{way}`");
        }
    }
    for (file, ..) in KNOWN_ONES {
        assert!(sources.iter().any(|(name, _)| name == file), "{file}");
    }
    let reads = |name: &str| {
        let (_, code) = sources.iter().find(|(n, _)| n == name).unwrap();
        code.matches("request_body::read(").count()
    };
    assert_eq!(reads("proxy/proxy.rs"), 1);
    assert_eq!(reads("body_rooms.rs"), 1);
}
