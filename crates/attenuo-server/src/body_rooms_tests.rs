use super::*;
use crate::telemetry::Carry;

/// The units of a largest body, and of a medium place.
const LARGE: u64 = 1_000;
const MEDIUM: u64 = 100;

fn room_times(table: Table, rooms: u64) -> Arc<Room> {
    Arc::new(Room::new(table, LARGE, rooms, Metrics::new()))
}

/// `table` with the places of one size only ([`MEDIUM`] or [`LARGE`]), to count these: a body that
/// finds no medium place goes to the large ones.
fn only(table: Table, size: u64) -> Table {
    let none = Places {
        server: 0,
        tenants: 0,
        tenant: 0,
        caller: 0,
    };
    let (medium, large) = (table.medium, table.large);
    if size == MEDIUM {
        Table {
            medium,
            large: none,
        }
    } else {
        Table {
            medium: none,
            large,
        }
    }
}

fn rooms(max_values: usize) -> BodyRooms {
    BodyRooms::new(max_values, 1, 1, &Metrics::new())
}

fn run(name: &str) -> BodyCaller<'_> {
    BodyCaller {
        run: name,
        agent: None,
    }
}

fn shed(room: &Room) -> u64 {
    let text = room.metrics.render();
    let line = text
        .lines()
        .find_map(|l| l.strip_prefix("attenuo_requests_shed_total "));
    line.unwrap().parse().unwrap()
}

/// Nothing is held, and no name is left behind.
fn assert_empty(room: &Room) {
    for held in room.lock().iter() {
        assert_eq!((held.server, held.tenants), (0, 0));
        assert!(held.tenant.is_empty() && held.agent.is_empty() && held.caller.is_empty());
    }
}

/// For the places of both sizes: one caller, one tenant, the tenants together and the server each
/// have their part, and a refusal takes nothing and is counted. `long_body_rooms` multiplies
/// what the server and the tenants together have, and the medium places of one tenant.
#[test]
fn a_caller_a_tenant_the_tenants_and_the_server_have_their_parts() {
    for (table, times) in [(KNOWN, 1), (UNKNOWN, 1), (KNOWN, 3), (UNKNOWN, 3)] {
        for (places, units, of_tenant) in [(table.medium, MEDIUM, times), (table.large, LARGE, 1)] {
            let room = room_times(only(table, units), times);
            let of = |tenant: Option<&str>| BodyRooms::of(&room, tenant);
            // The least that is no longer free, of the same size.
            let more = units / 2 + 1;
            // A caller, and another one of its name elsewhere is not the same.
            assert_eq!(places.caller, 1);
            let mut held = vec![of(None).take(run("a"), units).unwrap()];
            assert!(of(None).take(run("a"), more).is_none());
            // (The server may have no more than the one place.)
            let elsewhere = of(Some("t0")).take(run("a"), units);
            let alone = places.server * times == 1;
            assert_eq!(elsewhere.is_none(), alone);
            held.extend(elsewhere);
            drop(held);

            let mut held: Vec<Taken> = Vec::new();
            let mut fill = |tenant: Option<&str>, most: u64| {
                for _ in 0..most {
                    let caller = format!("c{}", held.len());
                    held.push(of(tenant).take(run(&caller), units).unwrap());
                }
            };
            let of_one = places.tenant * of_tenant;
            let tenants = places.tenants * times / of_one;
            assert_eq!(places.tenants * times % of_one, 0);
            for t in 0..tenants {
                let tenant = format!("t{t}");
                fill(Some(&tenant), of_one);
                assert!(of(Some(&tenant)).take(run("new"), more).is_none());
            }
            // The tenants together, and then the default tenant still has the rest.
            assert!(of(Some("another")).take(run("new"), more).is_none());
            fill(None, (places.server - places.tenants) * times);
            assert!(of(None).take(run("new"), more).is_none());
            assert_eq!(shed(&room), tenants + 3 + u64::from(alone));

            drop(held);
            assert_empty(&room);
        }
    }
}

/// Each size has places of its own: large bodies never take a medium place, and medium bodies
/// leave the large ones while there are medium ones.
#[test]
fn the_places_of_the_two_sizes_are_apart() {
    for table in [KNOWN, UNKNOWN] {
        let room = room_times(table, 1);
        let of = BodyRooms::of(&room, None);
        let fill = |places: Places, units: u64| -> Vec<Taken> {
            (0..places.server)
                .map(|i| of.take(run(&i.to_string()), units).unwrap())
                .collect()
        };
        let large = fill(table.large, LARGE);
        let medium = fill(table.medium, MEDIUM);
        assert!(of.take(run("new"), 20).is_none());
        drop((large, medium));
        let medium = fill(table.medium, MEDIUM);
        let large = fill(table.large, LARGE);
        assert!(of.take(run("new"), 20).is_none());
        drop((large, medium));
        assert_empty(&room);
    }
}

/// Bodies of a usual long size find a place while one tenant less than it takes to fill the
/// medium places has all it can have, with its very long ones as well.
#[test]
fn it_takes_eight_tenants_to_fill_the_places_of_the_tenants() {
    for times in [1, 4, 5] {
        let room = room_times(KNOWN, times);
        let of = |tenant: &str| BodyRooms::of(&room, Some(tenant));
        let mut held = Vec::new();
        let mut fill = |tenant: &str| {
            for i in 0..KNOWN.medium.tenant * times {
                held.push(of(tenant).take(run(&i.to_string()), MEDIUM).unwrap());
            }
            // Not every one of them finds a large place.
            held.extend(of(tenant).take(run("large"), LARGE));
        };
        (0..7).for_each(|t| fill(&format!("t{t}")));
        assert!(of("honest").take(run("a"), 20).is_some());
        fill("t7");
        // Past a key of 4 the large places take more tenants than the medium ones.
        assert_eq!(of("honest").take(run("a"), 20).is_some(), times > 4);
        // The default tenant has places of its own.
        assert!(BodyRooms::of(&room, None).take(run("a"), 20).is_some());
    }
}

/// What one address can have of the places of callers not known yet, as the config reference says:
/// it is counted at each tenant for itself. The default tenant has medium places left then, and
/// shares the large one.
#[test]
fn one_address_is_counted_at_each_tenant() {
    let room = room_times(UNKNOWN, 1);
    let of = |tenant: Option<&str>| BodyRooms::of(&room, tenant);
    let tenants: Vec<String> = (0..8).map(|t| format!("t{t}")).collect();
    let take = |t: &String| of(Some(t)).take(run("address"), MEDIUM);
    let large = of(Some("t0")).take(run("address"), LARGE).unwrap();
    assert!(of(None).take(run("other"), LARGE).is_none());
    let mut held: Vec<Taken> = tenants[..7].iter().map(|t| take(t).unwrap()).collect();
    assert!(of(Some("honest")).take(run("other"), 20).is_some());
    held.push(take(&tenants[7]).unwrap());
    assert!(of(Some("honest")).take(run("other"), 20).is_none());
    assert!(of(None).take(run("other"), MEDIUM).is_some());

    // With the medium places of the tenants only, the large one is left for everybody.
    drop(large);
    assert!(of(Some("honest")).take(run("other"), LARGE).is_some());
    assert!(of(None).take(run("other"), LARGE).is_some());
}

/// The runs of one agent leave a quarter of what their tenant may have to its other agents,
/// and one of its largest bodies always fits.
#[test]
fn an_agent_has_three_quarters_of_what_its_tenant_has() {
    fn of_agent<'a>(run: &'a str, agent: &'a str) -> BodyCaller<'a> {
        BodyCaller {
            run,
            agent: Some(agent),
        }
    }
    for times in [1, 4] {
        for (tenant, units, whole) in [
            (None, MEDIUM, 20 * times * MEDIUM),
            (None, LARGE, 3 * times * LARGE),
            (Some("t"), MEDIUM, 2 * times * MEDIUM),
        ] {
            let room = room_times(only(KNOWN, units), times);
            let of = BodyRooms::of(&room, tenant);
            // Four of them are one place. A quarter of a large one is still over a medium one.
            let piece = units / 4;
            let all = |agent: &str| -> Vec<Taken> {
                (0..)
                    .map_while(|i| of.take(of_agent(&format!("{agent}{i}"), agent), piece))
                    .collect()
            };
            let sum = |held: &[Taken]| u64::try_from(held.len()).unwrap() * piece;
            let first = all("a");
            assert_eq!(sum(&first), whole / 4 * 3, "{tenant:?} {units}");
            let second = all("b");
            assert_eq!(sum(&second), whole / 4, "{tenant:?} {units}");
            drop((first, second));
            assert_empty(&room);
        }
        // An agent of this name in another tenant has a part of its own.
        let room = room_times(only(KNOWN, MEDIUM), times);
        let mut held = Vec::new();
        for tenant in ["t", "u"] {
            let of = BodyRooms::of(&room, Some(tenant));
            for i in 0..3 * times {
                let body = of.take(of_agent(&i.to_string(), "a"), MEDIUM / 2);
                held.push(body.expect(tenant));
            }
            assert!(of.take(of_agent("new", "a"), MEDIUM / 2).is_none());
        }
        // What it has of one size is not counted in the other.
        let room = room_times(KNOWN, times);
        let of = BodyRooms::of(&room, None);
        let medium: Vec<_> = (0..15 * times)
            .map(|i| of.take(of_agent(&i.to_string(), "a"), MEDIUM).unwrap())
            .collect();
        let large: Vec<_> = (0..2 * times)
            .map(|i| of.take(of_agent(&i.to_string(), "a"), LARGE).unwrap())
            .collect();
        drop((medium, large));
        assert_empty(&room);
        // The one large place of a tenant is for any of its agents.
        let room = room_times(KNOWN, times);
        let of = BodyRooms::of(&room, Some("t"));
        let held = of.take(of_agent("x", "a"), LARGE);
        assert!(held.is_some());
        assert!(of.take(of_agent("y", "b"), LARGE).is_none());
    }
}

/// A body of a tenth of the largest has a medium place, and one unit more a large one. One that
/// grows past it while it arrives is in one of the two at every moment, and never in both; if
/// there is no place for it, all it had is free at once.
#[test]
fn a_body_moves_to_a_large_place_when_it_outgrows_a_medium_one() {
    let room = room_times(KNOWN, 1);
    let of = |tenant: Option<&str>| BodyRooms::of(&room, tenant);
    let held = || {
        let held = room.lock();
        (held[0].server, held[1].server)
    };
    for (units, want) in [(MEDIUM, (MEDIUM, 0)), (MEDIUM + 1, (0, MEDIUM + 1))] {
        let body = of(Some("t")).take(run("a"), units).unwrap();
        assert_eq!(held(), want);
        drop(body);
        assert_empty(&room);
    }

    let mut body = of(Some("t")).take(run("a"), 40).unwrap();
    for (units, want) in [
        (MEDIUM - 1, (MEDIUM - 1, 0)),
        (MEDIUM, (MEDIUM, 0)),
        (MEDIUM + 1, (0, MEDIUM + 1)),
        (LARGE, (0, LARGE)),
    ] {
        assert!(body.grow(units));
        assert_eq!(held(), want);
    }
    // The medium place it left is free for its caller, and its large one is not.
    assert!(of(Some("t")).take(run("a"), MEDIUM).is_some());
    let mut second = of(Some("t")).take(run("b"), MEDIUM).unwrap();
    assert!(!second.grow(MEDIUM + 1));
    assert_eq!(held(), (0, LARGE), "nothing is left of the second");
    assert_eq!(shed(&room), 1);
    drop(second);
    assert_eq!(held(), (0, LARGE));
    drop(body);
    assert_empty(&room);

    // No room for more of the same size, and none in the large places.
    let room = room_times(only(KNOWN, MEDIUM), 1);
    let of = BodyRooms::of(&room, None);
    let mut body = of.take(run("a"), 60).unwrap();
    let beside = of.take(run("a"), 40).unwrap();
    assert!(!body.grow(61));
    assert_eq!(room.held(), 40);
    drop((body, beside));
    assert_empty(&room);
}

/// A body that finds no medium place, at its start or while it grows, has its units in the large
/// ones from then on, and gives them back there: nobody knows how large it becomes until all of it
/// was read, so it must not be refused for a size it only passes through.
#[test]
fn a_body_without_a_medium_place_goes_to_the_large_ones() {
    let room = room_times(KNOWN, 1);
    let of = BodyRooms::of(&room, Some("t"));
    let held = || {
        let held = room.lock();
        (held[0].server, held[1].server)
    };
    // While it grows.
    let first = of.take(run("a"), 60).unwrap();
    let mut body = of.take(run("a"), 30).unwrap();
    assert!(body.grow(40));
    assert_eq!(held(), (MEDIUM, 0));
    assert!(body.grow(41));
    assert_eq!(held(), (60, 41));
    // It stays there, also when a medium place is free again.
    drop(first);
    assert!(body.grow(50));
    assert_eq!(held(), (0, 50));
    // At its start, when its run's medium place is taken.
    let first = of.take(run("a"), MEDIUM).unwrap();
    let mut second = of.take(run("a"), 20).unwrap();
    assert_eq!(held(), (MEDIUM, 70));
    // And on to the whole large place that is left.
    assert!(second.grow(LARGE - 50));
    assert_eq!(held(), (MEDIUM, LARGE));
    assert!(!body.grow(51));
    assert_eq!(held(), (MEDIUM, LARGE - 50), "nothing is left of the one");
    assert_eq!(shed(&room), 1);
    drop((first, second, body));
    assert_empty(&room);
}

/// Tenants that hold medium places only keep no large body out, whatever its first bytes are: it
/// takes those who fill the large places as well.
#[test]
fn medium_bodies_of_eight_tenants_leave_a_large_body_its_place() {
    let room = room_times(KNOWN, 8);
    let of = |tenant: &str| BodyRooms::of(&room, Some(tenant));
    let mut held = Vec::new();
    for t in 0..8 {
        for i in 0..16 {
            let body = of(&format!("t{t}")).take(run(&i.to_string()), MEDIUM);
            held.push(body.unwrap());
        }
    }
    assert_eq!(room.lock()[0].tenants, room.most[0].tenants);
    let mut table = of("ninth").take(run("a"), 20).unwrap();
    for units in [MEDIUM, MEDIUM + 1, LARGE] {
        assert!(table.grow(units));
    }
    assert_eq!(room.lock()[1].tenants, LARGE);
    drop((table, held));
    assert_empty(&room);
}

/// The default tenant alone can use the whole room, and no count can wrap.
#[test]
fn the_default_tenant_alone_can_fill_the_room() {
    let room = room_times(KNOWN, 1);
    let of = BodyRooms::of(&room, None);
    let held: Vec<_> = (0..KNOWN.large.server)
        .map(|i| of.take(run(&format!("c{i}")), LARGE).unwrap())
        .collect();
    assert!(of.take(run("new"), MEDIUM + 1).is_none());
    assert!(of.take(run("new"), u64::MAX).is_none());
    drop(held);
    assert!(of.take(run("new"), LARGE).is_some());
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
        let r = BodyRooms::new(5_000, proxy, 1, &Metrics::new());
        let of_bytes = u64::try_from(bytes / request_body::BYTES_PER_UNIT).unwrap();
        let largest = 5_000 + 2 * 2_500 + of_bytes;
        for room in [&r.known, &r.unknown] {
            assert_eq!(room.medium, largest / 10);
            assert_eq!(room.most[0].caller, largest / 10);
            assert_eq!(room.most[1].caller, largest);
        }
        assert_eq!(r.known.most[1].server, 3 * largest);
        assert_eq!(r.unknown.most[1].server, largest);
    }
}

/// The config reference states the table and the numbers that follow from it.
#[test]
fn the_config_reference_states_the_places() {
    let page = include_str!("../../../docs/reference/config.md");
    let from = page.find("### Long request bodies").unwrap();
    let text = &page[from..];
    let text = &text[..text.find("\n## ").unwrap()];

    let rows: Vec<Vec<&str>> = text
        .lines()
        .filter(|l| l.starts_with("| ") && !l.starts_with("| ---") && !l.starts_with("| Callers"))
        .map(|l| l.trim_matches('|').split('|').map(str::trim).collect())
        .collect();
    let mut want = Vec::new();
    for (who, table) in [("Known", KNOWN), ("Not known", UNKNOWN)] {
        for (size, p) in [("medium", table.medium), ("large", table.large)] {
            want.push((who, size, [p.server, p.tenants, p.tenant, p.caller]));
        }
    }
    assert_eq!(rows.len(), want.len());
    for (row, (who, size, places)) in rows.iter().zip(want) {
        assert!(row[0].starts_with(who), "{row:?}");
        assert_eq!(row[1], size);
        let stated: Vec<u64> = row[2..].iter().map(|n| n.parse().unwrap()).collect();
        assert_eq!(stated, places, "{row:?}");
    }

    let limits = crate::config::LimitsSection::default();
    let proxy = crate::config::ProxySection::default().max_request_body_bytes;
    let values = usize::try_from(limits.max_body_values).unwrap();
    let new = |times| BodyRooms::new(values, proxy, times, &Metrics::new());
    let rooms = new(limits.long_body_rooms);
    let (medium, large) = (rooms.known.medium, rooms.known.most[1].caller);
    let thousands = |n: u64| format!("{},{:03}", n / 1_000, n % 1_000);
    for stated in [
        format!("{} units with the defaults. The room has", thousands(large)),
        format!("{} units with the defaults, and is for", thousands(medium)),
    ] {
        assert!(text.contains(&stated), "{stated}");
    }

    // A text of `n` bytes is one value.
    let of_text = |n: u64| 1 + n.div_ceil(request_body::BYTES_PER_UNIT as u64);
    assert!(of_text(2_900_000) <= medium && medium < of_text(3_000_000));
    let of_tenant = &rooms.known.most[0];
    assert!(text.contains(
        "have 19 bodies of 300 KB of text in progress at once (one run 9), or 2 of 2.9 MB"
    ));
    assert_eq!(of_tenant.tenant / of_text(300_000), 19);
    assert_eq!(of_tenant.caller / of_text(300_000), 9);
    assert_eq!(of_tenant.tenant / of_text(2_900_000), 2);

    // How many tenants it takes, and the memory at 1.25 KiB for each unit.
    assert!(text.contains("It takes 8 tenants"));
    assert!(text.contains("and 2 to fill the large ones of known callers, or 2 for each step"));
    assert!(text.contains("at 8 tenants the medium ones of all tenants together, and the one large place of the server, the default tenant's too"));
    assert!(text.contains("hold 7 largest bodies for each step of `long_body_rooms`: about 2 GiB with the defaults, by calculation, and about 4 GiB at `2`"));
    for times in [1, 2, 64] {
        let rooms = new(times);
        let [medium, large] = rooms.known.most;
        assert_eq!(medium.tenants / medium.tenant, 8);
        assert_eq!(large.tenants / large.tenant, 2 * times);
        let all: u64 = [&rooms.known, &rooms.unknown]
            .iter()
            .flat_map(|r| r.most.iter().map(|m| m.server))
            .sum();
        let largest = large.caller;
        // A tenth is rounded down.
        assert!(all <= 7 * times * largest && all > 7 * times * largest - 30 * times * 10);
        // Between 1.9 and 2 GiB for each step.
        let bytes = all * 1_280;
        assert!(
            bytes < (times * 2) << 30 && bytes * 10 > (times * 19) << 30,
            "{bytes}"
        );
    }
}

fn known() -> Caller {
    Caller::Known {
        run: "run".to_owned(),
        agent: Some("agent".to_owned()),
    }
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
            Caller::Known { .. } => rooms.held(),
            Caller::Unknown(_) => (rooms.held().1, rooms.held().0),
        };
        let carry = crate::place::holding((), async {
            read(&rooms, list_of(900), &caller).await.unwrap();
            assert_eq!(held(), (0, 0), "a short body is free");
            drop(read(&rooms, list_of(3_000), &caller).await.unwrap());
            assert_eq!(held(), (3_047, 0));
            Carry::capture()
        })
        .await;
        assert_eq!(held(), (3_047, 0), "its work is not over");
        carry.run(|| assert_eq!(held(), (3_047, 0)));
        assert_eq!(held(), (0, 0));

        let bytes = read(&rooms, list_of(3_000), &caller).await.unwrap();
        assert_eq!(bytes.len(), list_of(3_000).len());
        assert_eq!(held(), (3_047, 0));
        drop(bytes);
        assert_eq!(held(), (0, 0));
    }
}

/// A caller that is not known never takes the room of those who are, nor the reverse.
#[test]
fn the_two_rooms_are_apart() {
    let rooms = rooms(1_000);
    let (medium, largest) = (rooms.known.medium, rooms.known.most[1].caller);
    let unknown = |i: u64| Caller::Unknown(i.to_string());
    let mut held: Vec<_> = (0..UNKNOWN.medium.server)
        .map(|i| rooms.take(&unknown(i), medium).unwrap())
        .collect();
    held.push(rooms.take(&unknown(0), largest).unwrap());
    assert!(rooms.take(&unknown(99), medium).is_none());
    assert!(rooms.take(&unknown(99), largest).is_none());
    assert!(rooms.take(&known(), medium).is_some());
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

    let _large = rooms.take(&known(), rooms.known.most[1].caller).unwrap();
    let _medium = rooms.take(&known(), rooms.known.medium).unwrap();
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
