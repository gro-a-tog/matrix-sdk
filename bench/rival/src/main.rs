//! The rival side of the benchmark: matrix-rust-sdk, doing what
//! `bench/main.zig` does, against the same fake homeserver, and printing
//! the same lines.
//!
//!     rival sync URL DIR   initial sync, incremental sync, paging back
//!     rival open DIR       opening from the store left by `sync`
//!     rival e2ee URL DIR   the same in encrypted rooms, and sending
//!     rival e2ee-open DIR  opening from the store left by `e2ee`
//!     rival interop URL DIR
//!                          bob in the small world's encrypted vault: sends a
//!                          message, then waits for alice's and decrypts it
//!     rival interop-late URL DIR
//!                          bob in the vault, a step for each line on stdin:
//!                          sessions that rotate, and room keys that come late
//!
//! `interop` and `interop-late` are no measure. They show that
//! matrix-rust-sdk and ours speak the same encryption:
//! `.audit/probes/sdk-e2ee/interop.sh` and
//! `.audit/probes/sdk-harden/interop.sh` run them beside the command-line
//! client as alice.
//!
//! The client uses matrix-sdk's SQLite store in DIR/rust, with its default
//! settings, and the event cache that sync fills. `sync` keeps the session
//! in DIR/session.json, since matrix-sdk leaves keeping it to the program.

#![recursion_limit = "256"]

use std::io::{Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use matrix_sdk::authentication::matrix::MatrixSession;
use matrix_sdk::config::{SyncSettings, SyncToken};
use matrix_sdk::ruma::api::client::filter::FilterDefinition;
use matrix_sdk::ruma::api::client::sync::sync_events::v3::Filter;
use matrix_sdk::deserialized_responses::TimelineEvent;
use matrix_sdk::ruma::events::room::encrypted::OriginalSyncRoomEncryptedEvent;
use matrix_sdk::ruma::events::room::message::RoomMessageEventContent;
use matrix_sdk::ruma::events::AnySyncTimelineEvent;
use matrix_sdk::ruma::serde::Raw;
use matrix_sdk::ruma::{room_id, UInt};
use matrix_sdk::store::RoomLoadSettings;
use matrix_sdk::Client;

/// A counter of the process's user-space instructions, in every thread
/// started after it: the attr that `bench/main.zig` passes.
struct Counter {
    fd: i32,
}

impl Counter {
    fn open() -> Counter {
        // struct perf_event_attr, as far as PERF_ATTR_SIZE_VER7.
        let mut attr = [0u8; 128];
        attr[0..4].copy_from_slice(&0u32.to_ne_bytes()); // PERF_TYPE_HARDWARE
        attr[4..8].copy_from_slice(&128u32.to_ne_bytes());
        attr[8..16].copy_from_slice(&1u64.to_ne_bytes()); // PERF_COUNT_HW_INSTRUCTIONS
        let flags: u64 = (1 << 1) | (1 << 5) | (1 << 6); // inherit, exclude_kernel, exclude_hv
        attr[40..48].copy_from_slice(&flags.to_ne_bytes());
        let fd = unsafe {
            libc::syscall(libc::SYS_perf_event_open, attr.as_ptr(), 0, -1, -1, 8 /* PERF_FLAG_FD_CLOEXEC */)
        };
        assert!(fd >= 0, "perf_event_open failed");
        Counter { fd: fd as i32 }
    }

    fn read(&self) -> u64 {
        let mut count = 0u64;
        let n = unsafe { libc::read(self.fd, &mut count as *mut u64 as *mut libc::c_void, 8) };
        assert_eq!(n, 8);
        count
    }
}

struct Mark {
    at: Instant,
    instructions: u64,
}

fn mark(counter: &Counter) -> Mark {
    Mark { instructions: counter.read(), at: Instant::now() }
}

fn memory() -> (u64, u64) {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let field = |name: &str| {
        status
            .lines()
            .find(|l| l.starts_with(name))
            .and_then(|l| l[name.len()..].split_whitespace().next())
            .and_then(|n| n.parse().ok())
            .unwrap_or(0)
    };
    (field("VmRSS:"), field("VmHWM:"))
}

fn report(counter: &Counter, name: &str, start: Mark, detail: String) {
    let end = mark(counter);
    let (rss, hwm) = memory();
    println!(
        "{name} wall_ns={} instructions={} rss_kib={rss} hwm_kib={hwm} {detail}",
        (end.at - start.at).as_nanos(),
        end.instructions - start.instructions
    );
    std::io::stdout().flush().unwrap();
}

/// Sends a request with no body to the fake homeserver, and returns the
/// body of its answer.
fn ask_fake(url: &str, method: &str, target: &str) -> String {
    let address = url.strip_prefix("http://").unwrap();
    let mut stream = std::net::TcpStream::connect(address).unwrap();
    write!(stream, "{method} {target} HTTP/1.1\r\nHost: {address}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{target} failed: {response}");
    response[response.find("\r\n\r\n").unwrap() + 4..].to_string()
}

/// Asks the fake homeserver for 20 new events in 10 rooms.
fn inject(url: &str) {
    ask_fake(url, "POST", "/_fake/inject?events=20&rooms=10");
}

/// The one number in the fake homeserver's answer to `target`.
fn fake_count(url: &str, method: &str, target: &str) -> u64 {
    let answer: serde_json::Value = serde_json::from_str(&ask_fake(url, method, target)).unwrap();
    answer.as_object().unwrap().values().next().unwrap().as_u64().unwrap()
}

async fn sync(counter: &Counter, url: &str, dir: &Path) -> matrix_sdk::Result<()> {
    let client = Client::builder().homeserver_url(url).sqlite_store(dir.join("rust"), None).build().await.unwrap();
    client.matrix_auth().login_username("alice", "wonderland").send().await?;
    let session = client.matrix_auth().session().unwrap();
    let saved = serde_json::json!({ "homeserver": url, "session": session });
    std::fs::write(dir.join("session.json"), saved.to_string()).unwrap();

    let mut filter = FilterDefinition::with_lazy_loading();
    filter.room.timeline.limit = Some(UInt::from(100u32));
    let settings = SyncSettings::default().filter(Filter::FilterDefinition(filter)).timeout(Duration::ZERO);

    let start = mark(counter);
    let response = client.sync_once(settings.clone()).await?;
    let events: usize = response.rooms.joined.values().map(|r| r.timeline.events.len()).sum();
    let rooms = response.rooms.joined.len() + response.rooms.invited.len();
    report(counter, "initial_sync", start, format!("rooms={rooms} events={events}"));

    inject(url);
    let start = mark(counter);
    let response = client.sync_once(settings).await?;
    let events: usize = response.rooms.joined.values().map(|r| r.timeline.events.len()).sum();
    report(counter, "incremental_sync", start, format!("rooms={} events={events}", response.rooms.joined.len()));

    let room = client.get_room(room_id!("!room0:fake.local")).unwrap();
    let start = mark(counter);
    let (cache, _drop_handles) = client.event_cache().unwrap().room(room.room_id()).await?;
    let outcome = cache.pagination().run_backwards_until(1000).await?;
    report(counter, "paginate_back", start, format!("events={}", outcome.events.len()));
    Ok(())
}

async fn e2ee(counter: &Counter, url: &str, dir: &Path) -> matrix_sdk::Result<()> {
    let client = Client::builder().homeserver_url(url).sqlite_store(dir.join("rust"), None).build().await.unwrap();
    client.matrix_auth().login_username("alice", "wonderland").send().await?;
    let session = client.matrix_auth().session().unwrap();
    let saved = serde_json::json!({ "homeserver": url, "session": session });
    std::fs::write(dir.join("session.json"), saved.to_string()).unwrap();
    // matrix-sdk uploads the device's keys before each sync, so a sync
    // that asks for nothing uploads them, as `bench/main.zig`'s login does.
    let nothing = SyncSettings::default().filter(Filter::FilterDefinition(FilterDefinition::ignore_all())).timeout(Duration::ZERO);
    client.sync_once(nothing).await?;
    let room_keys = fake_count(url, "POST", "/_fake/share-room-keys?user=%40alice%3Afake.local");
    assert!(room_keys > 0);

    let mut filter = FilterDefinition::with_lazy_loading();
    filter.room.timeline.limit = Some(UInt::from(100u32));
    let settings = SyncSettings::default()
        .filter(Filter::FilterDefinition(filter))
        .timeout(Duration::ZERO)
        .token(SyncToken::NoToken);
    let start = mark(counter);
    let response = client.sync_once(settings).await?;
    let events: usize = response.rooms.joined.values().map(|r| r.timeline.events.len()).sum();
    let decrypted: usize = response
        .rooms
        .joined
        .values()
        .map(|r| r.timeline.events.iter().filter(|e| e.encryption_info().is_some()).count())
        .sum();
    report(
        counter,
        "initial_sync",
        start,
        format!("rooms={} events={events} decrypted={decrypted} room_keys={room_keys}", response.rooms.joined.len()),
    );

    let room = client.get_room(room_id!("!room0:fake.local")).unwrap();
    let start = mark(counter);
    let (cache, _drop_handles) = client.event_cache().unwrap().room(room.room_id()).await?;
    let outcome = cache.pagination().run_backwards_until(1000).await?;
    let decrypted = outcome.events.iter().filter(|e| e.encryption_info().is_some()).count();
    report(counter, "decrypt_back", start, format!("events={} decrypted={decrypted}", outcome.events.len()));

    let crowd = client.get_room(room_id!("!room1:fake.local")).unwrap();
    let start = mark(counter);
    for i in 0..100 {
        crowd.send(RoomMessageEventContent::text_plain(format!("message {i} to the crowd"))).await?;
    }
    report(counter, "send_100", start, "sent=100".to_string());
    println!("to_device count={}", fake_count(url, "GET", "/_fake/to-device-count?sender=%40alice%3Afake.local"));
    Ok(())
}

async fn interop(url: &str, dir: &Path) -> matrix_sdk::Result<()> {
    let client = Client::builder().homeserver_url(url).sqlite_store(dir.join("rust"), None).build().await.unwrap();
    client.matrix_auth().login_username("bob", "builder").send().await?;
    let settings = SyncSettings::default().timeout(Duration::ZERO);
    client.sync_once(settings.clone()).await?;
    let vault = client.get_room(room_id!("!vault:fake.local")).unwrap();
    vault.send(RoomMessageEventContent::text_plain("hello from matrix-rust-sdk")).await?;
    println!("bob sent: hello from matrix-rust-sdk");
    std::io::stdout().flush().unwrap();

    // Alice's answer, which her client encrypts with a session it shares
    // with this device.
    let deadline = Instant::now() + Duration::from_secs(120);
    while Instant::now() < deadline {
        let response = client.sync_once(settings.clone().timeout(Duration::from_secs(5))).await?;
        let Some(room) = response.rooms.joined.get(room_id!("!vault:fake.local")) else { continue };
        for event in &room.timeline.events {
            let sender: String = event.raw().get_field("sender").unwrap().unwrap_or_default();
            if sender != "@alice:fake.local" {
                continue;
            }
            let Some(info) = event.encryption_info() else {
                println!("bob got an event from alice that is not encrypted");
                std::process::exit(1);
            };
            let content: serde_json::Value = event.raw().get_field("content").unwrap().unwrap_or_default();
            println!(
                "bob decrypted from {sender}: {} (session {})",
                content["body"].as_str().unwrap_or("?"),
                info.session_id().unwrap_or("?")
            );
            return Ok(());
        }
    }
    println!("bob saw no message from alice");
    std::process::exit(1);
}

/// Prints a line at once, for the script that waits for it.
fn say(line: &str) {
    println!("{line}");
    std::io::stdout().flush().unwrap();
}

/// Prints what bob makes of a message in the vault, and returns whether it
/// decrypted.
fn show(event: &TimelineEvent) -> bool {
    let sender: String = event.raw().get_field("sender").unwrap().unwrap_or_default();
    let content: serde_json::Value = event.raw().get_field("content").unwrap().unwrap_or_default();
    match event.encryption_info() {
        Some(info) => {
            say(&format!(
                "bob sees {sender}: {} (session {}, device {})",
                content["body"].as_str().unwrap_or("?"),
                info.session_id().unwrap_or("?"),
                info.sender_device.as_ref().map_or("unknown", |d| d.as_str())
            ));
            true
        }
        None => {
            let event_id: String = event.raw().get_field("event_id").unwrap().unwrap_or_default();
            say(&format!(
                "bob cannot decrypt {sender}'s {event_id} yet (session {})",
                content["session_id"].as_str().unwrap_or("?")
            ));
            false
        }
    }
}

/// Bob in the small world's encrypted vault, doing a step for each line on
/// stdin, beside `.audit/probes/sdk-harden/interop.sh`, which drives alice
/// and the fake: `send` sends four messages; `read` prints every message
/// in the vault with its session until four of alice's decrypted; `late`
/// sends one more; `wait` prints alice's next message, which waits for its
/// key; `retry` syncs and decrypts that message again; `quit` ends.
async fn interop_late(url: &str, dir: &Path) -> matrix_sdk::Result<()> {
    let client = Client::builder().homeserver_url(url).sqlite_store(dir.join("rust"), None).build().await.unwrap();
    client.matrix_auth().login_username("bob", "builder").send().await?;
    let settings = SyncSettings::default().timeout(Duration::ZERO);
    client.sync_once(settings.clone()).await?;
    let vault_id = room_id!("!vault:fake.local");
    let vault = client.get_room(vault_id).unwrap();
    say("bob logged in");
    let mut waiting: Option<Raw<AnySyncTimelineEvent>> = None;
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        match line.as_str() {
            "send" => {
                for i in 1..=4 {
                    vault.send(RoomMessageEventContent::text_plain(format!("rust {i}"))).await?;
                }
                say("bob sent 4");
            }
            "read" | "wait" => {
                let deadline = Instant::now() + Duration::from_secs(120);
                let mut decrypted = 0;
                'sync: while Instant::now() < deadline {
                    let response = client.sync_once(settings.clone().timeout(Duration::from_secs(5))).await?;
                    let Some(room) = response.rooms.joined.get(vault_id) else { continue };
                    for event in &room.timeline.events {
                        let sender: String = event.raw().get_field("sender").unwrap().unwrap_or_default();
                        let Some(kind) = event.raw().get_field::<String>("type").unwrap() else { continue };
                        if kind != "m.room.encrypted" && event.encryption_info().is_none() {
                            continue;
                        }
                        let is_decrypted = show(event);
                        if sender != "@alice:fake.local" {
                            continue;
                        }
                        if line == "wait" {
                            waiting = Some(event.raw().clone());
                            break 'sync;
                        }
                        if is_decrypted {
                            decrypted += 1;
                            if decrypted == 4 {
                                break 'sync;
                            }
                        }
                    }
                }
                say(if line == "wait" { "bob has alice's message" } else { "bob read" });
            }
            "late" => {
                vault.send(RoomMessageEventContent::text_plain("rust late")).await?;
                say("bob sent rust late");
            }
            "retry" => {
                client.sync_once(settings.clone()).await?;
                let raw = waiting.as_ref().expect("wait comes before retry");
                let event = vault.decrypt_event(raw.cast_ref_unchecked::<OriginalSyncRoomEncryptedEvent>(), None).await?;
                show(&event);
                say("bob retried");
            }
            "quit" => break,
            other => {
                eprintln!("unknown step {other}");
                std::process::exit(2);
            }
        }
    }
    Ok(())
}

async fn open(counter: &Counter, dir: &Path) -> matrix_sdk::Result<()> {
    let saved: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(dir.join("session.json")).unwrap()).unwrap();
    let session: MatrixSession = serde_json::from_value(saved["session"].clone()).unwrap();
    let url = saved["homeserver"].as_str().unwrap();

    let start = mark(counter);
    let client = Client::builder().homeserver_url(url).sqlite_store(dir.join("rust"), None).build().await.unwrap();
    client.matrix_auth().restore_session(session, RoomLoadSettings::default()).await?;
    // Every room's name, as a room list shows it.
    let rooms = client.rooms();
    let mut named = 0;
    for room in &rooms {
        if room.cached_display_name().is_some() {
            named += 1;
        }
    }
    let has_keys = client.encryption().ed25519_key().await.is_some();
    report(
        counter,
        "open_store",
        start,
        format!("rooms={} named={named} logged_in={} has_keys={has_keys}", rooms.len(), client.matrix_auth().logged_in()),
    );
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    // The counter comes before the runtime, so that it counts the
    // runtime's threads.
    let counter = Counter::open();
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let result = runtime.block_on(async {
        match args.get(1).map(String::as_str) {
            Some("sync") if args.len() == 4 => sync(&counter, &args[2], Path::new(&args[3])).await,
            Some("open") | Some("e2ee-open") if args.len() == 3 => open(&counter, Path::new(&args[2])).await,
            Some("e2ee") if args.len() == 4 => e2ee(&counter, &args[2], Path::new(&args[3])).await,
            Some("interop") if args.len() == 4 => interop(&args[2], Path::new(&args[3])).await,
            Some("interop-late") if args.len() == 4 => interop_late(&args[2], Path::new(&args[3])).await,
            _ => {
                eprintln!("usage: {} sync URL DIR | open DIR | e2ee URL DIR | e2ee-open DIR | interop URL DIR | interop-late URL DIR", args[0]);
                std::process::exit(2);
            }
        }
    });
    if let Err(err) = result {
        eprintln!("{err}");
        std::process::exit(1);
    }
}
