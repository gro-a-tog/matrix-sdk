//! The rival side of the benchmark: matrix-rust-sdk, doing what
//! `bench/main.zig` does, against the same fake homeserver, and printing
//! the same lines.
//!
//!     rival sync URL DIR   initial sync, incremental sync, paging back
//!     rival open DIR       opening from the store left by `sync`
//!     rival e2ee URL DIR   the same in encrypted rooms, and sending
//!     rival e2ee-open DIR  opening from the store left by `e2ee`
//!     rival trust URL DIR  a first sync among cross-signed users, a backup of 1,000
//!                          room keys and its restore, and a verification by emoji
//!     rival rooms URL DIR  an encrypted room made for ten and its first message,
//!                          and a join of a room of 1,000 members
//!     rival interop URL DIR
//!                          bob in the small world's encrypted vault: sends a
//!                          message, then waits for alice's and decrypts it
//!     rival interop-late URL DIR
//!                          bob in the vault, a step for each line on stdin:
//!                          sessions that rotate, and room keys that come late
//!     rival push URL DIR   the push rules over the first sync's events
//!     rival media URL DIR  a cached thumbnail, and 10 MiB encrypted up and down
//!     rival push-decisions URL DIR
//!                          what the rules decide for each event of the first sync
//!     rival interop-media-send URL DIR
//!                          bob sends DIR/rust.png to the vault, encrypted, with
//!                          the thumbnail DIR/rust-thumbnail.png
//!     rival interop-media-read URL DIR
//!                          bob downloads and decrypts the picture alice sent
//!     rival interop-trust URL DIR USER PASSWORD
//!                          a device of USER, a step for each line on stdin:
//!                          cross-signing, verification by emoji, recovery
//!                          and key backup
//!     rival interop-rooms URL DIR
//!                          bob, a step for each line on stdin: a direct chat
//!                          made and an invite taken, messages, a leave
//!     rival interop-info URL DIR
//!                          bob, a step for each line on stdin: a room made
//!                          with power levels, an invite taken, and the
//!                          inviter, levels and rights read
//!
//! `interop`, `interop-late`, `push-decisions`, the `interop-media` modes,
//! `interop-trust`, `interop-rooms` and `interop-info` are no measure. They show that matrix-rust-sdk and
//! ours speak the same encryption and decide the same notifications:
//! `.audit/probes/sdk-e2ee/interop.sh`,
//! `.audit/probes/sdk-harden/interop.sh`,
//! `.audit/probes/sdk-media/interop.sh`,
//! `.audit/probes/sdk-trust/interop.sh` and
//! `.audit/probes/sdk-rooms/interop.sh` run them beside our side.
//!
//! The client uses matrix-sdk's SQLite store in DIR/rust, with its default
//! settings, and the event cache that sync fills. `sync` keeps the session
//! in DIR/session.json, since matrix-sdk leaves keeping it to the program.

#![recursion_limit = "256"]

use std::io::{Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use matrix_sdk::attachment::{AttachmentConfig, AttachmentInfo, BaseImageInfo, Thumbnail};
use matrix_sdk::authentication::matrix::MatrixSession;
use matrix_sdk::media::{MediaFormat, MediaRequestParameters, MediaThumbnailSettings};
use matrix_sdk::ruma::events::room::message::ImageMessageEventContent;
use matrix_sdk::ruma::events::room::MediaSource;
use matrix_sdk::ruma::push::Action;
use matrix_sdk::ruma::OwnedMxcUri;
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
use std::sync::{Arc, Mutex};
use matrix_sdk::encryption::verification::{SasVerification, Verification, VerificationRequest};
use matrix_sdk::encryption::{BackupDownloadStrategy, EncryptionSettings};
use matrix_sdk::room::MessagesOptions;
use matrix_sdk::ruma::api::client::uiaa;
use matrix_sdk::ruma::events::key::verification::request::ToDeviceKeyVerificationRequestEvent;
use matrix_sdk::ruma::events::room::message::{MessageType, OriginalSyncRoomMessageEvent};
use matrix_sdk::ruma::{OwnedUserId, RoomId, UserId};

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

/// Prints each message of alice's in `room_id` that a sync brought, as bob
/// sees it, and keeps the bodies of those that decrypted.
fn absorb(response: &matrix_sdk::sync::SyncResponse, room_id: &RoomId, bodies: &mut std::collections::HashSet<String>) {
    let joined = response.rooms.joined.get(room_id).map(|r| &r.timeline.events);
    let left = response.rooms.left.get(room_id).map(|r| &r.timeline.events);
    for event in joined.into_iter().chain(left).flatten() {
        let sender: String = event.raw().get_field("sender").unwrap().unwrap_or_default();
        let kind: String = event.raw().get_field("type").unwrap().unwrap_or_default();
        if sender != "@alice:fake.local" || (kind != "m.room.encrypted" && event.encryption_info().is_none()) {
            continue;
        }
        if show(event) {
            let content: serde_json::Value = event.raw().get_field("content").unwrap().unwrap_or_default();
            bodies.insert(content["body"].as_str().unwrap_or("").to_string());
        }
    }
}

/// Bob, a step for each line on stdin, beside
/// `.audit/probes/sdk-rooms/interop.sh`, which drives alice through
/// `matrix-bench interop-rooms` and the fake: `create` makes an encrypted
/// direct chat with alice, as `Client::create_dm` does; `accept ROOM` waits
/// for alice's invite to ROOM and joins it; `send TEXT` syncs and sends
/// TEXT to the room; `read TEXT` syncs until alice's TEXT decrypted there;
/// `leave` leaves the room; `check TEXT` syncs and says whether alice's
/// TEXT decrypted; `quit` ends. Each step prints a line that starts with
/// "bob" when it is done.
async fn interop_rooms(url: &str, dir: &Path) -> matrix_sdk::Result<()> {
    let client = Client::builder().homeserver_url(url).sqlite_store(dir.join("rust"), None).build().await.unwrap();
    client.matrix_auth().login_username("bob", "builder").send().await?;
    let settings = SyncSettings::default().timeout(Duration::ZERO);
    client.sync_once(settings.clone()).await?;
    say("bob logged in");
    let alice = UserId::parse("@alice:fake.local").unwrap();
    let mut room_id: Option<matrix_sdk::ruma::OwnedRoomId> = None;
    let mut bodies = std::collections::HashSet::new();
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let (step, text) = line.split_once(' ').unwrap_or((line.as_str(), ""));
        match step {
            "create" => {
                let room = client.create_dm(&alice).await?;
                let encrypted = room.latest_encryption_state().await?.is_encrypted();
                say(&format!("bob made {} for alice, encrypted {encrypted}", room.room_id()));
                room_id = Some(room.room_id().to_owned());
            }
            "accept" => {
                let id = RoomId::parse(text).unwrap();
                let deadline = Instant::now() + Duration::from_secs(120);
                while client.get_room(&id).map(|r| r.state()) != Some(matrix_sdk::RoomState::Invited) && Instant::now() < deadline {
                    client.sync_once(settings.clone().timeout(Duration::from_secs(5))).await?;
                }
                client.get_room(&id).expect("alice's invite came").join().await?;
                let response = client.sync_once(settings.clone()).await?;
                absorb(&response, &id, &mut bodies);
                let encrypted = client.get_room(&id).unwrap().latest_encryption_state().await?.is_encrypted();
                say(&format!("bob joined {id}, encrypted {encrypted}"));
                room_id = Some(id);
            }
            "send" => {
                let id = room_id.as_ref().expect("a room comes first");
                let response = client.sync_once(settings.clone()).await?;
                absorb(&response, id, &mut bodies);
                let sent = client.get_room(id).unwrap().send(RoomMessageEventContent::text_plain(text)).await?;
                let session = sent.encryption_info.as_ref().and_then(|i| i.session_id().map(str::to_string));
                say(&format!("bob sent \"{text}\" as {} (session {})", sent.response.event_id, session.as_deref().unwrap_or("none")));
            }
            "read" => {
                let id = room_id.as_ref().expect("a room comes first");
                let deadline = Instant::now() + Duration::from_secs(120);
                while !bodies.contains(text) && Instant::now() < deadline {
                    let response = client.sync_once(settings.clone().timeout(Duration::from_secs(5))).await?;
                    absorb(&response, id, &mut bodies);
                }
                say(&format!("bob {} \"{text}\"", if bodies.contains(text) { "read" } else { "did not read" }));
            }
            "leave" => {
                let id = room_id.as_ref().expect("a room comes first");
                client.get_room(id).unwrap().leave().await?;
                let response = client.sync_once(settings.clone()).await?;
                absorb(&response, id, &mut bodies);
                say(&format!("bob left {id}"));
            }
            "check" => {
                let id = room_id.as_ref().expect("a room comes first");
                let response = client.sync_once(settings.clone()).await?;
                absorb(&response, id, &mut bodies);
                say(&format!("bob {} \"{text}\" after he left", if bodies.contains(text) { "read" } else { "did not read" }));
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

/// Bob, a step for each line on stdin, beside
/// `.audit/probes/sdk-room-info/interop.sh`, which drives alice through
/// `matrix-bench interop-info`: `create` makes a room with power levels of
/// bob's and invites alice; `accept ROOM` waits for alice's invite to ROOM,
/// says who sent it, as `Room::invite_details` tells, joins, and reads the
/// room's levels; `levels ROOM` syncs and reads them again; `quit` ends.
async fn interop_info(url: &str, dir: &Path) -> matrix_sdk::Result<()> {
    use matrix_sdk::ruma::api::client::room::create_room;
    let client = Client::builder().homeserver_url(url).sqlite_store(dir.join("rust"), None).build().await.unwrap();
    client.matrix_auth().login_username("bob", "builder").send().await?;
    let settings = SyncSettings::default().timeout(Duration::ZERO);
    client.sync_once(settings.clone()).await?;
    say("bob logged in");
    let alice = UserId::parse("@alice:fake.local").unwrap();
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let (step, text) = line.split_once(' ').unwrap_or((line.as_str(), ""));
        match step {
            "create" => {
                let mut request = create_room::v3::Request::new();
                request.name = Some("Levels by matrix-rust-sdk".to_string());
                request.invite = vec![alice.clone()];
                request.preset = Some(create_room::v3::RoomPreset::PrivateChat);
                let levels = serde_json::json!({
                    "type": "m.room.power_levels",
                    "state_key": "",
                    "content": {
                        "users": {"@bob:fake.local": 100, "@alice:fake.local": 50},
                        "users_default": 10, "kick": 60, "invite": 20,
                        "events": {"m.room.name": 80},
                    },
                });
                request.initial_state = vec![Raw::from_json(serde_json::value::to_raw_value(&levels).unwrap())];
                let room = client.create_room(request).await?;
                say(&format!("bob made {} and invited {alice}", room.room_id()));
            }
            "accept" => {
                let id = RoomId::parse(text).unwrap();
                let deadline = Instant::now() + Duration::from_secs(120);
                while client.get_room(&id).map(|r| r.state()) != Some(matrix_sdk::RoomState::Invited) && Instant::now() < deadline {
                    client.sync_once(settings.clone().timeout(Duration::from_secs(5))).await?;
                }
                let room = client.get_room(&id).expect("alice's invite came");
                let invite = room.invite_details().await?;
                say(&format!("bob was invited to {id} by {}", invite.inviter_id));
                room.join().await?;
                client.sync_once(settings.clone()).await?;
                print_levels("bob", &id, &client.get_room(&id).unwrap().power_levels().await?);
                say(&format!("bob joined {id}"));
            }
            "levels" => {
                let id = RoomId::parse(text).unwrap();
                client.sync_once(settings.clone()).await?;
                print_levels("bob", &id, &client.get_room(&id).unwrap().power_levels().await?);
                say(&format!("bob read the levels of {id}"));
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

/// Writes the levels of alice, bob and carol in a room, and what each may
/// do there, by ruma's `RoomPowerLevels`, as `matrix-bench interop-info`
/// writes them.
fn print_levels(who: &str, room_id: &RoomId, levels: &matrix_sdk::ruma::events::room::power_levels::RoomPowerLevels) {
    use matrix_sdk::ruma::events::room::power_levels::UserPowerLevel;
    use matrix_sdk::ruma::events::{MessageLikeEventType, StateEventType};
    let alice = UserId::parse("@alice:fake.local").unwrap();
    let bob = UserId::parse("@bob:fake.local").unwrap();
    let carol = UserId::parse("@carol:fake.local").unwrap();
    let level = |user: &UserId| match levels.for_user(user) {
        UserPowerLevel::Infinite => "infinite".to_string(),
        UserPowerLevel::Int(i) => i.to_string(),
        _ => "unknown".to_string(),
    };
    say(&format!("{who} levels {room_id}: alice {}, bob {}, carol {}", level(&alice), level(&bob), level(&carol)));
    let rights = [
        ("alice invite", levels.user_can_invite(&alice)),
        ("bob invite", levels.user_can_invite(&bob)),
        ("alice kick bob", levels.user_can_kick_user(&alice, &bob)),
        ("bob kick alice", levels.user_can_kick_user(&bob, &alice)),
        ("alice ban carol", levels.user_can_ban_user(&alice, &carol)),
        ("bob ban carol", levels.user_can_ban_user(&bob, &carol)),
        ("alice name", levels.user_can_send_state(&alice, StateEventType::RoomName)),
        ("bob name", levels.user_can_send_state(&bob, StateEventType::RoomName)),
        ("alice topic", levels.user_can_send_state(&alice, StateEventType::RoomTopic)),
        ("bob topic", levels.user_can_send_state(&bob, StateEventType::RoomTopic)),
        ("carol message", levels.user_can_send_message(&carol, MessageLikeEventType::RoomMessage)),
        ("alice redact", levels.user_can_redact_event_of_other(&alice)),
        ("bob redact", levels.user_can_redact_event_of_other(&bob)),
        ("alice notify", levels.user_can_trigger_room_notification(&alice)),
        ("bob notify", levels.user_can_trigger_room_notification(&bob)),
    ];
    let text: Vec<String> = rights.iter().map(|(name, allowed)| format!("{name} {allowed}")).collect();
    say(&format!("{who} rights {room_id}: {}", text.join(", ")));
}

/// The rooms benchmark, as `bench/main.zig` runs it: an encrypted room
/// made for ten invitees and its first message, which shares the room's key
/// with their twenty devices; then a join of the public room of 1,000
/// members by its alias, with the sync that brings it.
async fn rooms(counter: &Counter, url: &str, dir: &Path) -> matrix_sdk::Result<()> {
    use matrix_sdk::ruma::api::client::room::create_room;
    use matrix_sdk::ruma::events::room::encryption::RoomEncryptionEventContent;
    use matrix_sdk::ruma::events::InitialStateEvent;
    let client = Client::builder().homeserver_url(url).sqlite_store(dir.join("rust"), None).build().await.unwrap();
    client.matrix_auth().login_username("alice", "wonderland").send().await?;
    let settings = first_sync_settings(100);
    client.sync_once(settings.clone()).await?;

    let invitees: Vec<OwnedUserId> = (0..10).map(|i| UserId::parse(format!("@invitee{i}:fake.local")).unwrap()).collect();
    let start = mark(counter);
    let mut request = create_room::v3::Request::new();
    request.name = Some("Ten of us".to_string());
    request.invite = invitees.clone();
    request.preset = Some(create_room::v3::RoomPreset::PrivateChat);
    request.initial_state =
        vec![InitialStateEvent::with_empty_state_key(RoomEncryptionEventContent::with_recommended_defaults()).to_raw_any()];
    let room = client.create_room(request).await?;
    room.send(RoomMessageEventContent::text_plain("the first message")).await?;
    report(counter, "create_room_send", start, format!("invited={}", invitees.len()));

    let start = mark(counter);
    let alias = matrix_sdk::ruma::RoomOrAliasId::parse("#crowd:fake.local").unwrap();
    let crowd = client.join_room_by_id_or_alias(&alias, &[]).await?;
    let response = client.sync_once(settings).await?;
    let events = response.rooms.joined.get(crowd.room_id()).map_or(0, |r| r.timeline.events.len());
    report(counter, "join_1000", start, format!("members={} events={events}", crowd.joined_members_count()));
    println!("to_device count={}", fake_count(url, "GET", "/_fake/to-device-count?sender=%40alice%3Afake.local"));
    Ok(())
}

/// The size of the encrypted attachment that `media` sends and fetches.
const ATTACHMENT_SIZE: usize = 10 * 1024 * 1024;

/// A sync of the first 100 events of each room, with lazy loading, as
/// `sync` asks for.
fn first_sync_settings(limit: u32) -> SyncSettings {
    let mut filter = FilterDefinition::with_lazy_loading();
    filter.room.timeline.limit = Some(UInt::from(limit));
    SyncSettings::default().filter(Filter::FilterDefinition(filter)).timeout(Duration::ZERO)
}

/// Evaluates the push rules over every event of the first sync, after the
/// sync, each room's context made first, as `bench/main.zig`'s `push`
/// does: ruma's `Ruleset::get_actions`, which the sync called for each
/// event already, with the rules of the account data, which the run script
/// sets to the default rules in full, as Synapse sends them.
async fn push(counter: &Counter, url: &str, dir: &Path) -> matrix_sdk::Result<()> {
    let client = Client::builder().homeserver_url(url).sqlite_store(dir.join("rust-push"), None).build().await.unwrap();
    client.matrix_auth().login_username("alice", "wonderland").send().await?;
    let response = client.sync_once(first_sync_settings(100)).await?;
    let rules = client.account().push_rules().await?;
    let mut rooms = Vec::new();
    for (room_id, joined) in &response.rooms.joined {
        let room = client.get_room(room_id).unwrap();
        let context = room.push_condition_room_ctx().await?.expect("a push context");
        rooms.push((context, &joined.timeline.events));
    }

    let (mut events, mut notify, mut highlight) = (0, 0, 0);
    let start = mark(counter);
    for (context, timeline) in &rooms {
        for event in timeline.iter() {
            let actions = rules.get_actions(event.raw(), context).await;
            events += 1;
            notify += actions.iter().any(Action::should_notify) as usize;
            highlight += actions.iter().any(Action::is_highlight) as usize;
        }
    }
    report(counter, "push_evaluate", start, format!("events={events} notify={notify} highlight={highlight} rooms={}", rooms.len()));
    Ok(())
}

/// Fills a buffer with a fixed pseudo-random sequence, xorshift64*.
fn random_bytes(size: usize) -> Vec<u8> {
    let mut state: u64 = size as u64 | 1;
    let mut bytes = Vec::with_capacity(size);
    while bytes.len() < size {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let word = state.wrapping_mul(0x2545F4914F6CDD1D).to_le_bytes();
        bytes.extend_from_slice(&word[..(size - bytes.len()).min(8)]);
    }
    bytes
}

/// The media cache and an encrypted attachment, as `bench/main.zig`'s
/// `media` does: a thumbnail of the fake's first picture from the server,
/// the same thumbnail 100 times from matrix-sdk's media cache; then 10 MiB
/// from a file, encrypted and uploaded, and fetched, checked and decrypted
/// into another file. matrix-sdk's media store keeps what it fetches, as
/// `use_cache` asks, with its default policy.
async fn media(counter: &Counter, url: &str, dir: &Path) -> matrix_sdk::Result<()> {
    let client = Client::builder().homeserver_url(url).sqlite_store(dir.join("rust-media"), None).build().await.unwrap();
    client.matrix_auth().login_username("alice", "wonderland").send().await?;

    let uri = OwnedMxcUri::from("mxc://fake.local/photo0");
    let request = MediaRequestParameters {
        source: MediaSource::Plain(uri),
        format: MediaFormat::Thumbnail(MediaThumbnailSettings::new(UInt::from(320u32), UInt::from(240u32))),
    };
    let start = mark(counter);
    let first = client.media().get_media_content(&request, true).await?;
    report(counter, "thumbnail_first", start, format!("bytes={}", first.len()));
    let start = mark(counter);
    let mut bytes = 0;
    for _ in 0..100 {
        bytes += client.media().get_media_content(&request, true).await?.len();
    }
    report(counter, "thumbnail_cached_100", start, format!("bytes={bytes}"));
    println!("media_requests count={}", fake_count(url, "GET", "/_fake/media-requests"));

    let plain = random_bytes(ATTACHMENT_SIZE);
    std::fs::write(dir.join("attachment.bin"), &plain).unwrap();
    let start = mark(counter);
    let mut file = std::fs::File::open(dir.join("attachment.bin")).unwrap();
    let encrypted = client.upload_encrypted_file(&mut file).await?;
    report(counter, "upload_encrypted_10mib", start, format!("bytes={ATTACHMENT_SIZE}"));

    let start = mark(counter);
    let request = MediaRequestParameters { source: MediaSource::Encrypted(Box::new(encrypted)), format: MediaFormat::File };
    let fetched = client.media().get_media_content(&request, true).await?;
    std::fs::write(dir.join("attachment.out"), &fetched).unwrap();
    report(counter, "download_encrypted_10mib", start, format!("bytes={}", fetched.len()));
    assert!(fetched == plain, "the attachment changed");
    Ok(())
}

/// Prints what the push rules decided for each event of the first sync of
/// every joined room, one line for each, as `bench/main.zig`'s
/// `push-decisions` prints them: the room, the event, whether it notifies
/// and highlights, and its sound.
async fn push_decisions(url: &str, dir: &Path) -> matrix_sdk::Result<()> {
    let client = Client::builder().homeserver_url(url).sqlite_store(dir.join("rust-decisions"), None).build().await.unwrap();
    client.matrix_auth().login_username("alice", "wonderland").send().await?;
    let mut filter = FilterDefinition::default();
    filter.room.timeline.limit = Some(UInt::from(200u32));
    let settings = SyncSettings::default().filter(Filter::FilterDefinition(filter)).timeout(Duration::ZERO);
    let response = client.sync_once(settings).await?;
    for (room_id, room) in &response.rooms.joined {
        for event in &room.timeline.events {
            let event_id: String = event.raw().get_field("event_id").unwrap().unwrap_or_default();
            match event.push_actions() {
                Some(actions) => {
                    let notify = actions.iter().any(Action::should_notify);
                    let highlight = actions.iter().any(Action::is_highlight);
                    let sound = actions.iter().find_map(Action::sound).map_or("-", |s| s.as_str());
                    println!("{room_id} {event_id} notify={notify} highlight={highlight} sound={sound}");
                }
                None => println!("{room_id} {event_id} none"),
            }
        }
    }
    Ok(())
}

/// Bob logs in, keeping the session in DIR/session.json for
/// `interop-media-read`, and sends DIR/rust.png to the vault with the
/// thumbnail DIR/rust-thumbnail.png, both encrypted, as matrix-sdk sends
/// an attachment in an encrypted room.
async fn interop_media_send(url: &str, dir: &Path) -> matrix_sdk::Result<()> {
    let client = Client::builder().homeserver_url(url).sqlite_store(dir.join("rust"), None).build().await.unwrap();
    client.matrix_auth().login_username("bob", "builder").send().await?;
    let session = client.matrix_auth().session().unwrap();
    let saved = serde_json::json!({ "homeserver": url, "session": session });
    std::fs::write(dir.join("session.json"), saved.to_string()).unwrap();
    client.sync_once(SyncSettings::default().timeout(Duration::ZERO)).await?;
    let vault = client.get_room(room_id!("!vault:fake.local")).unwrap();
    let data = std::fs::read(dir.join("rust.png")).unwrap();
    let thumbnail = std::fs::read(dir.join("rust-thumbnail.png")).unwrap();
    let thumbnail = Thumbnail {
        size: UInt::try_from(thumbnail.len()).unwrap(),
        data: thumbnail,
        content_type: mime::IMAGE_PNG,
        width: UInt::from(32u32),
        height: UInt::from(24u32),
    };
    let info = BaseImageInfo {
        width: Some(UInt::from(64u32)),
        height: Some(UInt::from(48u32)),
        size: Some(UInt::try_from(data.len()).unwrap()),
        blurhash: None,
        is_animated: None,
    };
    let config = AttachmentConfig::new().thumbnail(Some(thumbnail)).info(AttachmentInfo::Image(info));
    let response = vault.send_attachment("rust.png", &mime::IMAGE_PNG, data, config).await?;
    say(&format!("bob sent rust.png as {}", response.event_id));
    Ok(())
}

/// Bob, from the session `interop-media-send` kept: syncs until alice's
/// picture comes to the vault, and downloads it and its thumbnail,
/// decrypted, into DIR/from-zig.png and DIR/from-zig-thumbnail.png.
async fn interop_media_read(url: &str, dir: &Path) -> matrix_sdk::Result<()> {
    let saved: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(dir.join("session.json")).unwrap()).unwrap();
    let session: MatrixSession = serde_json::from_value(saved["session"].clone()).unwrap();
    let client = Client::builder().homeserver_url(url).sqlite_store(dir.join("rust"), None).build().await.unwrap();
    client.matrix_auth().restore_session(session, RoomLoadSettings::default()).await?;
    let vault_id = room_id!("!vault:fake.local");
    let settings = SyncSettings::default().timeout(Duration::from_secs(5));
    let deadline = Instant::now() + Duration::from_secs(120);
    while Instant::now() < deadline {
        let response = client.sync_once(settings.clone()).await?;
        let Some(room) = response.rooms.joined.get(vault_id) else { continue };
        for event in &room.timeline.events {
            let sender: String = event.raw().get_field("sender").unwrap().unwrap_or_default();
            if sender != "@alice:fake.local" || event.encryption_info().is_none() {
                continue;
            }
            let content: serde_json::Value = event.raw().get_field("content").unwrap().unwrap_or_default();
            if content["msgtype"] != "m.image" {
                continue;
            }
            let image: ImageMessageEventContent = serde_json::from_value(content).unwrap();
            let picture = MediaRequestParameters { source: image.source.clone(), format: MediaFormat::File };
            let data = client.media().get_media_content(&picture, false).await?;
            std::fs::write(dir.join("from-zig.png"), &data).unwrap();
            let source = image.info.as_ref().and_then(|i| i.thumbnail_source.clone()).expect("a thumbnail");
            let thumbnail = MediaRequestParameters { source, format: MediaFormat::File };
            let thumbnail = client.media().get_media_content(&thumbnail, false).await?;
            std::fs::write(dir.join("from-zig-thumbnail.png"), &thumbnail).unwrap();
            say(&format!(
                "bob decrypted alice's picture, {} bytes, {}, and its thumbnail, {} bytes",
                data.len(),
                image.info.as_ref().and_then(|i| i.mimetype.clone()).unwrap_or_default(),
                thumbnail.len()
            ));
            return Ok(());
        }
    }
    say("bob saw no picture from alice");
    std::process::exit(1);
}

/// The verification requests that came, as their sender and flow id: a
/// to-device request's transaction id, or the event id of one in a room.
type Requests = Arc<Mutex<Vec<(OwnedUserId, String)>>>;

/// Syncs once, waiting at most a second for something new.
async fn sync_a_little(client: &Client) -> matrix_sdk::Result<()> {
    client.sync_once(SyncSettings::default().timeout(Duration::from_secs(1))).await?;
    Ok(())
}

/// Prints what the device knows of `user`'s cross-signing identity and
/// devices, after asking the server.
async fn print_trust(client: &Client, name: &str, user: &UserId) -> matrix_sdk::Result<()> {
    let encryption = client.encryption();
    match encryption.request_user_identity(user).await? {
        Some(identity) => say(&format!(
            "{name} sees {user} as {}, master key {}",
            if identity.is_verified() { "verified" } else { "unverified" },
            identity.master_key().get_first_key().map_or("?".to_string(), |k| k.to_base64())
        )),
        None => say(&format!("{name} knows no cross-signing identity of {user}")),
    }
    let devices = encryption.get_user_devices(user).await?;
    let mut lines: Vec<String> = devices
        .devices()
        .map(|d| {
            format!(
                "  device {} is {}{}",
                d.device_id(),
                if d.is_verified() {
                    "verified"
                } else if d.is_cross_signed_by_owner() {
                    "cross_signed"
                } else {
                    "unverified"
                },
                if client.device_id() == Some(d.device_id()) { "  (this device)" } else { "" }
            )
        })
        .collect();
    lines.sort();
    for line in lines {
        say(&line);
    }
    Ok(())
}

/// Prints the seven emoji and the decimal form as the command-line
/// client's `verify` prints them, so that the script compares the lines.
fn print_sas(sas: &SasVerification) {
    let emoji: Vec<String> = sas.emoji().unwrap().iter().map(|e| format!("{} ({})", e.symbol, e.description)).collect();
    let (a, b, c) = sas.decimals().unwrap();
    say(&format!("emoji: {}", emoji.join(" ")));
    say(&format!("decimals: {a} {b} {c}"));
}

/// Makes the user's cross-signing keys, proving who the user is with the
/// password when the server asks, as matrix-sdk's documentation of
/// `bootstrap_cross_signing` shows.
async fn bootstrap(client: &Client, user: &str, password: &str) -> matrix_sdk::Result<()> {
    if let Err(e) = client.encryption().bootstrap_cross_signing(None).await {
        let Some(response) = e.as_uiaa_response() else { return Err(e) };
        let mut auth = uiaa::Password::new(
            uiaa::UserIdentifier::Matrix(uiaa::MatrixUserIdentifier::new(user.to_owned())),
            password.to_owned(),
        );
        auth.session = response.session.clone();
        client.encryption().bootstrap_cross_signing(Some(uiaa::AuthData::Password(auth))).await?;
    }
    Ok(())
}

/// What `bench/main.zig`'s `trust` measures, against the fake's
/// bench-trust world: the first sync, among other users whose devices
/// their cross-signing identities sign; after making the user's
/// cross-signing keys, a backup of every room key with recovery turned on,
/// which keeps the backup key and the private keys in secret storage; on
/// a second device, after a sync that asks for nothing and so uploads its
/// keys and asks for its user's, the restore, which opens secret storage
/// with the recovery key and, with matrix-sdk's `OneShot` strategy,
/// downloads and imports every room key at once, as ours does; and a
/// verification by emoji between the two devices, from the second's
/// request to both sides' done, each side syncing in turn and acting as
/// soon as its flow allows.
async fn trust(counter: &Counter, url: &str, dir: &Path) -> matrix_sdk::Result<()> {
    let alice = UserId::parse("@alice:fake.local").unwrap();
    let first = Client::builder().homeserver_url(url).sqlite_store(dir.join("rust"), None).build().await.unwrap();
    first.matrix_auth().login_username("alice", "wonderland").send().await?;
    let nothing = SyncSettings::default().filter(Filter::FilterDefinition(FilterDefinition::ignore_all())).timeout(Duration::ZERO);
    first.sync_once(nothing.clone()).await?;
    let room_keys = fake_count(url, "POST", "/_fake/share-room-keys?user=%40alice%3Afake.local");
    assert!(room_keys > 0);
    let mut filter = FilterDefinition::with_lazy_loading();
    filter.room.timeline.limit = Some(UInt::from(100u32));
    let settings = SyncSettings::default()
        .filter(Filter::FilterDefinition(filter))
        .timeout(Duration::ZERO)
        .token(SyncToken::NoToken);
    let start = mark(counter);
    let response = first.sync_once(settings).await?;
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

    bootstrap(&first, "alice", "wonderland").await?;
    let start = mark(counter);
    let recovery_key = first.encryption().recovery().enable().wait_for_backups_to_upload().await.unwrap_or_else(|e| {
        eprintln!("could not turn on recovery: {e}");
        std::process::exit(1);
    });
    let backed_up = fake_count(url, "GET", "/_fake/backup-count?user=%40alice%3Afake.local");
    report(counter, "backup", start, format!("keys={backed_up}"));

    let mut encryption = EncryptionSettings::default();
    encryption.backup_download_strategy = BackupDownloadStrategy::OneShot;
    let second = Client::builder()
        .homeserver_url(url)
        .sqlite_store(dir.join("rust2"), None)
        .with_encryption_settings(encryption)
        .build()
        .await
        .unwrap();
    second.matrix_auth().login_username("alice", "wonderland").send().await?;
    second.sync_once(nothing).await?;
    let start = mark(counter);
    second.encryption().recovery().recover(&recovery_key).await.unwrap_or_else(|e| {
        eprintln!("could not recover: {e}");
        std::process::exit(1);
    });
    report(counter, "restore", start, format!("keys={backed_up}"));

    // Each device learns of the other before the verification starts.
    let quick = SyncSettings::default().timeout(Duration::ZERO);
    second.sync_once(quick.clone()).await?;
    first.sync_once(quick.clone()).await?;
    let start = mark(counter);
    let first_device = second.encryption().get_device(&alice, first.device_id().unwrap()).await?.expect("the first device");
    let r2 = first_device.request_verification().await?;
    let flow = r2.flow_id().to_owned();
    let mut r1: Option<VerificationRequest> = None;
    let mut sas1: Option<SasVerification> = None;
    let mut sas2: Option<SasVerification> = None;
    let (mut confirmed1, mut confirmed2) = (false, false);
    let mut syncs = 0;
    loop {
        if sas1.as_ref().is_some_and(|s| s.is_done()) && sas2.as_ref().is_some_and(|s| s.is_done()) {
            break;
        }
        if syncs > 100 || r2.is_cancelled() {
            eprintln!(
                "the verification is stuck: request {:?}, first {:?} {:?}, second {:?}",
                r2.state(),
                r1.as_ref().map(|r| r.state()),
                sas1.as_ref().map(|s| s.state()),
                sas2.as_ref().map(|s| s.state())
            );
            std::process::exit(1);
        }
        syncs += 2;
        first.sync_once(quick.clone()).await?;
        if r1.is_none() {
            if let Some(r) = first.encryption().get_verification_request(&alice, &flow).await {
                r.accept().await?;
                r1 = Some(r);
            }
        }
        if sas1.is_none() {
            if let Some(Verification::SasV1(s)) = first.encryption().get_verification(&alice, &flow).await {
                s.accept().await?;
                sas1 = Some(s);
            }
        }
        if let Some(s) = &sas1 {
            if s.can_be_presented() && !confirmed1 {
                s.confirm().await?;
                confirmed1 = true;
            }
        }
        second.sync_once(quick.clone()).await?;
        if sas2.is_none() && r2.is_ready() {
            sas2 = r2.start_sas().await?;
        }
        if let Some(s) = &sas2 {
            if s.can_be_presented() && !confirmed2 {
                s.confirm().await?;
                confirmed2 = true;
            }
        }
    }
    report(counter, "verification", start, format!("syncs={syncs}"));
    Ok(())
}

/// A device of USER in the small world, doing a step for each line on
/// stdin, beside `.audit/probes/sdk-trust/interop.sh`, which drives the
/// command-line client and the fake:
///
/// - `bootstrap` makes the user's cross-signing keys, proving who the
///   user is with the password when the server asks;
/// - `trust USER` prints what the device knows of USER's identity and
///   devices;
/// - `sync N` syncs N times, which answers what came, such as a request
///   for a secret, whose answer waits for a key claimed in one sync and
///   goes out in a later one;
/// - `send TEXT` sends TEXT to the vault;
/// - `accept` waits for a verification request and accepts it;
/// - `emoji` waits for the other side's start, accepts it, and prints the
///   emoji once both keys are known;
/// - `confirm` says they match, and waits for the verification to end;
/// - `recovery` turns on recovery: a new backup, a new key of secret
///   storage holding the private keys, and every room key uploaded;
/// - `recover KEY` opens secret storage with the recovery key KEY;
/// - `restore ROOM` downloads ROOM's room keys from the backup and counts
///   the events of ROOM that decrypt;
/// - `quit` ends.
async fn interop_trust(url: &str, dir: &Path, user: &str, password: &str) -> matrix_sdk::Result<()> {
    let client = Client::builder().homeserver_url(url).sqlite_store(dir.join("rust"), None).build().await.unwrap();
    client.matrix_auth().login_username(user, password).send().await?;
    let name = format!("{user}'s {}", client.device_id().unwrap());
    let requests: Requests = Arc::new(Mutex::new(Vec::new()));
    {
        let requests = requests.clone();
        client.add_event_handler(move |ev: ToDeviceKeyVerificationRequestEvent| {
            let requests = requests.clone();
            async move { requests.lock().unwrap().push((ev.sender, ev.content.transaction_id.to_string())) }
        });
    }
    {
        let requests = requests.clone();
        client.add_event_handler(move |ev: OriginalSyncRoomMessageEvent| {
            let requests = requests.clone();
            async move {
                if let MessageType::VerificationRequest(_) = &ev.content.msgtype {
                    requests.lock().unwrap().push((ev.sender, ev.event_id.to_string()));
                }
            }
        });
    }
    client.sync_once(SyncSettings::default().timeout(Duration::ZERO)).await?;
    say(&format!("{name} logged in"));

    let mut request: Option<VerificationRequest> = None;
    let mut sas: Option<SasVerification> = None;
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let (step, rest) = line.split_once(' ').unwrap_or((line.as_str(), ""));
        let deadline = Instant::now() + Duration::from_secs(120);
        match step {
            "bootstrap" => {
                bootstrap(&client, user, password).await?;
                let own = client.user_id().unwrap().to_owned();
                print_trust(&client, &name, &own).await?;
                say(&format!("{name} made its cross-signing keys"));
            }
            "trust" => {
                let other = UserId::parse(rest).unwrap();
                sync_a_little(&client).await?;
                print_trust(&client, &name, &other).await?;
                say(&format!("{name} printed the trust of {other}"));
            }
            "sync" => {
                let rounds: u32 = rest.parse().unwrap();
                for _ in 0..rounds {
                    sync_a_little(&client).await?;
                }
                say(&format!("{name} synced {rounds} times"));
            }
            "send" => {
                let vault = client.get_room(room_id!("!vault:fake.local")).unwrap();
                vault.send(RoomMessageEventContent::text_plain(rest)).await?;
                say(&format!("{name} sent {rest}"));
            }
            "accept" => {
                let (sender, flow_id) = loop {
                    if let Some(found) = requests.lock().unwrap().pop() {
                        break found;
                    }
                    if Instant::now() > deadline {
                        say(&format!("{name} got no verification request"));
                        std::process::exit(1);
                    }
                    sync_a_little(&client).await?;
                };
                let r = client.encryption().get_verification_request(&sender, &flow_id).await.expect("a request that came");
                r.accept().await?;
                say(&format!(
                    "{name} accepted the request of {sender}{}",
                    r.room_id().map_or(String::new(), |room| format!(" in {room}"))
                ));
                request = Some(r);
            }
            "emoji" => {
                let r = request.as_ref().expect("accept comes before emoji");
                let mut is_accepted = false;
                loop {
                    if let Some(Verification::SasV1(s)) =
                        client.encryption().get_verification(r.other_user_id(), r.flow_id()).await
                    {
                        if !s.we_started() && !is_accepted {
                            s.accept().await?;
                            is_accepted = true;
                        }
                        if s.can_be_presented() {
                            print_sas(&s);
                            sas = Some(s);
                            break;
                        }
                        if s.is_cancelled() {
                            say(&format!("{name}'s verification was cancelled: {:?}", s.cancel_info()));
                            std::process::exit(1);
                        }
                    }
                    if Instant::now() > deadline {
                        say(&format!("{name} saw no emoji"));
                        std::process::exit(1);
                    }
                    sync_a_little(&client).await?;
                }
            }
            "confirm" => {
                let s = sas.as_ref().expect("emoji comes before confirm");
                s.confirm().await?;
                while !s.is_done() && !s.is_cancelled() && Instant::now() < deadline {
                    sync_a_little(&client).await?;
                }
                if s.is_done() {
                    say(&format!("{name} verified device {} of {}", s.other_device().device_id(), s.other_user_id()));
                } else {
                    say(&format!("{name}'s verification did not finish: {:?}", s.cancel_info()));
                    std::process::exit(1);
                }
            }
            "recovery" => {
                let key = client.encryption().recovery().enable().wait_for_backups_to_upload().await.unwrap_or_else(|e| {
                    say(&format!("{name} could not turn on recovery: {e}"));
                    std::process::exit(1);
                });
                say(&format!("{name} turned on recovery"));
                say(&format!("recovery key: {key}"));
            }
            "recover" => {
                sync_a_little(&client).await?;
                client.encryption().recovery().recover(rest).await.unwrap_or_else(|e| {
                    say(&format!("{name} could not open secret storage: {e}"));
                    std::process::exit(1);
                });
                let own = client.user_id().unwrap().to_owned();
                print_trust(&client, &name, &own).await?;
                say(&format!("{name} opened secret storage"));
            }
            "restore" => {
                let room_id = RoomId::parse(rest).unwrap();
                client.encryption().backups().download_room_keys_for_room(&room_id).await?;
                let room = client.get_room(&room_id).unwrap();
                let mut options = MessagesOptions::backward();
                options.limit = UInt::from(100u32);
                let messages = room.messages(options).await?;
                let mut encrypted = 0;
                let mut decrypted = 0;
                for event in &messages.chunk {
                    let kind: String = event.raw().get_field("type").unwrap().unwrap_or_default();
                    if event.encryption_info().is_some() {
                        decrypted += 1;
                        encrypted += 1;
                        let sender: String = event.raw().get_field("sender").unwrap().unwrap_or_default();
                        let content: serde_json::Value = event.raw().get_field("content").unwrap().unwrap_or_default();
                        say(&format!("  {sender}: {}", content["body"].as_str().unwrap_or("?")));
                    } else if kind == "m.room.encrypted" {
                        encrypted += 1;
                        let sender: String = event.raw().get_field("sender").unwrap().unwrap_or_default();
                        let content: serde_json::Value = event.raw().get_field("content").unwrap().unwrap_or_default();
                        say(&format!("  {sender}: (does not decrypt, session {})", content["session_id"].as_str().unwrap_or("?")));
                    }
                }
                say(&format!("{name} decrypts {decrypted} of {encrypted} encrypted events in {room_id}"));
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
            Some("trust") if args.len() == 4 => trust(&counter, &args[2], Path::new(&args[3])).await,
            Some("rooms") if args.len() == 4 => rooms(&counter, &args[2], Path::new(&args[3])).await,
            Some("interop") if args.len() == 4 => interop(&args[2], Path::new(&args[3])).await,
            Some("interop-late") if args.len() == 4 => interop_late(&args[2], Path::new(&args[3])).await,
            Some("push") if args.len() == 4 => push(&counter, &args[2], Path::new(&args[3])).await,
            Some("media") if args.len() == 4 => media(&counter, &args[2], Path::new(&args[3])).await,
            Some("push-decisions") if args.len() == 4 => push_decisions(&args[2], Path::new(&args[3])).await,
            Some("interop-media-send") if args.len() == 4 => interop_media_send(&args[2], Path::new(&args[3])).await,
            Some("interop-media-read") if args.len() == 4 => interop_media_read(&args[2], Path::new(&args[3])).await,
            Some("interop-trust") if args.len() == 6 => interop_trust(&args[2], Path::new(&args[3]), &args[4], &args[5]).await,
            Some("interop-rooms") if args.len() == 4 => interop_rooms(&args[2], Path::new(&args[3])).await,
            Some("interop-info") if args.len() == 4 => interop_info(&args[2], Path::new(&args[3])).await,
            _ => {
                eprintln!(
                    "usage: {} sync URL DIR | open DIR | e2ee URL DIR | e2ee-open DIR | trust URL DIR | rooms URL DIR | interop URL DIR | interop-late URL DIR \
                     | push URL DIR | media URL DIR | push-decisions URL DIR | interop-media-send URL DIR | interop-media-read URL DIR \
                     | interop-trust URL DIR USER PASSWORD | interop-rooms URL DIR | interop-info URL DIR",
                    args[0]
                );
                std::process::exit(2);
            }
        }
    });
    if let Err(err) = result {
        eprintln!("{err}");
        std::process::exit(1);
    }
}
