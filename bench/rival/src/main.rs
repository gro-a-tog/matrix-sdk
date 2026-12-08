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
//!     rival push URL DIR   the push rules over the first sync's events
//!     rival media URL DIR  a cached thumbnail, and 10 MiB encrypted up and down
//!     rival push-decisions URL DIR
//!                          what the rules decide for each event of the first sync
//!     rival interop-media-send URL DIR
//!                          bob sends DIR/rust.png to the vault, encrypted, with
//!                          the thumbnail DIR/rust-thumbnail.png
//!     rival interop-media-read URL DIR
//!                          bob downloads and decrypts the picture alice sent
//!
//! `interop`, `interop-late`, `push-decisions` and the `interop-media`
//! modes are no measure. They show that matrix-rust-sdk and ours speak the
//! same encryption and decide the same notifications:
//! `.audit/probes/sdk-e2ee/interop.sh`,
//! `.audit/probes/sdk-harden/interop.sh` and
//! `.audit/probes/sdk-media/interop.sh` run them beside our side as alice.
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
            Some("push") if args.len() == 4 => push(&counter, &args[2], Path::new(&args[3])).await,
            Some("media") if args.len() == 4 => media(&counter, &args[2], Path::new(&args[3])).await,
            Some("push-decisions") if args.len() == 4 => push_decisions(&args[2], Path::new(&args[3])).await,
            Some("interop-media-send") if args.len() == 4 => interop_media_send(&args[2], Path::new(&args[3])).await,
            Some("interop-media-read") if args.len() == 4 => interop_media_read(&args[2], Path::new(&args[3])).await,
            _ => {
                eprintln!(
                    "usage: {} sync URL DIR | open DIR | e2ee URL DIR | e2ee-open DIR | interop URL DIR | interop-late URL DIR \
                     | push URL DIR | media URL DIR | push-decisions URL DIR | interop-media-send URL DIR | interop-media-read URL DIR",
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
