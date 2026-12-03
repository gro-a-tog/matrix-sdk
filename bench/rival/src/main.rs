//! The rival side of the benchmark: matrix-rust-sdk, doing what
//! `bench/main.zig` does, against the same fake homeserver, and printing
//! the same lines.
//!
//!     rival sync URL DIR   initial sync, incremental sync, paging back
//!     rival open DIR       opening from the store left by `sync`
//!
//! The client uses matrix-sdk's SQLite store in DIR/rust, with its default
//! settings, and the event cache that sync fills. `sync` keeps the session
//! in DIR/session.json, since matrix-sdk leaves keeping it to the program.

use std::io::{Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use matrix_sdk::authentication::matrix::MatrixSession;
use matrix_sdk::config::SyncSettings;
use matrix_sdk::ruma::api::client::filter::FilterDefinition;
use matrix_sdk::ruma::api::client::sync::sync_events::v3::Filter;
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

/// Asks the fake homeserver for 20 new events in 10 rooms.
fn inject(url: &str) {
    let address = url.strip_prefix("http://").unwrap();
    let mut stream = std::net::TcpStream::connect(address).unwrap();
    write!(
        stream,
        "POST /_fake/inject?events=20&rooms=10 HTTP/1.1\r\nHost: {address}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "inject failed: {response}");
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
    report(counter, "open_store", start, format!("rooms={} named={named} logged_in={}", rooms.len(), client.matrix_auth().logged_in()));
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
            Some("open") if args.len() == 3 => open(&counter, Path::new(&args[2])).await,
            _ => {
                eprintln!("usage: {} sync URL DIR | open DIR", args[0]);
                std::process::exit(2);
            }
        }
    });
    if let Err(err) = result {
        eprintln!("{err}");
        std::process::exit(1);
    }
}
