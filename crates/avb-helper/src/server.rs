use std::collections::HashMap;
use std::io;
use std::os::fd::AsFd;
use std::process::ExitCode;
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use avb_net::broker::{Device, Kind};

use crate::protocol::*;
use crate::timesync::TimeSync;
use crate::xpc::{Connection, Event, Message};

/// How long the helper stays with no app connected.
const IDLE: Duration = Duration::from_secs(30);
const DEVICES: usize = 64;

type Devices = HashMap<u64, (Device, Kind)>;

struct State {
    apps: HashMap<usize, Devices>,
    next: u64,
    idle_since: Instant,
}

type Shared = Arc<Mutex<State>>;

fn lock(state: &Shared) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Serves apps until none has been connected for a while.
pub fn run() -> ExitCode {
    let Some(listener) = Connection::listener(SERVICE) else {
        return ExitCode::FAILURE;
    };
    let state: Shared = Arc::new(Mutex::new(State {
        apps: HashMap::new(),
        // Numbers of an earlier run mean nothing to this one.
        next: u64::from(std::process::id()) << 32,
        idle_since: Instant::now(),
    }));
    let (clock, asked) = mpsc::channel::<(Connection, Message)>();
    std::thread::spawn(move || {
        let mut timesync = TimeSync::default();
        for (app, answer) in asked {
            match timesync.line() {
                Some(line) => {
                    answer.set_number(UPTIME, line.uptime);
                    answer.set_number(GPTP, line.gptp);
                    answer.set_float(RATE, line.rate);
                    answer.set_number(GRANDMASTER, line.grandmaster);
                }
                None => answer.set_number(ERROR, libc::EAGAIN as u64),
            }
            app.send(&answer);
        }
    });
    let shared = state.clone();
    listener.start(move |event| match event {
        Event::Peer(app) => welcome(&app, &shared, &clock),
        Event::Invalid => std::process::exit(1),
        Event::Message(_) | Event::Interrupted => {}
    });
    loop {
        std::thread::sleep(IDLE / 6);
        let state = lock(&state);
        if state.apps.is_empty() && state.idle_since.elapsed() >= IDLE {
            // The lock is held to the end, so no app comes in between.
            std::process::exit(0);
        }
    }
}

fn welcome(app: &Connection, shared: &Shared, clock: &Sender<(Connection, Message)>) {
    if let Some(signature) = APP_SIGNATURE
        && !app.require(signature)
    {
        app.start(|_| {});
        app.cancel();
        return;
    }
    let id = app.id();
    lock(shared).apps.insert(id, Devices::new());
    let (shared, clock, app_again) = (shared.clone(), clock.clone(), app.clone());
    app.start(move |event| match event {
        Event::Message(message) => {
            let answer = message.reply();
            if message.number(ASK) == CLOCK {
                if let Some(answer) = answer {
                    let _ = clock.send((app_again.clone(), answer));
                }
                return;
            }
            let done = serve(&mut lock(&shared), id, &message, answer.as_ref());
            let Some(answer) = answer else { return };
            if let Err(error) = done {
                let code = error.raw_os_error().unwrap_or(match error.kind() {
                    io::ErrorKind::PermissionDenied => libc::EACCES,
                    io::ErrorKind::InvalidInput => libc::EINVAL,
                    _ => libc::EIO,
                });
                answer.set_number(ERROR, code as u64);
            }
            app_again.send(&answer);
        }
        Event::Peer(_) => {}
        Event::Interrupted | Event::Invalid => {
            let mut state = lock(&shared);
            state.apps.remove(&id);
            state.idle_since = Instant::now();
        }
    });
}

fn serve(
    state: &mut State,
    app: usize,
    message: &Message,
    answer: Option<&Message>,
) -> io::Result<()> {
    let refused = || io::Error::from(io::ErrorKind::InvalidInput);
    let next = state.next;
    let devices = state.apps.get_mut(&app).ok_or_else(refused)?;
    let number = message.number(NUMBER);
    match message.number(ASK) {
        HELLO => {
            if let Some(answer) = answer {
                answer.set_number(PROTOCOL, VERSION);
            }
        }
        OPEN => {
            let interface = message.text(INTERFACE).ok_or_else(refused)?;
            let kind = read_kind(message).ok_or_else(refused)?;
            let answer = answer.ok_or_else(refused)?;
            if devices.len() >= DEVICES {
                return Err(io::Error::from_raw_os_error(libc::EMFILE));
            }
            let device = Device::open(&interface, kind, true)?;
            answer.set_descriptor(DEVICE, device.fd.as_fd());
            answer.set_number(BUFFER, device.buffer.into());
            answer.set_number(NUMBER, next);
            devices.insert(next, (device, kind));
            state.next += 1;
        }
        KEEP => {
            let (device, kind) = devices.get(&number).ok_or_else(refused)?;
            let Kind::Payloads { ethertype } = *kind else {
                return Err(refused());
            };
            let octet = |key| u8::try_from(message.number(key)).map_err(|_| refused());
            device.keep_payloads_starting(ethertype, octet(FIRST)?, octet(LAST)?)?;
        }
        COUNT => {
            let (device, _) = devices.get(&number).ok_or_else(refused)?;
            let dropped = device.dropped()?;
            if let Some(answer) = answer {
                answer.set_number(DROPPED, dropped.into());
            }
        }
        CLOSE => drop(devices.remove(&number)),
        _ => return Err(refused()),
    }
    Ok(())
}
