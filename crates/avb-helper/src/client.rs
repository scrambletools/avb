use std::fmt;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::{Duration, Instant};

use avb_net::broker::{Broker, Device, Kind};

use crate::protocol::*;
use crate::xpc::{Connection, Event, Message};
use crate::{Line, uptime};

const ANSWER: Duration = Duration::from_secs(5);
/// How often a clock in use is read again, and how old a reading may be.
const REFRESH: Duration = Duration::from_millis(200);
const STALE: Duration = Duration::from_secs(2);

/// Why there is no helper to use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unavailable {
    /// None is installed, or none this app may use.
    Missing,
    /// It is older than this app needs.
    Outdated,
}

impl fmt::Display for Unavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Missing => "the AVB helper is not installed",
            Self::Outdated => "the AVB helper is too old for this app",
        })
    }
}

impl std::error::Error for Unavailable {}

/// Whether macOS runs this program in the App Sandbox.
pub fn in_sandbox() -> bool {
    std::env::var_os("APP_SANDBOX_CONTAINER_ID").is_some()
}

#[derive(Default)]
struct Clock {
    line: Option<Line>,
    asked: Option<Instant>,
}

/// The helper, connected.
pub struct Helper {
    connection: Connection,
    clock: Arc<Mutex<Clock>>,
    over: Arc<AtomicBool>,
}

/// Connects to the helper, which launchd starts if it is installed.
pub fn connect() -> Result<Arc<Helper>, Unavailable> {
    let connection = Connection::to(SERVICE).ok_or(Unavailable::Missing)?;
    if let Some(signature) = HELPER_SIGNATURE
        && !connection.require(signature)
    {
        // An XPC connection is started before it is given up.
        connection.start(|_| {});
        connection.cancel();
        return Err(Unavailable::Missing);
    }
    let over = Arc::new(AtomicBool::new(false));
    let ended = over.clone();
    connection.start(move |event| {
        if matches!(event, Event::Invalid) {
            ended.store(true, Ordering::Relaxed);
        }
    });
    let helper = Helper {
        connection,
        clock: Arc::default(),
        over,
    };
    let answer = helper
        .ask(HELLO, |_| {})
        .map_err(|_| Unavailable::Missing)?;
    if answer.number(PROTOCOL) < VERSION {
        return Err(Unavailable::Outdated);
    }
    helper.line();
    Ok(Arc::new(helper))
}

impl Helper {
    /// Whether it can still be asked: not once it is removed.
    pub fn is_there(&self) -> bool {
        !self.over.load(Ordering::Relaxed) && self.ask(HELLO, |_| {}).is_ok()
    }

    /// The network's time, while the Mac's AVB clock follows a grandmaster.
    ///
    /// It never waits: the first call finds none, and has the helper asked.
    pub fn line(&self) -> Option<Line> {
        let mut clock = self.clock.lock().unwrap_or_else(PoisonError::into_inner);
        if clock.asked.is_none_or(|asked| asked.elapsed() >= REFRESH) {
            clock.asked = Some(Instant::now());
            let message = Message::new();
            message.set_number(ASK, CLOCK);
            let kept = self.clock.clone();
            self.connection.ask(&message, move |event| {
                let line = match event {
                    Event::Message(answer) if answer.number(ERROR) == 0 => Some(Line {
                        uptime: answer.number(UPTIME),
                        gptp: answer.number(GPTP),
                        rate: answer.float(RATE),
                        grandmaster: answer.number(GRANDMASTER),
                    }),
                    _ => None,
                };
                kept.lock().unwrap_or_else(PoisonError::into_inner).line = line;
            });
        }
        clock
            .line
            .filter(|line| uptime().saturating_sub(line.uptime) < STALE.as_nanos() as u64)
    }

    fn ask(&self, what: u64, fill: impl Fn(&Message)) -> io::Result<Message> {
        // A helper that stopped is started again by the next message.
        for _ in 0..2 {
            let message = Message::new();
            message.set_number(ASK, what);
            fill(&message);
            let (sender, answers) = mpsc::channel();
            self.connection.ask(&message, move |event| {
                let _ = sender.send(event);
            });
            match answers.recv_timeout(ANSWER) {
                Ok(Event::Message(answer)) => {
                    return match i32::try_from(answer.number(ERROR)) {
                        Ok(0) => Ok(answer),
                        Ok(error) => Err(io::Error::from_raw_os_error(error)),
                        Err(_) => Err(io::ErrorKind::InvalidData.into()),
                    };
                }
                Ok(Event::Interrupted) => {}
                Ok(_) => return Err(io::Error::other(Unavailable::Missing)),
                Err(_) => return Err(io::ErrorKind::TimedOut.into()),
            }
        }
        Err(io::Error::other(Unavailable::Missing))
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        self.connection.cancel();
    }
}

impl Broker for Helper {
    fn open(&self, interface: &str, kind: Kind) -> io::Result<(Device, u64)> {
        let answer = self.ask(OPEN, |message| {
            message.set_text(INTERFACE, interface);
            write_kind(message, kind);
        })?;
        let fd = answer
            .descriptor(DEVICE)
            .ok_or_else(|| io::Error::other("the AVB helper gave no device"))?;
        let buffer = u32::try_from(answer.number(BUFFER)).map_err(io::Error::other)?;
        Ok((Device { fd, buffer }, answer.number(NUMBER)))
    }

    fn keep_payloads_starting(&self, device: u64, first: u8, last: u8) -> io::Result<()> {
        self.ask(KEEP, |message| {
            message.set_number(NUMBER, device);
            message.set_number(FIRST, first.into());
            message.set_number(LAST, last.into());
        })
        .map(drop)
    }

    fn dropped(&self, device: u64) -> io::Result<u32> {
        let answer = self.ask(COUNT, |message| message.set_number(NUMBER, device))?;
        u32::try_from(answer.number(DROPPED)).map_err(io::Error::other)
    }

    fn close(&self, device: u64) {
        let message = Message::new();
        message.set_number(ASK, CLOSE);
        message.set_number(NUMBER, device);
        self.connection.send(&message);
    }
}
