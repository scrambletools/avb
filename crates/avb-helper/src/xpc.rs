#![allow(unsafe_code)]

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::ptr::NonNull;

use block2::{Block, RcBlock};

type Raw = *mut c_void;
type Handler = Block<dyn Fn(Raw)>;

#[repr(C)]
struct Opaque([u8; 0]);

const LISTENER: u64 = 1;

unsafe extern "C" {
    static _xpc_type_connection: Opaque;
    static _xpc_type_dictionary: Opaque;
    static _xpc_error_connection_interrupted: Opaque;

    fn xpc_get_type(object: Raw) -> *const Opaque;
    fn xpc_retain(object: Raw) -> Raw;
    fn xpc_release(object: Raw);

    fn xpc_connection_create_mach_service(name: *const c_char, queue: Raw, flags: u64) -> Raw;
    fn xpc_connection_set_event_handler(connection: Raw, handler: &Handler);
    fn xpc_connection_activate(connection: Raw);
    fn xpc_connection_cancel(connection: Raw);
    fn xpc_connection_send_message(connection: Raw, message: Raw);
    fn xpc_connection_send_message_with_reply(
        connection: Raw,
        message: Raw,
        queue: Raw,
        handler: &Handler,
    );

    fn xpc_dictionary_create(keys: *const Raw, values: *const Raw, count: usize) -> Raw;
    fn xpc_dictionary_create_reply(message: Raw) -> Raw;
    fn xpc_dictionary_set_uint64(message: Raw, key: *const c_char, value: u64);
    fn xpc_dictionary_get_uint64(message: Raw, key: *const c_char) -> u64;
    fn xpc_dictionary_set_double(message: Raw, key: *const c_char, value: f64);
    fn xpc_dictionary_get_double(message: Raw, key: *const c_char) -> f64;
    fn xpc_dictionary_set_string(message: Raw, key: *const c_char, value: *const c_char);
    fn xpc_dictionary_get_string(message: Raw, key: *const c_char) -> *const c_char;
    fn xpc_dictionary_set_data(message: Raw, key: *const c_char, data: *const c_void, size: usize);
    fn xpc_dictionary_get_data(message: Raw, key: *const c_char, size: *mut usize)
    -> *const c_void;
    fn xpc_dictionary_set_fd(message: Raw, key: *const c_char, fd: c_int);
    fn xpc_dictionary_dup_fd(message: Raw, key: *const c_char) -> c_int;

    fn dispatch_queue_create(label: *const c_char, attributes: Raw) -> Raw;
}

/// A reference counted XPC object.
struct Object(NonNull<c_void>);

// SAFETY: XPC objects are counted atomically and may be used from any thread.
unsafe impl Send for Object {}
// SAFETY: as above.
unsafe impl Sync for Object {}

impl Object {
    fn owned(raw: Raw) -> Option<Self> {
        NonNull::new(raw).map(Self)
    }

    fn borrowed(raw: Raw) -> Option<Self> {
        // SAFETY: `raw` is a live object or null, which is not retained.
        NonNull::new(raw)
            .map(|raw| Self(unsafe { NonNull::new_unchecked(xpc_retain(raw.as_ptr())) }))
    }

    fn is(&self, kind: &'static Opaque) -> bool {
        // SAFETY: the object is live.
        std::ptr::eq(unsafe { xpc_get_type(self.0.as_ptr()) }, kind)
    }
}

impl Clone for Object {
    fn clone(&self) -> Self {
        // SAFETY: the object is live, and retaining returns it.
        Self(unsafe { NonNull::new_unchecked(xpc_retain(self.0.as_ptr())) })
    }
}

impl Drop for Object {
    fn drop(&mut self) {
        // SAFETY: this reference is given up once.
        unsafe { xpc_release(self.0.as_ptr()) }
    }
}

/// What comes over a connection.
pub enum Event {
    Message(Message),
    Peer(Connection),
    /// The other program went away; the connection reaches the next one launchd starts.
    Interrupted,
    /// The connection is over.
    Invalid,
}

impl Event {
    fn read(raw: Raw) -> Self {
        // SAFETY: the statics are XPC's own, only their addresses are used.
        let (connection, dictionary, interrupted) = unsafe {
            (
                &_xpc_type_connection,
                &_xpc_type_dictionary,
                &raw const _xpc_error_connection_interrupted,
            )
        };
        let Some(object) = Object::borrowed(raw) else {
            return Self::Invalid;
        };
        if object.is(dictionary) {
            Self::Message(Message(object))
        } else if object.is(connection) {
            Self::Peer(Connection(object))
        } else if std::ptr::eq(raw.cast_const().cast(), interrupted) {
            Self::Interrupted
        } else {
            Self::Invalid
        }
    }
}

/// An XPC dictionary.
#[derive(Clone)]
pub struct Message(Object);

impl Message {
    pub fn new() -> Self {
        // SAFETY: an empty dictionary takes no keys or values.
        let raw = unsafe { xpc_dictionary_create(std::ptr::null(), std::ptr::null(), 0) };
        Self(Object::owned(raw).expect("XPC makes a dictionary"))
    }

    /// The answer to this message, where its sender waits for one.
    pub fn reply(&self) -> Option<Self> {
        // SAFETY: the dictionary is live; null where it takes no reply.
        Object::owned(unsafe { xpc_dictionary_create_reply(self.raw()) }).map(Self)
    }

    fn raw(&self) -> Raw {
        self.0.0.as_ptr()
    }

    pub fn set_number(&self, key: &CStr, value: u64) {
        // SAFETY: the dictionary and key are live.
        unsafe { xpc_dictionary_set_uint64(self.raw(), key.as_ptr(), value) }
    }

    /// Zero where there is none.
    pub fn number(&self, key: &CStr) -> u64 {
        // SAFETY: as above.
        unsafe { xpc_dictionary_get_uint64(self.raw(), key.as_ptr()) }
    }

    pub fn set_float(&self, key: &CStr, value: f64) {
        // SAFETY: as above.
        unsafe { xpc_dictionary_set_double(self.raw(), key.as_ptr(), value) }
    }

    pub fn float(&self, key: &CStr) -> f64 {
        // SAFETY: as above.
        unsafe { xpc_dictionary_get_double(self.raw(), key.as_ptr()) }
    }

    pub fn set_text(&self, key: &CStr, value: &str) {
        let Ok(value) = CString::new(value) else {
            return;
        };
        // SAFETY: as above; XPC copies the string.
        unsafe { xpc_dictionary_set_string(self.raw(), key.as_ptr(), value.as_ptr()) }
    }

    pub fn text(&self, key: &CStr) -> Option<String> {
        // SAFETY: as above; the string lives as long as the dictionary.
        unsafe {
            let text = xpc_dictionary_get_string(self.raw(), key.as_ptr());
            (!text.is_null()).then(|| CStr::from_ptr(text).to_string_lossy().into_owned())
        }
    }

    pub fn set_bytes(&self, key: &CStr, value: &[u8]) {
        // SAFETY: as above; XPC copies the bytes.
        unsafe {
            xpc_dictionary_set_data(self.raw(), key.as_ptr(), value.as_ptr().cast(), value.len());
        }
    }

    pub fn bytes(&self, key: &CStr) -> &[u8] {
        let mut size = 0;
        // SAFETY: as above; the bytes live as long as the dictionary.
        unsafe {
            let data = xpc_dictionary_get_data(self.raw(), key.as_ptr(), &raw mut size);
            if data.is_null() {
                return &[];
            }
            std::slice::from_raw_parts(data.cast(), size)
        }
    }

    pub fn set_descriptor(&self, key: &CStr, fd: BorrowedFd<'_>) {
        // SAFETY: as above; XPC duplicates the descriptor.
        unsafe { xpc_dictionary_set_fd(self.raw(), key.as_ptr(), fd.as_raw_fd()) }
    }

    pub fn descriptor(&self, key: &CStr) -> Option<OwnedFd> {
        // SAFETY: as above; the duplicate is this program's own.
        unsafe {
            let fd = xpc_dictionary_dup_fd(self.raw(), key.as_ptr());
            (fd >= 0).then(|| OwnedFd::from_raw_fd(fd))
        }
    }
}

#[derive(Clone)]
pub struct Connection(Object);

impl Connection {
    /// To a service launchd starts on demand.
    pub fn to(service: &CStr) -> Option<Self> {
        Self::create(service, 0)
    }

    /// The one that takes a service's connections.
    pub fn listener(service: &CStr) -> Option<Self> {
        Self::create(service, LISTENER)
    }

    fn create(service: &CStr, flags: u64) -> Option<Self> {
        // SAFETY: the names are live C strings, and a queue kept for good serves one connection.
        unsafe {
            let queue = dispatch_queue_create(service.as_ptr(), std::ptr::null_mut());
            Object::owned(xpc_connection_create_mach_service(
                service.as_ptr(),
                queue,
                flags,
            ))
            .map(Self)
        }
    }

    fn raw(&self) -> Raw {
        self.0.0.as_ptr()
    }

    /// Tells this connection from others while it lives.
    pub fn id(&self) -> usize {
        self.raw() as usize
    }

    /// Drops everything from a program whose signature does not meet `requirement`: false where macOS cannot.
    pub fn require(&self, requirement: &CStr) -> bool {
        type Require = unsafe extern "C" fn(Raw, *const c_char) -> c_int;
        // SAFETY: the symbol has this type since macOS 12, and is null before.
        unsafe {
            let found = libc::dlsym(
                libc::RTLD_DEFAULT,
                c"xpc_connection_set_peer_code_signing_requirement".as_ptr(),
            );
            if found.is_null() {
                return false;
            }
            let require: Require = std::mem::transmute(found);
            require(self.raw(), requirement.as_ptr()) == 0
        }
    }

    /// Starts it, each thing that comes going to `handler`.
    pub fn start(&self, handler: impl Fn(Event) + Send + Sync + 'static) {
        let block = RcBlock::new(move |raw: Raw| handler(Event::read(raw)));
        // SAFETY: XPC copies the block, which is Send and Sync as `handler` is.
        unsafe {
            xpc_connection_set_event_handler(self.raw(), &block);
            xpc_connection_activate(self.raw());
        }
    }

    pub fn send(&self, message: &Message) {
        // SAFETY: both are live.
        unsafe { xpc_connection_send_message(self.raw(), message.raw()) }
    }

    /// Sends `message`, its answer or the connection's end going to `handler`.
    pub fn ask(&self, message: &Message, handler: impl Fn(Event) + Send + Sync + 'static) {
        let block = RcBlock::new(move |raw: Raw| handler(Event::read(raw)));
        // SAFETY: as above; a null queue is the default one.
        unsafe {
            xpc_connection_send_message_with_reply(
                self.raw(),
                message.raw(),
                std::ptr::null_mut(),
                &block,
            );
        }
    }

    pub fn cancel(&self) {
        // SAFETY: the connection is live, and may be cancelled more than once.
        unsafe { xpc_connection_cancel(self.raw()) }
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;

    use super::*;

    #[test]
    fn a_message_keeps_what_it_is_given() {
        let message = Message::new();
        message.set_number(c"a", u64::MAX);
        message.set_float(c"b", 1.5);
        message.set_text(c"c", "en0");
        message.set_bytes(c"d", &[1, 2, 3]);
        let file = std::fs::File::open("/dev/null").unwrap();
        message.set_descriptor(c"e", file.as_fd());
        assert_eq!(message.number(c"a"), u64::MAX);
        assert_eq!(message.float(c"b"), 1.5);
        assert_eq!(message.text(c"c").as_deref(), Some("en0"));
        assert_eq!(message.bytes(c"d"), [1, 2, 3]);
        assert!(message.descriptor(c"e").is_some());
        assert_eq!(message.number(c"none"), 0);
        assert_eq!(message.text(c"none"), None);
        assert!(message.bytes(c"none").is_empty());
        assert!(message.descriptor(c"none").is_none());
        assert!(message.reply().is_none());
    }
}
