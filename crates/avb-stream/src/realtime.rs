//! Real-time scheduling for the threads that pace and take frames, so a
//! busy computer does not hold them up: on Linux asked of RealtimeKit as
//! PipeWire asks it, on macOS a time constraint policy as Core Audio's
//! own threads have. Neither needs privileges in a desktop session.
//! Without it they run as any thread does.

/// Asks for the calling thread to run real time, saying whether it does.
pub fn raise() -> bool {
    platform::raise()
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod platform {
    use std::process::{Command, Stdio};

    /// The priority asked for, below PipeWire's own threads (20) so audio
    /// never waits on a stream.
    const PRIORITY: u32 = 15;
    /// The most CPU time a real-time thread may take without sleeping, in
    /// microseconds, which RealtimeKit wants a process to promise first.
    const MOST_TIME: u64 = 200_000;

    pub fn raise() -> bool {
        let limit = libc::rlimit {
            rlim_cur: MOST_TIME,
            rlim_max: MOST_TIME,
        };
        // SAFETY: `limit` is a valid rlimit that lives through the call.
        if unsafe { libc::setrlimit(libc::RLIMIT_RTTIME, &raw const limit) } < 0 {
            return false;
        }
        // SAFETY: gettid has no arguments and cannot fail.
        let thread = unsafe { libc::gettid() };
        Command::new("busctl")
            .args([
                "call",
                "--system",
                "org.freedesktop.RealtimeKit1",
                "/org/freedesktop/RealtimeKit1",
                "org.freedesktop.RealtimeKit1",
                "MakeThreadRealtimeWithPID",
                "ttu",
            ])
            .arg(std::process::id().to_string())
            .arg(thread.to_string())
            .arg(PRIORITY.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    }
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod platform {
    /// How soon after waking the thread is through, in nanoseconds: the
    /// shortest time between a stream's frames, class A's 125 us, so one
    /// frame is out before the next is due. It is the period asked for
    /// too, as the frames come that often. Real-time threads go earliest
    /// constraint first, and these take little each time they wake.
    const CONSTRAINT: u64 = 125_000;

    /// `nanos` in Mach absolute time, which the policy is in: `numer /
    /// denom` nanoseconds a tick. libc points to the mach2 crate for the
    /// timebase, which this does not take for one call.
    #[allow(deprecated)]
    fn ticks(nanos: u64) -> Option<u32> {
        let mut timebase = libc::mach_timebase_info { numer: 0, denom: 0 };
        // SAFETY: `timebase` is a valid mach_timebase_info that lives
        // through the call.
        let read = unsafe { libc::mach_timebase_info(&raw mut timebase) };
        if read != libc::KERN_SUCCESS || timebase.numer == 0 {
            return None;
        }
        u32::try_from(nanos * u64::from(timebase.denom) / u64::from(timebase.numer)).ok()
    }

    pub fn raise() -> bool {
        let Some(constraint) = ticks(CONSTRAINT) else {
            return false;
        };
        let mut policy = libc::thread_time_constraint_policy {
            period: constraint,
            // The CPU time it takes before others go ahead of it, while
            // it stays ahead of every thread that is not real time: half
            // the constraint, the least macOS gives.
            computation: constraint / 2,
            constraint,
            preemptible: 1,
        };
        // SAFETY: pthread_self names the calling thread, and the port
        // pthread_mach_thread_np gives for it lives as long as the thread,
        // with no reference to give back.
        let thread = unsafe { libc::pthread_mach_thread_np(libc::pthread_self()) };
        // SAFETY: `policy` is a valid time constraint policy that lives
        // through the call, its size in integers the count given.
        let set = unsafe {
            libc::thread_policy_set(
                thread,
                libc::THREAD_TIME_CONSTRAINT_POLICY as libc::thread_policy_flavor_t,
                (&raw mut policy).cast(),
                libc::THREAD_TIME_CONSTRAINT_POLICY_COUNT,
            )
        };
        set == libc::KERN_SUCCESS
    }

    #[cfg(test)]
    mod tests {
        /// macOS takes the policy as asked for: one out of its bounds
        /// would be refused.
        #[test]
        fn a_thread_runs_real_time() {
            assert!(std::thread::spawn(super::raise).join().unwrap());
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod platform {
    pub fn raise() -> bool {
        false
    }
}
