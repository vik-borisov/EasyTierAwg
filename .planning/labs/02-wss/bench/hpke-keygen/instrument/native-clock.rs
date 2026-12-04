//! Identical native bracketed clock code for the TLS callback and calibrator.
#[derive(Clone, Copy, Debug, Default)]
pub struct Snapshot {
    pub pid: u64,
    pub mono_before_ns: u64,
    pub cpu_ns: u64,
    pub mono_after_ns: u64,
    pub tid_before: u64,
    pub tid_after: u64,
    pub error_mask: u32,
    pub mono_before_errno: i32,
    pub cpu_errno: i32,
    pub mono_after_errno: i32,
}

#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
mod native {
    #[repr(C)]
    struct Timespec { sec: std::ffi::c_long, nsec: std::ffi::c_long }
    unsafe extern "C" {
        fn clock_gettime(clock: std::ffi::c_int, stamp: *mut Timespec) -> std::ffi::c_int;
        fn clock_getres(clock: std::ffi::c_int, stamp: *mut Timespec) -> std::ffi::c_int;
        fn gettid() -> std::ffi::c_int;
        fn getpid() -> std::ffi::c_int;
        fn __errno_location() -> *mut std::ffi::c_int;
    }
    pub fn read(clock: i32, resolution: bool) -> (u64, i32) {
        let mut stamp = Timespec { sec: 0, nsec: 0 };
        // SAFETY: Linux 64-bit time_t/long timespec layout and a valid output pointer.
        let rc = unsafe {
            if resolution { clock_getres(clock, &mut stamp) }
            else { clock_gettime(clock, &mut stamp) }
        };
        if rc != 0 {
            // SAFETY: Linux libc provides this thread's valid errno pointer.
            return (0, unsafe { *__errno_location() });
        }
        if stamp.sec < 0 || stamp.nsec < 0 || stamp.nsec >= 1_000_000_000 { return (0, 22); }
        match (stamp.sec as u64).checked_mul(1_000_000_000).and_then(|s| s.checked_add(stamp.nsec as u64)) {
            Some(value) => (value, 0), None => (0, 75),
        }
    }
    pub fn tid() -> u64 { u64::try_from(unsafe { gettid() }).unwrap_or(0) }
    pub fn pid() -> u64 { u64::try_from(unsafe { getpid() }).unwrap_or(0) }
}

#[cfg(not(all(target_os = "linux", target_pointer_width = "64")))]
mod native {
    pub fn read(_: i32, _: bool) -> (u64, i32) { (0, 38) }
    pub fn tid() -> u64 { 0 }
    pub fn pid() -> u64 { 0 }
}

pub fn snapshot() -> Snapshot {
    let pid = native::pid();
    let tid_before = native::tid();
    let (mono_before_ns, mono_before_errno) = native::read(1, false);
    let (cpu_ns, cpu_errno) = native::read(3, false);
    let (mono_after_ns, mono_after_errno) = native::read(1, false);
    let tid_after = native::tid();
    let error_mask = u32::from(mono_before_errno != 0)
        | (u32::from(cpu_errno != 0) << 1)
        | (u32::from(mono_after_errno != 0) << 2)
        | (u32::from(tid_before == 0) << 3)
        | (u32::from(tid_after == 0) << 4)
        | (u32::from(pid == 0) << 5)
        | (u32::from(tid_before != tid_after) << 6)
        | (u32::from(mono_after_ns < mono_before_ns) << 7);
    Snapshot { pid, mono_before_ns, cpu_ns, mono_after_ns, tid_before, tid_after,
               error_mask, mono_before_errno, cpu_errno, mono_after_errno }
}

pub fn resolution() -> (u64, u64, i32, i32) {
    let (mono, me) = native::read(1, true);
    let (cpu, ce) = native::read(3, true);
    (mono, cpu, me, ce)
}

pub fn json(s: &Snapshot) -> std::string::String {
    std::format!("{{\"pid\":{},\"mono_before_ns\":{},\"cpu_ns\":{},\"mono_after_ns\":{},\"tid_before\":{},\"tid_after\":{},\"error_mask\":{},\"mono_before_errno\":{},\"cpu_errno\":{},\"mono_after_errno\":{}}}",
        s.pid,s.mono_before_ns,s.cpu_ns,s.mono_after_ns,s.tid_before,s.tid_after,s.error_mask,
        s.mono_before_errno,s.cpu_errno,s.mono_after_errno)
}
