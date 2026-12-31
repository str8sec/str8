#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid},
    macros::{kprobe, map, tracepoint},
    maps::RingBuf,
    programs::{ProbeContext, TracePointContext},
};

const KIND_EXEC: u8 = 1;
const KIND_MEMFD_CREATE: u8 = 2;
const KIND_DNS_EGRESS: u8 = 3;

/// Shared 440-byte wire ABI matching `agent-rs/src/ebpf_sensor.rs::RawEbpfEvent`.
#[repr(C)]
pub struct RawEbpfEvent {
    pub kind: u8,
    pub flags: u8,
    pub dst_port: u16,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub dst_ip_v4: u32,
    pub _pad: u32,
    pub comm: [u8; 16],
    pub parent_comm: [u8; 16],
    pub target: [u8; 192],
    pub cmdline: [u8; 192],
}

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[inline(always)]
fn emit_basic_event(kind: u8, dst_port: u16) {
    let Some(mut entry) = EVENTS.reserve::<RawEbpfEvent>(0) else {
        return;
    };
    let pid_tgid = bpf_get_current_pid_tgid();
    let uid_gid = bpf_get_current_uid_gid();
    let comm = bpf_get_current_comm().unwrap_or([0u8; 16]);

    unsafe {
        let ptr = entry.as_mut_ptr();
        core::ptr::write_bytes(ptr, 0, 1);
        (*ptr).kind = kind;
        (*ptr).dst_port = dst_port;
        (*ptr).pid = (pid_tgid >> 32) as u32;
        (*ptr).uid = (uid_gid & 0xffff_ffff) as u32;
        (*ptr).comm = comm;
    }
    entry.submit(0);
}

#[tracepoint]
pub fn handle_sched_process_exec(_ctx: TracePointContext) -> u32 {
    emit_basic_event(KIND_EXEC, 0);
    0
}

#[tracepoint]
pub fn handle_sys_enter_memfd_create(_ctx: TracePointContext) -> u32 {
    emit_basic_event(KIND_MEMFD_CREATE, 0);
    0
}

#[kprobe]
pub fn handle_udp_sendmsg(_ctx: ProbeContext) -> u32 {
    emit_basic_event(KIND_DNS_EGRESS, 53);
    0
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
