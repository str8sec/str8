# `soar-ebpf-probes` (Optional Linux Kernel Telemetry)

Optional `no_std` CO-RE eBPF kernel probes built with [`aya-ebpf`](https://aya-rs.dev/) for `soar-agent`.

## Probes Included

- `tracepoint/sched/sched_process_exec`: Captures short-lived process spawns (`110061`, MITRE `T1059`).
- `tracepoint/syscalls/sys_enter_memfd_create`: Captures anonymous in-memory binary staging (`110060`, MITRE `T1620`).
- `kprobe/udp_sendmsg`: Captures egress UDP/DNS telemetry (`110062`, MITRE `T1071.004`).

## Prerequisites & Build

Zero-dependency user-space mode remains the default (`soar-agent` builds without `bpf-linker`). To build and run with kernel eBPF enabled on Linux 5.8+ (BTF enabled):

```bash
# 1. Install nightly toolchain + bpf-linker
rustup toolchain install nightly --component rust-src
cargo install bpf-linker

# 2. Compile the eBPF ELF object
cargo +nightly build \
  --manifest-path agent-rs/ebpf-probes/Cargo.toml \
  --target bpfel-unknown-none \
  -Z build-std=core \
  --release

# 3. Install the compiled object
sudo install -Dm644 \
  agent-rs/ebpf-probes/target/bpfel-unknown-none/release/soar-ebpf-probes \
  /usr/local/lib/str8/soar-ebpf-probes.o

# 4. Build soar-agent with the `ebpf` feature and enable at runtime
cargo build --manifest-path agent-rs/Cargo.toml --features ebpf --release
sudo ./agent-rs/target/release/soar-agent --ebpf
```

If kernel BTF, `CAP_BPF`, or the object file is missing at startup, `soar-agent` logs a warning and continues in user-space `/proc` polling mode without interruption.
