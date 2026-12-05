//! fandhe-container-microvm: KVM・Hypervisor.framework の直接制御と最小 virtio デバイスモデル（microVM オプション）。
//!
//! 3 OS 展開方針（MVM-5）: バックエンドは Linux の KVM と macOS の Hypervisor.framework（TASK-192。aarch64）。Windows（WHP）は将来オプションで
//! MVP には実装しない。バックエンドは本 crate の中に `cfg(target_os = ...)` で置く。正は `docs/architecture.md` の「microVM の 3 OS 展開方針（MVM-5）」節。
//! 実行時は `fandhe-container-plugin-microvm`（TASK-117）が本 crate を別プロセスとして動かす。PLUG-1 区分は plugin 境界の外側（crate-naming.md）。
//!
//! # モジュールの地図（MVM-1・MVM-4）
//! - KVM（Linux のみ）: `device`（`/dev/kvm`・VM / vCPU fd・`run_once`・`handle_exit`。TASK-74.1・74.4）・`irq`（ioeventfd・irqfd・level 線。TASK-74.2.3）・
//!   `microvm`（`MicroVm::assemble` / `load_kernel` / `start` / `RunningMicroVm::stop`。TASK-75。ゲスト RAM は TASK-75.1・docs/design/microvm-memory-ownership.md）・
//!   `sys`（`unsafe` の ioctl）・`memslot_flags`・`dirty_log`。
//! - x86_64 の起動: `boot_x86`（bzImage・boot_params・e820・MSR / FPU。TASK-75.3）・`cpuid_x86`・`lapic_x86`・`smp_x86`（AP の INIT/SIPI）・`mptable_x86`。
//! - arm64: `arm64_layout`・`fdt`（DTB v17）・`boot_arm64`・`psci`・`esr`・`sysreg_os_lock`・`mmio_abort`（TASK-192.5〜.10）。KVM aarch64 は MVM-1 の対象で、
//!   vGICv3（`device::VgicV3`）・PSCI 0.2（`KVM_ARM_VCPU_PSCI_0_2`）・AP の `KVM_ARM_VCPU_POWER_OFF` + PSCI CPU_ON・start / stop を実装済み。
//! - デバイスモデル（OS 非依存・`unsafe` なし）: `virtio_mmio`・`virtqueue`・`virtio_block`・`virtio_net`・`net_rx_poll`・`uart`（8250 / 16550 互換。COM1 の PIO と MMIO）・
//!   `interrupt`（`InterruptLine`・`QueueNotifyRoute`）・`spi`・`dispatch`（exit のデバイスへの振り分け）・`guest_memory`・`guest_memory_slot`（複数スレッドで共有）。
//! - macOS（TASK-192・MVM-5。`hvf` は macOS かつ aarch64 のみ）: `hvf_abi`・`hvf_loop`・`hvf_lifecycle`・`hvf_smp`・`hvf_device_bus` は OS 非依存のコア。
//! - 共通: `error`（`MicrovmError`。`<CODE>: <message>`。期限切れは `TIMEOUT`。ERR-1）・`exit`（`VcpuExit`）・`stop`（`StopReason`）・`gpa_width`。
//!
//! # 未実装（REPAIR-3。実装済みを装わない）
//! - resamplefd による level の再注入・TAP などの net 実 backend（TASK-75 / TASK-117）・virtio-net の ctrl vq / MQ / オフロード / MRG_RXBUF・backend の到着通知・big-endian ゲスト。
//! - level の virtio SPI は `Unimplemented` で拒否する。
//! - 実機未検証: KVM aarch64（実機前提試験は `kvm_device_arm64_*`。シリアルは SPI 1 の `KVM_IRQ_LINE` で結線済みで、実機確認は #3781）。
//!   macOS は合成ゲストまで実機（macOS 27.2・Apple M4 Max）で確認し、実 Linux ゲストは #3988。TIMEOUT 後のゲスト RAM の回収（`op=hvf.deferred_reclaim`）の実機確認は #4034。
//!   WFI と vtimer の exit は GIC つきでは来ないため `hvf_loop` が `Failed(Unimplemented)` で止める（WFE 系は PC を進めて続行）。残りは各ファイルの「未実装」節。
//!
//! # macOS バックエンド（TASK-192・MVM-5）
//! 対象は `cfg(all(target_os = "macos", target_arch = "aarch64"))`（macOS 15 以降・Apple Silicon。GICv3 の API の版による）。
//! `hvf` は macOS かつ aarch64 のときだけ存在するため、ここでは rustdoc のリンクにしない。FFI は `sys/hvf.rs` の自前宣言で、新しい依存は足さない（MVM-4）。
//!
//! # 組み込む側への注意（REPAIR-5・MVM-4）
//! - 対応は glibc（`target_env = "gnu"`）の LP64 の x86_64・aarch64 だけ。musl などは `ioctl` の `request` の型が
//!   異なるため `Unsupported` で fail-closed する。
//! - `device::VcpuFd::run_once` は初回に `SIGUSR2` へ何もしない handler を入れ、プロセス全体の設定として元へ戻さない
//!   （`KVM_RUN` の期限切れで vCPU スレッドを中断するため）。組み込むプロセスは `SIGUSR2` を他の用途に使わないこと。
//!   既に別の handler や SIG_IGN があるときは上書きせず `FailedPrecondition`（EBUSY）で失敗する。
//!
//! `unsafe` は `src/sys.rs`（Linux）・`src/sys/hvf.rs`（macOS）に限り、crate 全体の `#![deny(unsafe_code)]` と `sys` だけへの `allow` で
//! 機械的に担保する（REPAIR-9・TASK-74.5）。rust-vmm 系クレートへの依存は禁止（MVM-4・.claude/rules/dependency-policy.md）。

#![deny(unsafe_code)]

pub mod arm64_layout;
pub mod boot_arm64;
pub mod boot_x86;
pub mod cpuid_x86;
#[cfg(target_os = "linux")]
pub mod device;
#[cfg(target_os = "linux")]
pub mod dirty_log;
pub mod dispatch;
pub mod error;
pub mod esr;
pub mod exit;
pub mod fdt;
pub mod gpa_width;
pub mod guest_memory;
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub mod guest_memory_slot;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub mod hvf;
pub mod hvf_abi;
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
mod hvf_device_bus;
pub mod hvf_lifecycle;
pub mod hvf_loop;
pub mod hvf_smp;
pub mod interrupt;
#[cfg(target_os = "linux")]
pub mod irq;
pub mod lapic_x86;
#[cfg(target_os = "linux")]
pub mod memslot_flags;
#[cfg(target_os = "linux")]
pub mod microvm;
pub mod mmio_abort;
pub mod mptable_x86;
pub mod net_rx_poll;
pub mod psci;
pub mod smp_x86;
pub mod spi;
pub mod stop;
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod sys;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[allow(unsafe_code)]
#[path = "sys/hvf.rs"]
mod sys;
pub mod sysreg_os_lock;
pub mod uart;
pub mod virtio_block;
pub mod virtio_mmio;
pub mod virtio_net;
pub mod virtqueue;
