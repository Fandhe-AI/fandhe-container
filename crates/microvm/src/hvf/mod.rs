//! macOS（Apple Silicon）の Hypervisor.framework バックエンドの入口（TASK-192.1・MVM-5・MVM-4）。
//!
//! `sys`（`src/sys/hvf.rs`）の安全な型を再公開するだけで、`unsafe` を持たない。結合試験（`tests/hvf_device.rs`）と後続の子モジュール
//! （vCPU・GIC・ゲスト RAM = `memory`・GIC の作成順序 = `gic`・SPI の注入 = `gic::GicSpiLine`）がここへ追記する。
//! 引数の検査と戻り値の写像は OS 非依存の `crate::hvf_abi`。
//! TASK-192.16: microVM の start / stop と解放順序（`microvm::{HvfMicroVm, RunningHvfMicroVm}`）。
//! TASK-192.9: vCPU 専用スレッド（`vcpu`）と exit ごとの処理（`mmio`・`hvc`・`sysreg` の OS Lock）。ループ本体は OS 非依存の `crate::hvf_loop`。

pub use crate::sys::{GicApi, GuestMapping, HostMapping, HvVcpu, HvVm, VcpuCanceller};

pub mod memory;
pub use memory::{HvfGuestRam, RegisteredHvfRam};

// TASK-192.9: vCPU 専用スレッドと実行ループの外殻（論理は OS 非依存の `crate::hvf_loop`）。
// exit ごとの処理は `mmio`・`hvc`（`crate::psci`）で実装済み。WFI / vtimer の exit は処理を持たず fail-closed。残る制限は各ファイルの「未実装」節を参照。
pub mod hvc;
pub mod mmio;
pub mod sysreg;
pub mod vcpu;
pub use vcpu::{ExitHandlers, VcpuHandle, VcpuThread, VcpuThreadConfig};
pub mod gic;
pub use gic::{GicSerialLine, GicSpiLine, HvfGic, VmWithGic};

// TASK-192.15: microVM 構成体（VM・GIC・ゲスト RAM・virtio-mmio・vCPU 0 の起動レジスタの組み立て）。
pub mod microvm;
pub use microvm::{
    HvfDeviceInfo, HvfDeviceKind, HvfInterruptAckCounts, HvfMicroVm, HvfMicroVmConfig,
    HvfNetDeviceConfig, RunningHvfMicroVm,
};
// TASK-192.16: start / stop と解放順序（OS 非依存コアは `crate::hvf_lifecycle`）。
pub use crate::hvf_lifecycle::HvfStopReport;
