//! macOS（Hypervisor.framework）の microVM 構成体 `HvfMicroVm`（TASK-192.15・MVM-5・MVM-1・MVM-4）。
//!
//! 役割: GIC つきの VM（`VmWithGic`）・ゲスト RAM（`HvfGuestRam`）・Image / initrd / FDT の配置（`boot_arm64::load_arm64`）・
//! virtio-mmio と SPI 注入（`GicSpiLine`）・vCPU スレッド（`VcpuThread`）を 1 つにまとめ、vCPU 0 を起動レジスタ込みで走らせる。
//! Linux の `microvm::MicroVm::assemble` の対応物。呼び出し元は plugin-microvm。
//!
//! # 組み立ての順序（[`HvfMicroVm::assemble`]）
//! 1. 構成値の検査（資源を作る前）: `hvf_abi::check_assemble_input`・`Arm64Layout::validate`・既定の IPA 幅
//!    （`hv_vm_config_get_default_ipa_size`）に対する最上位 GPA の照合（`crate::gpa_width`）・`config.serial` と `layout.serial` の突き合わせ・
//!    virtio + シリアルが MMIO 表の上限（`MAX_BUS_DEVICES`）を超える構成の拒否・vcpus が 1 以上 `HVF_MAX_VCPUS`（32）以下で `layout.vcpus` と一致すること。
//! 2. VM + GIC（`VmWithGic::create`。GIC の配置違反は VM を作る前に拒否される）。
//! 3. ゲスト RAM の登録（`HvfGuestRam::register_shared`。対応付けが `Arc<HvVm>` を保持する）。
//! 4. Image・initrd・FDT の配置（`load_arm64`。Image ヘッダの検証はここ）。
//! 5. virtio-mmio のデバイス群を `ExitDispatcher` に登録し、各割り込みを `GicSpiLine` に結ぶ（block → net → シリアルの順。シリアルは
//!    `layout.serial` があるときだけで、THRE 割り込みは level の SPI）。線の注入方式が FDT の trigger と一致するかを照合し
//!    （不一致は `InvalidArgument`）、`InterruptACK` の後処理（level 扱いの deassert / resample）の route を `MmioHandler` へ結ぶ。
//! 6. vCPU スレッドの作成: vCPU 0 を `spawn_gated`、続けて AP（1..N）を `spawn_parked_ap` で作る（全作成は start より前。途中の失敗は
//!    作成済みの全台を `stop_all` で回収してから返す）。AP は `MPIDR_EL1` に `arm64_vcpu_mpidr_affinity(n)` を書いて照合し、起動要求まで
//!    parked で待つ（CPU_ON は `hvf_smp::HvfPowerControl` が entry を検査して AP のメールボックスへ積む。`HvfPowerControl` は空のスロットで
//!    作り、AP の spawn ごとに `attach` で結ぶ）。vCPU 0 の `setup` は X0 = FDT の GPA・X1〜X3 = 0・PC = カーネルのエントリ・CPSR = `0x3c5`・
//!    MPIDR_EL1 = FDT の `cpu@0` の `reg` を書いて読み戻し照合する。`SCTLR_EL1` は書かず、既定値で MMU・D-cache が off（M = 0・C = 0）で
//!    あることだけを確かめる（違反は `FailedPrecondition`）。
//!
//! # 失敗時の解放
//! 途中で失敗したら、作成済みの資源をローカル変数の逆順 drop で解放する（RAM の unmap → munmap → VM の destroy。VM の破棄は必ず unmap の後）。
//! 同じプロセスで再び `assemble` できる。残余: `setup` の失敗で `spawn` が `Err` になった直後は、vCPU スレッドの終了処理中に VM の `Arc` が
//! 一瞬残りうるため、その間の再 assemble は `FailedPrecondition` になりうる（`spawn` より前の失敗では起きない）。
//!
//! # start / stop（TASK-192.16・MVM-5・MVM-1・REPAIR-5）
//! - `assemble` は vCPU 0 の起動レジスタまで書き、ゲストは走らせない（start gate）。[`HvfMicroVm::start`] がゲートを開いて
//!   [`RunningHvfMicroVm`] を返し、[`RunningHvfMicroVm::stop`] が期限（0 超 60 秒以下。Linux の `STOP_DEADLINE_MAX` と同じ）つきで止める。
//!   start しないまま drop すると、ゲストは一度も走らずに終わる。
//! - 終了理由は Linux と共有の `StopReason`（`stop` の `Requested`、PSCI の SYSTEM_OFF・SYSTEM_RESET は `GuestShutdown`、未対応・未知の exit は
//!   fail-closed の `Failed(Unimplemented / Internal)`）で、[`HvfStopReport`] に載せる。WFI・vtimer の exit は GIC つきでは来ず、来たら `Failed(Unimplemented)`。
//!
//! ## 解放順序（`hvf_lifecycle::stop_and_release`。stop と drop が同じ手順を通る。drop の期限は 5 秒）
//! 1. 停止要求 → kick（`hv_vcpus_exit` と parked の AP の通知。待つ間も 10 ms ごとに打ち直す）→ vCPU スレッドが実行ループを抜ける。
//!    続けて virtio-net の受信ポーラー `hvf-net-rx` を止める（期限は vCPU と共有で下限 100ms。`hvf_lifecycle::StopWithAux`）。止まりを
//!    確かめられなければ RAM をリークする（fail-closed）。ポーラーの失敗は `VmShutdown` で全 vCPU を止める。
//! 2. owning thread が自分の vCPU を `hv_vcpu_destroy` し（vCPU はスレッドに束縛され、他スレッドからは破棄できない）、捕捉していた
//!    `Arc<VmWithGic>` を落として報告を送る。報告は N 台すべてが破棄済みのときだけ `Ok`（`stop_all`）。
//! 3. 報告が `Ok` のときだけ、デバイス → ゲスト RAM（`hv_vm_unmap` に成功したら munmap。失敗ならリーク）→ VM（最後の `Arc` の drop が
//!    `hv_vm_destroy`）の順で解放する。ゲスト RAM は `GuestMemorySlot` が持ち、vCPU の停止を確かめた後に `take_within` で期限つきに取り出す。
//!    vCPU スレッドは `ExitHandlers::guest_memory` と virtio-block の route 越しにスロットの clone を持ち、停止の途中でブロック I/O を処理して
//!    いた vCPU の `with_memory_mut` は固定の RELEASED エラー（`Internal`）になって `Failed(Internal)` で終わる（fail-closed）。route 内で lock を
//!    持つ vCPU が応答しなくても、stop は停止待ちの期限で戻り（確かめられなければ RAM をリーク）、RAM の取得も期限つき（REPAIR-5）。
//!    残余: route はバックエンド I/O の間 RAM の lock を持つ（見直しは TASK-75 / TASK-117。REPAIR-3）。lock の毒化時は中身を解放せずリークする。
//!    `assemble` が vCPU スレッドを作った後に失敗した場合は、全台を止めた後に assemble のスレッドでスロットを取り出して手放す。
//!
//! ## 期限切れ（`TIMEOUT`）のとき
//! 解放はデバイスの手放しと、親が持つ RAM のスロット・VM の参照の手放しに留める（`ReleaseMemory::detach`。ゲストがまだ書けうるメモリを
//! 解放しない fail-closed）。切り離したスレッドが後で自力で終わると、`hvf_lifecycle::drop_vcpu_thread_state` の順（vCPU の破棄 → デバイスの参照
//! → スロット → VM）で最後の `Arc` が落ち、`hv_vm_unmap` → munmap → `hv_vm_destroy` が走って「1 プロセス 1 VM」の占有が戻る。それまでは何も
//! 解放されず、再 assemble は `FailedPrecondition`。`hv_vm_unmap` の失敗は backing をリークし、`op=hvf.vm_unmap` の行で記録する（件数は停止の
//! 集約行の ` vm_unmap_failures=` にも載る）。回収の成功は行 `op=hvf.deferred_reclaim`（通常の `stop` では出ない）で示す。回収されない経路:
//! `release_devices` の失敗と RAM の取得失敗（`take_within` の期限切れ・毒化）は、プロセスの終了まで残る（plugin-microvm による再起動）。
//! 巻き戻り（panic）時の drop 順は保証しない。
//!
//! ## 設計判断（Apple の記述との関係）
//! `hv_gic_create` のドキュメントは、vCPU が走り出すとトポロジーは確定するとみなされること、vCPU を破棄するのは VM を teardown するときだけに
//! すること、の 2 点を述べる。本 crate は 1 プロセス 1 VM で pause・vCPU の再作成・hot-unplug を持たないため、停止は常に VM の teardown そのもので、
//! owning thread が vCPU を破棄し同じ teardown の中で unmap → `hv_vm_destroy` まで進めることは矛盾しない。`VmWithGic::mark_teardown` が
//! 破棄の直前に立つ印で、以後の vCPU 作成は `FailedPrecondition`。
//! - 採らない案 1「`hv_vcpu_destroy` を呼ばず `hv_vm_destroy` に任せる」: vCPU が残ったままの成功が文書に無く、失敗（`HV_BUSY` 等）すると
//!   `VM_EXISTS` が立ったままになり、同じプロセスで二度と VM を作れない。
//! - 採らない案 2「vCPU スレッドで `hv_vm_destroy` まで行う」: 通常の停止と assemble の失敗経路では採らない（停止を呼んだスレッドで行う）。
//!   期限切れの経路に限って、切り離したスレッドの終了時の回収として採る。
//!
//! # 範囲外（REPAIR-3）
//! - virtio-block・virtio-net の QueueNotify と受信ポーラー（`net_rx_poll`）は結線済み。全体の追跡は #3908。
//!   実カーネルの block-read は `tests/hvf_kernel_boot.rs` で、ACK の後処理の結果は [`HvfMicroVm::interrupt_ack_counts`] で読む。
//! - 未実装: シリアルの入力（RX）、`NetDeviceConfig`（Linux 限定）との共通化、構造化ログ（crate にログ基盤が無い）。SMP の残余は `hvf_smp` の「未実装・逸脱」。
//! - 書いた範囲の PoC までの clean と I-cache 無効化の要否（合成 Image は無しで起動した）。
//! - Image の署名・digest の検証は本層の責務ではない（plugin-microvm 側。PLUG-11）。構成値・パスはエラーに載せない（ERR-1）。
//!
//! `unsafe` は持たない（crate の `#![deny(unsafe_code)]` で担保）。

use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::arm64_layout::{
    ARM64_BOOT_CPU_MPIDR, ARM64_SERIAL_BASE, ARM64_SERIAL_SIZE, Arm64Layout, MmioRegion,
};
use crate::boot_arm64::{ArmBootReadback, LoadedArm64, check_boot_readback, load_arm64};
use crate::dispatch::{DeviceId, ExitDispatcher};
use crate::error::{MicrovmError, MicrovmErrorCode};
use crate::guest_memory::GuestAddress;
use crate::guest_memory_slot::GuestMemorySlot;
use crate::hvf::gic::{GicSpiLine, VmWithGic};
use crate::hvf::hvc::HvcHandler;
use crate::hvf::memory::{HvfGuestRam, RegisteredHvfRam};
use crate::hvf::mmio::MmioHandler;
use crate::hvf::vcpu::{ExitHandlers, VcpuSet, VcpuThread, VcpuThreadConfig};
use crate::hvf_abi::{HvReg, HvSysReg, HvfAssembleInput, check_assemble_input};
use crate::hvf_device_bus::HvfDeviceBus;
use crate::hvf_lifecycle::{
    DROP_STOP_DEADLINE, HvfStopReport, Resources, StopWithAux, VcpuStopper, stop_and_release,
};
use crate::hvf_loop::log_line;
use crate::hvf_smp::{ApMailbox, HvfPowerControl};
use crate::interrupt::{InterruptAckCounts, InterruptAckTally};
use crate::net_rx_poll::{NET_RX_POLL_INTERVAL, NetRxPollerHandle, spawn_net_rx_poller};
use crate::psci::PsciCpus;
use crate::stop::UnmapTally;
use crate::uart::SerialConsole;
use crate::virtio_block::BlockBackend;
use crate::virtio_mmio::QueueNotifyTally;
use crate::virtio_net::NetBackend;

fn internal(msg: &'static str) -> MicrovmError {
    MicrovmError::new(MicrovmErrorCode::Internal, msg)
}

/// virtio-net 1 台分の構成（`microvm::NetDeviceConfig` は Linux 限定のため macOS 側に持つ。共通化は REPAIR-3）。
#[derive(Debug)]
pub struct HvfNetDeviceConfig<N> {
    /// ホスト側の backend。
    pub backend: N,
    /// ゲストへ見せる MAC アドレス。
    pub mac: [u8; 6],
}

/// [`HvfMicroVm::assemble`] の構成。値は非信頼入力として `assemble` が上限を検査する。
#[derive(Debug)]
pub struct HvfMicroVmConfig<B, N> {
    /// ゲストの物理アドレス配置（vCPU 数・RAM の大きさ・virtio-mmio の個数）。
    pub layout: Arm64Layout,
    /// vCPU 数（1 以上 `HVF_MAX_VCPUS` 以下）。`layout.vcpus`（FDT の `cpu@N` の個数）と一致すること（#3884）。
    pub vcpus: u32,
    /// カーネル Image（arm64 Linux Image 形式）。
    pub kernel: Vec<u8>,
    /// initrd。
    pub initrd: Option<Vec<u8>>,
    /// カーネル cmdline（FDT の `chosen/bootargs`）。
    pub cmdline: String,
    /// virtio-block の backend（先に窓を割り当てる）。
    pub block: Vec<B>,
    /// virtio-net（block の後）。
    pub net: Vec<HvfNetDeviceConfig<N>>,
    /// vCPU スレッドの設定。
    pub vcpu: VcpuThreadConfig,
    /// シリアル（ns16550a の MMIO。`HvfMicroVm::serial_console` で出力を得る）を有効にするか（#3882・MVM-5・MVM-1）。
    ///
    /// - `true` で `layout.serial` が `None`: 既定の窓（`ARM64_SERIAL_BASE`・`ARM64_SERIAL_SIZE`）を設定する。
    /// - `true` で `layout.serial` が `Some`: 呼び出し元の窓を使う（大きさ・重なりは `Arm64Layout::validate` が検査）。
    /// - `false` で `layout.serial` が `Some`: `InvalidArgument`（実体の無いデバイスを FDT に載せない）。
    ///
    /// シリアルは virtio と同じ MMIO 表を 1 枠使うため、有効なら virtio は 31 台まで（資源を作る前に検査する）。
    pub serial: bool,
}

/// デバイスの種別。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HvfDeviceKind {
    /// virtio-block。
    Block,
    /// virtio-net。
    Net,
}

/// 登録済みデバイス 1 台の配置（観測用）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct HvfDeviceInfo {
    /// 種別。
    pub kind: HvfDeviceKind,
    /// 同じ種別の中での番号。
    pub index: usize,
    /// MMIO の窓。
    pub window: MmioRegion,
    /// 注入する SPI の INTID（GIC の番号空間。SPI 番号 + 32）。
    pub spi_intid: u32,
    /// dispatcher 上の識別子。
    pub id: DeviceId,
}

/// 本番のバス（virtio の割り込み線は HVF の GIC の SPI）。
type HvfBus<B, N> = HvfDeviceBus<B, N, GicSpiLine>;

impl<B: BlockBackend + Send + 'static, N: NetBackend + Send + 'static>
    HvfDeviceBus<B, N, GicSpiLine>
{
    fn infos(&self) -> Vec<HvfDeviceInfo> {
        let (mut bi, mut ni) = (0usize, 0usize);
        self.summaries()
            .into_iter()
            .map(|s| {
                let (kind, index) = if s.is_net {
                    ni += 1;
                    (HvfDeviceKind::Net, ni - 1)
                } else {
                    bi += 1;
                    (HvfDeviceKind::Block, bi - 1)
                };
                HvfDeviceInfo {
                    kind,
                    index,
                    window: s.window,
                    spi_intid: s.spi_intid,
                    id: s.id,
                }
            })
            .collect()
    }
}

/// デバイス 1 台の `InterruptACK` の後処理の結果の累計（観測専用。[`HvfMicroVm::interrupt_ack_counts`]。#4014・MVM-5）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct HvfInterruptAckCounts {
    /// 対象デバイス（[`HvfDeviceInfo::id`] と同じ）。
    pub id: DeviceId,
    /// 累計の写し。
    pub counts: InterruptAckCounts,
}

/// 組み立て済みの microVM が持つ資源と観測用の値。`Drop` が [`stop_and_release`] を drop 用の期限で呼ぶ（`HvfMicroVm` と
/// `RunningHvfMicroVm` が共有する。モジュール doc の「解放順序」）。資源は `Option`（ゲスト RAM だけは `GuestMemorySlot`）で、`release` が 1 回だけ取り出す。
struct HvfVmParts<B: BlockBackend, N: NetBackend> {
    /// vCPU 0（BSP）と parked の AP（#3884）。
    vcpus: Option<VcpuSet>,
    /// 各 vCPU の `MPIDR_EL1` の読み戻し（生の値。index 順）。
    mpidrs: Vec<u64>,
    devices: Option<HvfBus<B, N>>,
    /// ゲスト RAM の所有。`release` がスロットの clone を渡し、停止確認後に期限つきで取り出す（#4027・#4092）。
    memory: GuestMemorySlot<RegisteredHvfRam<'static>>,
    vm: Option<Arc<VmWithGic>>,
    /// munmap の失敗を数える VM ごとの集約先（`HvVm` と共有。`release` が `Resources` で渡し、集約行の `unmap_failures=` に出す。#4411）。
    unmap: Arc<UnmapTally>,
    /// `hv_vm_unmap` の失敗を数える VM ごとの集約先（`unmap` とは別。`release` が `Resources` で渡し、集約行の
    /// `vm_unmap_failures=` に出す。#4439）。
    vm_unmap: Arc<UnmapTally>,
    /// MMIO exit 経路で捨てた QUEUE_NOTIFY の件数の集約先（`HvfDeviceBus` と共有。`release` が `Resources` で渡し、集約行の ` mmio_ignored=` と報告に同じ値を出す。#4459・#4467）。
    queue_notify: Arc<QueueNotifyTally>,
    /// 受信ポーラー `hvf-net-rx`（virtio-net がある構成の start 以降。`release` が vCPU の後に止める。#4030）。
    net_rx: Option<NetRxPollerHandle>,
    dispatcher: Arc<Mutex<ExitDispatcher>>,
    infos: Vec<HvfDeviceInfo>,
    /// 各デバイスの ACK の後処理の結果の計数（`infos` と同じ順。`devices` を `release` が取り出した後も読める。#4014）。
    ack_tallies: Vec<(DeviceId, Arc<InterruptAckTally>)>,
    /// シリアルの出力ハンドル（`SerialConsole` の clone。fd を持たず、解放順序に影響しない）。
    serial: Option<SerialConsole>,
    layout: Arm64Layout,
    loaded: LoadedArm64,
    boot: ArmBootReadback,
}

impl<B: BlockBackend, N: NetBackend> HvfVmParts<B, N> {
    /// 各デバイスの ACK の後処理の結果の写し（`infos` と同じ順）。
    fn interrupt_ack_counts(&self) -> Vec<HvfInterruptAckCounts> {
        self.ack_tallies
            .iter()
            .map(|(id, t)| HvfInterruptAckCounts {
                id: *id,
                counts: t.snapshot(),
            })
            .collect()
    }

    /// 資源を取り出し、停止と解放を行う。2 回目以降は `FailedPrecondition`。
    fn release(
        &mut self,
        op: &'static str,
        deadline: Duration,
    ) -> Result<HvfStopReport, MicrovmError> {
        // RAM は stop より前に取り出さない（vCPU がバックエンド I/O 中に lock を持つと期限なしで待つため。REPAIR-5・#4092）。
        // スロットの clone を渡し、`stop_and_release` が vCPU の停止を確かめた後に期限つきで取り出す。
        // 停止の期限切れは clone を手放すだけ（RAM は切り離した vCPU スレッドの終了後に回収）、取得の失敗は clone を `forget` してリーク
        // する（fail-closed）ので、この構造体の drop では解放されない。
        let (Some(vcpus), Some(devices), Some(vm)) =
            (self.vcpus.take(), self.devices.take(), self.vm.take())
        else {
            return Err(MicrovmError::new(
                MicrovmErrorCode::FailedPrecondition,
                "microvm resources are already released",
            ));
        };
        // 受信ポーラーは vCPU の後に止め、止まりを確かめるまで RAM を解放しない（#4030）。
        stop_and_release(
            op,
            StopWithAux {
                vcpus,
                aux: self.net_rx.take(),
            },
            deadline,
            Resources {
                devices,
                memory: self.memory.clone(),
                vm,
                unmap: Arc::clone(&self.unmap),
                vm_unmap: Arc::clone(&self.vm_unmap),
                mmio: Arc::clone(&self.queue_notify),
            },
        )
    }

    fn read_guest(&self, addr: u64, buf: &mut [u8]) -> Result<(), MicrovmError> {
        self.memory
            .with_memory(|m| m.read_at(GuestAddress::new(addr), buf))
    }

    fn is_finished(&self) -> bool {
        self.vcpus.as_ref().is_none_or(VcpuSet::is_finished)
    }
}

impl<B: BlockBackend, N: NetBackend> Drop for HvfVmParts<B, N> {
    /// stop を経ない drop も同じ手順を期限つき（[`DROP_STOP_DEADLINE`]）で行う。期限切れは `level=error` で記録される。
    fn drop(&mut self) {
        if self.vcpus.is_some() {
            let _ = self.release("hvf.microvm.drop", DROP_STOP_DEADLINE);
        }
    }
}

impl<B: BlockBackend, N: NetBackend> std::fmt::Debug for HvfVmParts<B, N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HvfVmParts")
            .field("layout", &self.layout)
            .field("loaded", &self.loaded)
            .field("boot", &self.boot)
            .finish_non_exhaustive()
    }
}

/// 組み立て済みで、まだ start していない macOS microVM（ゲストは走っていない）。
/// [`Self::start`] で [`RunningHvfMicroVm`] になる。start しないまま drop してもゲストは走らず、資源を解放する。
pub struct HvfMicroVm<B: BlockBackend, N: NetBackend> {
    parts: HvfVmParts<B, N>,
}

impl<B: BlockBackend, N: NetBackend> std::fmt::Debug for HvfMicroVm<B, N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HvfMicroVm")
            .field("parts", &self.parts)
            .finish_non_exhaustive()
    }
}

impl<B: BlockBackend + Send + 'static, N: NetBackend + Send + 'static> HvfMicroVm<B, N> {
    /// 構成を検証し、VM・GIC・RAM・カーネル・デバイス・vCPU 0 を組み立てる（順序と失敗時の解放はモジュール doc）。
    ///
    /// 戻った時点で vCPU 0 は起動レジスタを書かれて待機中で、ゲストはまだ走らない（[`Self::start`] が走らせる）。
    pub fn assemble(config: HvfMicroVmConfig<B, N>) -> Result<Self, MicrovmError> {
        let HvfMicroVmConfig {
            layout,
            vcpus,
            kernel,
            initrd,
            cmdline,
            block,
            net,
            vcpu,
            serial,
        } = config;
        // serial = true で窓が無ければ既定の窓を入れる。検査順序を崩さないよう validate() は呼ばず直接代入する。
        let mut layout = layout;
        if serial && layout.serial.is_none() {
            layout.serial = Some(MmioRegion::new(ARM64_SERIAL_BASE, ARM64_SERIAL_SIZE));
        }
        check_assemble_input(&HvfAssembleInput {
            vcpus,
            layout_vcpus: layout.vcpus,
            ram_size: layout.ram.size,
            layout_virtio_count: layout.virtio_mmio_count,
            device_count: block.len().saturating_add(net.len()),
            serial,
            layout_serial: layout.serial.is_some(),
            image_len: kernel.len() as u64,
            initrd_len: initrd.as_ref().map(|i| i.len() as u64),
            cmdline_len: cmdline.len(),
        })?;
        layout.validate()?;
        // 実行時の既定 IPA 幅と最上位 GPA の照合（#4227・MVM-5）。VM を作る前に拒否する（`hv_vm_create(NULL)` の幅）。
        let ipa_bits = crate::gpa_width::hvf_ipa_bits(crate::sys::default_ipa_bits()?)?;
        crate::gpa_width::check_gpa_fits(
            ipa_bits,
            layout.max_region_end()?,
            crate::gpa_width::GpaWidthSource::HvfDefaultIpa,
        )?;

        // 以降はローカル変数の逆順 drop が解放順になる（宣言順: vm → memory → bus。drop は bus → memory → vm）。
        let vm = Arc::new(VmWithGic::create(&layout)?);
        let mut memory = HvfGuestRam::new(layout.ram.size)?.register_shared(
            &vm,
            layout.ram.base,
            layout.ipa_limit,
        )?;
        let (loaded, state) =
            load_arm64(&mut memory, &kernel, initrd.as_deref(), &cmdline, &layout)?;
        // 以降の失敗経路は、スロットを取り出してから返す（`abort_after_spawn`）。vCPU スレッドが route 越しに最後の `Arc` を
        // 持って unmap と `hv_vm_destroy` を担う形（採らない案 2）にしないため。
        let memory = GuestMemorySlot::new(memory);
        let devices = HvfDeviceBus::new(
            &layout,
            block,
            net.into_iter().map(|c| (c.backend, c.mac)).collect(),
            |i| vm.spi_line(&layout, i),
            || {
                let line = vm.serial_line(&layout)?;
                let intid = line.intid();
                Ok((line, intid))
            },
        )?;
        let queue_routes = devices.queue_notify_routes(&memory);

        let psci = Arc::new(PsciCpus::new(layout.vcpus)?);
        let power = Arc::new(HvfPowerControl::new(
            layout.vcpus,
            layout.ram.base.raw(),
            layout.ram.size,
        ));
        let ap_config = vcpu.clone();
        let readback: Arc<OnceLock<ArmBootReadback>> = Arc::new(OnceLock::new());
        let slot = Arc::clone(&readback);
        let handle = VcpuThread::spawn_gated(
            Arc::clone(&vm),
            move |v| {
                let regs = [(0u8, state.x0), (1, state.x1), (2, state.x2), (3, state.x3)];
                for (n, value) in regs {
                    let reg = HvReg::x(n).ok_or_else(|| internal("invalid general register"))?;
                    v.set_reg(reg, value)?;
                }
                v.set_reg(HvReg::PC, state.pc)?;
                v.set_reg(HvReg::CPSR, state.cpsr)?;
                v.set_sys_reg(HvSysReg::MPIDR_EL1, u64::from(ARM64_BOOT_CPU_MPIDR))?;
                let got = ArmBootReadback {
                    x0: v.get_reg(
                        HvReg::x(0).ok_or_else(|| internal("invalid general register"))?,
                    )?,
                    pc: v.get_reg(HvReg::PC)?,
                    cpsr: v.get_reg(HvReg::CPSR)?,
                    mpidr: v.get_sys_reg(HvSysReg::MPIDR_EL1)?,
                    // SCTLR_EL1 は書かない（既定値で M = 0・C = 0 を満たすかを確かめるだけ）。
                    sctlr: v.get_sys_reg(HvSysReg::SCTLR_EL1)?,
                };
                check_boot_readback(&state, &got)?;
                slot.set(got)
                    .map_err(|_| internal("boot readback was recorded twice"))
            },
            ExitHandlers {
                mmio: MmioHandler::with_shared_dispatcher(Arc::clone(devices.dispatcher()))
                    .with_ack_routes(devices.ack_routes())
                    .with_ack_tallies(devices.ack_tallies())
                    .with_queue_notify_routes(queue_routes.clone())
                    .with_observer(vcpu.observer.clone()),
                hvc: HvcHandler::with_cpus(Arc::clone(&psci), power.clone(), 0)?,
                // 期限切れで切り離した後の回収を、このスレッドの終了に任せる（#4032。全 vCPU が持つ）。
                guest_memory: Some(memory.clone()),
            },
            vcpu,
        )?;
        let mut vcpu_set = VcpuSet::new(handle);
        let boot = match readback.get() {
            Some(b) => *b,
            None => {
                // 想定外（setup は成功で戻った）。ゲートを開けずに止める（ゲストは走らない）。
                abort_after_spawn(vcpu_set, &memory);
                return Err(internal("boot readback was not recorded"));
            }
        };
        // AP（vCPU 1..N）を parked で作る。途中で失敗したら、作成済みの全台を回収してから返す（残りの資源は逆順 drop）。
        let mut mpidrs = vec![boot.mpidr];
        for index in 1..layout.vcpus {
            let mailbox = Arc::new(ApMailbox::new());
            let spawned =
                HvcHandler::with_cpus(Arc::clone(&psci), power.clone(), index).and_then(|hvc| {
                    let handlers = ExitHandlers {
                        mmio: MmioHandler::with_shared_dispatcher(Arc::clone(devices.dispatcher()))
                            .with_ack_routes(devices.ack_routes())
                            .with_ack_tallies(devices.ack_tallies())
                            .with_queue_notify_routes(queue_routes.clone())
                            .with_observer(ap_config.observer.clone()),
                        hvc,
                        guest_memory: Some(memory.clone()),
                    };
                    VcpuThread::spawn_parked_ap(
                        Arc::clone(&vm),
                        index,
                        handlers,
                        Arc::clone(&mailbox),
                        Arc::clone(&psci),
                        &ap_config,
                    )
                });
            match spawned {
                Ok((ap, raw)) => {
                    vcpu_set.push_ap(ap);
                    mpidrs.push(raw);
                    // AP が起きてから結ぶ。結べなければ（不変条件違反）全台を回収して返す。
                    if let Err(e) = power.attach(index, mailbox) {
                        abort_after_spawn(vcpu_set, &memory);
                        return Err(e);
                    }
                }
                Err(e) => {
                    abort_after_spawn(vcpu_set, &memory);
                    return Err(e);
                }
            }
        }
        let dispatcher = Arc::clone(devices.dispatcher());
        let infos = devices.infos();
        let ack_tallies = devices.ack_tallies();
        let serial = devices.serial_console();
        let queue_notify = devices.queue_notify_tally();
        Ok(HvfMicroVm {
            parts: HvfVmParts {
                vcpus: Some(vcpu_set),
                mpidrs,
                devices: Some(devices),
                memory,
                unmap: vm.vm().unmap_tally(),
                vm_unmap: vm.vm().vm_unmap_tally(),
                queue_notify,
                vm: Some(vm),
                net_rx: None,
                dispatcher,
                infos,
                ack_tallies,
                serial,
                layout,
                loaded,
                boot,
            },
        })
    }
}

/// vCPU スレッドを作った後の失敗経路の後始末（`assemble` 専用）。全台を止めてから、ゲスト RAM を assemble のスレッドで取り出して
/// drop する。ゲートを開けていないのでゲストは 1 命令も走っておらず、drop は安全。`stop` が期限切れでも RAM は取り出して
/// ここで手放す（vCPU スレッドが route 越しに最後の `Arc` を持って unmap を行う形にしない。#4028）。
fn abort_after_spawn(vcpu_set: VcpuSet, memory: &GuestMemorySlot<RegisteredHvfRam<'static>>) {
    let _ = vcpu_set.stop(DROP_STOP_DEADLINE);
    // 全台停止済みなので lock は空いている。取得は期限つきで、失敗時は中身をリークする（fail-closed）。
    let _ = memory.take_within(DROP_STOP_DEADLINE);
}

impl<B: BlockBackend + Send + 'static, N: NetBackend + Send + 'static> HvfMicroVm<B, N> {
    /// ゲストを走らせ始める（start gate を開く）。以後の停止は [`RunningHvfMicroVm::stop`] か drop。
    ///
    /// ゲートの待ちは上限つき（`hvf_loop::START_GATE_WAIT`）で、`assemble` から長く放置されたスレッドは走らせずに終わっていることが
    /// ある。その場合も `start` は成功し、終了理由（`Failed(DeadlineExceeded)`）は `stop` の報告に出る。
    pub fn start(self) -> Result<RunningHvfMicroVm<B, N>, MicrovmError> {
        let mut this = self;
        let started = Instant::now();
        if this.parts.vcpus.is_none() {
            return Err(MicrovmError::new(
                MicrovmErrorCode::FailedPrecondition,
                "microvm resources are already released",
            ));
        }
        // 受信ポーラーはゲートを開く前に起動する（ゲストが走る前に結び、start 前の空回りも無い）。起動に失敗したら Err を返し、
        // `this` の drop が期限つきで回収する（ゲートは未開放でゲストは走っていない）。#4030・MVM-5・REPAIR-5。
        if let (Some(devices), Some(vm)) = (&this.parts.devices, &this.parts.vm) {
            let routes = devices.net_rx_poll_routes(&this.parts.memory);
            if !routes.is_empty() {
                this.parts.net_rx = Some(spawn_net_rx_poller(
                    routes,
                    NET_RX_POLL_INTERVAL,
                    vm.shutdown(),
                )?);
            }
        }
        // 開けるのは vCPU 0 の gate だけ。AP は CPU_ON（#3891。メールボックス）まで parked のまま。
        if let Some(v) = &this.parts.vcpus {
            v.open_start();
        }
        log_line(format_args!("level=info op=hvf.microvm.start outcome=ok"));
        Ok(RunningHvfMicroVm {
            parts: this.parts,
            started,
        })
    }

    /// 組み立てに使った配置。
    pub fn layout(&self) -> &Arm64Layout {
        &self.parts.layout
    }

    /// Image・initrd・FDT の配置結果。
    pub fn loaded(&self) -> &LoadedArm64 {
        &self.parts.loaded
    }

    /// vCPU 0 の `setup` で書いて読み戻した起動レジスタ（MPIDR_EL1・SCTLR_EL1 は生の値。記録は #3803）。
    pub fn boot_registers(&self) -> &ArmBootReadback {
        &self.parts.boot
    }

    /// 各 vCPU の `MPIDR_EL1` の読み戻し（生の値。index 順。`[0]` は `boot_registers().mpidr` と同じ。記録は #3803）。
    pub fn vcpu_mpidrs(&self) -> &[u64] {
        &self.parts.mpidrs
    }

    /// 登録済みの virtio デバイスの配置（block → net の順）。シリアルは含まない（`serial_console` を参照）。
    pub fn devices(&self) -> Vec<HvfDeviceInfo> {
        self.parts.infos.clone()
    }

    /// 各デバイスの `InterruptACK` の後処理の結果の累計（block → net の順。#4014・MVM-5。値は観測専用で、判断は #3988）。
    ///
    /// `stop` は self を消費するため、試験は `is_finished()` の後、`stop` の前に読む。走行中や期限切れ後は値が揺れうる。
    pub fn interrupt_ack_counts(&self) -> Vec<HvfInterruptAckCounts> {
        self.parts.interrupt_ack_counts()
    }

    /// シリアルの出力を取り出すハンドル（clone）。`config.serial` が `false` なら `None`（#3882・MVM-5・MVM-1）。
    ///
    /// Linux の `MicroVm::serial_console` と同じ語彙だが、こちらは任意なので `Option`。fd を持たず drop 順序に影響しない。
    /// 中身は非信頼のゲスト出力で、上限は `uart::MAX_OUTPUT_BYTES`。
    pub fn serial_console(&self) -> Option<SerialConsole> {
        self.parts.serial.clone()
    }

    /// MMIO dispatcher の共有ハンドル（vCPU の `MmioHandler` と同じ実体。#3793）。
    pub fn dispatcher(&self) -> &Arc<Mutex<ExitDispatcher>> {
        &self.parts.dispatcher
    }

    /// ゲスト RAM を読む（試験・観測用。参照は外へ出さずコピーして返す）。
    pub fn read_guest(&self, addr: u64, buf: &mut [u8]) -> Result<(), MicrovmError> {
        self.parts.read_guest(addr, buf)
    }

    /// vCPU スレッドが既に終わったか（start 前に終わるのはゲートの期限切れだけ）。
    pub fn is_vcpu_finished(&self) -> bool {
        self.parts.is_finished()
    }
}

/// start 済みの macOS microVM。[`Self::stop`] か drop で止まる（モジュール doc の「解放順序」）。
pub struct RunningHvfMicroVm<B: BlockBackend, N: NetBackend> {
    parts: HvfVmParts<B, N>,
    started: Instant,
}

impl<B: BlockBackend, N: NetBackend> std::fmt::Debug for RunningHvfMicroVm<B, N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunningHvfMicroVm")
            .field("parts", &self.parts)
            .field("finished", &self.parts.is_finished())
            .finish_non_exhaustive()
    }
}

impl<B: BlockBackend, N: NetBackend> RunningHvfMicroVm<B, N> {
    /// 停止を要求し、`deadline`（0 超 60 秒以下。範囲外は `InvalidArgument`）まで待って資源を解放する。
    ///
    /// ゲスト起因で既に終わっていたときはその理由（`GuestShutdown`・`Failed(..)`）を返す。期限切れは `TIMEOUT`
    /// （`DeadlineExceeded`）で、ゲスト RAM を解放せずリークする（残る資源と回収の方法はモジュール doc）。
    pub fn stop(mut self, deadline: Duration) -> Result<HvfStopReport, MicrovmError> {
        let result = self.parts.release("hvf.microvm.stop", deadline);
        log_line(format_args!(
            "level=info op=hvf.microvm.lifetime elapsed_us={}",
            self.started.elapsed().as_micros()
        ));
        result
    }

    /// vCPU スレッドが既に終わったか（ゲスト起因の終了を含む）。
    pub fn is_finished(&self) -> bool {
        self.parts.is_finished()
    }

    /// 組み立てに使った配置。
    pub fn layout(&self) -> &Arm64Layout {
        &self.parts.layout
    }

    /// Image・initrd・FDT の配置結果。
    pub fn loaded(&self) -> &LoadedArm64 {
        &self.parts.loaded
    }

    /// vCPU 0 の起動レジスタの読み戻し値。
    pub fn boot_registers(&self) -> &ArmBootReadback {
        &self.parts.boot
    }

    /// 各 vCPU の `MPIDR_EL1` の読み戻し（生の値。index 順）。
    pub fn vcpu_mpidrs(&self) -> &[u64] {
        &self.parts.mpidrs
    }

    /// 登録済みデバイスの配置（block → net の順）。
    pub fn devices(&self) -> Vec<HvfDeviceInfo> {
        self.parts.infos.clone()
    }

    /// 各デバイスの `InterruptACK` の後処理の結果の累計（block → net の順。#4014・MVM-5。値は観測専用で、判断は #3988）。
    ///
    /// `stop` は self を消費するため、試験は `is_finished()` の後、`stop` の前に読む。走行中や期限切れ後は値が揺れうる。
    pub fn interrupt_ack_counts(&self) -> Vec<HvfInterruptAckCounts> {
        self.parts.interrupt_ack_counts()
    }

    /// シリアルの出力を取り出すハンドル（clone）。`config.serial` が `false` なら `None`（#3882）。
    pub fn serial_console(&self) -> Option<SerialConsole> {
        self.parts.serial.clone()
    }

    /// MMIO dispatcher の共有ハンドル。
    pub fn dispatcher(&self) -> &Arc<Mutex<ExitDispatcher>> {
        &self.parts.dispatcher
    }

    /// ゲスト RAM を読む（試験・観測用。コピーして返す）。
    pub fn read_guest(&self, addr: u64, buf: &mut [u8]) -> Result<(), MicrovmError> {
        self.parts.read_guest(addr, buf)
    }
}
