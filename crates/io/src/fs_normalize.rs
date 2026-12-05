//! FS 正規化層の雛形: 大文字小文字だけで衝突するゲスト相対パスの検出（TASK-19.1・IO-5）。
//!
//! # 役割と呼び出し文脈
//! APFS（macOS）・NTFS（Windows）は既定で大文字小文字を区別せず、ゲスト（ext4）は区別するため、`Foo.txt` と `foo.txt` を
//! 別ファイルとして作ると後から作った方が先の内容を黙って上書きする（データ損失）。本モジュールはその組み合わせを
//! **ゲスト側で検出**して構造化エラーを返す純粋関数・小さな状態型を提供する。呼び出し元は
//! [`crate::guest_files::GuestFileCreator::create_file`]（TASK-19.2。ワイヤー上の作成要求は `file_serve` 経由）。
//!
//! # 衝突判定
//! - 単位: パスの各プレフィックス（祖先・末端）ごと。[`CaseCollisionSet`] は木（親ノード＋畳み込み済みコンポーネント）で、
//!   同じ親の下で畳み込み結果が同じなのに元の表記が異なるものを衝突とする（`a` と `A/b` のような深さ違いも検出）
//! - 非衝突: 大文字小文字まで一致するファイル `a` とディレクトリ `a`（`a/b`）。ゲスト自身でも EEXIST / ENOTDIR になる種別の不一致
//! - 大文字小文字の畳み込み（REPAIR-3）: 各文字へ lower → upper → lower（`fold_component`）。Unicode case folding の近似で、
//!   APFS の `casefold` 表・NTFS の upcase table との厳密な一致は主張しない。見逃し（黙った上書き）より過検出（ゲストに見える
//!   エラー）を選ぶため、`ß` は `"SS"`/`"ss"` と衝突する
//! - NFC / NFD（TASK-21.1）: 名前は書き換えず、同じ親の下で正準等価（NFD が一致）な別表記も大文字小文字と同じく `ALREADY_EXISTS`
//!   （ext4 は `é`（U+00E9）と `e` + U+0301 を別ファイルにできるが APFS は区別しない）。キーは `NFD → 大文字小文字の畳み込み → NFD`。
//!   互換分解（NFKC/NFKD）は扱わず `①` と `1` は衝突しないが、畳み込みで展開される合字（`ﬁ` → `FI`）は `fi` と同一視される。
//!   表は Unicode 17.0.0（正準分解は版が上がっても変わらない）。3 OS で同じ検出。方針は `docs/design/fs-normalization.md`（TASK-21.2）
//!
//! # 入力が `&str` である理由と検証の位置づけ
//! - 入力はワイヤー上のゲスト（Linux）側 `/` 区切り相対パスで、ホストのパスではない。`std::path::Path` はホストの区切り文字
//!   （Windows は `\`）に従いゲスト表現を誤解釈するため使わない（coding-rust.md の `PathBuf` / `Path::join` 規約はホストのパス用）
//! - `validate_guest_relative_path` は先頭 `/`・`.`・`..`・空コンポーネント・NUL を `guest_path::check_rules`（`STRUCTURAL`）で拒否する
//!   （禁止文字と長さ上限は、ホストの実在名も索引に入れるため意図して当てない。REPAIR-1）。表記ゆれ（`a//B` と `a/b`）で
//!   衝突検出をすり抜けさせないための入力正規化で、パストラバーサル防止ではない（rootfs への閉じ込めは `guest_files` の責務）
//!
//! # パス長検証（TASK-20.1・IO-5・WIN-4）
//! - [`measure_host_path_length`] / [`check_host_path_length`]: ホストの結合後フルパス（`&Path`）が `MAX_PATH`（260）を超えると
//!   Windows ホストで失敗しうるため事前検出する（IO-5「260 文字超は警告またはエラーを明示返却」）。単位は UTF-16 コード単位
//!   （非 UTF-8 は過小計数を避けバイト長を上界とする）。260 は許容・261 以上は超過で、終端 NUL を含む Win32 の実効 259 は
//!   再解釈しない。長さ検証のみで閉じ込めの防御ではない。WIN-4 のフラグと Developer Mode 前提は [`check_host_path_length`] の doc（TASK-20.2）
//! - 未実装（REPAIR-3）: `\\?\` 長パス・`LongPathsEnabled`、コンポーネント単位の 255 制限
//!
//! # 既知の限界
//! - Windows（Win32）固有の名前の同一視（末尾の `.` / 空白・8.3 短縮名・`CON` 等の予約名）は、spec（IO-5・WIN-4）が求めず、
//!   WSL2 での発生が実機で未確認で、3 OS 一律に拒否すると `aux.c` 等まで拒否するため、いまは検出しない（オーナー判断。
//!   観測は #379〔TASK-68.h1〕、再検討の条件は `docs/design/fs-normalization.md`）
//! - 削除・リネームは追跡しない（登録は追加のみで、`Foo` を削除してから `foo` を作る等も衝突として報告する。過検出側）
//! - 非 UTF-8 ファイル名・実際の case folding 表との厳密な一致 → TASK-21 以降

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::path::Path;

use crate::error::{IoError, IoErrorCode};

/// `quote_for_message` がエラーメッセージへ埋め込む 1 パスあたりの最大文字数
/// （公開定数。呼び出し側がメッセージ全体の見積もりに使えるようにする）。
///
/// ゲスト由来の任意長パスをそのままログ・エラーメッセージへ載せると、巨大な
/// メッセージによる資源浪費（security.md「不安全な設計」観点）につながる
/// ため、char 境界で切り詰める。
pub const MAX_COLLISION_MESSAGE_PATH_CHARS: usize = 128;

/// `quote_for_message` がエスケープ後に 1 パスへ割り当てる最大バイト数（引用符・
/// 切り詰めの `...` を除く）。マルチバイト文字・エスケープ展開（`\u{..}`）を含む
/// 最悪ケースでも、衝突メッセージ（パス 4 つ埋め込み）が
/// [`crate::MAX_IO_ERROR_MESSAGE_BYTES`] に収まり末尾の要素名が失われないようにする
/// （IO-5）。
pub const MAX_COLLISION_MESSAGE_PATH_BYTES: usize = 200;

// 4 パス × (上限 + 引用符 2 + `...` 3) + 固定文言（約 150 バイト）が IoError の上限に
// 収まることを固定する。
const _: () = assert!(
    4 * (MAX_COLLISION_MESSAGE_PATH_BYTES + 5) + 192 <= crate::error::MAX_IO_ERROR_MESSAGE_BYTES
);

/// ホストパスの長さ上限（UTF-16 コード単位。IO-5・WIN-4・TASK-20.1）。
/// この値ちょうどは許容し、超えると [`check_host_path_length`] がエラーにする。
pub const MAX_HOST_PATH_CHARS: usize = 260;

/// ホストパス長の計測結果（将来の警告・詳細情報の拡張に備え真偽値にしない）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostPathLength {
    units: usize,
}

impl HostPathLength {
    /// 計測した UTF-16 コード単位数（非 UTF-8 の非 Windows パスはバイト数の上界）。
    pub fn units(&self) -> usize {
        self.units
    }

    /// 適用した上限（[`MAX_HOST_PATH_CHARS`]）。
    pub fn limit(&self) -> usize {
        MAX_HOST_PATH_CHARS
    }

    /// 上限を超えているか（260 は false・261 は true）。
    pub fn exceeds_limit(&self) -> bool {
        self.units > MAX_HOST_PATH_CHARS
    }
}

/// パスの UTF-16 コード単位数を数える（追加アロケーションなし）。
#[cfg(windows)]
fn utf16_units(path: &Path) -> usize {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str().encode_wide().count()
}

/// 非 Windows: UTF-8 なら UTF-16 換算、非 UTF-8 は過小計数を避けバイト長を上界にする
/// （有効な UTF-8 ではバイト数 >= UTF-16 単位数）。`to_string_lossy` は
/// 不正列を U+FFFD 1 文字へ潰して過小計数になるため使わない。
#[cfg(not(windows))]
fn utf16_units(path: &Path) -> usize {
    let os = path.as_os_str();
    match os.to_str() {
        Some(s) => s.encode_utf16().count(),
        None => os.as_encoded_bytes().len(),
    }
}

/// ホストパスの長さを計測する（失敗しない。呼び出し側は警告として扱える。IO-5）。
///
/// WIN-4 との関係・Developer Mode の前提は [`check_host_path_length`] を参照。
pub fn measure_host_path_length(path: &Path) -> HostPathLength {
    HostPathLength {
        units: utf16_units(path),
    }
}

/// ホストパスが [`MAX_HOST_PATH_CHARS`] 以内か検証する（エラーとして扱う経路。IO-5）。
///
/// 超過時は `IoErrorCode::InvalidArgument`（メッセージに計測値と上限を含み、
/// パスは `quote_for_message` で衛生化・切り詰めて埋め込む）。
///
/// # WIN-4 との関係（TASK-20.2）
/// - `system.wsl_case_sensitive`（WIN-4。NTFS のディレクトリ単位の case-sensitive フラグ）が変えるのは
///   大文字小文字の区別だけで、`MAX_PATH`（260）を緩めない。本関数はフラグの有無にかかわらず同じ閾値
///   （[`MAX_HOST_PATH_CHARS`]）で検証する。WIN-4 の「パス長は 260 文字以内を推奨」は、260 は許容・261 以上は
///   超過とする本関数の閾値に対応する。
/// - io crate はフラグの設定・読み取り・検証をしない。運用手順は `docs/setup/windows.md`（TASK-68・WIN-4）。
/// - [`CaseCollisionSet`] もフラグを観測しないため、フラグを設定したディレクトリでは衝突検出は過検出側に倒れる
///   （モジュール doc の「見逃しより過検出」の方針どおり）。
///
/// # 前提条件: シンボリックリンク（WIN-4）
/// Windows ホストでシンボリックリンクを作成するには、Developer Mode の有効化（またはシンボリックリンク作成特権）が
/// 前提になる。本関数はシンボリックリンクを作成せず、Developer Mode の有効状態も検査しない（前提条件の記載のみ）。
/// また計測するのは渡されたパス自身の長さで、リンク先（target）パスの長さは計測しない。リンク先の長さの検証は
/// 書き込み経路への組み込み時の課題（REPAIR-3）であり、rootfs 外への脱出防止は本関数ではなく `guest_files` の責務である。
pub fn check_host_path_length(path: &Path) -> Result<HostPathLength, IoError> {
    let length = measure_host_path_length(path);
    if length.exceeds_limit() {
        return Err(IoError::new(
            IoErrorCode::InvalidArgument,
            format!(
                "host path length {} UTF-16 units exceeds limit of {} (NTFS MAX_PATH): {}",
                length.units(),
                length.limit(),
                quote_for_message(&bounded_lossy_prefix(path))
            ),
        ));
    }
    Ok(length)
}

/// エラーメッセージ表示用に、パス先頭のみを有界に UTF-8 へ変換する（P0: 入力長に
/// 比例するアロケーションを避ける。`to_string_lossy` の全体変換は使わない）。
///
/// 先頭 `4 * (MAX_COLLISION_MESSAGE_PATH_CHARS + 1)` バイトだけを lossy 変換する。
/// 1 文字は最大 4 バイトのため、元が長ければ変換後は必ず上限超の文字数になり、
/// [`quote_for_message`] が切り詰めと `...` 付与を正しく行う。
fn bounded_lossy_prefix(path: &Path) -> String {
    const PREFIX_BYTES: usize = 4 * (MAX_COLLISION_MESSAGE_PATH_CHARS + 1);
    let bytes = path.as_os_str().as_encoded_bytes();
    let head = bytes.get(..PREFIX_BYTES).unwrap_or(bytes);
    String::from_utf8_lossy(head).into_owned()
}

/// 木構造上のノード識別子（非公開）。[`ROOT_NODE`] が根（ゲスト相対パスの起点）。
type NodeId = usize;

/// 根ノードの識別子。実ノードには 1 以降を割り当てる。
const ROOT_NODE: NodeId = 0;

/// 1 コンポーネントを大文字小文字についてだけ畳み込む（IO-5）。`fold_component` の内部段。
///
/// 各文字へ `to_lowercase` → `to_uppercase` → `to_lowercase` を順に適用する。lower のみ・upper → lower では
/// 見逃す衝突があるため 3 段階にしている:
/// - lower のみ: 語末シグマ `ς`（U+03C2）・long s `ſ`（U+017F）・ドットなし i `ı`（U+0131）が自分自身に留まり、
///   `σ`/`s`/`i` との衝突を見逃す
/// - upper → lower: 大文字の sharp s `ẞ`（U+1E9E）は `to_uppercase` で自分自身に留まって `ß` へ畳み込まれる一方、
///   `ß` 自身は `"SS"` 経由で `"ss"` に畳み込まれるため、`ẞ` と `ß` の衝突を見逃す
///
/// 全 Unicode スカラー値について「`to_lowercase` / `to_uppercase` した結果と畳み込み結果が一致する」「畳み込みが
/// 冪等である」ことを `io5_fold_is_invariant_under_case_mapping_for_all_chars` で網羅的に固定している
/// （std の Unicode テーブル更新時の退行も検出する）。`str::to_lowercase()`（文字列全体への一括変換）は語末シグマを
/// コンテキスト依存で `ς` に変換し、`"ΣΣ"` と `"σσ"` が異なる畳み込み結果になって衝突を見逃しうるため使わない
/// （`io5_final_sigma_folds_consistently` で固定）。
///
/// # 見逃しより過検出（既知のトレードオフ）
/// `ß`（U+00DF）は `"ss"` へ畳み込まれ、`"SS"` / `"ss"` と衝突として検出される（Unicode simple case folding では
/// 非衝突）。モジュール doc の方針どおりの意図した挙動で、`io5_sharp_s_is_detected_as_collision` で固定する。
fn case_fold_chars(component: &str) -> String {
    component
        .chars()
        .flat_map(char::to_lowercase)
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .collect()
}

/// 1 コンポーネントを衝突判定用のキーへ畳み込む（IO-5・TASK-21.1）。
///
/// `NFD → 大文字小文字の畳み込み（[`case_fold_chars`]）→ NFD` の順で適用する。
/// Unicode の canonical caseless matching（`NFD(toCasefold(NFD(X)))`）と同じ形で、大文字小文字の変換で合成済み文字が
/// 現れる場合や正準順序が崩れる場合にも、正準等価な別表記（合成済み `é` と `e` + U+0301 など）が同じキーになる。
/// 使う正規化は正準分解（`nfd()`）だけで、互換分解（NFKC/NFKD）は扱わない（`①` と `1` は衝突しない。大文字化で展開される
/// 合字 `ﬁ` は `fi` と衝突する）。
///
/// 名前そのものは書き換えず、このキーは衝突判定にだけ使う（検出のみ・過検出側に倒す）。`CaseFoldKey` と
/// `guest_files` の衝突判定（実在項目の分類・作成後の再検証）が共通で呼ぶため、ここを直すだけで両経路に反映される。
/// キーの長さは入力の定数倍に収まる（NFD の展開は文字あたり有界）。末尾の NFD は、Unicode 17.0.0 の全スカラー値の
/// 実測では無くても結果が変わらなかった（`io5_trailing_nfd_difference_is_pinned`）が、表の更新に備えた過検出側の安全策として残す。
pub(crate) fn fold_component(component: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    let decomposed: String = component.nfd().collect();
    case_fold_chars(&decomposed).nfd().collect()
}

/// 衝突判定の索引キー（非公開 newtype）: 親ノード＋畳み込み済みコンポーネント。
///
/// 親ノードを含めることで、同じディレクトリ内の同名（大文字小文字非区別）だけを
/// 同一視し、別ディレクトリの同名（`a/Foo` と `b/foo`）は区別する。パス全体を
/// キーにしない理由はモジュール doc「衝突判定の単位」参照。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CaseFoldKey {
    parent: NodeId,
    folded: String,
}

impl CaseFoldKey {
    fn new(parent: NodeId, component: &str) -> Self {
        Self {
            parent,
            folded: fold_component(component),
        }
    }
}

/// 索引に登録済みの 1 コンポーネント（木の 1 ノード）の情報。
#[derive(Debug)]
struct NodeEntry {
    /// このノード自身の識別子（子ノードの [`CaseFoldKey::parent`] になる）。
    id: NodeId,
    /// 最初に登録されたときの元の表記（大文字小文字を保ったコンポーネント）。
    original: String,
    /// このノードを新設したパスの [`CaseCollisionSet::origins`] 上の位置
    /// （衝突時のメッセージで既存パスとして示す）。
    introduced_by: usize,
    /// このノードで終わるパスが登録済みか（[`CaseCollisionSet::len`] の計数用）。
    is_path_end: bool,
}

/// ゲスト相対パスの形式を検証する（[`CaseCollisionSet::try_insert`] の入口）。
///
/// 構造規則（空・NUL・絶対・空コンポーネント・`.` / `..`）だけを
/// `guest_path::check_rules` の `STRUCTURAL` で検査し、違反は
/// [`IoErrorCode::InvalidArgument`]（文言は `GuestPathError` のもの）にする。
/// これらを拒否するのは、`a//B` のような表記ゆれが `a/b` と同じコンポーネント列に
/// 畳み込まれて衝突検出をすり抜けることを防ぐため（多層防御の 1 枚であり、
/// パストラバーサル防止の本体はサーバー側の責務。モジュール doc「検証の位置づけ」）。
///
/// 禁止文字（`\`・`:`）と長さ・件数の上限（`GUEST` の規則）は意図して当てない（REPAIR-1）。
/// `guest_files::index_existing` がホストから読んだ実在エントリ名（Linux / macOS では `:` や `\` を含みうる。
/// 多バイト名や `prefix + name` が上限を超えうる）も本検証を通して索引に入れ、`Invalid` を無視するため、
/// 全規則を当てると実在項目が黙って索引から落ちて衝突を見逃す（IO-5 の過検出の方針に反する）。
fn validate_guest_relative_path(path: &str) -> Result<Vec<&str>, IoError> {
    crate::guest_path::check_rules(path, crate::guest_path::GuestPathRules::STRUCTURAL)
        .map_err(IoError::from)?;
    Ok(path.split('/').collect())
}

/// エラーメッセージへ埋め込むためにパスを衛生化する（改行・制御文字による
/// ログ注入の防止・巨大メッセージの防止。security.md「インジェクション」観点）。
///
/// `{:?}`（`Debug` によるエスケープ）でパスを整形する。char 境界で
/// [`MAX_COLLISION_MESSAGE_PATH_CHARS`] 文字、かつエスケープ後
/// [`MAX_COLLISION_MESSAGE_PATH_BYTES`] バイトまでに切り詰め、切り詰めた場合は
/// 末尾に `...` を付ける。添字アクセス（`[]`）は使わず、マルチバイト文字の境界を
/// 壊さない。
pub(crate) fn quote_for_message(path: &str) -> String {
    let mut kept = String::new();
    let mut escaped_bytes = 0usize;
    let mut was_truncated = false;
    for (index, c) in path.chars().enumerate() {
        // 1 文字を `Debug` エスケープした後のバイト数（前後の引用符 2 バイトを除く）。
        let cost = format!("{:?}", c.to_string()).len().saturating_sub(2);
        if index >= MAX_COLLISION_MESSAGE_PATH_CHARS
            || escaped_bytes.saturating_add(cost) > MAX_COLLISION_MESSAGE_PATH_BYTES
        {
            was_truncated = true;
            break;
        }
        kept.push(c);
        escaped_bytes += cost;
    }
    if was_truncated {
        kept.push_str("...");
    }
    format!("{kept:?}")
}

/// 衝突の種類（Nack の reason の `CaseCollision` / `NormalizationCollision` に対応。F10）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CollisionKind {
    /// 大文字小文字の畳み込みだけで一致する。
    Case,
    /// 正規化（NFC / NFD）を経て初めて一致する。
    Normalization,
}

/// [`CaseCollisionSet::check_insertable_detailed`] の失敗（種類を保つ）。
pub(crate) enum InsertCheckError {
    /// 形式不正（`InvalidArgument`）。
    Invalid(IoError),
    /// 既存コンポーネントとの衝突（`AlreadyExists`）。
    Collision { kind: CollisionKind, error: IoError },
}

/// 衝突した 2 つのコンポーネントの衝突の種類を判定する（文言の選択と reason の
/// 分類の共通の根拠）。
pub(crate) fn collision_kind(component: &str, existing_component: &str) -> CollisionKind {
    if case_fold_chars(component) == case_fold_chars(existing_component) {
        CollisionKind::Case
    } else {
        CollisionKind::Normalization
    }
}

/// 衝突を表す構造化エラーを組み立てる。パス・コンポーネントはすべて
/// [`quote_for_message`] で衛生化してから埋め込む（生の値を埋め込まない）。
pub(crate) fn collision_error(
    path: &str,
    existing_path: &str,
    component: &str,
    existing_component: &str,
) -> IoError {
    // 大文字小文字の畳み込みだけで一致する組は "case" のみ。正規化を経て初めて
    // 一致する組は、NFC/NFD の別表記を含むことを文言に出す（TASK-21.1）。
    let reason = match collision_kind(component, existing_component) {
        CollisionKind::Case => "case",
        CollisionKind::Normalization => "case or Unicode normalization (NFC/NFD)",
    };
    IoError::new(
        IoErrorCode::AlreadyExists,
        format!(
            "case-insensitive path collision: {} conflicts with existing {} \
             (components {} and {} differ only by {})",
            quote_for_message(path),
            quote_for_message(existing_path),
            quote_for_message(component),
            quote_for_message(existing_component),
            reason,
        ),
    )
}

/// 大文字小文字だけで衝突するパスを検出する状態つきの索引（TASK-19.1・IO-5）。
///
/// # 契約
/// - [`Self::try_insert`] は検証・畳み込み・照合を経て、既存のどのパスとも衝突しないパス（初出・完全一致の再登録・
///   大文字小文字まで一致する祖先を共有するパス）を `Ok(())` で受理する。いずれかの祖先プレフィックスまたは末端が、
///   同じ親の下の既存コンポーネントと大文字小文字の違いだけで異なる場合は [`IoErrorCode::AlreadyExists`] を返す
///   （深さの異なる衝突を含む。モジュール doc「衝突判定の単位」参照）。
/// - エラー時は索引を変更しない（衝突・形式不正のパスは登録されない）。
/// - `Send` / `Sync` は自動導出される（内部可変性を持たないため）。複数スレッドで共有する場合は呼び出し側で同期する。
/// - アロケーション量は挿入したパスの長さに比例する定数倍に収まり（ノードはコンポーネントごとに 1 つ、パス全文は
///   新設ノードがあるときだけ 1 回保持）、宣言された件数から事前確保しない（coding-rust.md「長さ・件数を上限検証してから
///   アロケーションに使う」への対応。件数・長さの上限は呼び出し側の責務）。木は `HashMap` 上の平坦な表現で持ち、
///   再帰的な構造体を作らないため、深いパスでも drop 時に再帰しない。
#[derive(Debug, Default)]
pub struct CaseCollisionSet {
    /// (親ノード, 畳み込み済みコンポーネント) → ノード情報。
    nodes: HashMap<CaseFoldKey, NodeEntry>,
    /// ノードを新設したパス（衝突メッセージで既存パスとして示す）。
    origins: Vec<String>,
    /// 登録済みの異なるパスの件数。
    path_count: usize,
}

impl CaseCollisionSet {
    /// 空の索引を作る。
    pub fn new() -> Self {
        Self::default()
    }

    /// 索引に登録済みの（完全一致で重複しない）パス件数を返す。
    ///
    /// 祖先として暗黙に登録されたディレクトリは数えない（`"a/b"` だけを登録
    /// した場合は 1。その後 `"a"` を登録すると 2）。
    pub fn len(&self) -> usize {
        self.path_count
    }

    /// 索引が空かどうかを返す。
    pub fn is_empty(&self) -> bool {
        self.path_count == 0
    }

    /// `path` を登録せずに、[`Self::try_insert`] が衝突で失敗するかだけを検査する
    /// （索引は変更しない。TASK-19.2・IO-5。`crate::guest_files` が、実在項目から
    /// 作った索引に対して要求パスを検査するときや、件数上限より先に衝突を判定する
    /// ときに使う）。
    ///
    /// 形式不正は [`IoErrorCode::InvalidArgument`]、大文字小文字だけが違う既存
    /// コンポーネントとの衝突は [`IoErrorCode::AlreadyExists`]（メッセージは
    /// [`Self::try_insert`] と同じ）。既存ノードが無い位置から下はすべて新設に
    /// なり衝突しえないため、そこで検査を打ち切る。
    pub fn check_insertable(&self, path: &str) -> Result<(), IoError> {
        self.check_insertable_detailed(path)
            .map_err(|err| match err {
                InsertCheckError::Invalid(error) | InsertCheckError::Collision { error, .. } => {
                    error
                }
            })
    }

    /// [`Self::check_insertable`] の詳細版。失敗が形式不正か衝突か、衝突なら種類を
    /// 保ったまま返す（`crate::guest_files` が Nack の reason へ写す元。IO-5。
    /// エラー文言は公開版と同一）。
    pub(crate) fn check_insertable_detailed(&self, path: &str) -> Result<(), InsertCheckError> {
        let components = validate_guest_relative_path(path).map_err(InsertCheckError::Invalid)?;
        let mut parent = ROOT_NODE;
        for component in &components {
            match self.nodes.get(&CaseFoldKey::new(parent, component)) {
                Some(entry) => {
                    if entry.original != *component {
                        let existing_path = self
                            .origins
                            .get(entry.introduced_by)
                            .map_or("", String::as_str);
                        return Err(InsertCheckError::Collision {
                            kind: collision_kind(component, &entry.original),
                            error: collision_error(path, existing_path, component, &entry.original),
                        });
                    }
                    parent = entry.id;
                }
                None => return Ok(()),
            }
        }
        Ok(())
    }

    /// `path` を検証・畳み込みしたうえで索引へ登録する。
    ///
    /// # 挙動
    /// 1. `validate_guest_relative_path` で形式を検証する（不正なら [`IoErrorCode::InvalidArgument`]）
    /// 2. 根から順に各コンポーネントを `CaseFoldKey`（親ノード＋畳み込み結果）で引く
    /// 3. 既存ノードがあり、元の表記も完全一致するならそのノードへ降りる
    ///    （同一ディレクトリの共有・同一ファイルへの複数回書き込みは正常な処理）
    /// 4. 既存ノードがあり、元の表記が大文字小文字の違いだけで異なるなら [`IoErrorCode::AlreadyExists`] を返す。
    ///    `message` には両方のパスと衝突したコンポーネントを `quote_for_message` で衛生化して含める
    /// 5. 既存ノードが無ければ新設して降りる
    ///
    /// 4 のエラーは 5 の新設より前にしか起こらない（新設したノードには子が無いため、以降はすべて 5 になる）。
    /// したがってエラー時に索引は変更されない。
    pub fn try_insert(&mut self, path: &str) -> Result<(), IoError> {
        let components = validate_guest_relative_path(path)?;
        let origin_index = self.origins.len();
        let last_depth = components.len().saturating_sub(1);
        let mut parent = ROOT_NODE;
        let mut created = false;

        for (depth, component) in components.iter().enumerate() {
            let is_last = depth == last_depth;
            // 実ノードの識別子は 1 以降（ROOT_NODE と重ならない）。ノードは
            // 削除しないため「現在の件数 + 1」は既存のどの識別子とも重ならない。
            // `HashMap` の件数は `isize::MAX` 未満に収まるため加算は溢れない。
            let next_id = self.nodes.len() + 1;

            match self.nodes.entry(CaseFoldKey::new(parent, component)) {
                Entry::Occupied(mut occupied) => {
                    let entry = occupied.get_mut();
                    if entry.original != *component {
                        let existing_path = self
                            .origins
                            .get(entry.introduced_by)
                            .map_or("", String::as_str);
                        return Err(collision_error(
                            path,
                            existing_path,
                            component,
                            &entry.original,
                        ));
                    }
                    if is_last && !entry.is_path_end {
                        entry.is_path_end = true;
                        self.path_count = self.path_count.saturating_add(1);
                    }
                    parent = entry.id;
                }
                Entry::Vacant(vacant) => {
                    vacant.insert(NodeEntry {
                        id: next_id,
                        original: (*component).to_string(),
                        introduced_by: origin_index,
                        is_path_end: is_last,
                    });
                    if is_last {
                        self.path_count = self.path_count.saturating_add(1);
                    }
                    parent = next_id;
                    created = true;
                }
            }
        }

        if created {
            self.origins.push(path.to_string());
        }
        Ok(())
    }
}

/// [`CaseCollisionSet`] を使い捨てで使う便利関数（IO-5）。
///
/// `paths` を順に [`CaseCollisionSet::try_insert`] へ渡し、最初に検出した
/// エラー（形式不正の [`IoErrorCode::InvalidArgument`]、または大文字小文字の
/// 衝突の [`IoErrorCode::AlreadyExists`]）で打ち切って返す。すべて受理された
/// 場合は `Ok(())`。
pub fn check_case_collisions<'a, I>(paths: I) -> Result<(), IoError>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut set = CaseCollisionSet::new();
    for path in paths {
        set.try_insert(path)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// IO-5・ERR-1: マルチバイト・エスケープ展開の最悪ケースでも衝突メッセージが
    /// `IoError` の上限に収まり、末尾の要素名（existing component）が失われない。
    #[test]
    fn io5_collision_error_fits_limit_for_worst_case_paths() {
        let fillers = ["あ", "\u{1F600}", "\u{1b}", "a"];
        for filler in fillers {
            let long = filler.repeat(300);
            let err = collision_error(&long, &long, &long, &long);
            assert!(
                !err.message_truncated(),
                "filler {filler:?}: len={}",
                err.message().len()
            );
            assert!(err.message().ends_with("differ only by case)"));
            assert!(err.message().len() <= crate::MAX_IO_ERROR_MESSAGE_BYTES);
        }
    }

    /// IO-5: 短いパスの引用は切り詰めない。
    #[test]
    fn io5_quote_for_message_short_path_unchanged() {
        assert_eq!(quote_for_message("a/b"), "\"a/b\"");
        assert_eq!(quote_for_message("あ"), "\"あ\"");
        assert_eq!(
            quote_for_message(&"a".repeat(128)),
            format!("\"{}\"", "a".repeat(128))
        );
        assert_eq!(
            quote_for_message(&"a".repeat(129)),
            format!("\"{}...\"", "a".repeat(128))
        );
    }
    use std::path::PathBuf;

    /// IO-5: 巨大パスでもエラーメッセージ用の変換は先頭のみ（有界）で、切り詰め表示になる。
    #[test]
    fn io5_error_message_uses_bounded_prefix_for_huge_path() {
        let huge = PathBuf::from("a".repeat(1_000_000));
        let err = check_host_path_length(&huge).expect_err("huge path");
        assert!(err.message().contains("1000000 UTF-16 units"));
        assert!(err.message().len() < 1024);
        assert!(err.message().ends_with("...\""));
        assert_eq!(
            bounded_lossy_prefix(&huge).len(),
            4 * (MAX_COLLISION_MESSAGE_PATH_CHARS + 1)
        );
    }

    /// IO-5: 260 は許容・261 は超過（境界値）。
    #[test]
    fn io5_path_length_260_is_accepted() {
        let len = check_host_path_length(&PathBuf::from("a".repeat(260))).expect("260 is ok");
        assert_eq!(len.units(), 260);
        assert!(!len.exceeds_limit());
    }

    #[test]
    fn io5_path_length_261_is_rejected() {
        let err = check_host_path_length(&PathBuf::from("a".repeat(261))).expect_err("261");
        assert_eq!(err.code(), IoErrorCode::InvalidArgument);
        assert_eq!(err.code().as_str(), "INVALID_ARGUMENT");
        assert!(err.message().contains("261") && err.message().contains("260"));
        let m = measure_host_path_length(&PathBuf::from("a".repeat(261)));
        assert!(m.exceeds_limit());
        assert_eq!(m.limit(), 260);
    }

    /// `Path::join` で組んだパスの境界（区切り文字は 3 OS とも 1 単位）。
    #[test]
    fn io5_joined_path_length_boundary() {
        let base = PathBuf::from("a".repeat(100));
        assert!(check_host_path_length(&base.join("b".repeat(159))).is_ok());
        assert!(check_host_path_length(&base.join("b".repeat(160))).is_err());
    }

    /// 計数単位は UTF-16 コード単位（非 BMP は 2 単位）。
    #[test]
    fn io5_path_length_counts_utf16_units() {
        assert!(check_host_path_length(&PathBuf::from("\u{1F600}".repeat(130))).is_ok());
        let err = check_host_path_length(&PathBuf::from("\u{1F600}".repeat(131))).unwrap_err();
        assert!(err.message().contains("262"));
    }

    #[test]
    fn io5_path_length_bmp_multibyte_counts_one_unit() {
        let len = check_host_path_length(&PathBuf::from("\u{e9}".repeat(260))).expect("ok");
        assert_eq!(len.units(), 260);
    }

    #[cfg(unix)]
    #[test]
    fn io5_non_utf8_path_uses_byte_length_upper_bound() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let mut ok = vec![b'a'; 259];
        ok.push(0xff);
        assert!(check_host_path_length(Path::new(OsStr::from_bytes(&ok))).is_ok());
        ok.push(b'a');
        assert!(check_host_path_length(Path::new(OsStr::from_bytes(&ok))).is_err());
    }

    #[test]
    fn io5_path_length_message_is_sanitized() {
        let path = format!("x\n{}", "a".repeat(400));
        let err = check_host_path_length(&PathBuf::from(path)).unwrap_err();
        assert!(!err.message().contains('\n'));
        assert!(err.message().contains("..."));
    }

    /// IO-5: 大文字小文字だけが違う 2 パスは `AlreadyExists` として検出され、
    /// message に両方のパスが含まれる。
    #[test]
    fn io5_detects_case_only_collision() {
        let mut set = CaseCollisionSet::new();
        set.try_insert("Foo.txt")
            .expect("first insert must succeed");

        let err = set
            .try_insert("foo.txt")
            .expect_err("case-only collision must be rejected");
        assert_eq!(err.code(), IoErrorCode::AlreadyExists);
        assert_eq!(err.code().as_str(), "ALREADY_EXISTS");
        assert!(err.message().contains("Foo.txt"));
        assert!(err.message().contains("foo.txt"));
    }

    /// IO-5: まったく同じパスを複数回挿入しても衝突扱いにしない
    /// （同一バッチ内での同一ファイルへの複数回書き込みは正常な処理）。
    #[test]
    fn io5_identical_path_is_not_collision() {
        let mut set = CaseCollisionSet::new();
        set.try_insert("foo.txt")
            .expect("first insert must succeed");
        set.try_insert("foo.txt")
            .expect("identical path must not be treated as a collision");
        assert_eq!(set.len(), 1);
    }

    /// IO-5: 名前が異なるパスは衝突しない。
    #[test]
    fn io5_different_names_do_not_collide() {
        let mut set = CaseCollisionSet::new();
        set.try_insert("foo.txt").expect("insert must succeed");
        set.try_insert("bar.txt").expect("insert must succeed");
        assert_eq!(set.len(), 2);
    }

    /// IO-5: 文字数（畳み込み後の長さ）が異なるパスは衝突しない。
    #[test]
    fn io5_different_length_does_not_collide() {
        let mut set = CaseCollisionSet::new();
        set.try_insert("Foo.txt").expect("insert must succeed");
        set.try_insert("foo.tx").expect("insert must succeed");
        assert_eq!(set.len(), 2);
    }

    /// IO-5: 親ディレクトリのコンポーネントの大文字小文字違いも衝突として
    /// 検出する。
    #[test]
    fn io5_detects_collision_in_parent_component() {
        let mut set = CaseCollisionSet::new();
        set.try_insert("dir/Foo")
            .expect("first insert must succeed");

        let err = set
            .try_insert("DIR/foo")
            .expect_err("collision in parent component must be rejected");
        assert_eq!(err.code(), IoErrorCode::AlreadyExists);
    }

    /// IO-5: 深さの異なる衝突（ファイル `"a"` とディレクトリ `"A"` 配下の
    /// `"A/b"`）も検出する。ホスト上では `A/b` の作成に中間ディレクトリ `A` が
    /// 必要で、それが既存ファイル `a` と同一実体になるため。
    #[test]
    fn io5_detects_collision_between_file_and_case_differing_directory() {
        let mut set = CaseCollisionSet::new();
        set.try_insert("a").expect("first insert must succeed");

        let err = set
            .try_insert("A/b")
            .expect_err("file \"a\" and directory \"A\" must be detected as a collision");
        assert_eq!(err.code(), IoErrorCode::AlreadyExists);
        assert_eq!(
            err.message(),
            "case-insensitive path collision: \"A/b\" conflicts with existing \"a\" \
             (components \"A\" and \"a\" differ only by case)"
        );
    }

    /// IO-5: 深さの異なる衝突は登録順が逆（ディレクトリ配下が先、ファイルが後）
    /// でも検出する。深い位置の祖先（`"x/Y/z"` の `"Y"` と `"x/y"`）も同様。
    #[test]
    fn io5_detects_collision_between_directory_and_case_differing_file() {
        let mut set = CaseCollisionSet::new();
        set.try_insert("A/b").expect("first insert must succeed");
        let err = set
            .try_insert("a")
            .expect_err("directory \"A\" and file \"a\" must be detected as a collision");
        assert_eq!(err.code(), IoErrorCode::AlreadyExists);
        assert_eq!(
            err.message(),
            "case-insensitive path collision: \"a\" conflicts with existing \"A/b\" \
             (components \"a\" and \"A\" differ only by case)"
        );

        let mut set = CaseCollisionSet::new();
        set.try_insert("x/Y/z").expect("first insert must succeed");
        let err = set
            .try_insert("x/y")
            .expect_err("nested ancestor collision must be detected");
        assert_eq!(err.code(), IoErrorCode::AlreadyExists);
        assert_eq!(
            err.message(),
            "case-insensitive path collision: \"x/y\" conflicts with existing \"x/Y/z\" \
             (components \"y\" and \"Y\" differ only by case)"
        );
    }

    /// IO-5: 衝突として拒否したパスは索引に登録されない（エラー時に索引を
    /// 変更しない契約）。拒否後も既存の表記では引き続き受理され、拒否された
    /// 表記の配下に新しいノードが作られていないことを件数で確認する。
    #[test]
    fn io5_rejected_path_does_not_modify_index() {
        let mut set = CaseCollisionSet::new();
        set.try_insert("a").expect("first insert must succeed");
        set.try_insert("A/b/c")
            .expect_err("collision must be rejected");
        assert_eq!(set.len(), 1);

        set.try_insert("a")
            .expect("existing spelling must still be accepted");
        assert_eq!(set.len(), 1);
        set.try_insert("b/c")
            .expect("unrelated path must be accepted after a rejection");
        assert_eq!(set.len(), 2);
    }

    /// IO-5: 大文字小文字まで一致する祖先の共有（`"dir/a"` と `"dir/b"`）や、
    /// 大文字小文字まで一致するファイルとディレクトリ（`"a"` と `"a/b"`）は
    /// 衝突として扱わない（後者はホストとゲストで挙動が変わらない種別の
    /// 不一致であり IO-5 の対象外。モジュール doc「衝突判定の単位」参照）。
    /// 祖先として暗黙に登録されたディレクトリは件数に数えない。
    #[test]
    fn io5_same_case_prefix_is_not_collision() {
        let mut set = CaseCollisionSet::new();
        set.try_insert("dir/a").expect("insert must succeed");
        set.try_insert("dir/b")
            .expect("shared same-case ancestor must be accepted");
        assert_eq!(set.len(), 2);

        set.try_insert("dir")
            .expect("same-case ancestor itself must be accepted");
        assert_eq!(set.len(), 3);

        let mut set = CaseCollisionSet::new();
        set.try_insert("a").expect("insert must succeed");
        set.try_insert("a/b")
            .expect("same-case file/directory pair is not a case collision");
        assert_eq!(set.len(), 2);
    }

    /// IO-5: 親ディレクトリが異なれば、末端の名前が大文字小文字だけ違っても
    /// 衝突しない。
    #[test]
    fn io5_same_name_in_different_dirs_does_not_collide() {
        let mut set = CaseCollisionSet::new();
        set.try_insert("a/Foo").expect("insert must succeed");
        set.try_insert("b/foo").expect("insert must succeed");
        assert_eq!(set.len(), 2);
    }

    /// IO-5: ASCII 以外の大文字小文字違い（ラテン文字の分音記号付き）も検出する。
    #[test]
    fn io5_detects_non_ascii_case_collision() {
        let mut set = CaseCollisionSet::new();
        set.try_insert("É.txt").expect("first insert must succeed");

        let err = set
            .try_insert("é.txt")
            .expect_err("non-ASCII case collision must be rejected");
        assert_eq!(err.code(), IoErrorCode::AlreadyExists);
    }

    /// IO-5: `str::to_lowercase()` への退行検出。語末のギリシャ文字シグマの
    /// コンテキスト依存変換規則があると `"ΣΣ"` と `"σσ"` が異なる畳み込み結果に
    /// なり衝突を見逃すため、char ごとの畳み込み（`fold_component`）で一貫して
    /// 検出できることを固定する。
    #[test]
    fn io5_final_sigma_folds_consistently() {
        let mut set = CaseCollisionSet::new();
        set.try_insert("ΣΣ").expect("first insert must succeed");

        let err = set
            .try_insert("σσ")
            .expect_err("sigma case collision must be rejected regardless of final-sigma rules");
        assert_eq!(err.code(), IoErrorCode::AlreadyExists);
    }

    /// IO-5: 語末形 `ς`（U+03C2）単体と `σ`（U+03C3）も衝突として検出する。
    /// lower-only 畳み込み（`char::to_lowercase()` のみ）では `ς` が変化せず
    /// 見逃されるため、`fold_component` の多段畳み込みで検出できることを
    /// 固定する回帰テスト。
    #[test]
    fn io5_final_sigma_folds_consistently_both_directions() {
        let mut set = CaseCollisionSet::new();
        set.try_insert("σ.txt").expect("first insert must succeed");

        let err = set
            .try_insert("ς.txt")
            .expect_err("final-sigma form must collide with sigma");
        assert_eq!(err.code(), IoErrorCode::AlreadyExists);
    }

    /// IO-5: ラテン文字の long s `ſ`（U+017F）は `s`/`S` と衝突として検出する。
    /// トルコ語系のドットなし i `ı`（U+0131）も `I` と衝突として検出する。
    /// いずれも lower-only 畳み込みでは自分自身に留まり見逃されるため、
    /// `fold_component` の多段畳み込みで検出できることを固定する回帰テスト。
    #[test]
    fn io5_long_s_and_dotless_i_fold_to_ascii() {
        let mut long_s_set = CaseCollisionSet::new();
        long_s_set
            .try_insert("S.txt")
            .expect("first insert must succeed");
        let err = long_s_set
            .try_insert("ſ.txt")
            .expect_err("long s must collide with S");
        assert_eq!(err.code(), IoErrorCode::AlreadyExists);

        let mut dotless_i_set = CaseCollisionSet::new();
        dotless_i_set
            .try_insert("I.txt")
            .expect("first insert must succeed");
        let err = dotless_i_set
            .try_insert("ı.txt")
            .expect_err("dotless i must collide with I");
        assert_eq!(err.code(), IoErrorCode::AlreadyExists);
    }

    /// IO-5: `ß` と `SS` は畳み込みで `"ss"` に揃い、衝突として検出される
    /// （Unicode の厳密な simple case folding では非衝突だが、本モジュールの方針
    /// 「見逃しよりも過検出を選ぶ」により意図して過検出側に倒す。モジュール
    /// doc・`fold_component` のドキュメント参照）。
    #[test]
    fn io5_sharp_s_is_detected_as_collision() {
        let mut set = CaseCollisionSet::new();
        set.try_insert("ß.txt").expect("insert must succeed");
        let err = set
            .try_insert("SS.txt")
            .expect_err("ß vs SS must be detected as a collision");
        assert_eq!(err.code(), IoErrorCode::AlreadyExists);
    }

    /// IO-5: 大文字の sharp s `ẞ`（U+1E9E）と小文字 `ß`（U+00DF）・`"ss"` も
    /// 衝突として検出する。upper-then-lower の 2 段階では `ẞ` → `"ß"`、
    /// `ß` → `"ss"` と別々に畳み込まれて見逃すため、lower → upper → lower で
    /// 検出できることを固定する回帰テスト（`fold_component` 参照）。
    #[test]
    fn io5_capital_sharp_s_collides_with_sharp_s_and_ss() {
        assert_eq!(fold_component("ẞ"), "ss");
        assert_eq!(fold_component("ß"), "ss");

        let mut set = CaseCollisionSet::new();
        set.try_insert("ẞ.txt").expect("first insert must succeed");
        let err = set
            .try_insert("ß.txt")
            .expect_err("capital sharp s must collide with sharp s");
        assert_eq!(err.code(), IoErrorCode::AlreadyExists);
        let err = set
            .try_insert("ss.txt")
            .expect_err("capital sharp s must collide with ss");
        assert_eq!(err.code(), IoErrorCode::AlreadyExists);
    }

    /// IO-5: 全 Unicode スカラー値について、`fold_component` が
    /// (1) 文字を `to_lowercase` した結果、(2) `to_uppercase` した結果と同じ
    /// 畳み込み結果を返し、(3) 冪等である（畳み込み結果を再度畳み込んでも
    /// 変わらない）ことを網羅的に確認する。std の Unicode テーブル更新や畳み込み
    /// 方式の変更で「大文字小文字の片側だけが別キーになる」見逃しが生じたら
    /// 失敗する（`ẞ` を見逃した upper-then-lower はこの検査で 1 件失敗する）。
    #[test]
    fn io5_fold_is_invariant_under_case_mapping_for_all_chars() {
        let mut violations = Vec::new();
        for c in (0u32..=0x10_FFFF).filter_map(char::from_u32) {
            let original = c.to_string();
            let lowered: String = c.to_lowercase().collect();
            let uppered: String = c.to_uppercase().collect();
            let folded = case_fold_chars(&original);
            if case_fold_chars(&lowered) != folded
                || case_fold_chars(&uppered) != folded
                || case_fold_chars(&folded) != folded
            {
                violations.push(format!("U+{:04X}", u32::from(c)));
            }
        }
        assert_eq!(violations, Vec::<String>::new());
    }

    /// IO-5・TASK-21.1: 全 Unicode スカラー値について、`fold_component` が
    /// NFD・小文字化・大文字化の前後で同じキーを返し、冪等であることを確認する。
    /// 最後の NFD の要否は `io5_trailing_nfd_is_needed_for_some_chars` で確かめる。
    #[test]
    fn io5_fold_component_is_invariant_for_all_chars() {
        use unicode_normalization::UnicodeNormalization;
        let mut violations = Vec::new();
        for c in (0u32..=0x10_FFFF).filter_map(char::from_u32) {
            let original = c.to_string();
            let decomposed: String = c.nfd().collect();
            let lowered: String = c.to_lowercase().collect();
            let uppered: String = c.to_uppercase().collect();
            let folded = fold_component(&original);
            if fold_component(&decomposed) != folded
                || fold_component(&lowered) != folded
                || fold_component(&uppered) != folded
                || fold_component(&folded) != folded
            {
                violations.push(format!("U+{:04X}", u32::from(c)));
            }
        }
        assert_eq!(violations, Vec::<String>::new());
    }

    /// 表の版が黙って上がったら気づけるように固定する（TASK-21.1）。
    #[test]
    fn io5_unicode_normalization_table_version_is_pinned() {
        assert_eq!(unicode_normalization::UNICODE_VERSION, (17, 0, 0));
    }

    fn collide(first: &str, second: &str) -> Result<(), IoError> {
        let mut set = CaseCollisionSet::new();
        set.try_insert(first).expect("first insert must succeed");
        let result = set.try_insert(second);
        if result.is_err() {
            assert_eq!(set.len(), 1, "failed insert must not change the index");
        }
        result
    }

    /// IO-5・TASK-21.1: 合成済みと結合文字列の別表記は、どちらの順序でも衝突する。
    #[test]
    fn io5_nfc_and_nfd_spellings_collide() {
        let pairs = [
            ("\u{e9}", "e\u{301}"),
            ("e\u{301}", "\u{e9}"),
            ("\u{c5}", "A\u{30a}"),
            ("\u{212b}", "A\u{30a}"),
            ("\u{ac00}", "\u{1100}\u{1161}"),
            ("a\u{323}\u{307}", "a\u{307}\u{323}"),
            ("\u{c9}", "e\u{301}"),
            ("caf\u{e9}/a.txt", "cafe\u{301}/b.txt"),
        ];
        for (first, second) in pairs {
            let err = collide(first, second).expect_err("must collide");
            assert_eq!(
                err.code(),
                IoErrorCode::AlreadyExists,
                "{first:?} {second:?}"
            );
            assert!(
                err.message()
                    .starts_with("case-insensitive path collision: "),
                "{}",
                err.message()
            );
            assert!(
                err.message()
                    .ends_with("differ only by case or Unicode normalization (NFC/NFD))"),
                "{}",
                err.message()
            );
        }
    }

    /// IO-5・TASK-21.1: 衝突しない組（別の結合記号・別の親・同一バイト列・互換分解のみ）。
    #[test]
    fn io5_distinct_names_do_not_collide_under_normalization() {
        assert!(collide("e\u{301}", "e\u{300}").is_ok());
        assert!(collide("x/\u{e9}", "y/e\u{301}").is_ok());
        assert!(collide("\u{2460}", "1").is_ok());
        let mut set = CaseCollisionSet::new();
        set.try_insert("\u{e9}").expect("first");
        set.try_insert("\u{e9}").expect("same bytes");
        assert_eq!(set.len(), 1);
    }

    /// 大文字小文字だけの組は `case` のみの文言になる（TASK-21.1）。
    #[test]
    fn io5_case_only_collision_keeps_legacy_message() {
        let err = collide("Foo.txt", "foo.txt").expect_err("must collide");
        assert_eq!(
            err.message(),
            "case-insensitive path collision: \"foo.txt\" conflicts with existing \"Foo.txt\" \
             (components \"foo.txt\" and \"Foo.txt\" differ only by case)"
        );
    }

    /// 衝突メッセージには受理済みの元の表記がそのまま（エスケープして）入る。
    #[test]
    fn io5_collision_message_keeps_original_spellings() {
        let err = collide("\u{e9}", "e\u{301}").expect_err("must collide");
        assert_eq!(
            err.message(),
            "case-insensitive path collision: \"e\\u{301}\" conflicts with existing \"\u{e9}\" \
             (components \"e\\u{301}\" and \"\u{e9}\" differ only by case or Unicode normalization (NFC/NFD))"
        );
    }

    /// 末尾の NFD を外した `case_fold_chars(NFD(c))` が `fold_component(c)` と食い違う文字の
    /// 一覧を固定する。実測では例外が 1 件でもあれば末尾の NFD が必要、空なら過検出側の
    /// 安全策として残しているだけ（Unicode 17.0.0 時点の結果を下で固定する）。
    #[test]
    fn io5_trailing_nfd_difference_is_pinned() {
        use unicode_normalization::UnicodeNormalization;
        let differing: Vec<String> = (0u32..=0x10_FFFF)
            .filter_map(char::from_u32)
            .filter(|c| {
                let d: String = c.nfd().collect();
                case_fold_chars(&d) != fold_component(&c.to_string())
            })
            .map(|c| format!("U+{:04X}", u32::from(c)))
            .collect();
        assert_eq!(differing, Vec::<String>::new());
    }

    /// REPAIR-1: ホスト由来の名前（禁止文字・長い名前・長いパス・多数のコンポーネント）
    /// を索引が引き続き受理する（`GUEST` の規則を当てない固定）。
    #[test]
    fn io5_repair1_structural_rules_keep_host_names_indexable() {
        let long_name = "x".repeat(300);
        let long_path = format!("{}/z", ["d"; 2500].join("/"));
        let many = (0..300)
            .map(|i| format!("c{i}"))
            .collect::<Vec<_>>()
            .join("/");
        for path in [
            "a\\b",
            "a:b",
            "C:x",
            long_name.as_str(),
            long_path.as_str(),
            many.as_str(),
        ] {
            let mut set = CaseCollisionSet::new();
            set.try_insert(path)
                .expect("host-derived name must be accepted");
        }
    }

    /// REPAIR-1: 構造違反の拒否文言は `GuestPathError` のものと一致する。
    #[test]
    fn io5_repair1_rejections_use_guest_path_error() {
        use crate::guest_path::GuestPathError as E;
        let cases = [
            ("", E::Empty),
            ("a\0b", E::ContainsNul),
            ("/abs", E::Absolute),
            ("a//b", E::EmptyComponent),
            ("a/", E::EmptyComponent),
            ("./a", E::DotComponent),
            ("a/../b", E::DotComponent),
        ];
        for (path, want) in cases {
            let err = CaseCollisionSet::new()
                .try_insert(path)
                .expect_err("structural violation must be rejected");
            assert_eq!(err.code(), IoErrorCode::InvalidArgument, "{path:?}");
            assert_eq!(err.message(), want.to_string(), "{path:?}");
        }
    }

    /// REPAIR-1: `GuestPath::parse` が受理する入力は索引も受理し、構造違反は索引も拒否する。
    #[test]
    fn io5_repair1_guest_path_accepts_imply_index_accepts() {
        use crate::guest_path::{GuestPath, GuestPathError as E};
        let inputs = [
            "",
            "/a",
            "a//b",
            "a/",
            ".",
            "a/../b",
            "a\0b",
            "a\\b",
            "a:b",
            "a/b",
            ".hidden",
            "日本語/ファイル",
        ];
        for path in inputs {
            let parsed = GuestPath::parse(path);
            let inserted = CaseCollisionSet::new().try_insert(path);
            if parsed.is_ok() {
                assert!(inserted.is_ok(), "{path:?}");
            }
            if matches!(
                parsed,
                Err(E::Empty | E::ContainsNul | E::Absolute | E::EmptyComponent | E::DotComponent)
            ) {
                assert_eq!(
                    inserted.expect_err("structural").code(),
                    IoErrorCode::InvalidArgument,
                    "{path:?}"
                );
            }
        }
    }

    /// IO-5: 不正な形式のパスはすべて `InvalidArgument` で拒否される。
    #[test]
    fn io5_rejects_malformed_paths() {
        let malformed = ["", "/abs", "a//b", "a/", "./a", "a/../b", "a\0b"];
        for path in malformed {
            let mut set = CaseCollisionSet::new();
            let err = set
                .try_insert(path)
                .expect_err(&format!("malformed path {path:?} must be rejected"));
            assert_eq!(
                err.code(),
                IoErrorCode::InvalidArgument,
                "path {path:?} must be rejected as InvalidArgument"
            );
        }
    }

    /// IO-5・security.md「インジェクション」観点: message は制御文字を
    /// エスケープし、長いパスは char 境界で切り詰められる。
    #[test]
    fn io5_message_escapes_control_chars_and_truncates() {
        let mut set = CaseCollisionSet::new();
        let with_newline = "line1\nline2.txt";
        set.try_insert(with_newline).expect("insert must succeed");
        let err = set
            .try_insert("LINE1\nLINE2.txt")
            .expect_err("collision must be detected even with control characters");
        assert!(
            !err.message().contains('\n'),
            "message must not contain a raw newline: {:?}",
            err.message()
        );

        let long_component = "A".repeat(200);
        let mut set = CaseCollisionSet::new();
        set.try_insert(&long_component)
            .expect("insert must succeed");
        let err = set
            .try_insert(&long_component.to_lowercase())
            .expect_err("collision must be detected for a long path");
        assert!(
            err.message().contains("..."),
            "message must indicate truncation for a long path: {:?}",
            err.message()
        );
    }

    /// IO-5: `check_case_collisions` はバッチ全体を照合し、最初に検出した
    /// 衝突（この場合は 2 番目の `"b"` と 3 番目の `"b"`。1・4 番目の `"a"` は
    /// 完全一致で衝突にならない）で打ち切って返す。
    #[test]
    fn io5_check_case_collisions_returns_first_collision() {
        let err = check_case_collisions(["a", "B", "b", "A"])
            .expect_err("first case-only collision must be returned");
        assert_eq!(err.code(), IoErrorCode::AlreadyExists);
        assert_eq!(
            err.message(),
            "case-insensitive path collision: \"b\" conflicts with existing \"B\" \
             (components \"b\" and \"B\" differ only by case)"
        );
    }

    /// IO-5: `check_case_collisions` は衝突が無ければ `Ok(())`。
    #[test]
    fn io5_check_case_collisions_accepts_non_colliding_batch() {
        check_case_collisions(["a", "b", "dir/c"]).expect("non-colliding batch must be accepted");
    }

    /// IO-5: `CaseCollisionSet` / `AdmittedHeader` と同じ契約
    /// （`recv_limits.rs` の前例）で `Send` を確認する。
    #[test]
    fn io5_case_collision_set_is_send() {
        fn assert_send<T: Send>() {}
        assert_send::<CaseCollisionSet>();
    }
}
