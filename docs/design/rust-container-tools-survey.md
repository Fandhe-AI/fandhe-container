# Rust 製の似た道具の「速い」の中身と fandhe の値（調査）

Kiri など Rust 製のコンテナの道具が「速い」と言う項目・値・測り方と、その理由を一次情報で確かめ、fandhe-container の今の値と作りに並べる（#5984。CORE-9・CORE-10・SUP-1・OCI-2）。

> **位置づけ**: 調査の記録。目指す姿と改善の採否は決めない（#5395 で決める）。参照日はすべて 2026-12-28。

## 要点

- **起動**: 公開値で最速は Kern の 3.6 ms（rootless・常駐なし・ネットなし）と Kiri のエンジン分 約 10 ms（常駐デーモンあり）。fandhe は未計測で、勝ち負けはまだ言えない
- **Kiri の「Docker Engine の 3.4 倍速い」**（README の Linux の節。下の表の値では 697 ÷ 188 で 3.7 倍）: `docker run` 188 ms の大半は docker CLI 自身の起動（185〜190 ms の環境）。CLI を除いた API 直では 33〜47 ms 対 531 ms で、差はさらに大きい
- **メモリ**: fandhe は 50 コンテナ待機で Docker の約 0.16 倍。同じ項目の公開値を出している Rust 製の道具は見つからなかった
- **作りの違いで効きそうなもの**: rootfs の共有、起動ごとの systemd scope の取得、rootless のネットの用意（下の「改善の候補」）
- どの道具にも Docker か crun に負ける項目、または測っていない項目がある

## 読み方

- **自己申告** = 各プロジェクトの公開文書の値。こちらでは再現していない。機械・版・相手が道具ごとに違うので、**道具の間で値を直接比べない**
- **自前の計測** = 本リポの CI（GitHub ホステッドの `ubuntu-latest`）か開発機で測った参考値。合否には使わない
- **目標・見積もり** = 測った値ではないと出典が書いているもの
- 倍率は表の値どうしの割り算で、出典の倍率を引くときはその旨を書く
- 理由のうち、出典に書かれているか計測で切り分けられているもの以外は「推測」と書く

## 対象とライセンス

コードを読む前に LICENSE と NOTICE を確かめた。読むのは参考のためだけで、コードの写し・移植・依存への追加はしていない。

| 道具 | 版 | ライセンス | NOTICE | 読んだ範囲 |
| ---- | ---- | ---- | ---- | ---- |
| [Kiri](https://github.com/libracoder/kiri) | v0.3.4（`f0b14c35`） | Apache-2.0（ゲストのカーネルは GPL-2.0-only） | あり（BuildKit・moby/patternmatcher からの翻訳を含む） | 文書・計測の記録・Linux 側 5 ファイルの説明コメントと overlay の mount |
| [Kern](https://github.com/getkern/kern) | v0.63.7（`bc19c3d5`） | Apache-2.0 | あり（Compose Specification の schema） | 文書・ベンチのスクリプト・cgroup とネットの用意の説明コメント |
| [Nucleus](https://github.com/sig-id/nucleus) | v0.11.0（`8b60cb41`） | MIT OR Apache-2.0 | なし | 文書だけ |
| [Pelagos](https://github.com/pelagos-containers/pelagos) | v0.65.127（`734c1cb8`） | Apache-2.0 | なし | 文書とベンチのスクリプト |
| [ArcBox](https://github.com/arcboxlabs/arcbox) | v0.11.3（`8d7864ef`） | MIT OR Apache-2.0 | あり（rust-vmm・Firecracker 系の crate に依存） | **公開文書だけ**（MVM-4 の禁止対象を含むため） |
| [Containust](https://github.com/RemiPelloux/Containust) | v1.5.0（`1728ee04`） | 独自の商用ライセンス（評価のみ無償） | 未確認 | **公開文書だけ** |
| [youki](https://github.com/youki-dev/youki) | v0.9.0（`75e71b2c`） | Apache-2.0 | 未確認 | **README だけ**（使わない決まりの対象） |

- Kern は #5984 の下調べに無く、今回足した。rootless・常駐なしで、fandhe に作りが最も近い
- ほかに ngolacloud/delonix・iluxav/ply などの小さい実装があるが、性能の公開値は確かめておらず対象にしない。rk8s（編成）と Kata 系（VM）は用途が違うため外した

## 道具ごとの値（自己申告）

### Kiri（Linux）

環境: WSL 2 上の Ubuntu 24.04・16 コア・32 GB。hyperfine の中央値（遅延 30 回・転送 5 回）。相手は Docker Engine 29.9.2・Podman 4.9.3・nerdctl 2.4.1 ほか。
Kiri は v0.3.4 より前の開発版（`181dde4`）。出典は [bench/ubuntu-2026-10-26.md](https://github.com/libracoder/kiri/blob/v0.3.4/bench/ubuntu-2026-10-26.md)。

| 項目 | Kiri | Docker | 勝ち負け・注意 |
| ---- | ---- | ---- | ---- |
| `docker run --rm alpine true` | 188 ms | 697 ms | 勝ち。docker CLI の起動 185〜190 ms を含む |
| 作成・起動・待ち・削除（API 直） | 33〜47 ms | 531 ms | 勝ち。curl などの約 35 ms を含み、エンジン分は約 10 ms |
| `docker exec` | 187 ms | 224 ms | Docker に勝ち、nerdctl（57 ms）に負け。Kiri 側は大半が docker CLI |
| bind mount 1 GB の書き / 読み | 1467 / 3851 MB/s | 819 / 1307 MB/s | 勝ち。同じ日の測り直しでは 883〜970 / 3075〜3142 MB/s |
| コンテナ → ホスト 200 MB | 209 MB/s | 56 MB/s | 勝ち。測り直しでは 144・197 MB/s |
| build 3 層 | 1113 ms | 1723 ms | 勝ち |
| `pull alpine` | 2862 ms | 2239 ms | **負け**（出典は回線の揺れと説明） |
| 公開ポート（iperf3） | 10.3 Gbit/s | 100.7 Gbit/s | **負け**。同じ日の修正後は 55.8・58.0 Gbit/s で Podman・nerdctl 並み |

- Linux でのメモリと、多数を同時に起動したときの公開値は見つからなかった
- macOS（Apple silicon・30 回）は Docker API の p50 で 2.55 ms 対 Docker Desktop 213 ms・OrbStack 380 ms。デーモンは VM の休止中に約 15 MB。VM の cold boot は 112 ms。
  Windows（WSL 2）は `run` 78 対 491 ms（[README](https://github.com/libracoder/kiri/blob/v0.3.4/README.md)）

### Kern（Linux・rootless）

環境: Core i7-14700KF・Linux 7.0・2026-09-20。隔離した `/bin/true` 1 回の「合計時間 ÷ 回数」。200 回 × 5 組 × 5 回の中央値。イメージは取得済み・**ネットなし**。
Kern は v0.9.35 と v0.10.0 の間の開発版で、今の版より古い。出典は [docs/BENCHMARKS.md](https://github.com/getkern/kern/blob/v0.63.7/docs/BENCHMARKS.md)。

| 項目 | Kern | 相手 | 勝ち負け・注意 |
| ---- | ---- | ---- | ---- |
| 1 個（イメージから） | 3.6 ms | docker 294 ms・podman 288 ms | 勝ち。静かな機械での最速値で、34 回の中央値は 4.05 ms |
| 1 個（rootfs から） | 2.7 ms | rootless の runc 13.2 ms・bubblewrap 2.7 ms | bubblewrap とは同等。再現用スクリプトのこの行は systemd の scope を省く設定 |
| 200 個を並列 | 0.12 秒 | docker 16.6 秒・podman 43.6 秒 | 勝ち |
| 1 個（既定のネットあり） | 14.7 ms | 同じ条件の docker の値は表に無い | ネットなしより約 11 ms 遅い |
| 何も動いていないときの常駐 | 0 | docker 154〜160 MB・podman 0 | podman と同じ |

- 最初の 1 回は取得が大半（`alpine:3.19` で Kern 9.50〜11.29 秒・docker 10.68〜15.18 秒）
- I/O・公開ポートの帯域・待機中の多数のコンテナのメモリの値は、読んだ範囲では見つからなかった

### Nucleus（Linux）

| 項目 | Nucleus | 相手 | 勝ち負け・注意 |
| ---- | ---- | ---- | ---- |
| 低レベル runtime: 作成から最初の出力 | 19 ms | runc 40・youki 26・**crun 9** ms | crun に**負け**。root・2 CPU の VM・40 回の中央値 |
| 低レベル runtime: `docker run`（ネットなし） | 106 ms | runc 142・crun 103 ms | crun とほぼ同じ。20 回 |
| Docker 互換エンジン: 短い仕事（ネットなし） | 160.9 ms | docker 117.9 ms | **負け**（1.36 倍の時間） |
| 同（既定の bridge） | 386.5 ms | docker 165.5 ms | **負け**（2.34 倍の時間） |
| 同 exec | 87.0 ms | docker 52.2 ms | **負け** |
| 同 デーモンの準備 | 215 ms | docker 781 ms | 勝ち |

出典は [README](https://github.com/sig-id/nucleus/blob/v0.11.0/README.md) と
[benches/engine.md](https://github.com/sig-id/nucleus/blob/v0.11.0/benches/engine.md)（2026-12-26・Docker 29.10.1・2 vCPU・4 GiB の VM・root）。
出典はエンジンの倍率を 1.296 倍（ネットなし）・2.274 倍（bridge）と書くが、回ごとの比の中央値なので、表の中央値どうしの割り算とは違う。

### 値が限られる道具

| 道具 | 公開されている値 | 種類 | 出典 |
| ---- | ---- | ---- | ---- |
| Pelagos | 起動 約 150〜200 ms（youki に似た作りからの見積もり） | **見積もり** | [RUNTIME_STRATEGY_2026.md](https://github.com/pelagos-containers/pelagos/blob/v0.65.127/docs/RUNTIME_STRATEGY_2026.md)。測るスクリプトはあるが結果は未公開 |
| ArcBox（macOS だけ） | ホスト → VM 22.7 Gbps・VM → ホスト 15.0 Gbps（iperf3・1 本の流れ・macOS 26）。**ホスト → VM は複数の流れを同時に流すと崩れる** | 自己申告 | [docs/benchmarks/network.md](https://github.com/arcboxlabs/arcbox/blob/v0.11.3/docs/benchmarks/network.md) |
| ArcBox（macOS だけ） | cold boot 1.5 秒未満・待機 150 MB 未満・50 Gbps 超 | **目標** | [README](https://github.com/arcboxlabs/arcbox/blob/v0.11.3/README.md) |
| Containust | 起動の値なし。CI の回帰の上限だけ（1 万ファイルの展開 20 秒など） | 上限 | [docs/PERFORMANCE.md](https://github.com/RemiPelloux/Containust/blob/v1.5.0/docs/PERFORMANCE.md) |
| youki（低レベル runtime） | 作成・起動・削除 111.5 ms、runc 224.6 ms、**crun 47.3 ms に負け**（毎回ページキャッシュを破棄） | 自己申告（v0.3.3 の値） | [README](https://github.com/youki-dev/youki/blob/v0.9.0/README.md) |

## fandhe の今の値と #5985 で埋める欄

### 測ってある項目（自前の計測）

run [49844890205](https://github.com/Fandhe-AI/fandhe-container/actions/runs/49844890205)（2026-12-16・`947b35a7`・kernel 7.0.0-1020-azure・Docker 29.10.2・containerd v2.4.3・runc 1.5.3。#5529）。
npm と PSS は 3 回の中央値、fio は 1 回。「複製」は既定、「共有」は `--rootfs-overlay`。

| 項目 | Docker | fandhe（複製） | fandhe（共有） |
| ---- | ---- | ---- | ---- |
| npm ci 10 並列: 全部終わるまで | 4.95 秒 | 4.62 秒（0.93 倍） | 4.47 秒（0.90 倍） |
| npm ci 10 並列: メモリの山 | 1023.6 MiB | 1304.4 MiB（**1.27 倍・負け**） | 835.2 MiB（0.82 倍） |
| npm ci 10 並列: メモリの平均 | 540.1 MiB | 734.4 MiB（**1.36 倍・負け**） | 357.3 MiB（0.66 倍） |
| 50 コンテナ待機中の PSS | 374,044 kB | 58,550 kB（0.16 倍） | 未計測 |
| 同 60 秒の CPU 時間 | 0.204 秒 | 0.004 秒 | 未計測 |
| fio 4K ランダム書き（bind mount・direct=1） | 4,692 IOPS | 4,581 IOPS（0.98 倍） | 未計測 |
| 同（direct=0） | 47,627 IOPS | 47,284 IOPS（0.99 倍） | 未計測 |

fio はどちらもカーネルの bind mount なので、1 倍前後が自然な結果である（I/O 共有層〔IO-1〕は通らない）。

### #5985 の結果で埋める欄

Kiri・最新の Docker・fandhe を同じ仮想機で測る（#5985）。結果が出たら run の URL・版・回数と一緒に埋める。

| 項目 | Docker | Kiri | fandhe（複製） | fandhe（共有） |
| ---- | ---- | ---- | ---- | ---- |
| 起動時間（作成から片付けまで・中央値） | #5985 待ち | #5985 待ち | #5985 待ち | #5985 待ち |
| 同時に起動して待機中の PSS（常駐を含む） | #5985 待ち | #5985 待ち | #5985 待ち | #5985 待ち |

比べるときの注意:

- docker CLI の起動時間を含むか除くかで、Kiri の結果は大きく変わる。CLI だけの時間も測って並べると切り分けられる
- Docker と Kiri は root の常駐デーモン、fandhe は rootless で常駐なし。ネットの既定も違う（fandhe の既定は `none`）ので、条件をそろえるか注記する

### まだ測っていない項目

どれも **未計測**: 起動時間（CORE-10。実機の計測は #213・#230）、exec、公開ポートの帯域、コンテナとホストの間の転送、pull、200 個の並列起動。
道具の側に値がある項目なので、優勢・劣勢はまだ言えない。

## 速い理由と fandhe の対応する作り

| 観点 | 道具の作り | fandhe の作り | 差の見立て |
| ---- | ---- | ---- | ---- |
| 常駐プロセス | Kiri は root の常駐デーモン 1 個で、コンテナごとの shim なし。Kern・Pelagos は常駐デーモンなしで、コンテナごとに見張りのプロセス | 常駐なし。コンテナごとに supervisor 1 個（SUP-1） | 待機メモリは Docker の 0.16 倍。Kiri とは未計測 |
| プロセスの起動 | Kiri はデーモンが `clone3` 1 回で namespace と cgroup（`CLONE_INTO_CGROUP`）へ直接入れる | CLI → `systemd-run` → supervisor → 中間プロセス → PID 1（[startup-latency-bench.md](startup-latency-bench.md)） | fandhe はプロセスの起動が多い。時間への効きは**推測** |
| cgroup の委譲 | Kern は委譲済みの slice を使い回し、起動ごとの `systemd-run --scope` を省く（約 4 ms 減とコメントに記載）。使えない環境では scope に戻る | start のたびに `systemd-run --user --scope` で委譲 cgroup を取る（[cgroups.md](cgroups.md)） | fandhe での scope の時間は未計測 |
| rootfs | Kiri・Kern・Pelagos は展開済みの木を overlayfs の下位層として共有 | 既定はコンテナごとに複製。共有は opt-in（[shared-rootfs-overlay.md](shared-rootfs-overlay.md)） | メモリの山の差は計測済み（上の表）。起動時間への効きは**推測** |
| rootless のネット | Kern は pasta の接続を済ませた namespace を 2 個用意しておき、1 個のコンテナに 1 回だけ使う（14.7 → 約 3.5 ms とコメントに記載） | 名前つきネットワークの start で pasta を起動（[rootless-network.md](rootless-network.md)）。既定の `none` では起動しない | 名前つきネットワークだけに効く。時間は未計測 |
| 公開ポート | Kiri は user space の中継を nftables の DNAT に変え、10.3 → 55.8〜58.0 Gbit/s。Nucleus のエンジンは `iptables` などの起動が遅さの主因 | rootful は nftables を netlink で直接設定（DNAT）、rootless は pasta（NET-11・NET-9） | rootful は Kiri の修正後と同じ種類の経路。rootless は user space を通る。帯域は未計測 |
| 分離の設定 | Kiri の既定の seccomp は拒否リスト方式で、フィルタを短くして syscall ごとの負担を減らすと説明 | seccomp は最小の許可から開ける方式で、Landlock と監査も入る（CORE-5・SEC-4） | 起動と syscall の費用が増えうる（**推測**）。安全側の選択なので、速さのために緩める候補にはしない |

## 改善の候補（採否は #5395 で決める）

| 候補 | 効きそうな項目 | 根拠 | 決める前に確かめること |
| ---- | ---- | ---- | ---- |
| 1. rootfs の共有を既定にする・広げる | メモリの山と平均、ディスク、2 個目以降の作成時間 | 自前の計測で山が 1304 → 835 MiB（Docker の 1.27 → 0.82 倍）。調べた道具も共有が基本 | 起動時間への効き（#5985）、[shared-rootfs-overlay.md](shared-rootfs-overlay.md) の互換の差と安全の見直し（#4655） |
| 2. 起動ごとの `systemd-run` を減らす（委譲済み cgroup の使い回しなど） | 起動時間（CORE-10） | Kern は同じ rootless・常駐なしで slice を使い回し、約 4 ms 減と記載（自己申告） | まず `--scope-only` 診断で fandhe の scope の時間を測る。今の supervisor は「委譲された親に自分だけ」を前提に拒否するため、分離と後始末の設計の見直しが要る（CORE-4） |
| 3. rootless のネットを先に用意する | 名前つきネットワークを使うコンテナの起動時間 | Kern は pasta の起動 約 11 ms を経路から外したと記載（自己申告） | fandhe での pasta の時間。待機プロセスが残るので「コンテナ 0 個で常駐 0」（SUP-1）とぶつかる |

順番の見立て: 1 は自前の計測で効きが出ている。2 と 3 は他の道具の記述だけが根拠なので、fandhe での内訳を測ってから判断する。

## 関連

- 目指す姿と改善の判断: #5395。3 者の計測: #5985。Docker との比べ直し: #5529
- リソース効率の目標値: [resource-efficiency-target.md](resource-efficiency-target.md)（CORE-8・CORE-9）
