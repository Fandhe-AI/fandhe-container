# CRI ストリーミングサーバー基盤と URL 発行

CRI の `Exec`・`Attach`・`PortForward` は、RPC 自体ではデータを流さず「ストリーミングサーバーの URL」を返す。kubelet / apiserver はその URL へ HTTP（SPDY/3.1 の Upgrade）で接続して入出力をやり取りする。本書は、その土台（HTTP サーバーの起動・URL 発行・トークンの失効）の設計記録である（CRI-6・TASK-63.1・#679。依存の承認は #678）。本番 backend の設計（#3752）も「本番 backend の設計」の節に含める。

実装は `crates/cri/src/streaming.rs`（SPDY は `streaming/spdy.rs`・`streaming/remotecommand.rs`、Attach は `streaming/attach.rs`、Exec は `streaming/exec.rs`）。結合試験は `crates/cri/tests/streaming_server.rs`・`streaming_attach.rs`・`streaming_exec.rs`。

## スコープ

| 項目 | 本書の範囲 | 担当 |
| ---- | ---------- | ---- |
| HTTP/1.1 サーバーの起動・ルーティング・接続の上限と期限 | 実装済み | #679 |
| URL の発行（一意・単回使用・TTL つき） | 実装済み | #679 |
| 3 RPC の入力検証と存在照合 | 浅い検証まで実装済み | #679 |
| Exec の SPDY/3.1・Upgrade 後のストリーム | 実装済み（`ExecStreamHandler`。#681 の codec・交渉・`SessionLimits` を再利用。本番の起動役は plugin-cri の `SupervisorExecLauncher` で結線済み〔Linux のみ。stdin・stdout・stderr と tty〔stdin・stdout・resize。stderr は RPC 時に `INVALID_ARGUMENT`。#4417〕を扱い、名前の argv[0] はコンテナの `PATH` で解決する〔#5215〕、非 Linux は未結線の `UNIMPLEMENTED`〕。注入が無ければ Exec は結線済みと答えず、RPC は `UNIMPLEMENTED`） | #680（TASK-63.2）・#3761 |
| Attach の SPDY/3.1・remotecommand・Upgrade 後のセッション | 実装済み（fake backend での結合試験）。本番の backend は読み取り専用〔`LogFollowAttachBackend`。回転ログの follow〕で結線済み。非 Linux ではこの読み取り専用が本番で、stdin・tty は RPC 時と接続時に `INVALID_ARGUMENT`。Linux の本番は完全版（#4077・#4078）。backend が無ければ Attach は結線済みと答えず、RPC は `UNIMPLEMENTED`） | #681（TASK-63.3）・#3763 |
| PortForward | `PortForwardHandler` は実装済み。NODE の dialer で結線済み。POD は `PodNetnsDialer`（#4484。保持役の fd と `netns-dial` helper）で、Linux・非 root で保持役（`ProductionPodHolder`）を注入した構成だけ結線済み（#4486）。それ以外の構成（rootful・注入なし・非 Linux）は RPC 時に `UNIMPLEMENTED`、`CONTAINER`・`TARGET`・未知の network も RPC 時に `UNIMPLEMENTED`（別の固定文。#4485）、`POD` で保持役の記録が無ければ `FAILED_PRECONDITION`。実機は `netns_dial_userns`（#4480・#4481）と `production_binary_exec_real` の段 F（#4487）で照合済み（platform-ci の ubuntu）。実 crictl・kubectl での確認は人間担当（#3730） | #682（TASK-63.4）・#3755・#3766（#4477〜#4487） |
| plugin-cri からのサーバー起動と `with_streaming` での注入 | 実装済み（loopback で起動し `StreamDispatcher` で注入。結線済みは PortForward〔NODE と、Linux・非 root で保持役を注入した構成の POD。#3755・#4486〕・Attach〔読み取り専用。#3763〕・Exec〔Linux のみ。#3761〕。非 Linux の Exec は「not wired」の `UNIMPLEMENTED`） | #3754 |
| `ExecSync`（単項 RPC。Exec の helper を再利用） | RPC の入口は実装済み（`with_exec_sync` で起動役を注入したときだけ。未注入は `UNIMPLEMENTED`。#5361）。計装も実装済み（#5362）。plugin-cri の Linux で結線済み（`with_production_exec_sync`。非 Linux は `UNIMPLEMENTED`。#5363）。実機前提試験は `production_binary_exec_real` の段 X（#5364。platform-ci の ubuntu）。下の「ExecSync（#4137）」 | #4137・#5360〜#5364 |
| 本番 backend（Exec の helper・Attach・PortForward の dialer） | PortForward の NODE の dialer は実装済み（#3755）。Exec の stream-exec helper は実装済み（#3760）、plugin-cri 側の本番 launcher と結線も実装済み（#3761。tty も #4417 で結線済み）。Attach は段階 1（読み取り専用）が実装済み（#3763）で、完全版も Linux で実装済み（#4077・#4078）で、実機前提試験 `production_binary_attach_real` も済み（#4079。往復・EOF・resize を照合。platform-ci の ubuntu）。POD の PortForward も実装済み（#3766 の子 issue #4477〜#4487。Linux・非 root で保持役を注入した構成だけ結線）。設計は「本番 backend の設計」の節 | #3753〜#3766 |

## バインドの方針

- 既定は `127.0.0.1:0`（loopback、OS が空きポートを選ぶ）。外部への公開は `StreamingConfig::allow_external` を明示したときだけで、`0.0.0.0`・`::` も外部として扱う（`::ffff:127.0.0.1` など IPv4 射影の loopback も loopback とは扱わず外部とする。緩めない・plugin-cri の判定と揃える。#4238・SEC-1）。違反は起動時に `INVALID_ARGUMENT`（fail-closed）
- 発行 URL の host は `StreamingConfig::advertise_addr`（IP）を使い、ポートは実際の待ち受けポートにする。未指定なら bind したアドレスを使う。`0.0.0.0`・`::` で bind するときは kubelet から到達できない URL になるため広告アドレスを必須とし、無ければ（または広告アドレスが未指定アドレス・マルチキャストなら）起動時に `INVALID_ARGUMENT`（fail-closed）。ワイルドカード・未指定・マルチキャストの判定は IPv4 射影形を正規化してから行う（`::ffff:0.0.0.0` も拒否する。#4238）。広告アドレスは broadcast（`255.255.255.255`・射影形を含む）と IPv4 互換形 `::a.b.c.d`（`::` `::1` を除く）も拒否し、URL は射影形を IPv4 表記（`http://192.0.2.7:PORT`）で組み立てる（#4290）。残余: 240/4（broadcast 以外）・サブネット宛て broadcast・zone つき IPv6 は拒否せず、bind 側の互換形・broadcast は OS 任せ
- 外部へ公開するときは TLS も認証も無い。URL を知ることが唯一の認可なので、前段のネットワーク制御（ファイアウォール・リバースプロキシ等）で守ること
- plugin-cri の CLI は `--streaming-bind <ADDR>`・`--streaming-allow-external`・`--streaming-advertise <IP>` を `StreamingConfig` の `bind`・`allow_external`・`advertise_addr` へ 1:1 で写す（#4110・CRI-6・REPAIR-3）。`allow_external` は bind アドレスから推測せず別の明示フラグにする。cri の `validate()` に通し、さらに「opt-in だけ・広告だけが立つ指定」（非 loopback の bind なしの `--streaming-allow-external`、`--streaming-allow-external` なしの `--streaming-advertise`）も拒む。違反は起動前に `error: INVALID_ARGUMENT: invalid --streaming-* argument`（終了コード 2、値は含めない）。非 loopback で実際に待ち受けたときだけ、起動時に警告 1 行（`cri_streaming_external_exposure`、固定文言、アドレスなし）を stderr へ出す
- UDS での待ち受けは扱わない。kubelet は返された `http://` の URL へ接続するため、UDS の URL を kubelet が使える根拠の一次情報が無い（未確認・後続）

## トークン

| 項目 | 値 |
| ---- | -- |
| 乱数源 | unix は `/dev/urandom`（文字デバイスであることを確認）。非 unix は `UNAVAILABLE`（弱い代替を作らない） |
| 表現 | 32 バイトを小文字 hex 64 文字 |
| 有効期間 | 既定 60 秒（kubelet のトークンキャッシュの TTL に合わせる）。上限 600 秒、0 は拒否 |
| 使用回数 | 単回。種別違い・期限切れで照合に失敗しても取り除く |
| 保持件数 | 既定 1000（`RESOURCE_EXHAUSTED`）。発行時に期限切れを掃除する |
| 保存するもの | 発行時の要求そのもの。URL から要求を組み立て直さない（改ざんを受けない） |

トークンはログ・エラー・`Debug` に出さない。

## 期限と上限（REPAIR-5）

| 項目 | 既定 |
| ---- | ---- |
| HTTP ヘッダの読み取り | 10 秒 |
| Upgrade しない要求の接続全体 | ヘッダ読み取りの 3 倍 |
| 同時接続数 | 64（超えた接続は即座に閉じる） |
| 読み取りバッファ | 16 KiB |
| パスの長さ | 256 バイト |

Upgrade 後の期限（`StreamingConfig::stream_creation_timeout` 既定 30 秒・`stream_idle_timeout` 既定 4 時間。いずれも kubelet の既定。上限は 5 分・24 時間、0 は拒否）は下の「Attach」に記す。接続は 1 要求ごとに閉じる（keep-alive 無し）。

## ルーティング

- メソッドは GET / POST のみ（それ以外は 405）
- `/exec/{token}`・`/attach/{token}`・`/portforward/{token}` 以外は 404。トークンは小文字 hex の 64 文字以外を照合の前に 404 にする
- 未知・失効・使用済み・種別違いはすべて同じ 404 にする（区別すると探索の手がかりになる）
- 有効なトークンの要求は `StreamHandler` に渡す。既定の `NotImplementedHandler` は結線済みの種別を持たず（URL は発行されない）、到達した要求には 501 を返す（多層防御）

## Attach（TASK-63.3・#681）

### 構成

| ファイル | 役割 |
| -------- | ---- |
| `streaming/spdy.rs` | SPDY/3.1 のフレーム codec。型付きの `Frame`・31 ビットの `StreamId`・辞書つき zlib のヘッダブロック。Exec（`exec.rs`）・PortForward も再利用する |
| `streaming/spdy_dictionary.rs` | SPDY/3 の辞書 1423 バイト。出典は `NOTICE`（moby/spdystream）。Adler-32 を draft の辞書 ID（`0xe3c6a7c2`）と照合する試験がある |
| `streaming/remotecommand.rs` | `*.channel.k8s.io` の交渉（v4・v3・v2）・`streamtype` の割り当て・`metav1.Status` の JSON・resize の JSON・`SessionLimits` |
| `streaming/attach.rs` | `AttachHandler`（`StreamHandler`）・`AttachBackend`（注入点）・1 接続 1 タスクのセッション |
| `streaming.rs` の `StreamDispatcher` | 種別ごとのハンドラの振り分け。未設定の種別は結線済みと答えず、URL は発行されない（到達した場合の 501 は多層防御）。#680・#682 は同じ型へ足す |

### 交渉と流れ

1. トークン照合の後、`X-Stream-Protocol-Version`（無ければ 400）から、クライアントの提示順で最初に対応する版を選ぶ（合う版が無ければ 403 と `X-Accepted-Stream-Protocol-Versions`）。次に `Connection: Upgrade` と `Upgrade: SPDY/3.1` を確認する（無ければ 400）。kubelet の `Handshake` → `UpgradeResponse` の順
2. 101 でエコーして Upgrade。IO を受けたタスクが `ConnectionPermit` を寿命まで持つ（接続数の上限を守る）
3. クライアントが SYN_STREAM で error・stdin・stdout・stderr（tty では resize）を `streamtype` つきで開く。サーバーは開いたものから SYN_REPLY を返す。重複は RST_STREAM(STREAM_IN_USE)、未知の種別・要求していない種別・ストリーム数超過は RST_STREAM(REFUSED_STREAM)、偶数または減少する ID は RST_STREAM(PROTOCOL_ERROR)
4. 要求した種別が揃ったら `AttachBackend::attach`（期限 10 秒）を呼ぶ。失敗は error ストリームの Failure Status
5. 中継。backend の stdout / stderr → DATA、DATA(stdin) → backend の stdin、FIN(stdin) → backend の stdin を shutdown、resize の JSON → backend の resize
6. コンテナの終了で残りの出力を最大 5 秒流し、error ストリームへ Status（v4 は JSON の Success。v3・v2 は成功時に何も書かない）、未送の FIN、GOAWAY を送る（最大 5 秒）。どの終了でも backend の stdio・終了通知を drop して資源を解放する

### 意図的な逸脱: flow control を強制しない

SPDY/3.1 は窓（既定 64 KiB）を超える DATA の送信を禁じる。しかし client-go が使う moby/spdystream は flow control を実装せず（`WINDOW_UPDATE` を送らず、受けても "unhandled frame type" として捨てる。commit c59e5d73 の `connection.go` で確認）、窓を強制すると 64 KiB を送った時点で永久に止まる。そのため WINDOW_UPDATE・SETTINGS は受理して無視し、送信を窓で止めない。滞留はセッションの出力バッファ（128 KiB で backend の読み取りを止める）と stdin の滞留（128 KiB でクライアントの読み取りを止める）で有界にする。試験 `cri6_attach_flow_control_large_output` が 256 KiB の出力が WINDOW_UPDATE 無しで届くことを固定している。flow control を守る SPDY/3.1 クライアントは対象外（kubelet / crictl / kubectl は対象）。

### 上限（外部入力）

| 項目 | 値 |
| ---- | -- |
| 受信フレームのペイロード | 256 KiB（確保の前に検査） |
| ヘッダブロックの展開後 | 16 KiB（zlib bomb は上限で拒否）。ヘッダ 64 組まで |
| ストリーム | 5 本まで。同一種別は 1 本 |
| 送信 DATA 1 フレーム | 32 KiB |
| resize の JSON の滞留 | 4 KiB |
| 期限 | ストリーム作成 30 秒・backend 接続 10 秒・idle 4 時間・終了後の流し切り 5 秒・最後の送出 5 秒 |

違反は GOAWAY(PROTOCOL_ERROR) で閉じ、部分的に解釈して続行しない。Status の message はコード別の固定の英語で、コンテナ ID・内部のパスを含めない。

### tty と stderr

CRI の定義は tty のとき stderr を false に固定する。RPC（`validate_attach_request`）は守らない要求を `INVALID_ARGUMENT` にする。接続時のハンドラは kubelet の `NewOptions` に合わせ、tty の stderr を要求していないものとして扱う。RPC はさらに running でないコンテナを `FAILED_PRECONDITION`、未知を `NOT_FOUND` にする。接続時にも backend が再確認する。

### Attach の本番 backend（段階 1 は実装済み・完全版は未実装・REPAIR-3）

実行中コンテナの stdin / stdout / stderr と tty を渡す経路は、core の `ContainerRuntime` にも supervisor にも無い（CreateContainer の `stdin`・`stdin_once`・`tty` の bundle への反映もまだ）。`ContainerRuntime` トレイトの拡張か supervisor の新しい経路かは PLUG-1・SUP 系の設計判断（main の設計が要る）であり、本 issue では注入点（`AttachBackend`）までとした。判断材料として、supervisor のログの sink は stdout / stderr を読んでいるため読み側だけは供給できる可能性があるが、stdin の経路と tty は無く、断定していない。plugin-cri からの `StreamingServer` の起動と `StreamDispatcher` / `AttachHandler` の組み立ては #3754。方式の設計は「本番 backend の設計」の「Attach」節。段階 1（読み取り専用）は #3763 で実装済み、完全版（stdin・tty・resize）は #3765 の設計に従い Linux で実装済み（#4077・#4078。実機の確認は #4079）。

## Exec（#680・TASK-63.2・CRI-6）

`ExecStreamHandler`（`StreamHandler` の実装）を `StreamDispatcher::with_exec` で登録する（単独なら `bind_with_handler` に直接渡してもよい。Exec 以外の種別は結線済みと答えず、URL は発行されない）。SPDY の codec・交渉・status・resize の解析・期限（`SessionLimits`）は Attach と共通の `spdy.rs`・`remotecommand.rs` を使い、`exec.rs` に残るのは Exec 固有の部分（起動役 `ExecStreamLauncher`・プロセスの終了コードから Status への変換・stdin の stall 期限）だけである。

- 交渉・ストリーム割り当ては Attach と同じ（v4・v3・v2。resize は v3 以降）。受け付ける組は発行時に保存した `ExecRequest` から決める（`StreamOptions::expected`）
- 終了の通知: v4 は error ストリームに `metav1.Status` の JSON。成功は `{"metadata":{},"status":"Success"}`、非 0 は `reason: NonZeroExitCode` と `details.causes: [{"reason":"ExitCode","message":"<code>"}]`。v3・v2 は成功時に何も書かず、非 0 は `command terminated with exit code <code>` のテキスト（kubelet と同じ）。起動失敗・待ち失敗は `InternalError` の固定文で、内部のパス・エラー文は載せない。続けて未 FIN の出力に FIN、GOAWAY を送り閉じる
- フロー制御は Attach と同じく強制しない（「意図的な逸脱」）。送信キュー 1 MiB の上限と、stdin をプロセスへ書き終えるまで次のフレームを読まないことで背圧を TCP に任せる。試験 `cri6_exec_large_stdin_roundtrip_beyond_window` が 256 KiB の往復を固定する
- 期限（REPAIR-5）: `SessionLimits`（作成 30 秒・idle 4 時間・流し切り 5 秒・最後の送出 5 秒）に加え、Exec 固有の `launch_timeout`（既定 30 秒）と `stdin_stall_timeout`（既定 60 秒。溜めた stdin をプロセスが読まないとき、ソケットを読めず切断を検知できない時間の上限）
- 受信バッファが上限を超えた場合は EOF と区別して `ProtocolError`（GOAWAY）で閉じる
- インスタンスの照合（#4286・CRI-5・SEC-1・CORE-1）: `Exec` RPC は URL の発行前に、実行層の `state` を `exit_observe_timeout`（有界）で 1 回読み、コンテナのインスタンス識別子を `StreamRequest::Exec { request, instance }` に保存する（実行層が無いスタブ経路は `None`。読めなければ RPC を失敗させ URL を発行しない）。起動役は対象のプロセスを決める状態読み取りと同じ読み取りで得た値と `adapter::instance_matches`（shim v2 の T5 と同じ規則。`None` 同士は通し、値違い・片側だけ `None` は不一致）で比べ、不一致なら helper を起動せず `FAILED_PRECONDITION` `"container was recreated after the exec request"`（`MSG_EXEC_INSTANCE_CHANGED`。ID・値を含めない）で拒否する。コードが shim の `NOT_FOUND "exec not found"` と違うのは、後者が登録簿から除去した結果の語彙で、ストリーミング経路には登録簿が無いため。kubelet には他の起動失敗と同じ `InternalError` の Status として見える
- 発行前の照合（#4322・CRI-2・CRI-6・SEC-1）: CRI の記録 `ContainerRecord` は create 時に実行層が報告したインスタンスを `instance` として持ち（記録ファイル v2 の `instance=` 行にも書き、再採用は記録の値をそのまま復元する。core が今報告する値で補わない）、`Exec` RPC は URL の発行前に、この値と発行時に読んだ値を同じ `instance_matches` で比べる。不一致、または記録が `None` で現在値がある場合は `FAILED_PRECONDITION` `"container was recreated after it was created through CRI"`（`MSG_EXEC_INSTANCE_NOT_CREATED_ONE`）で URL を発行しない（fail-closed）。旧版の記録（v1）・write-ahead 段階で落ちた記録・本変更前に作られたコンテナは記録が `None` のため、本番の実行層（必ず値を報告する）のもとでは Exec が拒否される。回復手順は RemoveContainer → CreateContainer（運用上は pod の再作成）。再評価条件: v1 の記録を持つ稼働環境があり Exec の拒否が運用上の問題として報告されたとき。両側 `None`（スタブ・識別子を報告しない実行層）は従来どおり通る

### 注入トレイト `ExecStreamLauncher`

core の `ContainerRuntime` に exec は無く、shim v2 の `TaskExecLauncher` は stdio を持たない（containerd の FIFO 前提）。そこで stdio を持つ起動役を `crates/cri` の注入トレイトとして定義した（`ContainerRuntime` は変えない。PLUG-1）。`ExecLaunch` には発行時に保存した要求から作った値だけを入れ、通信路の内容から cmd を組み立てない。契約は、要求された stdio だけを返す・`ExecSession` の drop でプロセスを止める・`ExecLaunch::instance` を起動時の状態読み取りと照合して不一致なら起動しない（#4286）・コンテナの namespace / cgroup / seccomp / capability を継承して広げない（SEC-1）・panic しない。**本番の実装は plugin-cri の `streaming::exec_launcher`（#3761）**。supervisor の exec 入口（pidfd 経由）へ stdio のパイプと pty を付ける橋渡しの設計は「本番 backend の設計」の「Exec」節（#3757〜#3762）。

## PortForward（#682・TASK-63.4・CRI-6）

- Upgrade 前の照合: `Connection: Upgrade`・`Upgrade: SPDY/3.1`・`X-Stream-Protocol-Version: portforward.k8s.io` のすべてが揃わなければ 400（Upgrade しない）。101 応答に同じ 3 ヘッダを載せる。WebSocket は未対応
- ストリームの対: クライアントが `streamtype`（error / data）・`port`・`requestid` のヘッダ付きで SYN_STREAM を送る。受けるたびに SYN_REPLY を返し、同じ `requestid` の error と data が揃ったら転送先へ接続する。クライアント起点の ID は奇数のみ
- 拒否（RST_STREAM の REFUSED_STREAM）: 不正な `streamtype`・`port`（10 進の数字のみ・1..=65535）・`requestid`（空・64 バイト超）、保存済み要求の `port` 一覧が非空でそれに無いポート、同時ストリーム数の超過、同じ対への重複
- 転送: data の DATA は TCP へ書き、FIN で TCP の書き込み側を shutdown する。TCP の EOF は DATA の FIN にし、両方向が閉じたら error ストリームも FIN で閉じる。接続失敗は error ストリームへ固定の英文（`error forwarding port <port>: connection failed`）を書いて両ストリームを FIN で閉じる
- 他の種別と同居させるときは `StreamDispatcher::with_port_forward` に登録する（`with_fallback` の連鎖は持たない）
- PING は同じ ID で返す。SETTINGS・WINDOW_UPDATE・HEADERS は読み飛ばし、フロー制御は持たない（kubelet の SPDY 実装も窓を強制しない前提。実クライアントでの確認は本番 backend の結線後）。GOAWAY・切断で終了する
- 転送先への接続は `PortForwardDialer`（`pod_sandbox_id` と `port` で `std::net::TcpStream` を返す）に切り出す。cri は名前空間の具象を知らず、既定でホストの loopback へつなぐ実装を置かない。本番の dialer（NODE ネットワークの pod と、pod の netns へ入って接続する POD ネットワークの pod）と plugin-cri でのサーバー起動・ハンドラ注入の設計は「本番 backend の設計」の「PortForward」節（NODE は #3755、POD は #3766）

| 項目 | 既定値 | 設定 |
| ---- | ------ | ---- |
| 転送先への接続の期限 | 10 秒 | `PortForwardConfig::dial_timeout`（NODE は `127.0.0.1` と `::1` の 2 回の試行で共有し延ばさない。#4575） |
| 対が揃うまでの期限 | 30 秒（kubelet の stream creation timeout 相当） | `pair_timeout` |
| Upgrade 後の idle の期限 | 4 時間（kubelet の stream idle timeout 相当） | `idle_timeout` |
| 同時ストリーム数 | 128 | `max_streams` |
| 受ける DATA の 1 フレームの最大長 | 256 KiB（共通 codec の `MAX_INCOMING_PAYLOAD`。1024..=この値） | `max_frame_bytes` |
| 1 対の書き込み滞留・送信キューの上限 | 256 KiB（超えると読み取りを止める） | `max_pending_bytes` |
| 転送先への書き込みが進まないまま滞留してよい時間（対ごと） | 30 秒 | `write_stall_timeout` |
| blocking の dial の同時件数（ハンドラ全体） | 32（1..=256。取れなければ接続失敗） | `max_inflight_dials` |

- 転送先が TCP を読まない対は、滞留が上限に達すると SPDY 接続全体の読み取りが止まり、別の対の DATA・RST_STREAM も処理できなくなる。`write_stall_timeout` の間書き込みが 1 バイトも進まなければ、その対を RST_STREAM(CANCEL) で閉じて滞留分を捨て、受信を再開する（書き込みが進む遅い転送先は打ち切らない。REPAIR-5）。試験は `cri6_stalled_target_does_not_block_other_pairs_or_rst_stream`
- blocking の dial の枠は `PortForwardHandler` が持ち、全セッションで共有する。枠は `spawn_blocking` の処理が終わるまで返らないため、future の破棄・期限切れ・セッションの張り直しで上限を超えて積めない。残余: 起動済み・待機中の blocking 処理そのものは取り消せない（dialer の `timeout` に委ねる）

- ヘッダブロックの上限と SPDY/3 の zlib 辞書（出典と帰属表示）は共通 codec（`spdy`・`spdy_dictionary`）の記述に従う。超えたら GOAWAY(PROTOCOL_ERROR) で切断する
- 観測: セッションの終了理由（`PortForwardEnd`）を `PortForwardObserver` に渡す。ポート・トークン・アドレスは載せない

## 本番 backend の設計（#3752）

2026-11-03 に main が決めた要点（Attach は段階方式、Exec は制御チャネルの exec 要求と fd 渡しで孤児時に縮退しない、PortForward は NODE を先に入れ POD は #2877 の後、依存は plugin-cri から supervisor への一方向で cri に実装を入れない）を詳しくした設計記録である。後続の兄弟 issue（#3753〜#3766。親 #3726・TASK-63・MS-7）はこの記録を正として実装する。オーナーの判断（2026-11-12・#4116）は末尾の「オーナー判断（#4116・2026-11-12）と残る確認事項」にまとめ、それ以外は確定扱いとする。**本節は設計記録であり、実装の状況は冒頭の表と各小節の「実装」の記述を正とする。Exec（#3761）・Attach（#3763 の読み取り専用と、Linux の完全版 #4077・#4078。実機前提試験は #4079 で実装済み）・NODE の PortForward（#3755）は実装済みで、POD の PortForward も実装済みである（#4477〜#4487。ただし Linux・非 root で保持役を注入した構成だけ結線され、他の構成は `UNIMPLEMENTED`。REPAIR-3）**。

対象ビヘイビア: CRI-6・PLUG-1・SUP-4・SUP-6・SEC-1・REPAIR-2・REPAIR-3・REPAIR-5（関連: CORE-1・CORE-5・SUP-3・SUP-5・SUP-7・NET-3）。

### crate の担当と依存方向（PLUG-1）

| crate | 担当 | 入れないもの |
| ----- | ---- | ------------ |
| `crates/cri` | 注入トレイト・handler・URL 発行・RPC の検証。#3755 で PortForward の対象の型を足す | 本番の注入トレイトの実装、supervisor への依存 |
| `crates/plugin-cri` | 3 つの本番 backend（`ExecStreamLauncher`・`AttachBackend`・`PortForwardDialer`）、`StreamingServer` の起動と `with_streaming` の注入（#3754） | `run_command_with_pidfd` の直接の呼び出し（plugin-cri は多スレッドのため） |
| `crates/supervisor` | 制御チャネル（kind 6 / 7 は既存のまま。完全版 Attach の種別は #3765）、exec helper の入口 `stream-exec`、helper との channel の codec、fd 渡しの安全な公開 API、`ExecLaunchIo` の拡張、ログ reader の取り消しの口 | cri の型への依存 |
| `crates/core` | exec の stdio の付け替え（#3757）、pty の割り当てと `TIOCSWINSZ` の薄いラッパー（#3758） | — |

- 辺は plugin-cri から cri・supervisor・core と、supervisor から core だけで、新しい辺も外部依存も増えない。tokio の feature も増やさない（plugin-cri は `rt`・`net`・`time` の current_thread。`process`・`signal` は使わない）

### Exec（SUP-6・SEC-1・REPAIR-2・REPAIR-5）

**前提**:

- `run_command_with_pidfd` 系は setns と `fork_single_threaded` のため、呼び出し元が単一スレッドに限られる。supervisor 本体は多スレッドで直接呼べず、healthcheck は `/proc/self/exe` の 3 段で回避している（[healthcheck-exec-helper.md](healthcheck-exec-helper.md)）
- 制御チャネルは固定長で payload は 64 バイトまで（`MAX_PAYLOAD`）。kind 6 は pid と deadline、kind 7 は hold と cgroup 名
- 起動時の pidfd の出所は稼働中の supervisor だけで、記録 pid から `pidfd_open` しない（[exec-without-supervisor.md](exec-without-supervisor.md)）

**再利用の確認結果**: CLI の exec の経路（[exec-pidfd-handover.md](exec-pidfd-handover.md) の案 A。kind 6 `ExecHandoverRequest` と kind 7 `ExecCgroupNotify`、`ControlExecHandover`）は CRI の Exec にそのまま再利用できる。制御チャネルの codec は変更しない。

**方式比較**:

| 案 | 内容 | 評価 | 判断 |
| -- | ---- | ---- | ---- |
| α | plugin-cri が、同じディレクトリの supervisor の実行ファイルを第 1 引数 `stream-exec` で起動する。これが単一スレッドの helper になり、既存の `ControlExecHandover` で kind 6 の pidfd の複製を受け、kind 7 で exec 子 cgroup を通知し、拡張した stdio つきで `run_command_with_pidfd_*` を呼ぶ | 制御チャネルの新しい種別も可変長 frame も要らない。kind 7 のガードによる回収、uid の照合、同一性の照合（`identify_pid1_with_pidfd`）、監査 sink の作成順は CLI の exec と同じ経路を使う。argv は healthcheck helper と同じく `--` の後ろの配列で渡し、64 バイトの制約を受けない。新しい `unsafe` は sys の複数 fd 送信への一般化だけ | 採用 |
| β | supervisor が exec 要求（argv・stdio の fd）を受け、healthcheck と同じ reaper / helper を自分で起動する | argv が 64 バイトを超えるので可変長 frame（`VERSION` と互換方針の変更。REPAIR-2 の範囲が広がる）か別の文書が要る。helper へ 4 本以上の fd を渡すには `pre_exec`（sys の外の unsafe）か 2 段目の SCM_RIGHTS が要る。セッション中（最長 1 時間）の待ちのスレッドが supervisor に常駐し、再 launch の pause の対象が増える | 不採用 |
| γ | plugin-cri が自分のプロセスで `run_command_with_pidfd` を呼ぶ | plugin-cri は tokio と blocking pool で多スレッドのため成り立たない | 不採用 |

helper を supervisor の bin に置く理由は、exec の領域（healthcheck の `healthcheck-exec` の前例・`exec.rs`・試験の harness）が supervisor にまとまること、plugin-cri が start と同じ解決（`current_exe()` と同じディレクトリの固定名。PATH は探さない）で起動できること、plugin-cri の `main` の argv の振り分けを増やさないことの 3 点。plugin-cri の `/proc/self/exe` で振り分ける案は、plugin-cri 側に exec の領域が分散するため採らない。

「pidfd の保持者は supervisor だけ」は、出所が supervisor だけで helper は複製を一時的に持つだけ、という意味で読む（CLI の exec と同じ。案 A の承認範囲）。孤児時は kind 6 が `Unavailable` になり、記録 pid へ縮退せず失敗する。

**経路**:

1. plugin-cri が stdio の端と socketpair を作る。stdin・stdout・stderr は pipe とし、親側は tokio の `pipe::Sender`・`pipe::Receiver` にする（nonblocking で読め、子孫が端を持ち続けても止まらない）。socket にしないのは、コマンドが `/dev/stdout` をパスで開き直すと `ENXIO` になるため（SUP-6・#5876）。mode は向きで分け、stdin は 0444、stdout・stderr は 0222 とする。`CAP_DAC_OVERRIDE` の効かないプロセスは、逆向きと `O_RDWR` では開けない（`EACCES`）。理由と前提は `crates/supervisor/src/exec/command_pipe.rs`。容量は既定で 64 KiB と socket より小さく、コマンドが stdin を読まないまま `stdin_stall_timeout` に達する送信量もその分だけ減る。tty のコマンドは pty を開くため対象外
2. helper を `env_clear`・cwd `/`・argv[0] 固定で起動する
3. helper は次の順で進む。`close_fds_from(3)` と `set_dumpable(false)`、引数の検証（`--root`・`--id`・`--expect-pid`・`--timeout-ms`・stdio のマスク・`--` 以降の argv。argv[0] は絶対パスか `/` を含まない名前で、名前は setns 後にコンテナの `PATH` で探す）、状態記録の照合（Running・pid の一致）、`launch_env_for` の読み取り、`default_audit_sink` の作成（作れなければ exec しない）、kind 6 で pidfd を受ける（期限 5 秒）、stdio の fd を受ける、cgroup の作成直後に kind 7 で通知して ack を受ける（10 秒）、`Started` を返す、worker を fork する、結果を返す

| helper の fd | 中身 |
| ------------ | ---- |
| 0 | plugin-cri との channel（socketpair の子側、blocking） |
| 1 | `/dev/null` |
| 2 | 診断行（JSON 1 行。上限つきで plugin-cri の構造化ログへ転送する。healthcheck と同じ扱い） |

- channel の frame は固定長・big-endian で、壊れた値を表現できない型にする（REPAIR-2）。plugin-cri から helper へは `StdioHandover`（マスクと、そのビット数ちょうどの fd を SCM_RIGHTS で送る。最大 3 本）。helper から plugin-cri へは `Started`・`PtyMaster`（tty のときだけ fd 1 本）・`Spawned`（コマンドのホスト側 pid。fork の後に高々 1 回。届かないこともある。#4316）・`Result`（exited n / signaled s / not_started 段 コード / failed コード）。受け側は fd の本数・`MSG_CTRUNC`・マスクとの不一致をすべて拒否し、受け取った fd は drop で閉じる。magic・各 frame の長さ・語彙は #3759 で確定し、本書は構造と上限だけを定める
- pre_exec を使わず、子に渡す fd は `Stdio` の 3 本だけにする（新しい unsafe を sys の外に作らない）

**stdio と pty**:

- stdin / stdout / stderr を別々に付け替える処理は core（#3757）が持ち、`ExecLaunchIo` を拡張する。要求されない stdio は `/dev/null` のまま。既存の healthcheck の挙動は変えない
- pty は worker（コンテナの mount namespace に参加した後）が、コンテナの devpts（`/dev/ptmx` は `pts/ptmx` への symlink。[dev-default-mounts.md](dev-default-mounts.md)）で開く。runc と同じくコンテナ内で `ttyname` が成り立つ。slave は `setsid` と `TIOCSCTTY` で controlling terminal にして fd 0〜2 に付ける。master は core の既存の worker から親への SCM_RIGHTS で helper へ返し、helper が channel の `PtyMaster` で plugin-cri へ返す。受け側（`stream_exec::channel::recv_from_helper`）は core の `PtyMaster::from_received`（文字デバイス 5:2 かつ `TIOCGPTN` の成功）で検証し、不一致は fd を閉じて `NotPtyMaster`（`InvalidArgument`）で拒否する（#4100）。受信に失敗した channel からは再び受信しない（最後の失敗通知の送信だけ許す）。本番の CRI 経路での確認は `production_binary_exec_real` の段 T（#4417）が担う。開く位置は、Landlock と seccomp の再適用の **後** に `ExecReady::allocate_pty` で、照合済みの `/` の fd から `dev` → `pts` → `ptmx` を 1 要素ずつ symlink 非追従で辿って開く（#3758 で確定。コマンドと同じ権利で開き、launch より広げない。暗黙の `/dev/pts` に `READ|WRITE|IOCTL_DEV` が付くため通る想定で、実コンテナでの確認は #3762。通らなければ再適用の前へ移す判断をオーナーに仰ぐ）。supervisor 側の結線は #4416 で実装済み: helper の `--tty`（`--stdio 0` と組。併用は `InvalidArgument`）、exec 層の `ExecLaunchIo::pty` のフック、親が応答者の刻みで `ExecPtyReceiver::try_receive` により非ブロッキングに master を受ける方式（ブロッキングで待つと worker の `allocate_pty` 中の syscall が seccomp の通知に掛かったとき互いに期限まで待つため）、初期サイズは 0 行 0 列（kubelet の最初の resize で決まる）、送信順は `Started` → `PtyMaster` → `Spawned`。slave は `ChildStdio::from_pty_slave` が fd 0〜2 に付け、子が `setsid` の直後に `TIOCSCTTY` を発行する。master は worker がコマンドの fork の前に `spawn_exec_worker_with_listener_and_pty` の口で親へ送って閉じる（コマンドは master を持たない）。ホストの devpts で代わりに割り当てる方式は採らない
- resize は、plugin-cri が持つ master へ `TIOCSWINSZ` を発行する（core の安全なラッパー。supervisor への往復なし）

**SEC-1**:

- コマンドは既存の `run_command_with_pidfd` の段（namespace・cgroup・rlimit・launch と同じ capability 集合・NNP・Landlock・seccomp）だけを通り、launch より広げない
- env の基底は `config.json` の `process.env` と launch 時の env だけ。CRI は env を渡さないので `with_env` を使わない。argv はシェルを通さない
- argv[0] が相対パス（例: `sh`）の要求は、PATH の解決（#2439）が決まるまで `INVALID_ARGUMENT` で拒否する。URL の発行前（RPC 時）に断るのが望ましく、#3761 で `StreamWiring` の `exec_relative_command`（既定 false）と `StreamingUrlIssuer::require_exec_options` として実装した（`exec_impl` が URL の発行前に呼び、launch 時にも `StreamExecArgs::new` が拒否する）
- helper と plugin-cri の channel はパスを持たない socketpair で、第三者は接続できない。supervisor の実行ファイルは PATH を探さず固定名で解決し、受け取った pidfd は `identify_pid1_with_pidfd` で照合する。トークン・argv・パスはログやエラーに出さない

**終了コードの写像**: `Exited(n)` は n、`Signaled(s)` は 128 + s（`metav1.Status` の NonZeroExitCode）。`SetupFailed` は子の終了状態（通常 125 / 126 / 127。0 で終わったときは 125）で、CLI の exec と同じ（exec-pidfd-handover.md §3.4）。この写像は #4116 の項目 4 で承認された（2026-11-12。機械が判別しやすく CLI の exec・`docker exec` と揃う）。containerd は終了コードではなくエラー `failed to start exec` を返し、kubectl の表示は Internal error になる。この差はオーナーの判断コメントにある事実で、本書では一次情報を確かめていない。拒否・期限・到達不能は launch の失敗にし、handler が `InternalError` の固定文にする。

**drop・restart・孤児**:

- `ExecSession` の drop で、plugin-cri は helper を `Child::kill` で止める（未回収の子なので pid は再利用されない）。channel と制御チャネルの接続が閉じると、kind 7 のガードが exec 子 cgroup を `cgroup.kill` で回収し、worker は PDEATHSIG で終わる
- helper の回収は blocking の待ちを期限つき（5 秒）で行う。回収できない helper は数の上限つきで保持し、超えたら新しい exec を `RESOURCE_EXHAUSTED` で断る（healthcheck の `MAX_HELD_HELPERS` の考え方）
- コンテナの restart（再 launch。[restart-relaunch-single-thread.md](restart-relaunch-single-thread.md)）では、`ExecGuardPool::shutdown_all` が旧世代の exec 子 cgroup を回収するので、CRI の exec のセッションも終わる
- supervisor が不在（孤児）なら `UNAVAILABLE` 相当で失敗し、縮退しない

**SCM_RIGHTS の再利用判断**: core（`sys/seccomp_notify.rs`）・net（`sys/holder.rs`）・supervisor（`sys/linux.rs` の `send_with_fd` / `recv_with_fds`）の自前ラッパーは、crate ごとの sys に置いたまま共有しない。いずれも `pub(crate)` で意味も違い（core は token と資格情報、net は holder の frame、supervisor は制御チャネル）、前例は [fdinfo-mnt-id-parsing.md](fdinfo-mnt-id-parsing.md) の「共有下位 crate を作らない」判断である。本設計で足りないのは supervisor の「複数 fd の送信」だけで、既存の `send_with_fd` を N 本（上限 3〜4。`recv_with_fds` の 4 本と揃える）へ一般化し、plugin-cri が使える安全な公開 API として出す。sys の事前承認の範囲内（coding-rust.md）。plugin-cri の sys には SCM_RIGHTS を新しく足さず、重複を作らない。

**上限**: 同時の exec は supervisor 側がコンテナごとに 16（`ExecGuardLimits::max_guards`）。plugin-cri 側にも全体の上限を設けた（#3761。同時セッション 64・回収できない helper の保持 8。`MAX_EXEC_SESSIONS`・`MAX_STUCK_HELPERS`。保持の 8 は kill 後の回収中の helper も数える。正常に終わった exec の helper も回収が済むまで入るため、回収中の分を含んで満杯のときは断る前に空きを最長 2 秒待つ〔`REAP_WAIT`。#5223〕。いずれも暫定値のまま承認。#4586・2026-11-13。見直す条件は、実機の確認〔#3730〕か運用で `RESOURCE_EXHAUSTED` を観測したとき、または `max_connections` の既定を変えるとき）。channel の受信長は固定で、fd は最大 3 本受け、tty のときは master を 1 本返す。

**本番 launcher の実装（#3761・CRI-6・SEC-1・REPAIR-3・REPAIR-5）**:

- 置き場所は `crates/plugin-cri/src/streaming/exec_launcher.rs`（Linux のみ）。`SupervisorExecLauncher` が `ExecStreamLauncher` を実装し、`HelperSpawner`（本番は plugin-cri の実体と同じディレクトリの固定名の supervisor を `stream-exec` で起動。試験は偽の helper を差し込む）経由で helper を起動する。状態ストアで Running と pid を照合し、`StreamExecArgs::new` に渡す
- stdio は要求された分だけ pipe（`command_stdin_pipe`・`command_output_pipe`）を作り、片側を `send_stdio_handover` で渡す。`Started` を待ってから tokio 側の読み書き口に変換し、`Result` を待つ専用 std スレッドの結果を std の socketpair で tokio 側へ渡す（tokio の `sync`・`io-util`・`process` feature は使わない）。このスレッドは helper の起動より前に作り、作れなければコマンドを動かさずに `UNAVAILABLE` を返す（#5743）。tty の橋渡しのスレッド 2 本と socketpair も同じく先に作り、受け取った master は複製せずに共有して渡す（#5752。起動の後に残る資源の失敗点は `launch` の doc）。`ExecSession` の `exit` future を drop すると持ち主の `HelperGuard` が helper を SIGKILL して回収する
- **tty は本番で結線済み（#4416・#4417）**: 本番の spawner は能力 `HelperCapabilities.tty = true` を返し、tty の要求に `StreamExecArgs::with_tty()` で `--tty` を付けて helper を起動する。stdio の mask は 0 が契約で（コマンドの fd 0〜2 は pty の slave になり、`with_tty()` と helper の引数解析が強制する。ホストの fd をコンテナへ渡さない。SEC-1）、`without_tty` は本番では使わない。tty と stderr の併用は Attach と同じ検査で RPC 時に `INVALID_ARGUMENT`（「stderr must be false when tty is set」）、launcher も二重に断る。受け側は送信順 `Started` → `PtyMaster`（ちょうど 1 回）→ `Spawned`（高々 1 回）→ `Result` を検査し、順序違反は helper を kill して拒否する（偽の helper の試験で固定）。`PtyMaster::from_received` による検証・resize の `TIOCSWINSZ` 転送・pty と tokio の橋渡しは実装済みで、実機前提試験 `production_binary_exec_real` の段 T が往復と resize（`stty size`）を本番の経路で照合する（pull は増やさない）。`WindowSize` の 0 行・0 列はそのまま渡す
- **stdio の fd 種別（SUP-6・SEC-1）**: helper は受け取った stdin・stdout・stderr が AF_UNIX の socket か FIFO のときだけ受け、通常ファイル・ディレクトリ・文字デバイス（tty・pty・`/dev/null` を含む）・ブロックデバイスは exec も kind 7 の通知もせず `InvalidArgument`（`require_stdio_kinds`）。ホストの端末 fd をコンテナのコマンドへ渡して境界を越えさせないため
- 期限: helper の `--timeout-ms` は supervisor の上限 `MAX_EXEC_HOLD_SECS`（1 時間）なので、exec のセッションは最長 1 時間で止まる（kubelet の idle 4 時間より短い。暫定値のまま承認。#4116 の項目 1・2026-11-12。再評価条件は 1 時間を超える exec の利用場面が出たとき。保持の更新〔heartbeat〕を検討する）。`Started` までは 25 秒（cri の `launch_timeout` 30 秒より短い）、stdio の受け渡しは 5 秒、kill 後の回収は 10 秒（`REAP_BUDGET`）で、回収できなければ保持一覧（上限 8）に入れる。新しい exec が回収中の helper の空きを待つのは 2 秒まで（`REAP_WAIT`）
- 停止: ドレインの期限（シグナルから 5 秒）で `stop_streaming_on` の `on_stop` が `shutdown_all` を呼び、追跡中の helper を kill する（「停止時のセッションの扱い」）。plugin-cri が SIGKILL された場合も、helper が fd 0 の切断を検知して通常 2 秒以内に終わる（下の「要求元の異常終了の検知」。実装は #4166、実機の照合は #4167 の `stream_exec_real` の `requester_killed` と `production_binary_exec_real` の段 4）。残る窓は listener の受け渡し前・通知処理中の最大 5 秒の遅れ・channel の端の漏れ
- helper の fd 1 は `/dev/null`。fd 2 は AF_UNIX の socketpair で受け、固定語彙の構造化ログへ転送する（下の「helper の fd 2 の診断の転送」。#4171）。結果は `Result` frame の固定語彙で返る
- 終了コード: `Exited(n)`→n、`Signaled(s)`→128+s、`NotStarted`→子の終了状態（0 で終わったときは 125。起動していないコマンドを成功に見せない。#5879）、`Failed(code)`→コード別の固定英文の `CriError`
- 起動しなかった exec の行（#5875・REPAIR-4・SUP-6・SEC-1）: `NotStarted` のとき、写像と同じ `exec_launcher::map_outcome` が構造化ログへ 1 行出す。例: `{"event":"cri_exec_not_started","stage":"open_entrypoint","code":"NOT_FOUND","message":"the exec child could not open the entrypoint"}`
  - 対象: Exec・ExecSync・shim v2 の exec。`Started` より前に `NotStarted` が届いたときも同じ行を出す
  - 欄: `stage` は `ExecChildStep::as_str`（段が分からなければ `unknown`）、`message` は `ExecChildStep::message`、`code` は `ErrorCode`。どれも `&'static str` で、`Result` frame は番号で運び未知の番号を拒否するので、コンテナ側が決める文字列は入らない
  - コンテナ ID・argv・パス・終了コードは載せない（ほかの exec の行と揃える）
  - コマンド自身が 125〜127 を返したとき（`Exited`）は出さない。クライアントへ返す終了コードは、行の有無で変わらない

#### helper の fd 2 の診断の転送（#4171・#4172・CRI-6・SUP-6・SEC-1・REPAIR-4・REPAIR-5）

- **転送先**: plugin-cri の構造化ログ（`telemetry::LineSink` の共有 stderr sink。`SupervisorExecLauncher::with_diagnostic_sink` で試験用に差し替えられる）。行は `{"event":"cri_exec_helper_diagnostic",…}` と、要約の `{"event":"cri_exec_helper_diagnostics","outcome":"error",…}`。読み手を作れないときは `"reason":"reader_unavailable"` の 1 行を出す（exec は失敗にしない。観測は最善努力）
- **pipe ではなく socketpair**: core の `emit_diagnostic_line_to` は AF_UNIX の socket にしか書かない（#1697）。helper 側の端は起動後に親で閉じ、helper の終了で読み手が EOF を観測できるようにする
- **上限**（`exec_launcher/diagnostics.rs` の定数と一致）: 1 行 512 バイト（`DIAG_MAX_LINE_BYTES`。改行を含む）、解析対象 32 行（`DIAG_MAX_LINES`）、総 8 KiB（`DIAG_MAX_TOTAL_BYTES`）、1 行あたりの要素数 12（`MAX_PAIRS`）。超えた分は読み捨てる（読むのをやめると helper の同期書き込みが止まるため）。メモリは入力量に比例しない
- **捨てた行の数え方**: 要約行の `forwarded`（転送した行）・`ignored`（語彙内だが失敗の欄が無い行。例 `entrypoint_mode`）・`unparsed`（解釈できない行。改行の無い末尾の断片を含む）・`dropped_lines` / `dropped_bytes`（上限を超えた分）。要約行は unparsed か dropped があるとき、または終わりが `deadline`・`read_error` のときだけ出す。終わりの語彙は `eof`・`stopped`・`deadline`・`read_error`
- **出さない項目**: 出力は閉じた語彙で引き直した `&'static str` と整数だけ。argv・トークン・コンテナ ID・パス・入出力の内容・`message` の値・helper の自由文は写さない（SEC-1）
- **停止**: 読み手は 100 ms 刻み（`DIAG_POLL`）で停止フラグと絶対期限を確かめる。helper の kill・セッションの drop・`shutdown_all` が停止フラグを立て、停止後は 50 ms（`DIAG_STOP_DRAIN`）だけ残りを読む。EOF には頼らない（fork した worker が書き込み端を継承しうるため）。終了時の待ちは 500 ms（`DIAG_JOIN_BUDGET`）。絶対期限は `Started` の予算 25 秒 + セッション 3600 秒 + 結果の余裕 30 秒
- **試験**: 単体試験（`diagnostics/tests.rs`・`exec_launcher/tests.rs` の偽 helper）、`exec_helper_diag_real.rs`（実の子プロセスの結線）、`exec_helper_failure_diag.rs`（#4172・#4284。自分自身を `stream-exec` helper として再実行し、supervisor の bin と同じ入口で動く実 helper のコードで場面 A〜D を照合する。既定の集合で動く）。A は fd 0 が socket でない helper で、ログは `{"event":"cri_exec_helper_diagnostic","component":"supervisor.stream_exec","code":"INVALID_ARGUMENT","stage":"helper_channel","errno":"none"}` の 1 行。E（#5875）は `NotStarted` を本番の `SupervisorExecLauncher` へ返し、`cri_exec_not_started` の 1 行と終了コード 127（子が 0 で終わったときは 125。#5879）、コマンド自身の 127 と 0 では行が出ず終了コードも変わらないことを照合する（`Result` を送る相手だけは試験のスレッドが演じる）。B は存在しない pid のコンテナを本番の `SupervisorExecLauncher` で exec し、supervisor 不在で `UNAVAILABLE`（`exec helper is unavailable`）・`stage` が `helper_pidfd_handover`・errno が状態ディレクトリを開けない `ENOENT`（数値 2）の 1 行。C は不正な引数（予約済みの stdio ビット）で `helper_args`、D は記録の無い ID で `helper_state_get`（`NOT_FOUND`）。全場面で、既知のコンテナ ID・argv・トークン風の値・状態ルートの名前がログの全バイト列に現れないことを照合する。supervisor 側は `stream_exec_helper.rs` が偽の取得元・通知で各段（kind 6・kind 7・stdio の受信・状態の照合ほか）の段名と errno を具体値で固定する
- **生成側（#4284・SUP-6・REPAIR-4）**: helper は起動の失敗を `{"component":"supervisor.stream_exec","stage":"helper_*","code":…,"errno":N|"none"}` の 1 行にして、`Result` の送信より前に fd 2 へ書く（`Result` の送信が失敗したときは `helper_result_send` の行を足す。子の段の失敗 `NotStarted` は `Result` frame が段を運ぶので足さない。要求元の消滅の取り消しの行は従来の形のまま）。段の語彙は supervisor の `stream_exec::diag::HelperStage`（17 段。全トークンに `helper_` 接頭辞を付け、core の `ExecChildStep`・`IsolationStage` と衝突させない。試験で固定）で、fd 0 の確保・dumpable・引数・状態ストア（open・get・照合）・launch env・監査 sink・要求の検証・kind 6・stdio の受信・stdio の種別・期限・kind 7・`Started` の送信・exec・`Result` の送信。errno は OS の errno（1〜4095）があるときだけ数値で、無い段は固定語 `none`（0 は転送側が errno として受けないため使わない）、範囲外は `other`。errno を運べるのは helper 自身の syscall・制御クライアントの OS エラー（`ExecPidfdSource::obtain_with_errno`・`ExecCreatedNotifier::notify_created_with_errno`。既定は errno なしで包む加法的な拡張）・channel の入出力（`ChannelError::Io`）に限る。制御クライアントは失敗を作った地点で同じスレッドの受け渡し口（`control/os_errno.rs`）に errno を覚え、`obtain_with_errno` 等が呼び出しの前後で空にして取り出す。転送側は `component` が `supervisor.stream_exec` の行に限り、語彙外の `stage`・errno 名（helper と plugin-cri の版のずれ）を `other` として転送し、他の `component` の語彙外は従来どおり解釈できない行にする（fail-closed）。行は固定語彙と整数だけで組み、パス・ID・argv・自由文字列を型の上で入れない
- **残余（REPAIR-3）**: 状態ストア・launch env・監査 sink・要求の検証の失敗は、core の `TraitError` が errno を持たないため errno が `none` になる（`TraitError`・`ExecExit::SetupFailed` へ errno を持たせる案は別 issue）。`require_stdio_kinds`・mask の不一致を稼働中の supervisor と実コンテナで照合する実機前提の試験は #4327 で `stream_exec_real.rs` に追加済み（`mask_mismatch`・`stdio_kind`。ci.yml・real-machine-tests.md も同じ PR で整合）。対象外は `FdCountMismatch`（送信 API の型の上で作れない）と errno つき `Internal` の腕（決定的に起こせない）、`cri_exec_real.rs` 経由（本番の経路では不一致を作れない）。seccomp の集計行は supervisor の公開語彙（`SeccompReportEvent`）で引き、ignored に数える（#4233）。fd 1 は `/dev/null` のまま

#### 要求元の異常終了の検知（#4165・#4112・SUP-6・SEC-1・REPAIR-5）

plugin-cri が helper を kill せずに異常終了（SIGKILL 等）すると、単一スレッドの helper は exec の間 fd 0（plugin-cri との channel）を見ていないため、helper とコンテナ内のコマンドは exec の期限（`--timeout-ms`。上限 `MAX_EXEC_HOLD_SECS` 3600 秒）まで、kind 7 のガードは期限 + `hold_grace`（30 秒）まで残る。本節は検知の方式を選定する（設計。実装は #4166、実機の照合は #4167 で済み）。

**前提（origin/main で確認した事実）**:

- exec の間 helper が止まっている待ちのループは core ではなく supervisor にある。`crates/supervisor/src/exec.rs` の `respond_and_collect` が `ExecResponder::serve`（`seccomp_notify.rs`。反復ごとに `stop()` と期限を見て `SERVE_STEP` 20 ms の `wait`）を回し、続く `collect_worker_result` が core の `ContainerChild::wait_timeout`（期限 + `WORKER_GRACE` 7 秒）で待つ。core が出すのは `wait_timeout`・`wait_for_exit`・`kill_and_reap` だけで、取り消し口は core の API を変えずに supervisor 側で作れる
- 後始末は `run_in_worker_with` の cleanup（exec 子 cgroup の `cgroup.kill` と削除。`CHILD_CGROUP_CLEANUP_TIMEOUT` 5 秒）が既に通る。worker とコマンドは PDEATHSIG（SIGKILL）を持つ。helper の制御チャネルの接続が閉じると supervisor の `exec_guard` が通知済みの exec 子 cgroup を回収する
- plugin-cri は channel の自分の側を `watch_result` の専用スレッドが `Result` を受けるまで持ち、`shutdown` しない。受信失敗・セッションの drop・`shutdown_all` では helper を SIGKILL する。よって「channel が閉じた」ことは「要求元はもう exec を必要としていない」ことと等価である。channel はパスの無い socketpair（CLOEXEC）で、第三者は接続も切断もできない
- helper の送信は `MSG_NOSIGNAL` で、相手が消えていれば `Result` の送信は SIGPIPE なしに直ちに失敗する

**5 案（A・B・C1・C2・D）の比較**:

| 案 | 内容 | 長所 | 短所 | 判断 |
| -- | ---- | ---- | ---- | ---- |
| A | fd 0 を `poll`（タイムアウト 0）し、`POLLHUP`・`POLLERR`・`POLLRDHUP`・`POLLNVAL` を要求元の消滅とする | プロセスの死とセッションの破棄（channel の drop）を同じ事象で拾う。pid を扱わず再利用の窓が無い。非ブロッキングの 1 回の syscall で単一スレッドのまま。第三者が起こせない | supervisor の sys に `poll` の FFI 宣言と `libc_abi` の照合が要る（事前承認の範囲の sys ラッパー）。plugin-cri の end が他のプロセスへ漏れると検知できない | 検知の信号として採用 |
| B | 要求元の pid（`SO_PEERCRED`・`getppid`）を `pidfd_open` して終了を見る | channel の end の漏れに影響されない | 死から `pidfd_open` までに pid が再利用されうる。supervisor の sys に `pidfd_open` の宣言が要る。プロセスが生きたまま channel を捨てた場合を拾えない。「記録した pid から handle を導かない」方針（`exec-without-supervisor.md`）とずれる | 却下（A と同じ事象を競合と宣言を増やして拾うだけ。再評価条件に残す） |
| C1（core に取り消しトークン） | `ContainerChild::wait_timeout` 等に取り消しを足す | 汎用 | 実際のループは supervisor にあり、検知後は `kill_and_reap` へ切り替えれば待たずに済む。core の公開 API が増え healthcheck・CLI exec に波及する | 却下（core は変えない。PLUG-4・REPAIR-1） |
| C2（supervisor の serve ループに取り消し口） | `respond_and_collect` の `stop` を「worker の終了または取り消し」にし、取り消しなら `kill_and_reap` へ進む | 20 ms 刻みのループが既に `stop()` を呼ぶ。単一スレッドのまま。core は不変。他の呼び出し元は `None` で挙動不変 | `ExecLaunchIo` に任意項目が 1 つ増え、構築箇所 6 つの追従が要る | 取り消し口として採用（A の信号を受ける） |
| D | helper が `PR_SET_PDEATHSIG` を使う | 単純 | PDEATHSIG は親を fork した「スレッド」の終了で発火し、plugin-cri は多スレッド（tokio の blocking pool は idle で終わる）なので正常なセッションを誤って止める。子側の設定は `pre_exec`（sys 外の unsafe）が要る | 却下（誤検知が避けられない。`helper.rs` のモジュール doc の既存の却下理由と同じ） |

補足の却下: (1) core の `poll` ラッパーを公開して supervisor が使う案は、core の公開 API を増やし、crate ごとの sys に置いて共有下位 crate を作らない前例（`fdinfo-mnt-id-parsing.md`）に反する。(2) channel を非ブロッキングにして 1 バイト読む案は、データを消費し、O_NONBLOCK がオープンファイル記述で共有されて以後の送信の期限処理に影響する。

**採用: A（信号）+ supervisor 側の C2（取り消し口）**:

- 判定 `requester_gone`: fd 0 を `poll(timeout = 0)` し、`POLLHUP | POLLERR | POLLRDHUP | POLLNVAL` のいずれかで真。`POLLIN` だけ（想定外のデータ）は消滅とせず読みもしない。`poll` の失敗（`EINTR` 等）はその回は偽にし、既存の上限に任せる
- 契約（要求元側）: plugin-cri はセッションを続けたい間、channel の自分の側を閉じず `shutdown` もしない（現状の `watch_result` が満たす）。この end を他のプロセスへ渡さない（CLOEXEC を保つ）。#4166 で `exec_launcher.rs` の doc にも書く
- 取り消し口: `ExecLaunchIo` に取り消し判定の任意項目を足す（名前と型は #4166）。`ServeEnd::Lost` の後の待ちも `wait_for_exit` を短い刻みに分けて取り消しを見る。helper 以外（healthcheck・CLI exec 等）は `None`
- 検知後の順序:
  1. serve ループの `stop` が真 → `ServeEnd::Stopped`（取り消しの印つき）
  2. `collect_worker_result` を待たずに worker を `kill_and_reap`（上限 5 秒）。コマンドには PDEATHSIG が届く（多層防御）
  3. listener の保持を既存の順序どおり解放する
  4. `run_in_worker_with` の cleanup が exec 子 cgroup を `cgroup.kill` し、空になるのを待って削除する（上限 5 秒）。ここでコマンドと子孫が残らないことを保証する
  5. 結果は wire の `Failed(Unavailable)`（語彙を増やさず `Timeout` を流用しない）。監査の結果の記録と fd 2 の診断行で、期限切れと区別できる形にする
  6. `send_result` は相手が消えていて直ちに失敗し、終了コード 1
  7. helper の終了で制御チャネルの接続が閉じ、`exec_guard` が同じ cgroup をもう一度回収する（冪等。4 が失敗した場合の歯止めで、上限は既存の期限 + `hold_grace`）
- 適用範囲は `Started` を送った後の exec の通し。それ以前の待ちには既存の短い期限がある（kind 6 は 5 秒、kind 7 の ack は 10 秒）。worker が listener を渡す前に止まった窓は取り消しを見ず、既存の全体期限で終わる残余とする
- plugin-cri の本番 launcher（#3761・#4120）の経路: plugin-cri 側の変更は不要。plugin-cri の再起動をまたいで残った helper も、旧プロセスの死で channel が閉じるので同じ経路で止まる
- 他 OS: `stream_exec`・`exec` は Linux のみで、macOS・Windows に影響しない

**目標値（試験の合否に使う）**:

- 検知は `SERVE_STEP` 20 ms ごと。通知 1 件の処理中は最大 `MAX_RESPONSE_DEADLINE` 5 秒遅れうる
- **合否の値（通知処理のない通常ケース）: 要求元の消滅（SIGKILL、または偽の要求元が channel を閉じる）から helper の終了まで 2 秒以内**。この 2 秒は、消滅の時点で helper が通知の処理中でなく、worker・cgroup の後始末も遅れない場面の条件である。#4166 の単体試験と #4167 の実機前提試験はこの値で照合する。exec の期限は 60 秒以上にし、従来の上限（期限 + `hold_grace`）と区別する。通常は数十〜数百 ms の見込みで、2 秒は CI の揺れの余裕
- 遅延ケースの最大予算（REPAIR-5）: 通知処理中に消滅した場合は検知が最大 5 秒遅れる（2 秒の条件は適用しない。最大予算 5 秒 + 通常ケースの 2 秒）。worker の回収・cgroup の後始末が遅い場合や回収に失敗する場合の全体の最大予算は、判定 20 ms + 通知処理 5 秒 + worker の回収 5 秒 + cgroup の後始末 5 秒 ≒ 15 秒で、期限 + `hold_grace` より十分短い。回収できない helper は保持一覧（上限 8）へ入れる。試験は通常ケースを 2 秒で照合し、遅延・回収失敗の場面を試験する場合は 15 秒を上限として別に照合する

**期限と `hold_grace` を弱めない保証**:

- 取り消しは早く終わらせる短絡だけで、既存の期限の判定（serve の `deadline`、期限 + `WORKER_GRACE`、`--timeout-ms` の検証と `MAX_EXEC_HOLD_SECS`、kind 7 のガードの期限 + `hold_grace`）と定数は変えない
- 判定は非ブロッキングで待ちを足さない。判定の失敗は「取り消さない」に倒れ、従来の上限で終わる。取り消し口の既定は `None`
- 照合: 既存の期限・`hold_grace` の試験（`exec_timeout.rs`・`control_exec_handover.rs`・`control_exec_guard_relaunch.rs`・`exec_guard` の単体試験）を弱めずに通す。加えて #4166 で「判定が常に偽・常に失敗でも期限で従来どおり終わる」試験を足す

**セキュリティ（SEC-1）**: 第三者は取り消しを起こせない（パスの無い socketpair）。取り消しは「早く止める」だけで権限・分離は広がらない。検知後もコマンドと子孫は `cgroup.kill` で回収し、失敗しても `exec_guard` が既存の上限で回収する。新しい `unsafe` は supervisor の sys の `poll` ラッパーだけで、事前承認の範囲（`// SAFETY:`・`libc_abi` の照合・security-auditor 観点のレビューと PR 本文への記録が条件。#4166 の作業）。

**実装者が決める事項（#4166。決定済み）**:

- 取り消し判定の型は `crates/supervisor/src/exec.rs` の `ExecCancelHook<'a> = dyn Fn() -> bool + 'a`、`ExecLaunchIo` の項目名は `cancel: Option<&ExecCancelHook>`（既定の `None`）。core は変えない
- 判定の実体は `stream_exec::channel::requester_gone`（fd 0 の channel への `poll(timeout = 0)`。`POLLIN` だけは消滅としない・読まない。判定の失敗と非対応ターゲットは偽）
- `Lost` の後の刻みは `CANCEL_POLL_STEP` = 100 ms（`wait_for_exit` で待ち、kill しない）
- 取り消しの結果は `Unavailable`（固定メッセージ `exec cancelled: the requester went away; the exec worker was killed`）で、`Timeout` を流用しない。worker の終了を先に見て、終了済みの本当の結果を取り消しで上書きしない
- 監査レコードは足さない（`audit_worker_result` は分離違反だけを記録する SEC-4 の設計で、取り消しは違反ではないため）。期限切れとの区別は `Unavailable` / `Timeout` のコードとメッセージ、および helper が fd 2 に出す固定語彙の診断行（`{"code":"unavailable","message":"stream-exec requester went away; exec cancelled"}`）で行う

**再評価条件**: plugin-cri が channel の end を他のプロセスへ渡すようになったとき（B を足す）、Linux 以外へ同じ helper を広げるとき（AF_UNIX の `POLLHUP` の意味を確かめ直す）、`SERVE_STEP` を変えるとき。

**後続の作業単位**:

| issue | 内容 |
| ----- | ---- |
| #4166 | (a) supervisor の `sys/linux.rs` に `poll` の安全なラッパーと `libc_abi` の照合、具体値の単体試験 (b) `ExecLaunchIo` に取り消し判定の任意項目を足し、構築箇所 6 つ（cli の `commands/exec.rs` を含む）は `None` (c) `respond_and_collect` の `stop` と `Lost` の後の待ちに取り消しを足し、取り消しなら `kill_and_reap` → 既存の cleanup (d) helper の `serve` が fd 0 の判定を渡し、`Failed(Unavailable)` と区別できる診断・監査を出す (e) plugin-cri の `exec_launcher.rs` の doc に channel を閉じない契約を書く (f) 試験: channel を閉じて 2 秒以内に終わる・exec のプロセスが残らない・開いたまま長い期限で待つ間は止まらない・判定が失敗しても期限で終わる・既存の期限と `hold_grace` の試験が通る (g) `helper.rs` のモジュール doc の残余の更新。clippy は `--all-targets` と `--lib --bins`、`cargo check --workspace --all-targets` |
| #4167 | `stream_exec_real.rs` に要求元役を SIGKILL する場面、`cri_exec_real.rs` に plugin-cri を SIGKILL する場面を足し、2 秒以内とプロセスの不在を照合（期限は 60 秒以上）。成功行の変更に合わせ `ci.yml`・`real-machine-tests.md`・`AGENTS.md` を同じ PR で整合し、本書の「停止」の残余・「残るもの」の Exec の残余・期限の一覧の「未実装」を更新 |

### Attach（SUP-4・SUP-7・REPAIR-3・REPAIR-5）

**段階 1（#3763。読み取り専用）**:

- 出力は supervisor の回転ログ（`@container-logs`。CRI のコンテナも `TeeLogSink` で書く）を follow する。`tail 0` で現在の末尾から追い、スナップショットは出さない
- レコードのタグ（`stdout` / `stderr` の接頭辞とスペース 1 つ）で 2 本の `AsyncRead` に分け、タグを外して LF つきで流す。要求していない stderr は捨てる
- stdin・tty の要求は backend が `INVALID_ARGUMENT` で拒否する（必須）。URL の発行前（RPC 時）にも拒否するのが望ましく、#3753 の結線情報に「attach は読み取り専用」を載せる形で #3763 が判断する
- follow は blocking のポーリング（`FOLLOW_POLL_INTERVAL` 200 ms）なので、セッションごとに専用スレッド（または `spawn_blocking`）で回し、`exited` の future へ橋渡しする。終了は既存の終了条件（sink のロックの解放かつ Running でない）を `exited` に写す。期限は follow の上限 24 時間（`MAX_FOLLOW_DURATION`）とセッションの idle 4 時間
- follow には取り消しの口が無く、期限と書き込みの失敗でしか終わらない。drop の後も期限まで残らないよう、reader に取り消し（停止フラグ）を足す。これは supervisor の変更で、#3763 の範囲に含める
- 制限: 遅延は最大 200 ms とポーリングの読み取りの時間。LF の無い行は出ない（1 行の上限は 64 KiB `MAX_LINE_BYTES`。超える 1 行は途中から失われる。containerd は CRI ログの部分行 `P` に分けて残すため差がある。追跡は #4574）。restart の再 launch の間も追従が続く（完全版との違い）。世代数 1 の設定は拒否される（既定は 1 MiB × 3 世代）

**段階 1 の実装（#3763。実装済み）**:

- 置き場: plugin-cri の `streaming/log_attach.rs`（`LogFollowAttachBackend`）。`production_stream_dispatcher(attach)` が `AttachHandler::read_only()` に包んで結線し、`main.rs` が `CriPluginBackends::log_attach_backend()` で作って `bind_production_streaming` へ渡す（作れなければ起動しない）
- RPC 時の拒否（現在は非 Linux の読み取り専用の結線だけ。Linux は #4078 で対話可能になった）: `StreamWiring` に `attach_interactive`（既定 false）を足した。`AttachHandler::read_only()` の結線は宣言せず、`attach_impl` が `require_attach_options` で stdin・tty を URL の発行前に `INVALID_ARGUMENT`（`attach with stdin or tty is not supported`）で断る。`issue()` も同じ位置で断る（多層防御）。接続時は backend も同じ文言で断る
- follow の実行: セッションごとに専用の `std::thread`（blocking プールを使わない）で `read_container_log_with_cancel`（`tail 0`・stream 絞り込みなし）を回し、supervisor の `RecordDemux` がタグを外して stdout / stderr へ分ける。tokio への橋渡しは std の `UnixStream::pair` 3 組（stdout・stderr・終了通知）で、tokio の feature は増やしていない。背圧は socketpair のバッファ。同時数の上限は 64（超えたら `RESOURCE_EXHAUSTED`）
- 終わり方: supervisor が `FollowEnd`（`Stopped`・`LogRemoved`・`Deadline`・`Cancelled`）を報告する。`Stopped`・`LogRemoved`・`Cancelled` は読み口が EOF で終わり、`Deadline` と読み取りの失敗は EOF の後に読み口が `io::Error` を返す（セッションは Success にしない）。どの場合も終了通知を完了させる
- 取り消し: 読み口と終了通知の future が取り消しの旗を共有し、最後の 1 つが drop されたら旗が立つ（セッションの終了・切断・idle・停止）。follow は次のポーリング（200 ms）の前に旗を見て、書き込みが詰まっていても 200 ms 刻みで旗を見る
- 状態の問い合わせ: `AttachProbe`（本番は `StateStore` の `get`。不在は `NOT_FOUND`、Running でなければ `FAILED_PRECONDITION`、読めなければ `UNAVAILABLE`）。CLI の `container_activity` と同じ写像で、数行の重複は supervisor への集約を別 issue とする

**完全版の方式比較**（評価の核心は単一スレッド制約。[restart-relaunch-single-thread.md](restart-relaunch-single-thread.md)）:

| 案 | 内容 | 単一スレッド制約との干渉 | 判断 |
| -- | ---- | ------------------------ | ---- |
| A1 | 制御チャネルに固定長の種別を足し、supervisor がコンテナの init の stdin の書き込み端（tty なら pty master）の複製を SCM_RIGHTS で plugin-cri へ渡す。中継と resize（`TIOCSWINSZ`）は plugin-cri のプロセス内で行う。出力は捕捉からの tap（下の「完全版 Attach の設計（#3765）」D2。当初案の follow から変更） | 受け渡しは accept ループの 1 要求で、`PausableServer::pause` の既存の対象に入る。supervisor にセッションのスレッドが残らない。再 launch の後は新しい世代の stdin / pty になり、旧い複製は EPIPE で終わる | 採用（本命）。Exec の fd 渡しの部品（sys の複数 fd 送受信）と同じ形 |
| A2 | supervisor がコンテナごとに attach 用の UDS を listen し、接続ごとに中継スレッドを持つ | 2 本目の accept ループと最長 4 時間の中継スレッドが pause の対象になる。読まないクライアントが中継を詰まらせると pause が期限切れで失敗し、再 launch が `RelaunchFailed` から Stopped へ倒れる（attach のクライアントが restart を止められる）。peer の検証・ソケットの権限・PSS（SUP-2）も増える | 不採用 |
| A3 | core の `ContainerRuntime` に attach を足す | core に常駐プロセスが無く（CORE-1）、拡張点トレイトの変更になる（PLUG-1・PLUG-4） | 不採用 |

A1 の注意: 渡した pty master の複製を plugin-cri が読むと捕捉のデータを奪うので、書き込みと resize にだけ使う（契約）。`stdin_once` は最初の attach で所有を移し supervisor が自分の端を閉じる方向で検討する。同じ uid の範囲で増える能力は exec と同じ（rootful は対象外）。CreateContainer の `stdin`・`stdin_once`・`tty` の反映、init の stdin / pty の保持者、種別の frame、`stdin_once` は次の「完全版 Attach の設計（#3765）」で決めた。そこで出力は「段階 1 と同じログの follow」ではなく捕捉からの tap に改めた（LF 待ちでは tty のプロンプトが出ないため）。

### 完全版 Attach の設計（#3765・CRI-6・SUP-4・SUP-7・SEC-1・PLUG-1・REPAIR-2・REPAIR-3・REPAIR-5）

本節の内容は未実装で、設計の決定と子 issue への分解だけを書く（REPAIR-3）。方式は上の比較表の A1 を維持し、詳細を次のとおり決める。cri の注入トレイト（`AttachBackend` / `AttachSession`）は変えない。

**D1. 制御チャネルの種別（A1 の詳細）**

- kind 9 の `AttachRequest` を足す。固定長で、payload は期待する pid（u32）・要求のマスク（stdin・stdout・stderr）・tty の期待値・予算（ms）の 4 つに限り、64 バイト以内に収める。既存 frame と同じく big-endian で、壊れた値を表現できない型にする（REPAIR-2）。`VERSION` は上げない。古い supervisor は未知の kind を `Malformed` で拒否するので安全に失敗し、plugin-cri は `UNAVAILABLE` 相当として扱い縮退しない
- 応答は 1 回だけ: `Response(Ok)` と、マスクに対応する fd を SCM_RIGHTS で最大 3 本。非 tty は stdin の書き込み端・stdout の tap・stderr の tap、tty は master の複製・stdout の tap。送信は #3759 の複数 fd 送信を使う。拒否のときは fd を添えない
- `ControlReason` に `StdinNotOpen`（作成時に stdin を開いていない）・`TtyMismatch`・`StdinClosed`（`stdin_once` で消費済み）を足す。値の割り当ては子 issue で確定する
- （C6〔#4075〕で実装済み）payload は pid（u32）・mask（u8。bit0 = stdin・bit1 = stdout・bit2 = stderr）・tty（u8）・期限（u64）の 14 バイトで、全長 22 バイト。**予算（ms）は絶対期限（`CLOCK_MONOTONIC` の ns）に替えた**: 既存の frame はすべて絶対期限を載せており、相対値にすると受信の遅れの分だけ送信期限が延びて protocol.rs 冒頭の REPAIR-5 の根拠に反するため。サーバは残りが `ATTACH_ROUND_TRIP_BUDGET`（5 秒）を超える要求を `Malformed` で断り、クライアントは接続・Hello・要求・応答のすべてを呼び出し側の期限と 5 秒の早い方で打ち切る。tty = 1 と stderr の併用は `Malformed`。fd の並びは「入力 → stdout の tap → stderr の tap」のうち mask で指定したものだけ。`ControlReason` は `StdinNotOpen` = 15・`TtyMismatch` = 16・`StdinClosed` = 17。クライアントは `Malformed`・`TooLarge`・`UnsupportedVersion` を `Unavailable`（"the supervisor does not support attach"）として扱い、fd を受け取らない。受け取る側の境界（本数・`truncated`・種別。stdin は FIFO か socket、tap は socket、master は`PtyMaster::from_received`）は `ControlAttach` が検証し、1 つでも違えば全 fd を閉じて `Internal` を返す
- サーバの手順: 事前の照合（何も取り出さない）→ tap の購読（ロックの外。ハブは `SignalSlot::with_output_capture` で渡す）→ 確定（ロックの下で再照合して取り出す）→ 期限の確認 → 送信。tty の判定は、要求 tty が偽で master がある → `TtyMismatch`、真で master が無い → stdin の端があれば `TtyMismatch`・無ければ `NoHandle`。master の複製に失敗した tty のコンテナと `--stdin` の無い非 tty は区別できず、どちらも拒否する安全側で、tty の正式な照合は D7（C10）が担う
- 単一スレッド制約との関係: 要求は accept ループの中で 1 往復で終わり接続を保持しない（exec のガードとは違う）。このため `PausableServer::pause` に新しい参加者が増えず、supervisor にセッション用のスレッドも残らない。supervisor が持つのは世代ごとの fd だけである。このため [restart-relaunch-single-thread.md](restart-relaunch-single-thread.md) の表に行は足さない。常駐 listener（A2）を採らない理由は比較表のとおり

**D2. 出力は捕捉からの tap（A1 の「ログの follow」を改める）**

- ログの follow は LF までの完全な行しか出さず（`sup7_follow_waits_for_lf`）、ポーリングは 200 ms なので、LF の無い対話シェルのプロンプトが attach に届かない。そこで完全版の出力は、既存の捕捉のリーダーが sink へ書いた後に、購読者ごとの非ブロッキング socketpair へ生のバイト列を複製（tap）して渡す。tty と非 tty の両方に適用する
- tap は既存のリーダースレッドの中で動くので新しいスレッドが要らず、再 launch の前の `quiesce` の範囲に収まる
- 契約: sink への書き込みを常に優先する。`EAGAIN` や書き込み失敗の購読者はその場で切断し op ログに残し、背圧はかけない（SUP-7 のログを止めない）。購読者数にコンテナごとの上限を置く（8。#4116 の項目 6 で承認・2026-11-12）。購読した時点より後の出力だけを流す。capture の EOF と世代交代で tap を閉じ、これが attach の終わりになる
- 却下: follow のまま部分行を出す案（レコード形式に部分行の印が要り CLI の logs にも波及し、遅延も残る）、非 tty だけ follow を残す案（出力の経路が 2 本になり終了の意味も揃わない）。段階 1（#3763）の follow は完全版の結線で置き換え、reader の取り消しの口は残す

**D3. init の stdin / pty を作り保持する主体**

- 作るのは core の本番 launcher で、supervisor が起動オプションで要求する。stdin は `LaunchOptions` で開く指定を足し、core が pipe を作って読み取り側を子の fd 0 にし、書き込み側を `LaunchedProcess` から取り出す。（stdin の段は C1〔#4069〕で実装済み。API は `LaunchOptions::with_stdin(LaunchStdinMode::Pipe)` と `LaunchedProcess::take_stdin`）tty（`process.terminal: true`）は、子がコンテナの mount namespace と devpts の中で `/dev/ptmx` を開き、slave を fd 0〜2 にして `setsid` と `TIOCSCTTY` で制御端末にし、`/dev/console` へ bind し、master は既存の子から親への SCM_RIGHTS（seccomp listener と同じ経路）で返す。pty の sys ラッパーと開く位置は、exec は #3758 の決定（Landlock / seccomp の再適用の後）を再利用する。launch の init だけは、`/dev/console` への bind（`open_tree`・`move_mount`）が seccomp の拒否集合にあり `CAP_SYS_ADMIN` も要るため、割り当てと bind を pivot 後・ステージ列の前（runc の `setupConsole`・`mountConsole` と同じ位置）へ置く（#4071。割り当てた slave は `process.user` へ所有者を補正する）。ホストの devpts では割り当てない
- core の `process.terminal` の拒否は、supervisor が端末対応を opt-in したとき（例: `with_terminal_support()`）だけ外す。master を捕捉しない呼び出し元は従来どおり拒否する（fail-closed）
- 保持するのは supervisor で、`control/target.rs` の `SignalSlot` と同じ置き場所に世代ごとのスロットを持つ。`Exited` と再 launch で落とし、新しい世代の fd に差し替える。tty では master を捕捉の stdout 1 本として `LogCapture` へ渡し、`EIO` は EOF とみなす（CRI のログは stdout のタグだけになる）
- 渡した master の複製を plugin-cri が読むと捕捉のデータを奪うので、書き込みと `TIOCSWINSZ` にだけ使う（契約）
- （C4〔#4074〕で実装済み）保持の置き場所は `SignalSlot` の `SlotState::Active` の中の `GenerationIo`（stdin の書き込み端・master の複製・`stdin_consumed`。`ControlledProcess::new` がスロットへ移す）。`Exited`・`clear`・世代交代の `register` で必ず落ちる。tty の master を捕捉の stdout 1 本にする振り分けは、`take_output` と `ControlledProcess::new` の順が起動と再起動で逆になるため、構築の時点で分ける `attach_io::AttachIoProcess::wrap` に置く（起動は `launch_prepared`、再起動は `LauncherRelauncher::relaunch` が launch の直後に適用）。端末対応の opt-in は start と再 launch の launcher だけ（`with_terminal_support`）で、`SpecCapturingLauncher` が `supports_terminal` を転送する。tty では core の stdout / stderr の pipe を閉じる（init が pty の slave で fd 1 / 2 を置き換えた後に `launch` が戻るため、書き込み端は残らない）。master の複製に失敗したときはログの捕捉を優先し、attach の口だけを閉じる（C6 は `NoHandle`）
- 入口は argv の `--stdin <open|once>`（`StdinOption`）。指定があれば常に core へ `LaunchStdinMode::Pipe` を渡す。tty と `Pipe` の併用は core が launch の fork 前に `InvalidArgument` で拒否する（#4069）ため、**C8 は tty のコンテナに `--stdin` を渡さない**（tty の入力は master が担う。tty の stdin の可否は cri の D7 が RPC の時点で判断する）。supervisor は config.json を先に読んで分岐しない（TOCTOU になるため）。再評価の候補: core に tty なら `Pipe` を無視する `LaunchStdinMode` を足す案（core の API 変更になるため C8 / C10 で判断する）
- fail-closed（D8）: 端末または `--stdin` を期待したのに master・書き込み端が届かない起動・再起動は、報告で ERR にしてプロセスを回収する（弱いコンテナを動かさない）

**D4. CRI から supervisor への運び方**

- tty: cri の `bundle/spec.rs` が `process.terminal: true` を config.json に出す（OCI の標準の欄）
- stdin・stdin_once: OCI の config.json に欄が無いので、cri が CreateContainer で値を記録（再採用用の永続記録を含む。[cri-record-readoption.md](cri-record-readoption.md)）に保存し、StartContainer で core の `StartRequest` に 3 値の enum（例: `StdinMode::{Closed, Open, Once}`）として載せる。`with_log_path` と同じ builder の形にする。plugin-cri の `supervised.rs` が supervisor の argv に `--stdin <open|once>` を付ける（plugin-cri 専用。`start_contract` の契約に足す）。plugin-cri は起動オプション文書（FCOPT1）を書かないので使わない
- 対応づけの位置（C8・#4076）: tty の有無と `stdin` / `stdin_once` から `StdinMode` を導くのは cri（`ContainerRecord::start_stdin_mode`。tty なら常に `Closed`、D3 のため）。`StdinMode` から `--stdin` の値への写しは plugin-cri（cri は supervisor に依存しない）。未知の `StdinMode` は起動前に `Unimplemented` で断る
- 依存の向きは plugin-cri から cri / supervisor / core、supervisor から core のままで、新しい辺も外部依存も増えない（PLUG-1）

**D5. `stdin_once`**

- 非 tty で `stdin_once` のとき、最初に stdin を要求した attach へ複製ではなく元の書き込み端を渡し、supervisor は自分の端を閉じる（所有の移転）。セッションの stdin が終端になると plugin-cri が drop し、コンテナは EOF を受ける。その後の stdin の要求は `StdinClosed` で断る
- tty の `stdin_once` は閉じない。containerd の `container_io.go` の `Attach` は `StdinOnce && !Tty` のときだけ stdin を閉じ、コードの上のコメントは tty も閉じると読めるが挙動はコードに従っているため、本設計もコードに従う（#4116 の項目 7 で承認・2026-11-12）
- （C6〔#4075〕で実装済み）`Once` の元の端は、送信に成功したら supervisor が drop する。**送れなかったときは、同じ世代がまだ `Active` で`stdin` が空のときだけ端をスロットへ戻し、消費済みを取り消す**（戻さないと失敗した attach がコンテナの stdin を閉じてしまう）。fd がカーネルに受理された後の失敗は戻さない（端は相手にある）。残る問題: `sendmsg` が成功した直後にクライアントが期限切れで接続を閉じると、`Once` の端は渡った後にカーネルが閉じ、コンテナは EOF を受ける。絶対期限とクライアントの余裕で窓を小さくするが、なくせない
- `stdin_once` でないときは毎回複製を渡し、supervisor が自分の端を持ち続けるのでセッションが終わってもコンテナは EOF を受けない。再 launch で世代が変わると新しい pipe を作り、消費済みの状態も初期化する

**D6. resize・終了・複数の attach**

- resize: plugin-cri が持つ master の複製へ core の安全なラッパー（#3758）で `TIOCSWINSZ` を発行する。supervisor との往復は無い。初期の寸法は既定値のままで、kubelet の最初の resize で決まる
- 終了: tap の EOF と既存の kind 8 の `ExitWatch` から `exited` を作る。ポーリングはしない（主経路の話。実装〔#4077〕は ExitWatch の枠の上限 8 により `Transient`〔`Busy`〕になりうるため、`Transient` と `NoSupervisor` のときだけ状態ストアの照会〔1 秒刻み〕へ退避する逸脱を持つ）
- 複数の attach: 同時に attach してよい（containerd と同じ）。stdin は各セッションの複製から並行して書かれ、混ざりうる。出力は各セッションが自分の tap を持つ

**D7. RPC 時の整合検査（cri）**

- stdin を開いていないコンテナへの stdin の要求、およびコンテナの tty の実体と要求の tty が違う場合は `FAILED_PRECONDITION`（固定の英語文）で断る（fail-closed）。containerd は stdin を黙って無視するので差がある。#4116 の項目 5 で承認（2026-11-12）。再評価条件: 実機確認（#3730）で `kubectl attach -i` の使い勝手に問題が出たとき

**D8. 拒否を外す順序（fail-closed の段階）**

- `bundle/spec.rs` の `unsupported("tty/stdin")` を外すのは最後の実装 issue（C10）だけにする（**#4078 で解除済み**。tty は `process.terminal` へ写り、stdin / stdin_once は記録と StartContainer で運ぶ）。それまでの途中の状態では拒否を残し、要求より弱い挙動のコンテナ（stdin が `/dev/null`、端末が無い）を作らせない。core の `process.terminal` の拒否は D3 の opt-in で段階的に外す。shim v2 の terminal の拒否（`task_service.rs`）は本件の範囲外でそのまま残す（理由と再評価条件は直後の「D8 の補足」。#4139）

**D8 の補足: shim v2 の terminal・stdin（#4139・2026-12-10。Agent の判断で、オーナー確認は未取得。CRI-5・CRI-6・REPAIR-3）**

- 決定: shim v2 の `Create` と `Exec` の `terminal` と stdin の FIFO は、引き続き `UNIMPLEMENTED`（`"terminal is not supported"`・`"stdio is not supported"`）で拒否する。実装 issue は起票しない
- 理由 1（前提が無い）: 同じ条件文で stdout・stderr の FIFO も拒否している。containerd v2.1.0 の CRI プラグインはログのために stdout・stderr の FIFO を tty・stdin の有無に関係なく渡す（`internal/cri/io/helpers.go` の `newFifos` が `pkg/cio/io_unix.go` の `NewFIFOSetInDir` で 3 本を作り、外すのは stdin だけ。exec も `internal/cri/io/exec_io.go` の `NewFifoExecIO` が同じ `newFifos` を使う）。そのため containerd の CRI 経由の `Create`・`Exec` は今も通らず、terminal・stdin だけを受けても使える経路は増えない。出力の行き先が無い端末を作るだけになり、D8 の「要求より弱い挙動のコンテナを作らせない」に反する
- 理由 2（init の部品の形が違う）: containerd の shim はタスクの寿命の間、FIFO と端末の間を自分で複写し続ける（runc の shim は console socket で master を受け、`CopyConsole` で複写する。`cmd/containerd-shim-runc-v2/process/init.go`）。完全版 Attach の部品（core の pty・supervisor の `GenerationIo`・C1〜C4）は master と stdin の書き込み端を supervisor が持ち、attach のたびに複製を渡す形で、`Create` にはそのままは使えない。受けるには、shim が常駐の attach の利用者として複写を続ける設計（shim の再起動・タスクの寿命・背圧）と、未実装の `ResizePty`・`CloseIO` の RPC が別に要る。init の出力は supervisor の捕捉（CRI ログ）が持つため、FIFO への出力と両立させる設計も要る
- 理由 2'（exec は部品が近いが別の段で止まる）: `Exec` は stream-exec helper を使い、helper は FIFO を受け（`require_stdio_kinds`）、`--tty` で `PtyMaster` も返す（#4416）ので、非 tty なら shim が FIFO を開いて渡すだけで足りうる。ただし containerd が作る exec の spec は `capabilities` 等と env・cwd・user の段で拒否される（[shim-v2-production-binary.md](shim-v2-production-binary.md) の「spec の欄（env・cwd・user）の扱い」・#2712・#680）ため、stdio を受けても containerd の exec は通らない
- 理由 3（使い手がいない）: CRI-5 は Could で、kubelet からの対話的な利用（`kubectl exec -it`・`kubectl attach`）は plugin-cri の CRI-6 の経路（C10・C11）が担う。containerd 経由で使う計画・要望は現時点で無い
- 受けるときの順序: (1) stdout・stderr の FIFO（`Exec` の分は shim-v2-production-binary.md の「後続候補（未起票）」にある。`Create` の分はどこにも記載が無く、上のログの捕捉との両立の設計から要る）、(2) stdin の FIFO と `CloseIO`、(3) terminal と `ResizePty`。前の段が入るまで後の段の拒否を外さない
- 再評価条件: 実 containerd での確認（#3685）や利用で `stdio is not supported`・`terminal is not supported` に当たったとき、containerd 経由（Kubernetes の containerd の runtime handler・`ctr run -t`・nerdctl）で使う計画が出たとき、または stdout・stderr の FIFO を受けると決めたとき。そのときに上の順序で 2h 以下の issue に分けて起票する
- CLI の `create -i -t`（CLI-1）: 別 issue は今は起こさない。CLI には `-i`・`-t` も attach の入口も無く、CLI-1 で対話的な起動を要件にすると決めたときに起票する

**D9. SEC-1 と OWASP の観点**

- 受け取った fd を plugin-cri 側で検証する: stdin の端は FIFO か socket、tap は socket、master は devpts の ptmx の文字デバイス。ディレクトリの fd は拒否する（`ChildStdio::from_fds` と同じ理由）。本数・`MSG_CTRUNC`・マスクとの不一致はすべて拒否し、受け取った fd は drop で閉じる
- 信頼境界は既存のまま（同じ uid・0600 のソケット・`SO_PEERCRED` の照合）。master の複製で増えるのは PID 1 の入力を注入する能力で、exec と同じ範囲に収まる。rootful は対象外
- コンテナへ渡るのは pipe の読み取り側と slave だけ。書き込み端・master・tap の fd は close-on-exec で `close_inherited_fds` の対象とし、fd 漏れ（CVE-2024-21626 型）の対策を維持する
- 新しい `unsafe` は各 crate の `sys` の事前承認の範囲に限り、`sys` の外には作らない。トークン・コンテナ ID・入出力の内容はログやエラーに出さない
- 無制限確保をしない（payload は固定長、購読者数に上限、tap は溢れたら切断）。kind 9 の往復は 5 秒（REPAIR-5）。セッションの期限は既存の attach のものを使う

**D10. オーナー判断（2026-11-12・[#4116](https://github.com/Fandhe-AI/fandhe-container/issues/4116#issuecomment-6818265484) の項目 5〜8）**

1. D7 の containerd との差（黙って無視せず断る）: 承認。再評価条件は実機確認（#3730）で `kubectl attach -i` の使い勝手に問題が出たとき
2. tap の購読者の上限 8: 承認
3. tty の `stdin_once` で閉じないこと: 承認（containerd のコードの挙動に合わせる）
4. tty の CRI ログで LF の無い出力が遅れて出ること、64 KiB 超の行の切り捨て: CRI ログの部分行 `P` として追跡する（方式は [cri-log-partial-lines.md](cri-log-partial-lines.md)・#4574）

**範囲外**: CLI の `create -i -t`（CLI-1）、shim v2 の terminal・stdin（拒否のまま。「D8 の補足」・#4139）、CRI ログの部分行 `P`（#4116 の項目 8 で追跡すると決定・[cri-log-partial-lines.md](cri-log-partial-lines.md)・#4574）。

**子 issue（いずれも #3765 の sub-issue、2h 以下）**

| 子 | issue | 内容 | 依存 |
| -- | ----- | ---- | ---- |
| C1 | #4069 | core: init の stdin パイプ（実装済み: `LaunchOptions::with_stdin(LaunchStdinMode::Pipe)` と `LaunchedProcess::take_stdin`。書き込み端は close-on-exec かつ fd 3 以上。supervisor のラッパーの `take_stdin` の転送は C4） | なし |
| C2 | #4070 | core: init の pty と master の返却（実装済み。受信は exec 前の 2 行目の判定の後。stdout / stderr の pipe は起動前の診断のため残す。supervisor の opt-in は C4） | #3758 |
| C3 | #4071 | core: slave を `/dev/console` へ bind（実装済み。割り当てと bind は bind の特権要件から pivot 後・ステージ列の前。D3 の補足） | C2 |
| C4 | #4074 | supervisor: stdin 端・master の保持、tty 捕捉、`--stdin`（実装済み: `attach_io::AttachIoProcess`・`SlotState::Active` の `GenerationIo`・`SignalSlot::with_stdin_option` / `with_generation_io`・argv `--stdin <open\|once>`。kind 9 は C6） | C1・C2 |
| C5 | #4072 | supervisor: 捕捉からの出力の tap（実装済み。sink 優先・背圧なし・溢れたら切断・購読者数の上限 8 は #4116 の項目 6 で承認。購読 API は `CaptureHub::subscribe_output`、kind 9 での受け渡しは C6） | なし |
| C6 | #4075 | supervisor: kind 9 `AttachRequest` と fd 応答（実装済み: `control::protocol` の `AttachRequestFrame`・`control::server` の `handle_attach`・クライアント入口 `AttachIoSource` / `ControlAttach`。結線は C9） | C4・C5・#3759 |
| C7 | #4073 | core: `StartRequest` の `StdinMode`（実装済み。`StartRequest::with_stdin` / `stdin`、既定 `Closed`。値の参照は C4・C8） | なし |
| C8 | #4076 | cri: 記録への保存と StartContainer での運搬（実装済み: 記録の config〔永続記録 v1 のまま〕から `start_stdin_mode` で導き、`RuntimeAdapter::start_with_options` が `StartRequest::with_stdin` に載せる。plugin-cri の `supervised.rs` が `StartOptions::with_stdin` で argv `--stdin <open\|once>` へ写す。`bundle/spec.rs` の `tty/stdin` の拒否は C8 の時点では C10 まで残していたが、#4078 で解除済み） | C7・C4 |
| C9 | #4077 | plugin-cri: 完全版 `AttachBackend`（実装済み: Linux の `streaming::supervisor_attach::SupervisorAttachBackend`。状態確認 → kind 9 の `AttachIoSource::obtain` → `validate_attach_io` で形を再照合 → 入力は専用スレッド＋socketpair、tap は tokio 化、resize は `PtyMaster::resize`、`exited` は tap の EOF と kind 8 の購読。`CriPluginBackends::supervisor_attach_backend` が組み `main.rs` が Linux で使う。C10 の前の状態の記述。現在は #4078 で `ProductionAttach::interactive` により `read_only` を外し、Linux の本番で届く） | C6・C8・#3763・#3754・#3761 |
| C10 | #4078 | cri: 拒否の解除と整合検査（実装済み: `bundle/spec.rs` の拒否を外し tty を `process.terminal` へ写す。`attach_impl` が URL の発行前に記録から 1 回のロックで状態・`config.tty`・`config.stdin` を読み、未知 ID は `NOT_FOUND`、running でない・tty の不一致〔どちらの向きも〕・stdin 未開への stdin 要求は `FAILED_PRECONDITION`〔固定文 `MSG_ATTACH_*`〕。stdin は `start_stdin_mode` でなく `config.stdin` を直接見る〔tty のコンテナでは常に `Closed` で、supervisor は tty に master を渡すため、stdin なしの tty コンテナへの入力の注入を断れるのはここだけ〕。plugin-cri の `ProductionAttach::interactive` で `read_only` を外す。containerd との差は設計の既定のままで、D10-1 は #4116 の項目 5 で承認） | C3・C9 |
| C11 | #4079 | 実機前提試験・手順・CI の追記 | C10。実装済み: `crates/plugin-cri/tests/cri_attach_real.rs` の `production_binary_attach_real`（非 tty・stdin_once の往復と EOF、tty の往復と resize の `stty size`、tty 不一致の拒否）。platform-ci の ubuntu に 2 ステップ。実 crictl・kubectl での確認は人間担当（#3730 の子） |

### PortForward（NET-3・SEC-1）

**NODE（#3755）**:

- host netns の `127.0.0.1:<port>` へ `dial_timeout`（10 秒）で接続し、失敗したら同じ期限の残りで `[::1]:<port>` へ接続する（#4575）。接続先は要求から組み立てず、この 2 宛先の固定とする（SEC-1）。期限は 2 回の試行で 1 つを共有し延ばさない。IPv4 の失敗が期限切れ、または残りが 0 のときは IPv6 を試さず `TIMEOUT "port forward dial timed out"`。両方失敗したときは理由を問わず `UNAVAILABLE "port forward dial failed"`、どちらかが期限切れなら `TIMEOUT`（POD の helper と同じ写像）。成功後の `peer_addr` は接続した宛先との完全一致で照合し、写像アドレスは正規化しない。経緯: #4116 の項目 2 を 2026-11-12 にオーナーが見直した（containerd が `tcp4` の次に `tcp6` を試す挙動に合わせる）。オーナーが決めたのは「IPv4 で失敗したら `::1` でつなぎ直す・宛先は 2 つに固定・期限は延ばさない」まで。両方失敗したときの理由の選び方、peer の完全一致への締め込み、net の内部関数を公開せず plugin-cri に小さく持つことは Agent が安全側に倒した判断で、オーナーの承認は得ていない。残余: `::1` だけで待ち受けるホストのサービスにも届くようになる（hostNetwork の性質で containerd と同じ。認可は単回トークンの URL と kubelet / apiserver が担う）
- NODE が先に成り立つ理由: NODE ネットワークでは network namespace の要素を作らず（host netns）、本番の `NetworkReady` は false なので、現状 kubelet が受ける Pod は hostNetwork だけである
- NODE か POD かは、cri が RPC の時点で sandbox の記録（保存済みの `config` の `namespace_options.network`）から決め、発行時の要求に保存して dialer へ渡す。#3755 で `PortForwardDialer` の引数に対象の型（例: `PortForwardTarget { pod_sandbox_id, network: Node | Pod }`）を足す。URL やヘッダから組み立て直さず、plugin-cri に記録の解析を複製しない（REPAIR-1）
- hostNetwork の Pod の port-forward はホストの loopback 上の任意のサービスへ届く。これは hostNetwork の性質で、認可は単回トークンの URL と kubelet / apiserver 側が担う
- 実装（#3755）: `runtime_service::port_forward_network` が `namespace_options.network` がちょうど `NODE` のときだけ `Node` とし、未指定・POD・CONTAINER・TARGET・未知の値は `Pod` とした（#3755 時点。fail-closed。#4485 で `CONTAINER`・`TARGET`・未知を RPC 時の `UNIMPLEMENTED` に締めた。下の「cri の対応表を締める（F9）」と、現行の検査順は `port_forward_impl` の doc を参照。`wants_pod_network` は CONTAINER・TARGET を「POD でない」と扱うので流用しない）。`port_forward_impl` の順序は 結線 → 入力検証 → sandbox の照合（`NOT_FOUND`）→ POD の拒否（`UNIMPLEMENTED "port-forward for pod network is not implemented"`。トークン枠を消費しない）→ 発行。dialer は port 0・期限 0 を `INVALID_ARGUMENT`、期限切れを `TIMEOUT`、その他を `UNAVAILABLE` の固定文で返し、成功後に `peer_addr` が接続した宛先と完全一致することを確かめる（#4575）。`PortForwardDialer::supports_pod_network`（既定は偽）を真にした dialer を注入すると結線情報の POD 対応が立ち、RPC 時の拒否が外れる（#3766 が使う）
- 残余: URL 発行後に sandbox が消えても dialer は記録を照合しない（トークン TTL 60 秒とセッションの idle の期限で有界）。停止時の Upgrade 後のセッションはドレインの期限の後に強制クローズする（「停止時のセッションの扱い」）。実行中の blocking の dial（最長 10 秒）は abort できず、ランタイムの `shutdown_timeout`（1 秒）が打ち切り、待ちは増えない

### POD ネットワークの PortForward の設計（#3766・CRI-6・NET-3・SEC-1・REPAIR-5）

保持役 provider（#2877）は実装済みで、plugin-cri は Linux・非 root で `ProductionPodHolder` を注入し、POD のコンテナは保持役の user・ipc・net に join する。本節は、その netns の `127.0.0.1:<port>` へ接続する（失敗したら `::1`。#4572）本番 `PortForwardDialer` の設計である。**自動運転で Agent が安全側に倒して記録した判断であり、オーナーが承認したのは 2026-11-12 の 4 点（末尾の「オーナー判断（2026-11-12）」）だけである。方式 A の採用や helper の固定語彙など、それ以外はオーナーの承認を得ていない**。確認が要る点は末尾の「確認事項」に置く。実装は子 issue（#4477〜#4488）で、#4477〜#4487 は実装済み（`PodNetnsDialer`〔#4484〕を Linux・非 root で保持役を注入した構成だけ結線〔#4486〕。実機の根拠は `netns_dial_userns`〔#4480・#4481〕と `production_binary_exec_real` の段 F〔#4487〕で、どちらも platform-ci の ubuntu）。#4488 が本書の更新である。本節の設計の記述は設計時点のものとして残す。実 crictl・kubectl での確認は人間担当（#3730）で、4 点は下の「オーナー判断（2026-11-12）」へ移し、「確認事項」に残る点は未決のままである（REPAIR-3）。

#### 方式（採用案 A: dial ごとの単一スレッド helper）

1. plugin-cri の dialer（`PodNetnsDialer`）が `target.pod_sandbox_id()` で `ProductionPodHolder` の自分の表を引く。CRI の要求・URL・cri の記録の pid からは作らない（#2776）。表のロックを取った区間は非ブロッキングの syscall だけで、entry の存在・`child_exit_observed` が偽であること・`/proc/<pid>/ns/{user,net}` の `O_RDONLY|O_CLOEXEC` での open・`fstat` の (dev, ino) が READY のときに保存した `NsId` と一致することを確かめる。不一致・不在は fail-closed で失敗し、host loopback へは縮退しない
2. supervisor の bin（`holder_executable_beside` と同じ解決・検査。解決処理は共通化して再利用）を第 1 引数 `netns-dial` で起動する。`env_clear`・cwd `/`・stdin は `SOCK_SEQPACKET` の socketpair の子側・stdout と stderr は null（診断は応答 frame の固定語彙で返す）・argv に可変値を載せない
3. plugin-cri は channel で要求 frame（port・connect の期限）と fd 2 本（user, net）を SCM_RIGHTS で送る
4. helper（crates/net の `netns_dial`。`netns_holder` の兄弟）は argv の検査 → non-dumpable（起動直後。#4558）→ PDEATHSIG=SIGKILL → stdin の種別と `SO_PEERCRED` の pid が親であることの確認 → `close_range(3..)` → 要求と fd ちょうど 2 本の期限つき受信（`MSG_CTRUNC`・本数違いは拒否）→ `setns(user)`・`setns(net)` → `/proc/self/ns/{user,net}` と受けた fd の (dev, ino) の照合 → 参加後も dumpable が 0 であることの確認 → capability を空にし NNP・non-dumpable の再設定 → `TcpStream::connect_timeout(127.0.0.1:port, C)`、失敗したら（期限切れ・残り 0 を除き）同じ C の残り時間で `[::1]:port`（#4572。std でスレッドを作らない）→ 応答 `Connected` に接続済み fd 1 本を添えるか `Error{code}`（固定語彙: refused・timed_out・unreachable・join_failed・identity_mismatch・invalid_request）を送って終了する
5. plugin-cri は受けた fd を net の安全な公開 API `verify_dialed_socket` で検証してから `TcpStream` にする。socket・`SO_TYPE` が `SOCK_STREAM`・`AF_INET` か `AF_INET6`、`peer_addr` が `127.0.0.1:<要求した port>` か `[::1]:<要求した port>`（scope 0）と完全一致（v4-mapped・IPv4 互換形・`::1` 以外の IPv6 は正規化せず拒否）、`local_addr` が IPv4 なら loopback（127/8）・IPv6 なら `::1` だけ、かつ `SIOCGSKNS` で得た socket の netns の (dev, ino) が保持役の net の `NsId` と一致すること。最後の項目は、helper の不具合で host netns の socket が返り host loopback が露出する事態を plugin-cri 側で塞ぐ多層防御である
6. データ経路はカーネルの socket を cri の `PortForwardHandler` が直接読み書きする。中継のプロセスは無く、NET-3 の往復に上乗せは無い。上乗せは接続確立時の helper の起動だけ

PDEATHSIG の正当化: helper を起動するのは dial を実行して完了まで待つ blocking スレッドで、dial が返る前に helper は終了または回収されている。スレッドの終了で届く PDEATHSIG は意図どおりに働く（plugin-cri の SIGKILL でも即座に止まる）。pod-holder が PDEATHSIG を使わない理由（spawn したスレッドより長く生きる）は当てはまらない。channel の EOF と helper 自身の期限も重ねる。

helper が要る理由（カーネルの要件）: `setns(CLONE_NEWUSER)` は多スレッドのプロセスでは `EINVAL` になり、netns の `setns` は netns の所有 userns での `CAP_SYS_ADMIN` に加え呼び出し側の現在の userns での `CAP_SYS_ADMIN` も要る。非特権の plugin-cri は初期 userns でこれを持たないため、plugin-cri のスレッドが直接入る案は成り立たない。`SIOCGSKNS` の `ns_capable` は v6.12 で確認済み（#4478）: `net/socket.c:1313-1318` が `ns_capable(net->user_ns, CAP_NET_ADMIN)` を要求し、満たさなければ `EPERM`。対象は socket が属する netns を所有する user namespace での `CAP_NET_ADMIN` で、呼び出しプロセスの現在の cred で判定する（`kernel/capability.c:381`。LSM の `security_capable` も通る）。親 user namespace にいる所有者と同じ euid は全 capability を持つ（`security/commoncap.c:92`）ため、pod の userns を plugin-cri と同じ euid が作る本番の構成では成り立つ。host netns の socket の所有 userns は init_user_ns で、非 root は `EPERM` になる。つまり非 root の構成での主な拒否経路は (dev, ino) の不一致ではなく `SIOCGSKNS` の `EPERM`（`verify_dialed_socket` は fail-closed の `NetnsUnavailable` で拒否する）で、root の plugin-cri では ioctl が成功して (dev, ino) の比較で拒否する。LSM（AppArmor・SELinux）が `security_capable` で拒否する環境では POD の port-forward は使えない（`SIOCGSKNS` は必須で、失敗したら dial を fail-closed で失敗させる。#4491 の判断 1・2026-11-12。CI・実機で拒否されても検査は緩めず、改めてオーナー判断に上げる）。`userns_install`・`netns_install` は v6.12 で確認済み（#4479）: `kernel/user_namespace.c` の `userns_install` は同じ userns への再参加を `EINVAL`（1346-1347）、`thread_group_empty` でない多スレッドを `EINVAL`（1350-1351）、`current->fs->users != 1` を `EINVAL`（1353-1354）、`ns_capable(user_ns, CAP_SYS_ADMIN)` 不足を `EPERM`（1356-1357）で拒否する。`net/core/net_namespace.c` の `netns_install` は `ns_capable(net->user_ns, CAP_SYS_ADMIN)` と `ns_capable(nsset->cred->user_ns, CAP_SYS_ADMIN)` の両方を要求し、満たさなければ `EPERM`（1459-1461）。user を先に入れると 2 回目の `setns` の cred が pod の userns になり net の条件を満たす。実現可能性の根拠は実機前提試験 `netns_holder_userns` で、非 root の CI で同じ手順が成り立つ。

#### 方式の比較

| 案 | 内容 | 判断 |
| -- | ---- | ---- |
| A | dial ごとの単一スレッド helper | 採用。保持役は待機だけのまま。`netns_holder` の部品と Exec の helper の前例を再利用でき、新しい crate の辺も外部依存も無い |
| B | 保持役に connect を頼む | 不採用。保持役は pod の userns で権限を持つ長寿命のプロセスで、要求の解析・並行の connect・fd の返送を足すと攻撃面が広がり、stdin の EOF で解放する契約も変わる。1 件の不具合が pod 全体に及ぶ |
| C | plugin-cri のスレッドで `setns(net)` | 不採用。上記のカーネル要件で成り立たない |
| D | plugin-cri から fork して子で setns | 不採用。多スレッドからの fork は既存の設計で却下済みで、sys の外に unsafe が要る |
| E | pod ごと・セッションごとの常駐 dial 役 | 不採用（当面）。常駐メモリ（CORE-7〜9）と寿命管理が増える。再評価条件は確立の遅れの実測 |
| F | helper が未接続の socket を返し plugin-cri が connect | 不採用。std に既存の fd へ connect する API が無く、`connect`・`poll`・`SO_ERROR` の新しい FFI が要る |
| G | 外部の `nsenter`・`socat` | 不採用。PATH 探索と外部バイナリへの依存で検証できない（PLUG-11） |
| H | helper が `/proc/<pid>/ns/*` を自分で開く | 不採用。素性の照合と pid の固定は回収しない親にしかできないため fd を渡す |

#### SEC-1（接続先の制限）

- channel を越える可変値は port（`NonZeroU16`）と期限だけ。アドレスは helper が `127.0.0.1`、失敗したら `::1` の固定の 2 つで書く（POD では #4116 の項目 10 を 2026-11-12 に見直して承認。#4572。期限は C を延ばさない。下の「オーナー判断」）
- netns の出所は自 sandbox の保持役の fd だけ。保持役が無い・死んだ・plugin-cri の再起動で表が空、のいずれも `UNAVAILABLE` の固定文で失敗し、`NodeLoopbackDialer` へは縮退しない
- cri の対応表を締める（F9。#4485 で実装済み）。#4485 より前の `port_forward_network` は NODE 以外をすべて `Pod` にしていたが、bundle は network の `CONTAINER` を「コンテナごとの新しい netns」、`TARGET` を未対応と扱うため、POD を有効にすると `CONTAINER` の pod まで保持役の netns へつながる。`POD` か未指定（proto の既定 0 は POD）だけを `Pod` とし、`CONTAINER`・`TARGET`・未知の値は RPC 時に `UNIMPLEMENTED`（固定文。#4491 の判断 2・2026-11-12 で承認）、`Pod` で記録に保持役が無ければ `FAILED_PRECONDITION` にする
- pod A / B の取り違えが無いことを試験で必須にする（単体は固定プログラムの保持役 2 つ、実機は段 F）
- helper は起動直後に non-dumpable にし（#4558）、setns の後、接続の前に capability を空にし NNP・non-dumpable を再設定して確かめ、`close_range` する。コンテナのコードは実行しない。受けた fd は本数・`MSG_CTRUNC`・種別・peer・netns の不一致をすべて拒否し、drop で閉じる
- helper の dumpable の窓（#4558 の変更後は exec から起動直後の `set_non_dumpable` まで。変更前は exec から capset の後の `set_non_dumpable` まで。`setns(user)` では dumpable は変わらない）には到達できない（#4525・#4547）。主な根拠は pid の可視性で、helper は user と net にしか `setns` せず plugin-cri と同じ host の pid namespace にいる一方、コンテナは常に host の pid namespace の子孫の pid namespace に居て（`crates/cri/src/bundle/spec.rs`。コンテナごとの新しい pid namespace・pid の共有〔#4817〕での保持役の pod の pid namespace・`TARGET`〔#4820〕での対象コンテナの pid namespace のいずれか。`NODE` は `UNIMPLEMENTED`）、helper の pid は子の pid namespace に番号を持たない（Linux v6.12 `kernel/pid.c` 194 行 `alloc_pid`）。`ptrace(2)` は 1269 行の `find_get_task_by_vpid`、`pidfd_open` は 640 行の `find_get_pid`、`/proc/<pid>` は `fs/proc/base.c` 3514〜3516 行（mount 時の pid namespace、`fs/proc/root.c` 252 行）で、いずれも呼び出し側の pid namespace で解決するため `ESRCH` になる。資格情報・能力の検査は補助にすぎず、`drop_all_capabilities` の後から non-dumpable までの区間では障壁にならない（`kernel/ptrace.c` 317〜323 行の uid・gid 一致、`security/commoncap.c` 148〜150 行の部分集合。詳細は下の脚注）。host 側の同 uid は pod の userns の所有者として初めから全 capability を持つため権限は上がらず、non-dumpable の後は初期 userns での `CAP_SYS_PTRACE` が要る（`kernel/ptrace.c` 341〜344 行）。再評価条件は pid の `NODE` の受理・疑似 FS の bind 拒否（#2098）の緩和。pid の共有と `TARGET` の実装後も結論は変わらない（下の 2。コードと原文の読みによる。実機では未確認）。カーネル原文での確認は下の脚注
- エラー文・ログに port・pid・パス・トークンを含めない（REPAIR-4）

#### 期限と上限（REPAIR-5。暫定値のまま承認。#4116 の項目 11・2026-11-12）

| 待ち | 値 |
| ---- | -- |
| dial 全体（cri から与えられる `timeout`） | 既定 10 秒 |
| helper の応答待ち W | `timeout` − 1 秒（kill・回収の予算を残す） |
| helper の connect の期限 C | W − 500 ms（frame の範囲は 1..=10000 ms。0 以下なら helper を起動せず `TIMEOUT`） |
| helper の要求・fd の受信 | 2 秒（`FDS_RECV_TIMEOUT` と同じ） |
| 応答後の終了待ち / SIGKILL 後の回収 | 200 ms / 800 ms |
| 回収できない helper の保持 | 上限 8（入口で検査し、満杯なら新しい dial を `RESOURCE_EXHAUSTED`。並行 dial が同時に入れる分だけ超えうるが、断ると追えない zombie が残るため入れる側は断らない。超過の上限は 8 + `max_inflight_dials` − 1、既定で 39。#4525。この超過は許容と判断済みで、入口の検査に並行数を含める案は採らない。超えても有界で止まり、保持・上限超過・満杯は telemetry に出る〔#4555〕。並行数を含めると回収の失敗が重なったとき正常な dial まで断るため。#4116 の項目 11・2026-11-12） |
| 同時の helper 数 | cri の `max_inflight_dials`（32）で有界 |

回収できない helper の観測（#4546・CRI-6・REPAIR-4・REPAIR-5。`cri.port_forward.*` の操作名と reason は #4116 の項目 3 で確定・2026-11-12）: `PodDialTelemetry`（共有 `OpRecorder` と `stderr_sink()`。`main.rs` が組み立て、作れなければ起動しない。`ProductionPortForward::pod_network` へ渡す）が次の 3 つを出す。件数は `OpRecorder`（失敗として計上）、異常行は出来事ごとの累計が 2 のべき乗（1, 2, 4, …）の時だけ（共有 sink の監査行を押し出さない間引き。SEC-4）。

| 出来事 | 操作名 | 異常行の reason |
| --- | --- | --- |
| 回収できず保持した | `cri.port_forward.helper_retained` | `helper_unreaped` |
| 保持数が上限（8）を超えた（保持の回も数える） | `cri.port_forward.retained_over_limit` | `retained_over_limit` |
| 満杯で `RESOURCE_EXHAUSTED` を返した | `cri.port_forward.retained_full` | `retained_full` |

行の形は `{"event":"cri_port_forward_helper","op":…,"outcome":"error","reason":…,"count":<累計>}`。記録は保持一覧の lock の外で行い、`OpRecorder::record` と `LineSink::submit`（`try_send`）だけを使う。pid・port・パス・errno は出さない。保持中の helper が後で回収されたことは記録しない（#4116 の項目 11 での判断・2026-11-12。項目 3 でも記録しないと確定した）。

残余: 保持一覧の掃除は dial の入口・出口・一覧へ入れる直前と dialer の drop で行い、定期の掃除は採らない（常駐スレッドを増やさない）。dial が来ない間は SIGKILL 後に遅れて終了した子が zombie で残りうる（上限内。次の dial か plugin-cri の終了で解消。#4525）。StopPodSandbox と並行した dial で、fd を開いた後に解放が走ると、fd が netns を生かしたまま最大 10 秒つながりうる（有界）。URL 発行後の sandbox の消失は NODE と同じく TTL と idle の期限で有界。

#### crate の担当（PLUG-1）

- net: `netns_dial` の frame・helper・親側の channel・`verify_dialed_socket`・sys の追加
- supervisor: `main.rs` の `netns-dial` の振り分けだけ（`netns-holder` と同じ位置・理由）
- plugin-cri: 表の `NsId` の保存と fd を開く口・`PodNetnsDialer`・結線
- cri: 対応表の締めと保持役の有無の検査

#### 子 issue（すべて 2h 以下・phase:7・#3766 の sub-issue）

| issue | 内容 | 担当 | 依存 |
| ----- | ---- | ---- | ---- |
| #4477 | `netns_dial` の frame codec | net | なし |
| #4478 | sys の追加と `verify_dialed_socket` | net | #4477 |
| #4479 | helper 本体 `run_netns_dial_main` | net | #4477・#4478 |
| #4480 | 親側の `NetnsDialChannel` と実機前提試験 `netns_dial_userns` | net | #4479 |
| #4481 | `netns_dial_userns` の platform-ci への組み込み | infra | #4480 |
| #4482 | supervisor の `main.rs` の振り分け | supervisor | #4479 |
| #4483 | `ProductionPodHolder` の `NsId` の保存と fd を開く口 | plugin-cri | なし |
| #4484 | `PodNetnsDialer` | plugin-cri | #4480・#4482・#4483 |
| #4485 | cri の `port_forward_network` を締める | cri | なし |
| #4486 | plugin-cri の結線 | plugin-cri | #4484・#4485 |
| #4487 | `production_binary_exec_real` の段 F | plugin-cri | #4486・#4481 |
| #4488 | docs の更新 | docs | #4487 |

sys に新しい unsafe を足す子（#4478・#4479・#4483）は、PR 本文に unsafe 箇所の一覧・security-auditor 観点のレビューの記録・#4 の事前承認コメントへのリンクを記載し、libc 照合を同じ PR で足す。依存 crate は追加しない。

#### オーナー判断（2026-11-12）

次の 4 点はオーナーが推奨どおりに承認した（コメントは要約）。項目 3 の `::1` を除き実装の変更は無い（#4478・#4484・#4485・#4539 のまま。項目 3 は #4572 で実装）。項目 1〜9 は同日に判断済み（末尾の「オーナー判断（#4116・2026-11-12）と残る確認事項」）。

1. `SIOCGSKNS` による socket の netns の照合は必須（#4491 の判断 1）。失敗（非対応・権限不足）したら dial を fail-closed で失敗させる。理由: 親が期待する netns との結び付きを担うのはこの照合だけで、helper 側の照合は受けた fd との自己整合しか見ない（#4508 の P3-A）。再評価条件: CI・実機で拒否されても検査は緩めず、改めてオーナー判断に上げる。緩める案を採るなら、代わりの結び付き（期待値を helper へ渡して helper でも照合する等）が要る
2. network が `CONTAINER`・`TARGET`・未知の値の pod の port-forward は、RPC 時に固定文の `UNIMPLEMENTED` を返す。`POD` と未指定だけを `Pod` とする（#4491 の判断 2）。再評価条件: `CONTAINER` の pod の port-forward が必要になったとき、またはコンテナの netns へつなぐ案を採るとき。どちらも containerd の挙動を一次情報で確かめてから決める
3. POD の helper は `127.0.0.1` だけに接続する（#4116 の項目 10）としていたが、再評価条件（containerd が IPv4 で失敗したとき IPv6 でも試すと一次情報で分かったら見直す）に当たり、2026-11-12 に見直された（#4116 の 08:07 のオーナーコメント・#4572）。containerd の `internal/cri/server/sandbox_portforward_linux.go`（main）は `tcp4` で `localhost:<port>` に失敗したとき `tcp6` でつなぎ直す。オーナーが決めたのは「IPv4 で失敗したら `::1` でつなぎ直す・宛先は 127.0.0.1 と ::1 の 2 つに固定・期限は延ばさない」まで。親側の照合は IPv6 の loopback も完全一致で受け、`SIOCGSKNS` は IPv6 でも必須とする。両方失敗したときの理由（IPv4 の理由を返し、期限切れは `TimedOut`）は Agent が安全側に倒して記録した判断で、オーナーの承認は得ていない。NODE（項目 2）は #4575
4. 期限と上限の表は暫定値のまま承認する（#4116 の項目 11）。保持の上限 8 を並行する dial が超えること（既定で最大 39、`max_inflight_dials` が上限の 256 なら最大 263）は許容し、入口の検査に並行数を含める案は採らない。理由: 超えても有界で止まり、保持・上限超過・満杯は #4555 で telemetry に出る。並行数を含めると、回収の失敗が重なったときに正常な dial まで断ってしまう。保持の解消は記録しない。項目 3 でも記録しないと確定（2026-11-12）

#### オーナー判断（2026-11-13・#4708）: rootful の POD の PortForward

- rootful（uid 0 の plugin-cri、または特権ランチャー経由）の POD の PortForward は `UNIMPLEMENTED` のまま持ち越す。恒久的な拒否ではない。host の loopback へは縮退しない
- netns-dial helper は変えない。参加後の `PR_GET_DUMPABLE` の確認（0 でなければ `JoinFailed`）と (dev, ino) の比較（`crates/net/src/netns_dial/helper.rs` の `check_joined_identity`）を保つ。dumpable が戻る構成を拒否する向きに働くので緩めない
- 判断し直す条件: rootful の CRI コンテナを起動する経路を設計するとき。owner の違う user namespace へ参加した後に dumpable が戻るかを実機で測ってから決める（脚注「#4558 の結果」の「戻りうるのは pod の userns の owner が helper の euid と違う構成」を実機で確かめる位置づけ）
- 承認の記録: 2026-11-13 のオーナー承認（#4708 の判断事項 1〜3）。保持役側の決定は [pod-namespace-holder.md](pod-namespace-holder.md) の「rootful の扱い」
- 上の記述はコードと文書からの読みで、実機では未確認

#### 確認事項（決定扱いにしない）

1. dial ごとに helper を起動する費用。再評価条件は確立の p95 の実測が問題になったとき（案 E）
2. 実 crictl・kubectl での確認は人間担当（#3730）

#### 脚注: netns-dial helper の dumpable の窓の根拠と確認結果（#4547・SEC-1・CRI-6・NET-3）

一次情報は Linux v6.12 の tag（`gh api -H "Accept: application/vnd.github.raw" "repos/torvalds/linux/contents/<path>?ref=v6.12"` で取得し、行番号を照合した）。`__ptrace_may_access` の行番号は [pod-namespace-holder.md](./pod-namespace-holder.md) の脚注（H2・#2874）と同じ値を引く。ただしその脚注は保持役（`unshare(USER)` の後に再 exec する）の条件で、helper は exec の後に `setns(CLONE_NEWUSER)` し再 exec しない。条件が違うため、次の 3 点を helper の手順（`crates/net/src/netns_dial/helper.rs`: `setns(user)`・`setns(net)` → `drop_all_capabilities` → `set_no_new_privs` → PDEATHSIG の再武装 → `set_non_dumpable`。以下は #4547 時点の分析で、手順は #4558 で起動直後の `set_non_dumpable` が先頭に加わった。窓の現状は末尾の「#4558 の結果」）に当てはめ直した。

窓の範囲: helper は supervisor の bin を exec したもので、exec は dumpable を `SUID_DUMP_USER` に戻す（`fs/exec.c` 1347 行）。`setns(user)` の `commit_creds`（`kernel/nsproxy.c` 512〜520 行）は、euid・egid・fsuid・fsgid が変わるか `!cred_cap_issubset` のときだけ dumpable を変える（`kernel/cred.c` 405〜412 行）。rootless の pod の userns は親が初期 userns で owner が同じ host uid のため dumpable は変わらず、窓は exec から `set_non_dumpable` までの全区間になる（#4547 時点。#4558 で起動直後に移した後の窓は末尾の「#4558 の結果」）。

1. 資格情報の検査（障壁にならない）
   - `kernel/ptrace.c` 317〜323 行は、呼び出し側の uid・gid が対象の euid / suid / uid・egid / sgid / gid と一致すれば `ok` へ飛び、324 行の `ptrace_has_cap(tcred->user_ns, mode)` を評価しない。rootless で pod の root が host の同じ uid に写る構成では一致する
   - 窓の間は dumpable のため 341〜344 行（`get_dumpable(mm) != SUID_DUMP_USER` かつ `!ptrace_has_cap(mm->user_ns, mode)` で `-EPERM`）も素通りし、残るのは 346 行の `security_ptrace_access_check` だけになる
   - `security/commoncap.c` の `cap_ptrace_access_check`（135〜157 行）は、呼び出し側（コンテナ内のプロセス）と対象（helper）の `user_ns` が同じで、対象の `cap_permitted` が呼び出し側の能力の部分集合なら許可し（148〜150 行）、そうでなければ対象の `user_ns` での `CAP_SYS_PTRACE` を要する（151 行）。helper の状態ごとの結論: `setns(user)` の前は userns が異なり初期 userns での `CAP_SYS_PTRACE` が要る（拒否）。`setns(user)` の後で capset の前は pod の userns で全 capability を持つため部分集合にならず、pod の userns での `CAP_SYS_PTRACE` が要る（OCI 既定に無く拒否）。`drop_all_capabilities` の後は `cap_permitted` が空のため同じ userns なら部分集合が成り立ち、許可される
   - 結論: 「OCI 既定に `CAP_SYS_PTRACE` も無い」は capset の前までしか効かない補助の根拠で、capset の後から non-dumpable までの短い区間では資格情報・能力の検査は障壁にならない。この区間の障壁は 2 の pid の可視性だけである
2. pid の名指し（到達できない。無条件の根拠）
   - helper は user と net にしか `setns` しないため plugin-cri と同じ host の pid namespace にいる。コンテナの pid namespace は `crates/cri/src/bundle/spec.rs` の判定で次のいずれかになり、`NODE` は `UNIMPLEMENTED`
     - コンテナごとの新しい pid namespace（path なし）
     - pid の共有（#4817）: 保持役が `unshare(CLONE_NEWPID)` で作った pod の pid namespace（[pod-namespace-holder.md](pod-namespace-holder.md)）。保持役は plugin-cri の子で host の pid namespace にいるため、その子になる。core は join の前に `NS_GET_PARENT` が呼び出し側の pid namespace であることを検査する（#4809）
     - `TARGET`（#4820）: 対象コンテナの init の pid namespace。対象は上の 2 つのどちらかのため、host の pid namespace の子孫になる
   - `alloc_pid`（`kernel/pid.c` 166 行）は pid 番号を 194 行の `for (i = ns->level; i >= 0; i--)` で自分の pid namespace と祖先にだけ割り当てる。子の pid namespace には helper の番号が無い
   - `ptrace(2)` の対象は 1269 行の `find_get_task_by_vpid(pid)`、`pidfd_open` は 640 行の `find_get_pid` で解決する。どちらも `find_vpid`（`kernel/pid.c` 324〜327 行）で `task_active_pid_ns(current)` を引くため、コンテナからは `ESRCH` になる
   - `/proc/<pid>` は `proc_pid_lookup`（`fs/proc/base.c` 3501 行）が procfs の mount 時の pid namespace（`fs/proc/root.c` 252 行）で解決する（3514〜3516 行）。コンテナの procfs は新しい pid namespace の PID 1 が載せ（`crates/core/src/exec.rs`）、コンテナ内からは seccomp の mount 拒否と `CAP_SYS_ADMIN` の除去で新たに載せられない。host の `/proc` は疑似 FS を bind の元にする指定の拒否（#2098。`crates/core/src/exec/bind_mounts.rs`）で持ち込めない
   - helper の channel は plugin-cri との socketpair だけで、fd・pidfd をコンテナ側から受け取る経路は無い
   - 結論: 到達できない。pid の共有（#2903）の成立で再評価し、上のとおりどの構成でもコンテナの pid namespace は host の子孫のため結論は変わらない（コードと原文の読みによる。実機では未確認）。再評価条件は pid の `NODE` の受理・疑似 FS の bind 拒否の緩和・コンテナ内の mount 拒否の緩和
3. non-dumpable の後の能力検査（同じ uid でも開けない）
   - `mm->user_ns` は `mm_alloc` → `mm_init(mm, current, current_user_ns())`（`kernel/fork.c` 1336 行）で exec 時の userns に決まり（`fs/exec.c` 383 行の `bprm_mm_init`）、`setns` は cred だけを変え `mm` に触らない（`kernel/user_namespace.c` の `userns_install`、1364 行の `set_cred_user_ns`）。helper の `mm->user_ns` は初期 userns のまま
   - したがって 341〜344 行は初期 userns での `CAP_SYS_PTRACE` を要し、pod のコンテナにも host の同じ uid の非特権プロセスにも無い。host 側の同じ uid は窓の間に helper へ届いても、pod の userns の所有者として初めから全 capability を持つ plugin-cri 自身を同じ uid で観測できるため権限は上がらない

全体の結論: 窓には到達できる主体がいない（主因は 2）。PDEATHSIG は上の条件では `setns(user)` で消えない（dumpable が変わらない）が、helper は多層防御として再武装し確認している。窓そのものを閉じる多層防御として `set_non_dumpable` を `setns` の前（helper の起動直後）へ移す件は #4558 で実装した。以下の「#4558 の結果」を参照（保持役と異なり `/proc/self/ns` の自分自身の参照は `kernel/ptrace.c` 298〜299 行の `same_thread_group` で許可されるため影響しない）。

### 期限の一覧（REPAIR-5）

| 待ち | 値 |
| ---- | -- |
| 制御チャネルの connect と Hello | 既存 |
| kind 6 の pidfd の受け渡し | 5 秒（全体の内側） |
| kind 7 の ack | 10 秒 |
| `launch_timeout`（helper の起動から `Started` まで） | 30 秒 |
| exec の全体の上限 | 3600 秒（`MAX_EXEC_HOLD_SECS`。CLI の `--timeout` の上限。暫定値のまま承認。#4116 の項目 1） |
| ガードの保持 | 期限 + 30 秒 |
| helper の回収 | 5 秒 |
| stdin の stall | 60 秒 |
| 流し切り / 最後の送出 | 各 5 秒 |
| ストリームの作成 | 30 秒 |
| idle | 4 時間 |
| attach の `backend_timeout` | 10 秒 |
| kind 9 の attach の fd の受け渡し（往復） | 5 秒 |
| follow のポーリング / 上限 | 200 ms / 24 時間 |
| attach の follow スレッドの書き込みの刻み（取り消しの確認） | 200 ms |
| PortForward の dial / 対の揃い / 書き込みの stall | 10 秒（NODE は IPv4 と IPv6 で共有し延ばさない。#4575） / 30 秒 / 30 秒 |
| POD の PortForward の helper（#3766。実装済み。値は plugin-cri の `streaming/pod_dialer.rs` の定数〔`KILL_REAP_RESERVE`・`CONNECT_MARGIN`・`HELPER_EXIT_WAIT`・`HELPER_REAP_WAIT`・`MAX_RETAINED_DIAL_HELPERS`〕） | 応答待ち `timeout` − 1 秒・connect `W` − 500 ms・受信 2 秒・応答後の終了待ち 200 ms・SIGKILL 後の回収 800 ms（上の「POD ネットワークの PortForward の設計」。暫定値のまま承認。#4116 の項目 11・2026-11-12） |
| `StreamingServer` の SIGTERM での停止 | 受信の検知（100 ms 周期）で待ち受けを閉じる（待ちなし。#3754）。受け付け済みのセッションはシグナルから 5 秒（`STREAMING_DRAIN_WAIT`）ドレインし、期限で exec を止めて 1 秒（`STREAMING_CLOSE_WAIT`）待ち、残りを強制クローズする。gRPC の猶予 10 秒以内に収まり、streaming は全体の上限を延ばさない（全体は #4340 で op-stats の最後の書き出し 1 秒が別に足されて 14.7 秒）（#4164。暫定値のまま承認。#4116 の項目 9・2026-11-12） |
| helper の fd 2 の読み手（#4171） | 読み取りの刻み 100 ms / 停止後の drain 50 ms / 終了時の待ち 500 ms / 絶対期限 25 秒 + 3600 秒 + 30 秒 |
| 要求元の切断の検知（helper の serve の刻み）/ 検知から helper の終了まで | 20 ms / 合否値 2 秒（通知処理のない通常ケース。遅延・回収失敗ケースは検知最大 5 秒・回収込み 約 15 秒。期限と `hold_grace` は不変）。#4165。実装済み（#4166）。実機前提試験は `stream_exec_real` の `requester_killed` と `production_binary_exec_real` の段 4（#4167） |
| `ExecSync`（#4137。plugin-cri の Linux で結線済み・#5363） | 起動 30 秒（`launch_timeout`）/ コマンド `timeout` 秒（0 と 541 以上は 540 秒。`Started` から）/ 終了後の流し切り 5 秒。起動前の状態読み取り 1 秒を足して合計 576 秒で `PLUGIN_REQUEST_TIMEOUT` 600 秒の内側（不等式は plugin-cri の adapter の試験が照合。下の「ExecSync（#4137）」） |

### 実装単位と兄弟 issue の対応

| issue | 内容 | 範囲の変更（issue 本文の想定との差） |
| ----- | ---- | ------------------------------------ |
| #3753 | 結線済みの種別だけ URL を発行する | 実装済み（種別単位の結線情報 `StreamWiring` のみ。下の「結線情報（#3753・REPAIR-3）」）。attach の読み取り専用（#3763。`attach_interactive` として実装済み）・POD は `port_forward_pod_network` として #4486 で結線・exec の相対 argv[0]（#3761）を RPC 時に断る情報は、`StreamWiring` に項目を足して各 issue が入れる |
| #3754 | `StreamingServer` の起動・注入 | 実装済み（plugin-cri の `streaming`。下の「plugin-cri での起動と停止（#3754）」） |
| #3755 | NODE の dialer | 実装済み。cri の `PortForwardDialer::dial` の引数を `PortForwardTarget { pod_sandbox_id, network: PortForwardNetwork }` にし、`StreamRequest::PortForward { request, network }` と `StreamWiring::port_forward_pod_network`（既定は偽）を足した。plugin-cri の `NodeLoopbackDialer`（`streaming/node_dialer.rs`）が `127.0.0.1:<port>` へ接続する（失敗したら `[::1]:<port>`。#4575） |
| #3756 | 試験 | — |
| #3757 | `ExecLaunchIo` と core の stdio 拡張 | — |
| #3758 | core の pty | コンテナの devpts で worker が開き、master は core の既存の worker から親への SCM_RIGHTS で返す |
| #3759 | supervisor: helper と plugin-cri の channel の frame codec、sys の複数 fd 送信の一般化（安全な公開 API） | 制御チャネルの新しい種別は足さない（kind 6 / 7 を再利用） |
| #3760 | supervisor: bin の `stream-exec` 入口（単一スレッドの helper）が kind 6 / 7 と `run_command_with_pidfd_*` を呼び、結果を返す | 常駐の supervisor 側の受け口ではなく helper |
| #3761 | plugin-cri の本番 launcher | 実装済み（tty は #4417 で有効化。上の「本番 launcher の実装」）。helper の起動・fd の送信・tokio の橋渡し・drop で kill・ローカルの resize・全体の上限 |
| #3762 | 実機前提試験 | — |
| #3763 | plugin-cri の読み取り専用 attach | 実装済み（supervisor の reader の取り消しの口・`FollowEnd`・`RecordDemux` を含む） |
| #3764 | docs の更新 | 実装済み（冒頭の表と「残るもの」） |
| #3765 | 完全版 attach（A1 を本命として設計と分解） | 設計済み。子 issue は「完全版 Attach の設計（#3765）」を参照 |
| #3766 | POD の port-forward の設計と分解 | 設計済み・実装済み（#4477〜#4487。Linux・非 root で保持役を注入した構成だけ結線）。子 issue は「POD ネットワークの PortForward の設計（#3766）」の表。#4488 が本書の更新 |
| #4165 | 要求元の異常終了の検知方式の選定 | 設計済み（Exec 節の「要求元の異常終了の検知」） |
| #4166 | 検知の実装（sys の `poll`・`ExecLaunchIo` の取り消し口・helper） | 実装済み |
| #4167 | 検知の実機前提試験 | 実装済み（`stream_exec_real` の `requester_killed`・`production_binary_exec_real` の段 4） |

### オーナー判断（#4116・2026-11-12）と残る確認事項

オーナーは [#4116](https://github.com/Fandhe-AI/fandhe-container/issues/4116#issuecomment-6818265484) の項目 1〜9 を 2026-11-12 に判断した（項目 10 の見直しを含む。項目 10・11 は先の判断が前節）。

1. Exec の全体の上限は 3600 秒（kind 7 の保持の上限）で承認。上限があれば残ったセッションも必ず止まり、CLI の `--timeout` の上限と同値。再評価条件: 1 時間を超える exec の利用場面が出たとき（保持の更新〔heartbeat〕を検討）
2. NODE・POD とも IPv4 で失敗したら `::1` でつなぎ直す（NODE は #4575、POD は #4572）。宛先は 127.0.0.1 と ::1 の 2 つに固定、期限は延ばさず、SEC-1 の照合（`SIOCGSKNS` を含む）は弱めない
3. 観測名: kind 6 は `control_exec` で数える（#4573。詳細は [exec-pidfd-handover.md](exec-pidfd-handover.md) §6）。`cri.port_forward.*` は今の名前で確定。保持の解消は記録しない
4. `SetupFailed` の終了コードは 125 / 126 / 127 を返す今の形で承認。containerd との差は「終了コードの写像」を参照
5. 項目 5〜8（Attach の整合検査・購読者の上限・tty の `stdin_once`・部分行 `P`）は「D10」、項目 9（停止時のドレイン）は「停止時のセッションの扱い」を参照

#### 残る確認事項（決定扱いにしない。#4116 の項目ではない）

1. pty をホストの devpts で代わりに割り当てる方式は採らない（変えるならオーナー判断）
2. argv[0] の PATH の解決（#2439）が出るまでは、相対パスを拒否する

CRI の `ExecSync` は本設計の helper を再利用する。方式は下の「ExecSync（#4137）」。

## ExecSync（#4137・CRI-2・CRI-6・SUP-6・SEC-1・REPAIR-3・REPAIR-5）

`ExecSync` は URL を返さず、コマンドを終わりまで動かして stdout・stderr・終了コードを 1 回の応答で返す単項 RPC である。kubelet の exec プローブ（liveness・readiness・startup）とライフサイクル hook（PostStart・PreStop）が使う。RPC の入口は `crates/cri/src/runtime_service.rs` の `exec_sync_impl`（起動役の注入は `with_exec_sync`。未注入は `UNIMPLEMENTED`）。同時数の上限は `MAX_EXEC_SYNC_SESSIONS`（16。超過は待たずに `RESOURCE_EXHAUSTED`）。本節は Agent が決めた方式で、オーナーの承認は得ていない。

### 一次情報

| 出典 | 内容 |
| ---- | ---- |
| cri-api v0.37.1 の `api.proto`（`crates/cri/proto/api.proto`） | `ExecSyncRequest.timeout` は「Timeout in seconds to stop the command. Default: 0 (run forever)」。`ExecSyncResponse` の stdout・stderr は「The runtime should cap the output of this response to 16MB」で、超えた分は捨ててエラーにせずに続ける（CVE-2022-1708・CVE-2022-31030） |
| kubernetes/cri-client v0.34.0 `pkg/remote_runtime.go`（498〜543 行） | timeout が 0 でなければ gRPC の期限は `r.timeout`（既定 2 分）+ timeout、0 なら期限なし。`codes.DeadlineExceeded` を `ErrCommandTimedOut` に読み替える。終了コードが 0 以外なら `CodeExitError`。受信の上限は `pkg/utils.go` の `maxMsgSize` 16 MiB |
| kubernetes v1.34.0 `pkg/probe/exec/exec.go`・`pkg/kubelet/prober/prober.go` | プローブは `TimeoutSeconds` を timeout に渡し、出力は stdout と stderr を合わせて先頭 10 KiB（`maxReadLength`）だけ使う。終了コード 0 が成功、それ以外が失敗 |
| kubernetes v1.34.0 `pkg/kubelet/lifecycle/handlers.go`（79 行） | ライフサイクル hook の exec は timeout 0（無期限）で呼ぶ |
| containerd v2.1.0 `internal/cri/server/container_execsync.go` | stdout・stderr にそれぞれ 16 MiB（`maxStreamSize`）の上限を付け、超えた分は捨てて書き込みは成功扱い。timeout は `process.Start` の後から数え、0 なら期限なし。期限切れは SIGKILL・終了待ち・I/O の流し切りの後に `timeout … exceeded` を返し、`errgrpc.ToGRPC` で `DEADLINE_EXCEEDED` になる |

### 方式

`CriRuntimeService::exec_sync` が、Exec と同じ注入トレイト `ExecStreamLauncher`（plugin-cri の `SupervisorExecLauncher`。上の「Exec（SUP-6・SEC-1・REPAIR-2・REPAIR-5）」）で stream-exec helper を起動し、出力を上限つきで集めて応答を組み立てる。

- 起動: `ExecLaunch { container_id, cmd, tty: false, stdin: false, stdout: true, stderr: true, instance }`。`ExecSyncRequest` に tty・stdin は無い。制御チャネルの新しい種別（kind）・trait のメソッド・helper の引数は足さない。namespace・cgroup・seccomp・capability の継承（SEC-1）、kind 6 の pidfd と kind 7 のガード、名前の argv[0] の解決はすべて Exec の経路のまま
- 注入: cri に `CriRuntimeService::with_exec_sync(Arc<dyn ExecStreamLauncher>, accepts_relative_command: bool)` を足す。2 つ目の引数は名前の argv[0] を起動役が解決できるかの印で、Exec では `ExecStreamHandler::accepts_relative_command` が持つ値と同じもの（launcher 自身は印を持たない）。plugin-cri は Linux で Exec の dispatcher へ渡すものと同じ `Arc`（`main.rs` の `exec_dyn`。`bind_production_streaming` へ move する前に clone する）と同じ印を渡し、`MAX_EXEC_SESSIONS`（64）と回収できない helper の保持（8）を Exec と共有する。未注入（非 Linux・試験の既定）は今と同じ `UNIMPLEMENTED`（固定文）のままで、実装済みを装わない（REPAIR-3）
- ExecSync 専用の同時数の上限 `MAX_EXEC_SYNC_SESSIONS` = 16（cri の原子カウンタの枠。tokio の sync を使わない。待たずに取り、取れなければ `RESOURCE_EXHAUSTED`。インスタンスを読む実行層への状態照会の前に取り、照会の処理スレッドが期限の後も実際に終わるまで持つ）: ExecSync は gRPC の要求を最長 576 秒握る。plugin-cri の gRPC サーバーは 1 接続あたりの同時数が 64（`concurrency_per_connection`・`max_concurrent_streams`。`crates/plugin/src/grpc.rs`）で、kubelet は 1 接続で全 RPC を送る。遅いプローブや timeout 0 の hook が 64 件並ぶと、同じ接続の `ListContainers`・`ContainerStatus`・`StopContainer` が待たされ PLEG が異常になりうる。また Exec と共有する 64 の枠を使い切り、`kubectl exec` も `RESOURCE_EXHAUSTED` になる。16 は接続の同時数と Exec の枠のどちらにも 48 の空きを残す値で、暫定値（実機の確認〔#3730〕か運用で `RESOURCE_EXHAUSTED` を観測したら見直す）
- 検査の順: 1. 未注入は `UNIMPLEMENTED`、2. 入力（`container_id`・cmd が空でない・件数 `MAX_EXEC_ARGS`・合計バイト数 `MAX_EXEC_CMD_BYTES`・timeout が負でない）は `INVALID_ARGUMENT`、3. argv[0] の規則は Exec と同じ（#2439 の決定 1-B・#5215。印が偽なら絶対パス以外は `INVALID_ARGUMENT`、真なら名前をコンテナの `PATH` で解決する）、4. 未知の ID は `NOT_FOUND`、5. running でなければ `FAILED_PRECONDITION`、6. 専用の同時数の上限（インスタンスを読む状態照会の前に取る）、7. create 時のインスタンスと現在のインスタンスの照合（#4322。不一致・記録なしは `FAILED_PRECONDITION` の `MSG_EXEC_INSTANCE_NOT_CREATED_ONE`）、8. 起動。2・3 は別に書き起こさず、Exec と共有する関数にする（規則の食い違いを作らない）。今の `validate_exec_request` は `&v1::ExecRequest` を受けて stdio の検査も含み、`require_exec_options` は `StreamingUrlIssuer` のメソッドなので、`(container_id, cmd)` と印を受ける関数を切り出して両方から呼ぶ。`/` を含む相対パス（`bin/sh` など）は Exec と同じく起動役の引数の検査（`StreamExecArgs::new`）が `INVALID_ARGUMENT` の固定文で拒否する
- 起動時の照合: `ExecLaunch.instance` に 7 で読んだ値を入れ、起動役が起動時の状態読み取りで同じ照合をする（#4286 の義務。違反は `FAILED_PRECONDITION` の `MSG_EXEC_INSTANCE_CHANGED`）。照合の窓の大きさは Exec と同じ
- 収集: stdout と stderr を終了の待ちと並行して読む（読まないと pipe が詰まり、コマンドが書き込みで止まる）。終了の後は、残りを流し切りの期限（Exec の `drain_timeout` と同じ 5 秒）まで読む

### timeout（REPAIR-5）

| 値 | 扱い |
| -- | ---- |
| 負 | `INVALID_ARGUMENT`（固定文） |
| 0 | 上限 `MAX_EXEC_SYNC_TIMEOUT`（540 秒）に置き換える |
| 1〜540 | その秒数 |
| 541 以上 | 540 秒に切り詰める（拒否しない） |

- 数え始め: helper の `Started` の後（起動の 30 秒〔`launch_timeout`〕は別に数える）。containerd と同じ
- 期限切れ: `ExecSession` を drop する。helper は SIGKILL され、kind 7 のガードが exec の子 cgroup を `cgroup.kill` で回収する（Exec の切断時と同じ経路。コマンドと子孫は残らない）。応答は gRPC の `DEADLINE_EXCEEDED`（固定文 `exec sync timed out`。argv・ID を含めない）。kubelet は `ErrCommandTimedOut` に読み替え、プローブを失敗にする。containerd と同じコード
- 540 秒の根拠: plugin-cri の gRPC サーバーの `PLUGIN_REQUEST_TIMEOUT`（600 秒）は単項 RPC にも効く（tonic の `GrpcTimeout` がサーバーの値とクライアントの `grpc-timeout` の短いほうで handler の future を打ち切る）。超えると handler の future が drop されてコマンドは止まる（`HelperGuard` の SIGKILL）が、応答は `CANCELLED`（`Timeout expired`）になり、kubelet の `ErrCommandTimedOut` に読み替わらない。こちらの期限を先に効かせるため、起動前の状態読み取り 1 秒（`exit_observe_timeout`）+ 起動 30 秒 + 540 秒 + 流し切り 5 秒 = 576 秒とし、600 秒との差 24 秒を余裕に取る。起動・流し切りの期限と 540 秒は cri の `pub` 定数（`EXEC_SYNC_LAUNCH_TIMEOUT`・`EXEC_SYNC_DRAIN_TIMEOUT`・`MAX_EXEC_SYNC_TIMEOUT`）にし、この不等式を plugin-cri の単体試験で固定する（どれかを変えたら落ちる）
- 0 を無期限にしない理由: CRI は 0 を「無期限」と定めるが、無期限の待ちは REPAIR-5 に反し、helper・枠・gRPC の要求を握り続ける。kubelet が 0 を渡すのはライフサイクル hook で、PostStart・PreStop の hook は 540 秒を超えて動くと打ち切られる（CRI との意図的な差）。PreStop は、kubelet が猶予（`terminationGracePeriodSeconds`）を過ぎると待つのをやめてコンテナを止めるが、ExecSync の RPC 自体は取り消さない。pid が `CONTAINER` の pod では init の終了で pid namespace ごと exec のプロセスも消えて `exit_code` 137 で返り、pid が `POD` の pod では 540 秒まで残る（下の「残余」）
- 541 以上を拒否しない理由: 拒否するとプローブが毎回失敗し、Pod が Ready にならない・再起動を繰り返す。切り詰めた場合は kubelet の期限（2 分 + timeout）より先にこちらが `DEADLINE_EXCEEDED` を返すので、kubelet 側の見え方はタイムアウトのまま
- 取り消し: kubelet が要求を取り消すと tonic が handler の future を drop し、`ExecSession` の drop で helper が止まる（期限切れと同じ回収）
- helper の `--timeout-ms`（3600 秒。`MAX_EXEC_HOLD_SECS`）は変えず、後ろ盾として残す（helper へ渡す値を要求ごとに変えるには launcher の引数が要る。却下案 4）

### 出力の上限（SEC-1・REPAIR-5・OWASP A04）

- stdout・stderr それぞれ `MAX_EXEC_SYNC_OUTPUT_BYTES` = 2 MiB − 4 KiB（2,093,056 バイト）まで集める。超えた分は読み続けて捨て、エラーにしない（CRI の定めと containerd の挙動と同じ。読むのをやめるとコマンドが書き込みで止まり、期限切れに化ける）
- 上限が CRI・containerd の 16 MiB より小さい理由: plugin-cri の RuntimeService は応答の符号化に `GRPC_MAX_MESSAGE_BYTES`（4 MiB。`crates/plugin/src/grpc.rs`）を課しており、16 MiB 集めると応答が送れず `RESOURCE_EXHAUSTED` 系の失敗になる。2 本の合計 4 MiB − 8 KiB は protobuf の枠（タグ・長さ・exit_code で数十バイト）を足しても 4 MiB に収まる。kubelet のプローブが使うのは先頭 10 KiB なので、プローブの判定は変わらない
- 2 本で上限を共有しない: 共有すると、どちらが先に書いたかで残る内容が変わる（試験が決定的にならない）
- 切り詰めの有無は応答に載せない（CRI の応答に欄が無い）。計装で数える（下の「観測」）
- 最悪の保持: 専用の同時数 16 × 約 4 MiB = 約 64 MiB（CORE-7 の常駐目標の外の、要求が来たときだけの確保）

### 終了コードと失敗の写し方

| 起きたこと | 応答 |
| ---------- | ---- |
| コマンドが終了（`Exited(n)`） | `OK`・`exit_code = n` |
| シグナルで終了（`Signaled(s)`） | `OK`・`exit_code = 128 + s` |
| 起動の前段の失敗（`NotStarted`・`SetupFailed`） | `OK`・`exit_code` は Exec と同じ 125 / 126 / 127（#4116 の項目 4。子が 0 で終わったときは 125） |
| timeout | `DEADLINE_EXCEEDED`（`exec sync timed out`） |
| `launch_timeout`（`Started` が 30 秒内に来ない） | `DEADLINE_EXCEEDED`（`exec sync launch timed out`。文で timeout と区別する） |
| ExecSync 専用の同時数の上限 | `RESOURCE_EXHAUSTED`（固定文） |
| 起動役が返すエラー（supervisor 不在・helper の起動失敗の `UNAVAILABLE`、Exec と共有の枠の `RESOURCE_EXHAUSTED`、`/` を含む相対パスの `INVALID_ARGUMENT`、`NOT_FOUND`、not running・起動時のインスタンス不一致〔`MSG_EXEC_INSTANCE_CHANGED`〕の `FAILED_PRECONDITION`、plugin-cri の停止〔SIGTERM の `shutdown_all`〕の `UNAVAILABLE`） | 起動役のコードと固定文のまま返す（縮退して別経路で動かさない） |
| 終了の後の流し切りが 5 秒で終わらない | `OK`・集めた分と終了コードを返し、計装で数える |
| その他（stdio の食い違い・helper の応答の破損） | `INTERNAL` |

- 写像は plugin-cri の `exec_launcher::map_outcome`（Exec の `exit` future）をそのまま使い、ExecSync 用に別の写像を作らない。Exec の SPDY の Status と同じ終了コードが返る
- Exec の起動失敗はクライアントへ一律 `InternalError` を返すが、ExecSync は単項 RPC で gRPC のコードを返せるので、kubelet が読み替える `DEADLINE_EXCEEDED` と、利用者が直せる `UNAVAILABLE`・`RESOURCE_EXHAUSTED`・`FAILED_PRECONDITION` を分ける。起動役の文はすでに固定の英文（ID・argv・パスを含まない）なので、そのまま通す
- エラーの文は固定の英文で、argv・パス・ID・出力を含めない。helper の fd 2 の診断（#4171）は Exec と同じく plugin-cri の stderr の構造化行へ出し、応答には入れない
- 流し切りの期限切れを失敗にしない理由: コマンドは終わっており終了コードは確定している。kind 7 のガードが子孫を回収するので、通常は終了の直後に EOF が来る。containerd は `drain_exec_sync_io_timeout` を設定したときだけ失敗にする（既定は期限なし）が、無期限の待ちは採れず、失敗にするとプローブが偽の失敗になる

### 観測（REPAIR-4）

操作別計装に `cri.exec_sync`（成否と gRPC コード）を足し、`cri.exec_sync.timeout`・`cri.exec_sync.output_truncated`・`cri.exec_sync.drain_timeout` を別の行で数える（60 秒周期の `op_stats` 行。#4228 のスナップショットにも出る）。名前は固定の 4 種で、CRI 記録器の名前数の最悪値は 49 種から 53 種になり、`MAX_TRACKED_OPS`（64）− 8 の余裕（56）に収まる（plugin-cri の試験 `repair4_4380_cri_recorder_worst_case_name_count_leaves_headroom` が照合する）。出力・argv・ID は記録しない。

### 却下案

1. supervisor に常駐の ExecSync の受け口を足す: Exec で却下した案 β と同じ理由（argv が制御チャネルの固定長 frame に収まらず可変長 frame が要る、helper へ fd を渡すのに sys の外の unsafe か 2 段目の SCM_RIGHTS が要る、待ちのスレッドが supervisor に常駐する）
2. plugin-cri の中で `run_command_with_pidfd_*` を直接呼ぶ: plugin-cri は tokio の多スレッドのプロセスで、exec の fork・setns が要る単一スレッドの前提を満たさない（Exec の helper を作った理由と同じ）
3. 内部で streaming の URL を発行して自分で接続する: トークン・HTTP・SPDY を経る理由が無く、接続の上限（`max_connections`）を消費し、停止時のドレインの対象にもなる
4. trait に期限を足し、helper の `--timeout-ms` を主の期限にする: helper の引数と launcher の口が変わり、Exec と ExecSync で launcher の契約が分かれる。drop による回収で同じ停止が得られるので、期限は cri 側の 1 か所に置く
5. stdout・stderr に CRI どおり 16 MiB の上限を付ける: 4 MiB の符号化の上限で応答が送れない
6. `GRPC_MAX_MESSAGE_BYTES` を上げる: plugin 境界の全 RPC の共有定数で、全 RPC の受信の確保量（OWASP A04）が広がる
7. 2 本で上限を共有する: 結果が時機で変わる
8. timeout 0 を無期限にする: REPAIR-5 に反する
9. 上限を超える timeout を拒否する: プローブが常に失敗する
10. 起動の前段の失敗（125 / 126 / 127）を gRPC のエラーにする: Exec の SPDY の Status と終了コードが食い違う（同じコマンドが Exec では終了コード、ExecSync ではエラーになる）。#4116 の項目 4 で承認した写像を両方で使う
11. ExecSync 専用の上限を置かず Exec の 64 だけを共有する: 上の「専用の同時数の上限」の理由で、kubelet の他の RPC と `kubectl exec` を止めうる

### 子 issue（すべて 2h 以下・phase:7・#4656 の sub-issue）

| issue | 内容 |
| ----- | ---- |
| #5360 | cri: 上限つきの出力の収集（2 本・各 `MAX_EXEC_SYNC_OUTPUT_BYTES`・超過分は読み捨て）と timeout の正規化（負は拒否・0 と 541 以上は 540）の純部品、期限の `pub` 定数、Exec と共有する argv の検査関数の切り出し（Exec の挙動は変えない）と単体試験 |
| #5361 | cri: `exec_sync` の本体（`with_exec_sync` の注入・検査の順・専用の同時数の上限・起動・期限・流し切り・コードの写し方）と偽の launcher での結合試験 |
| #5362 | cri・plugin-cri: 計装（`cri.exec_sync` と別の行 3 種）と plugin-cri の記録器の名前数の試験の値 |
| #5363 | plugin-cri: Linux で Exec と同じ `Arc` と印を注入する結線と、`PLUGIN_REQUEST_TIMEOUT` > 状態読み取り + 起動 + `MAX_EXEC_SYNC_TIMEOUT` + 流し切りの不等式の試験 |
| #5364 | 実機前提試験: `production_binary_exec_real` に段（echo・exit 3・stderr の分離・timeout で `DEADLINE_EXCEEDED` かつコマンドが残らない・出力の切り詰め）を足し、CI の照合と `docs/verification/real-machine-tests.md` を同じ PR で直す |

順序: #5361 は #5360、#5362 と #5363 は #5361、#5364 は #5363 の後。本番で使える経路は #5363 の結線で初めてできるので、入力の検証・上限・期限は #5361 までに入る。

実 crictl・kubelet のプローブでの確認は人間担当の #3730 に含める。

### 残余

- 非 Linux は `UNIMPLEMENTED` のまま（Exec と同じく未結線）
- ライフサイクル hook の 540 秒の打ち切り（CRI の「無期限」との差）
- pid が `POD` の pod の PreStop の ExecSync は、コンテナの停止の後も 540 秒まで残りうる（kubelet が RPC を取り消さないため。ExecSync 専用の枠を 1 つ握る）
- 起動時のインスタンス照合の窓は Exec と同じ（#4286 の残余 (1)）
- supervisor 不在の間・回収できない helper の扱いと残る窓は Exec と同じ（上の「残るもの」の Exec の残余）

## 残るもの

実装済みは Exec の本番 launcher（#3761。Linux のみ）、読み取り専用の Attach（#3763）、NODE の PortForward（#3755）、POD の PortForward（#4477〜#4487。Linux・非 root で保持役を注入した構成だけ）。未実装の組は次のとおり（REPAIR-3）。

- 完全な Attach（stdin・stdin_once・tty・resize）: 実装済み（#4077・#4078。dispatcher の `read_only` と bundle の拒否は解除済み）。実機前提試験・手順・CI も済み（#4079）。残るのは実 crictl・kubectl での確認（人間担当）。#3765（設計のみ・closed）の子 issue で追う。個別の状態は「完全版 Attach の設計（#3765）」の子 issue 表を正とする
- POD ネットワークの PortForward: 実装済み（#4477〜#4487。前提の保持役 provider は #2877）。Linux・非 root で保持役を注入した構成だけ結線され、rootful・注入なし・非 Linux は RPC 時に `UNIMPLEMENTED` のまま（host loopback へは縮退しない）。実機の通しは `netns_dial_userns` と段 F で照合済み。「確認事項」の 4 点は 2026-11-12 に判断済み（#4491・#4116 の項目 10・11）。残るのは実 crictl・kubectl での確認（人間担当 #3730）と helper の費用の再評価条件だけ
- Exec の tty: 実装済み（#4416・#4417。実機前提試験の段 T）。残りは実 crictl / kubectl での `exec -it` の確認（人間担当）
- Exec の名前の argv[0]: #2439 の決定（1-B）どおりコンテナの `PATH` で解決する（#5215）。`/` を含む相対パスは helper の起動前に `INVALID_ARGUMENT`
- Exec の実機前提試験: #3762。完全版 Attach の実機前提試験は #4079（`production_binary_attach_real`）で実装済み
- Exec の残余: plugin-cri の異常終了時の helper の早期停止は #4112（#4166・#4167）で解消。残る窓は listener の受け渡し前・通知処理中の最大 5 秒の遅れ・channel の端の漏れだけ（`PtyMaster` の fd 検証は #4100 で解消）
- Exec の残余（診断）: 生成側は #4284 で入った。状態ストア等 core の `TraitError` 起因の段は errno が `none`（`TraitError` へ errno を持たせる案と、`require_stdio_kinds`・mask の不一致の実機前提の照合は #4327 で `stream_exec_real` に追加済み）
- shim v2 の terminal・stdin: `Create`・`Exec` とも `UNIMPLEMENTED` の拒否のまま（stdout・stderr の FIFO も拒否）。理由と再評価条件は「D8 の補足」（#4139）
- Attach の残余: 入力の書き込みは、書き込み先の記述（`fstat` の `st_dev`・`st_ino`）ごとの排他で調停する。表は backend が持ち、生きた項目は入力スレッド数以下（上限 `MAX_ATTACH_SESSIONS`〔64。暫定値のまま承認。#4586・2026-11-13〕。満杯は共有へ縮退せず `RESOURCE_EXHAUSTED`）。pipe・socket は記述ごとに固有の inode、pty master は本番ではコンテナごとの devpts の inode のため、衝突は同じコンテナ内に限る。plugin 外の書き手が空きを使い切ると保持者は `write` で止まり、その間は同じ記述（同じコンテナ）の入力だけが進まない（別コンテナは進む）。同じ記述の他セッションの排他の待ちは取り消しで抜け、スレッド・fd・枠を返す（#4134・#4232・CRI-6・REPAIR-5）
- Attach の保持者本人の blocking write の取り消し（#4232 の残余を #4287 で pipe について解消。CRI-6・REPAIR-5・REPAIR-3）。比較: (A) スレッド宛てシグナルで `EINTR` にする案は、`sys::signal(3)` が BSD セマンティクス（`SA_RESTART`）で `write` が再開されるため `sigaction`（アーキごとの `struct sigaction`）・`pthread_self`・`pthread_kill` の新しい FFI 宣言とプロセス全体のシグナル配置の変更・`libc` の機械照合が要り、承認待ちで未実装。(B) `/proc/self/fd/N` を `O_WRONLY|O_NONBLOCK` で開き直して plugin-cri 専用の open file description にする案は pipe（FIFO）だけに採用した（`reopen_pipe_nonblocking`）: 記述が自分専用なので supervisor 側へ `O_NONBLOCK` が漏れず、`write` は `EAGAIN` で即戻って保持が有限になる。開く前に FIFO であることを `fstat` で確かめ、開いた後も FIFO と (dev, ino) の一致を照合し、元の記述はすぐ閉じる（唯一の書き込み端が閉じたときの EOF を保つ）。失敗・非対応のアーキ（`O_NONBLOCK` の定数は Linux の x86_64・aarch64 のみ）は従来の共有記述の経路へ戻る。pty master は開くと新しい pty が割り当てられて入力が別の端末へ流れ、socket は `ENXIO` のため開き直さない。(C) `send(MSG_DONTWAIT)`・`pwritev2(RWF_NOWAIT)` は pty に効かず版数依存。(D) fd の close・dup2 は blocking 中の `write` を戻さない。残余: pty・socket は共有記述のままで、plugin 外の書き手に空きを使い切られると保持者は `write` の中で止まる。ただし本番の stdin は pipe で、pty master へ書くのは plugin-cri の attach だけ（同じ排他で直列化され、supervisor の捕捉は読むだけ）のため、`poll` が Ready を返した後の書き込みは止まらず、この残余は本番では起きない見込み。同じ devpts instance の複数の pty master は同じキー（ptmx の dev/ino）に畳まれ、将来 attach がコンテナ内の別 pty を対象にするときは pty 番号をキーに足す必要がある（core の `PtyMaster` に番号の取得口が要る）。コンテナの終了で読み手が閉じれば pipe は `EPIPE`、pty は `EIO` で保持者は抜ける。再評価条件: plugin-cri への `libc` の dev-dependency 追加の承認（#3290・#1837 の子）・plugin 外の書き手が同じ stdin・pty master へ実際に書く経路の追加・止まった保持者による枠の枯渇の観測・attach が別の pty を対象にするとき
- #4116 の項目 1〜11 はすべて判断済み（2026-11-12。上の「オーナー判断（#4116・2026-11-12）と残る確認事項」）。#4116 の範囲外の、Exec の同時セッション 64・回収できない helper の保持 8・Attach の同時セッション 64 は、#4586 で暫定値のまま承認済み（2026-11-13）。見直す条件は、実機の確認〔#3730〕か運用で `RESOURCE_EXHAUSTED` を観測したとき、または `max_connections` の既定を変えるとき。CRI ログの部分行 `P` は #4574 で追跡する。再評価条件は項目 1（1 時間超の exec）・項目 5（#3730）
- rootful: plugin-cri の start が uid 0 を `PERMISSION_DENIED` で恒久拒否する（#2241 の決定 D1 A・#4709。拒否は #2442 の経路）ため、rootful のコンテナは無く 3 RPC とも使えない。POD の PortForward の持ち越しは #4708（「オーナー判断（2026-11-13・#4708）」）
- 非 Linux: Exec は未結線の `UNIMPLEMENTED`。コンテナの start 自体も未実装（macOS は既定の状態ルートを持たない恒久拒否。#2431 案 A・#4665）
- `ExecSync`: RPC の入口は実装済みで、create 時と現在のインスタンスを起動前に照合する（#4286・#4322）。plugin-cri の結線（#5363）までは `UNIMPLEMENTED`。計装（`cri.exec_sync` と別の行 3 種）は実装済み、実機は #5364
- Exec のインスタンス照合の残余（#4286）: (1) 識別子を報告しない実装・記録の無い旧い `state.json` は両側 `None` で保護されない（試験で固定）。(2) 解消済み（#4322）: create 時のインスタンスを記録と記録ファイル v2 に持たせ、発行前に照合する（旧版の記録・write-ahead の記録は fail-closed。代償と回復手順は上記）。(3) 照合の違反の観測は `ExecStreamOutcome::InstanceChanged`（コードと文 `MSG_EXEC_INSTANCE_CHANGED` の両方で判定）として他の起動失敗と区別され、操作別計装 `cri.exec.session`（`FAILED_PRECONDITION`）に加えて `cri.exec.instance_changed` の失敗として別の行にも出る（二重計上。60 秒周期の `op_stats` 行。#4324・CRI-6・REPAIR-4）。クライアントへの Status は `InternalError` のままで観測だけが分かれる。即時の構造化行は未実装
- Exec の起動失敗の内訳（#4381・CRI-6・REPAIR-4）: インスタンス不一致以外の起動失敗は `ExecStreamOutcome::LaunchFailed { cause }` として期限切れ（`TimedOut`）・stdio の食い違い（`StdioMismatch`）・起動役のエラー（`LauncherError`。helper の起動失敗や "container is not running" などの拒否を含む catch-all）に分け、それぞれ `cri.exec.launch_timeout`（`DEADLINE_EXCEEDED`）・`cri.exec.stdio_mismatch`（`INTERNAL`）・`cri.exec.launch_error`（`UNAVAILABLE`）で数える。コードは固定で、起動役のエラー文は渡さない。`cri.exec.session` の失敗（`UNAVAILABLE`）にも従来どおり計上する（二重計上）。クライアントへの Status はどの原因でも従来と同じ `InternalError` のまま。記録器の名前数の最悪値は 48 種（上限 `MAX_TRACKED_OPS - 8` 以下）
- 外部公開の TLS・認証（無い。opt-in の口は #4110 で plugin-cri の CLI に出した。前段の守りが前提）
- Upgrade 後のセッションの停止時のドレイン方針の再評価（REPAIR-5）: #4111。`ConnectionObserver` の telemetry への接続（REPAIR-4）は #4163 で実装済み（下の「plugin-cri での起動と停止」）
- ポートの到達性など深い意味検証
- WebSocket（`v5.channel.k8s.io` 等）: kubelet / apiserver 側で WebSocket を SPDY に変換する仕組みの一次情報は #678 で未確認のまま。必要になった時点で別途判断する
- kubelet / crictl の実クライアントでの照合（人間担当の #3730・#3777・#3779。本番の backend と plugin-cri の結線は済みで実施待ち。プロセス内の偽 backend と crictl 相当の SPDY クライアントによる疎通は `crates/cri/tests/streaming.rs`〔#683・TASK-63.5・CRI-6〕で済み。実 crictl は WebSocket が既定の版がありうるため、照合時に既定を一次情報で確かめる）

## plugin-cri での起動と停止（#3754）

- 置き場は plugin-cri の `streaming`（`production_streaming_config`・`production_stream_dispatcher`・`bind_production_streaming`・`stop_streaming_on`）。`main.rs` が runtime の構築直後、UDS の bind より前に呼ぶ
- 設定は `StreamingConfig::default()`（`127.0.0.1:0`・外部公開なし・TTL 60 秒）。外部公開は `--streaming-*` を明示したときだけ（`production_streaming_config_with`。#4110）。TLS・認証は無く、URL のトークンが唯一の認可
- dispatcher は Attach（Linux は対話可能な完全版、非 Linux は `AttachHandler::read_only()`。`ProductionAttach` で宣言する。#3763・#4078）・PortForward（`ProductionPortForward`。保持役があれば `pod_network`〔NODE の `NodeLoopbackDialer` と POD の `PodNetnsDialer`。#4486〕、無ければ `node_only`〔#3755〕）・Exec（Linux で `exec_stream_launcher` があるとき。名前の argv[0] と tty を宣言する〔#4417・#5215〕。#3761）を結線して注入する（`production_stream_dispatcher(attach: ProductionAttach, port_forward: ProductionPortForward, exec, recorder)`。`PortForwardHandler::new` の失敗を `INTERNAL` に写すため `Result`）。非 Linux の Exec は未結線で「not wired」の `UNIMPLEMENTED`。兄弟 issue は `with_*` を足す（`wiring` は bind 時に取られるため bind より前）
- 接続の観測（#4163・CRI-6・REPAIR-4）: `bind_production_streaming` は `ConnectionObserver` を受け取り `bind_with_observer` へ渡す。本番は `streaming::connection_observer::TelemetryConnectionObserver`（共有 `OpRecorder` と `stderr_sink()`。作れなければ起動しない）。件数は共有記録器の `cri.streaming.connection`（受理の成功・HTTP 失敗）・`cri.streaming.connection_deadline`・`cri.streaming.connection_rejected`・`cri.streaming.accept_failed` で、既存の 60 秒周期の `op_stats` 行に出る（正の件数）。異常の構造化行 `{"event":"cri_streaming_connection","op":…,"outcome":"error","reason":…,"count":…}` の reason は固定語彙 `max_connections`・`deadline_exceeded`・`accept_failed` の 3 種で、理由ごとの累計が 2 のべき乗に達した時だけ出す（接続の洪水で、監査行と共用の stderr sink を埋めないため。HTTP 失敗は件数のみ）。`observe` は I/O をせず `try_send` のみでブロックしない。トークン・コンテナ ID・入出力・パス・相手アドレスは出さない（イベント型が文字列を持たない）
- bind の失敗は fail-closed（`error: UNAVAILABLE: failed to start the streaming server`、設定検証の失敗は `INTERNAL`）。縮退すると「未結線」と区別できないため。UDS より先に判定するので socket を残さない
- 停止は SIGTERM・SIGINT の検知と同時に TCP の待ち受けを閉じる（shutdown future は待たない）。その後のセッションの扱いは次節。`SHUTDOWN_TOTAL_BOUND`（14.7 秒。#4340 で op-stats の最後の書き出し 1 秒が別に足された）は本件で延ばさない

## 停止時のセッションの扱い（#4164・CRI-6・REPAIR-5）

### 判断材料

- kubelet の期限はストリーム作成 30 秒・idle 4 時間（`SessionLimits::default()`）で、停止の予算よりずっと長い。「自然に終わるまで待つ」は採れない
- 本体の停止の上限は `SHUTDOWN_TOTAL_BOUND` 14.7 秒（検知 100 ms + gRPC の猶予 10 秒 + 強制回収 2 秒 + 書き出し 3 × 200 ms + ランタイム 1 秒 + op-stats の最後の書き出し 1 秒〔#4340。streaming の分ではない〕）で、`shutdown.rs` の試験が固定している。本件はこの値を延ばさない
- 変更前は、シグナルで exec の helper を即座に kill し（停止間際に終わるはずだった応答も欠ける）、Upgrade 後の Attach・PortForward のセッションは追跡も期限も記録も無いまま、gRPC の猶予の後にランタイムの停止が切っていた
- 受け入れた各セッションのタスクは handler が捨てハンドルで `tokio::spawn` しており、停止の経路だけでは強制クローズも件数の把握もできなかった。このため cri に `ConnectionPermit::spawn_session`（タスクの寿命 = 枠の寿命を型で結ぶ）と `StreamingSessions`（件数・`close_all`・`wait_idle_until`）を足し、3 つの handler の起動をそれに置き換えた（挙動は変えない）。Upgrade 前の接続のタスクも同じ追跡簿に登録する

### 方針

期限つきでドレインし、期限を過ぎたら exec を止めてから強制的に閉じる。基準はシグナルの受信時刻 T の絶対時刻で、シグナル受信時に shutdown future が別タスクとして起動し、`serve_with_audit` の戻り（RPC が残ると gRPC の猶予 10 秒を使う）を待たずに期限どおり進む。`StreamingStop::finish` はその結果を受け取る。shutdown future 自体は待ちを持たない（TCP の待ち受けを閉じる契約〔#3226〕を遅らせないため）。

| 段 | 時刻 | 内容 |
| -- | ---- | ---- |
| 1 | T | 待ち受けを閉じ、開いていた件数 `open_at_stop` を記録 |
| 2 | T..T+5 秒（`STREAMING_DRAIN_WAIT`） | セッションが自分で終わるのを待つ。全部閉じたら早く抜ける |
| 3 | T+5 秒 | `on_stop`（`shutdown_all`。helper を kill し、以後の launch を拒否）。exec は終了を観測して Status を送り閉じる |
| 4 | 〜T+6 秒（`STREAMING_CLOSE_WAIT`） | exec が閉じるのを待つ。全部閉じたら早く抜ける |
| 5 | T+6 秒 | 残りを abort する（強制クローズ）。破棄で枠が返るのを最大 100 ms 確かめる |
| 6 | 最後 | 構造化ログを 1 行出す（`event=cri_streaming_stop`。`open_at_stop`・`drained`・`exceeded`・`forced`・`remaining`・`elapsed_ms`。期限を超えたか残ったときは `warn`） |

- 順序の理由: exec のプロセスを先に止めてから接続を閉じる。クライアントに「切れた」と見えた後もコマンドが動き続ける窓をなくし、終了コード（Status）をできるだけ届けるため。強制クローズでも `ExecSession` の drop が helper を kill する（二重の経路）
- 上限の不変性: 5 秒 + 1 秒 = 6 秒 ≤ `PLUGIN_SHUTDOWN_GRACE` 10 秒。期限は T からの絶対時刻なので、serve が期限より後に戻ったときは待たずに段 3 へ進み、停止全体は serve の戻りと 6 秒 + 100 ms の大きい方で終わる。streaming 由来では延びない（`repair5_4164_stop_waits_fit_within_grpc_grace_and_total_bound` で固定）
- シグナルが記録されないまま `finish` したとき（serve が先にエラーで戻った）、`finish` を呼ばず drop したときも、待たずに `on_stop` と強制クローズを行う
- 暫定値: 5 秒は cri の `SessionLimits` の `drain_timeout`（終了後の流し切りの予算）と同じ、1 秒は `RUNTIME_SHUTDOWN_WAIT` と同じ。どちらも暫定値のまま承認（#4116 の項目 9・2026-11-12）。5 秒 + 1 秒は gRPC の猶予 10 秒に収まり、停止全体の上限を延ばさない

### 残余

- シグナルの受信からドレインの期限までは、受け付け済みで launch 前の exec が launch できる。期限の `shutdown_all` で止まり、停止直前に始めた exec と同じ扱いになる
- abort されたセッションは `record_session` や observer の記録を通らない。件数は停止の 1 行に出る
- plugin-cri が SIGKILL された場合は、helper が channel の切断を検知して通常 2 秒以内に終わる（#4112。実機照合は #4167）。残る窓は上記の Exec の残余
- 実行中の blocking の dial は abort できず、ランタイムの `shutdown_timeout` が打ち切る

### 試験

- cri `tests/streaming_server.rs`: 3 セッションのうち自然に終わる 1 件の応答が欠けず、残り 2 件が `close_all` で閉じる（`cri6_repair5_4164_drain_keeps_natural_response_and_force_closes_rest`）、強制クローズ後の接続の即時 abort、Upgrade 前の接続の強制クローズ
- plugin-cri `streaming.rs`: 3 件を開いたままの停止が期限内に終わり全件閉じること、`on_stop` が 1 回で強制クローズより前に呼ばれること、期限内に終わった応答が欠けないこと、`finish` を呼ばなくても期限どおりに `on_stop` と強制クローズが行われること、期限後の `finish` が待たないこと、ログ行の形

## 依存

`flate2`（zlib-rs backend。SPDY のヘッダブロックの辞書つき zlib。#681 で crates/cri の直接依存にした。承認は #678 のオーナー判断で、新しいパッケージは増えない）。`hyper =1.12.0`（`server`/`http1`）・`hyper-util =0.1.21`（`tokio`）・`tokio` の `net`/`time` を crates/cri に追加した（承認 #678）。いずれも `Cargo.lock` に既存で、新しいパッケージは増えない。`http-body-util`・`bytes`・`http` は直接依存にせず、`hyper` の再 export と自前の小さな本体型（`StreamBody`）で足りる範囲に留めた。

## 結線情報（#3753・REPAIR-3）

- `StreamHandler::wiring()`（既定実装なしの必須メソッド）が、そのハンドラが処理する種別を `StreamWiring` で返す。`StreamingServer` は起動時に 1 回だけ読み、`StreamingUrlIssuer` に持たせる（スナップショット。ハンドラは寿命の間、値を変えない）
- `StreamDispatcher::wiring()` は、登録済みの slot のうち子ハンドラが同じ種別を結線済みと答えるものだけを返す。`StreamingServer::bind`（`NotImplementedHandler`）はどの種別も結線しない
- `CriRuntimeService` の `exec`・`attach`・`port_forward` は、入力検証と存在照合より前に `StreamingUrlIssuer::require_wired` を通し、未結線の種別は URL を返さず `UNIMPLEMENTED`（英語の固定文。トークン・要求の中身を含めない）にする。未注入のときと同じ順序で、未知のコンテナでも `NOT_FOUND` より先に `UNIMPLEMENTED` になる
- `StreamingUrlIssuer::issue` も未結線の種別を乱数源とトークン枠の消費より前に断る（多層防御）。未結線の RPC を繰り返しても、結線済みの種別の発行枠（`max_in_flight`）は埋まらない
- 未結線の種別の HTTP 側の 501 は、issuer を経ない到達に対する多層防御として残す
- `StreamWiring` は後から項目を足せる構造体で、種別ごとの結線の有無と、attach が stdin・tty を扱えるか（`attach_interactive`。#3763）を持つ。既定は全未結線かつ非対話（fail-closed）。`StreamDispatcher::wiring()` は Attach の子の `attach_interactive` を伝える
- `StreamWiring::port_forward_pod_network`（#3755）は PortForward が POD ネットワークの pod にも対応するかを表し、既定は偽（fail-closed）。`only`・`with` では立たず、`all()`（試験用の全機能）と `with_port_forward_pod_network` で立つ。`StreamDispatcher` は子ハンドラの宣言を引き継ぐ

### 脚注: #4558 の結果（non-dumpable を参加の前へ移す。SEC-1・CRI-6・NET-3）

Agent が安全側に倒して記録した判断で、オーナーの承認は得ていない。一次情報は Linux v6.12 の tag（上の脚注と同じ取得方法）。

- 変更: helper は argv の検査の直後（PDEATHSIG・stdin の確認・`setns` の前）に `PR_SET_DUMPABLE=0` を設定して `PR_GET_DUMPABLE` が 0 であることを確かめる（失敗は素性を確かめる前なので応答せず終了コード 1）。`setns(net)` の後・識別の照合の後にも 0 であることを確かめ、0 でなければ `JoinFailed`（fail-closed）。capset の後の再設定と確認は最後の層として残す
- 窓の始点と終点: 始点は `fs/exec.c` 1342〜1347 行（`begin_new_exec`）で、helper は非 setuid の supervisor の bin を exec するため `SUID_DUMP_USER`（dumpable）になる。終点は変更前が capset の後の `set_non_dumpable`、変更後は `run` の最初の `PR_SET_DUMPABLE`（Rust の初期化・supervisor の bin の振り分け・argv の検査だけで、コンテナのコードは走らない）。`PR_SET_DUMPABLE` は exec で戻るため親が先に設定することはできず、窓は 0 にならない
- 参加後に dumpable が戻る条件: `commit_creds`（`kernel/cred.c` 405〜412 行）は euid・egid・fsuid・fsgid のどれかが変わるか `!cred_cap_issubset(old, new)` のときだけ `set_dumpable(mm, suid_dumpable)` を呼ぶ（`suid_dumpable` は `fs/exec.c` 83 行の既定 0、sysctl `fs.suid_dumpable` で 0・1・2）。`setns(user)` は uid・gid を変えず、rootless の pod の userns は親が初期 userns で owner が helper と同じ euid のため部分集合が真になり戻らない。`setns(net)` は cred を変えない。capset は同じ userns で権限を減らすだけなので戻らない。戻りうるのは pod の userns の owner が helper の euid と違う構成（rootful 等）で、現在の結線は rootless のみ（rootful は恒久拒否の `PERMISSION_DENIED`〔#4709〕。#2442・#2241）のため該当しない。そのような構成を受けるようにする場合は参加後の確認が `JoinFailed` を出しうるので再評価する
- 戻りの検出範囲: `fs.suid_dumpable` が 0 のホストでは戻っても 0 なので検出できないが害も無い。0 でないホストでは参加後の確認が検出する
- 自己参照: non-dumpable でも `/proc/self/ns/{user,net}` は `proc_ns_get_link` の `ptrace_may_access` が `same_thread_group` で即許可するため開ける（`kernel/ptrace.c` 298 行）
- 外部からの観測への影響: `/proc/<pid>/cmdline`・`stat` は ptrace の検査を要さず読めるので、`cri_exec_real` の段 F の「helper が残らない」確認（cmdline・stat）は helper が起動直後から non-dumpable でも空振りしない
- 試験: 既定の集合の `netns_dial_process` が試験専用の再入口 `netns-dial-traced`（feature `netns-dial-test-support`。本番の振り分けには加えない）で、`setns` 拒否の場面の参加の直前の `PR_GET_DUMPABLE` が 0 であること（旧実装では 1）を具体値で照合する。実機前提の `netns_dial_userns` の場面 D が、参加の直前・直後・特権の破棄の後の 3 時点がすべて 0 であることを照合する
