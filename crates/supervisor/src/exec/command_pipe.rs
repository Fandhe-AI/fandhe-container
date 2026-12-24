//! コンテナ内のコマンドへ標準入出力として渡す pipe（SUP-6・SUP-4・SEC-5）。CLI の `exec`・CRI の exec・healthcheck が使う。
//!
//! - pipe にする理由: socket の fd は `/dev/stdout`・`/proc/self/fd/<n>` で開き直すと、uid によらず `ENXIO` になる。
//! - mode を変える理由: 所有者は作った側の uid（コンテナ内では root）で、既定の 0600 では root 以外のコマンドが開けない。
//! - 向きで分ける理由（SEC-5）: 双方向に開けると、fd を継いだ別 uid の子孫（`su` の後など）が stdin へ書いて、親が次に
//!   読む入力を注入したり、stdout を読んで横取りしたりできる。所有者と `CAP_DAC_OVERRIDE` を持つプロセスは防げない。
//! - 制限: `CAP_DAC_OVERRIDE` の効かないプロセス（root 以外、capability を落とした root、所有者の uid が写像されない user
//!   namespace の root）は、逆向きと `O_RDWR` では開けない（`EACCES`）。
//! - 前提（SEC-1）: 名前の無い pipe なので、開く経路は fd の継承か `/proc/<pid>/fd` だけ。後者は ptrace と同じ検査を通り、
//!   ホストの別ユーザーと、pid namespace を共有する pod の兄弟コンテナ（Landlock の境界）は拒否される。

use std::fs::{File, Permissions};
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt as _;

/// コマンドの stdin にする pipe（読み端, 書き端）。どの uid も読み取りで開き直せる。
pub fn command_stdin_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    pipe_with_mode(0o444)
}

/// コマンドの stdout・stderr にする pipe（読み端, 書き端）。どの uid も書き込みで開き直せる。
pub fn command_output_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    pipe_with_mode(0o222)
}

/// 両端は同じ inode なので、書き端に付けた mode が両端に効く。作った 2 つの fd の向きは mode に影響されない。
fn pipe_with_mode(mode: u32) -> io::Result<(OwnedFd, OwnedFd)> {
    let (reader, writer) = io::pipe()?;
    let writer = File::from(OwnedFd::from(writer));
    writer.set_permissions(Permissions::from_mode(mode))?;
    Ok((reader.into(), writer.into()))
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};

    use super::*;

    /// SUP-6・SEC-5・#5876: stdin は読み取りだけ、出力は書き込みだけを全 uid に許し、データはそのまま通る。
    #[test]
    fn sup6_sec5_5876_modes_follow_the_direction_and_data_passes() {
        for (name, pipe, want) in [
            ("stdin", command_stdin_pipe(), 0o444),
            ("output", command_output_pipe(), 0o222),
        ] {
            let (reader, writer) = pipe.unwrap();
            let (mut reader, mut writer) = (File::from(reader), File::from(writer));
            for (end, file) in [("reader", &reader), ("writer", &writer)] {
                let mode = file.metadata().unwrap().permissions().mode();
                assert_eq!(mode & 0o7777, want, "{name} {end}");
            }
            writer.write_all(b"relay\n").unwrap();
            drop(writer);
            let mut text = String::new();
            reader.read_to_string(&mut text).unwrap();
            assert_eq!(text, "relay\n", "{name}");
        }
    }
}
