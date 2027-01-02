//! nf_tables の `fib` expr（経路表の照会の結果をレジスタへ load）の型付きエンコード
//! （NET-1・SEC-1・REPAIR-2）。
//!
//! 扱うのは `fib daddr type`（宛先アドレスの種別）の 1 つだけ。公開の DNAT ルール
//! （`PortPublish::dnat_rule_exprs`）が、宛先が今ホストのアドレスかを見るために使う。
//!
//! - ワイヤー: `NFTA_EXPR_DATA { DREG, RESULT = ADDRTYPE, FLAGS = DADDR }`（いずれも be32）
//! - load する値: `RTN_*` の 4 バイト。カーネルはホストのバイト順で書く
//! - 前提: `CONFIG_NFT_FIB_IPV4`。無いカーネルはルールを含むバッチごと `ENOENT` で断る
//! - 信頼境界: [`NftFib::from_expr`] は上の 3 属性ちょうどでない式を `DataLoss` で拒否する
//!
//! 未実装（REPAIR-3）: ほかの照会（`saddr`・`oif` など）と `iif` / `oif` / `mark` の絞り込み。

use super::{
    NftExpr, NftExprAttr, NftExprName, NftRegister, collect_u32_attrs, data_loss, invalid,
};
use crate::error::NetError;

/// 格納先レジスタ（`NFTA_FIB_DREG`）。
/// （出典: `include/uapi/linux/netfilter/nf_tables.h`。Linux 6.12.122 の uapi〔linux-libc-dev 6.12.122-1〕で値を確認。libc 0.2.189 に無い。本ファイルの `NFTA_FIB_*`・`NFT_FIB_*` は同じ）
pub const NFTA_FIB_DREG: u16 = 1;
/// 照会する結果の種類（`NFTA_FIB_RESULT`。出典は [`NFTA_FIB_DREG`] と同じ）。
pub const NFTA_FIB_RESULT: u16 = 2;
/// 照会に使う欄（`NFTA_FIB_FLAGS`。出典は [`NFTA_FIB_DREG`] と同じ）。
pub const NFTA_FIB_FLAGS: u16 = 3;
/// アドレスの種別を返す照会（`enum nft_fib_result`。出典は [`NFTA_FIB_DREG`] と同じ）。
const NFT_FIB_RESULT_ADDRTYPE: u32 = 3;
/// 宛先アドレスで引く（`enum nft_fib_flags`。出典は [`NFTA_FIB_DREG`] と同じ）。
const NFTA_FIB_F_DADDR: u32 = 1 << 1;
/// ホスト自身のアドレスを表す種別（`include/uapi/linux/rtnetlink.h`）。
const RTN_LOCAL: u8 = 2;

const FIB_EXPR_NAME: &str = "fib";
/// 種別の load 長（u32）。
const ADDRTYPE_LOAD_LEN: u32 = 4;

/// `fib daddr type` expr。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NftFib {
    dreg: NftRegister,
}

impl NftFib {
    /// 宛先がホスト自身のアドレスのときに load される値（`fib daddr type local` の比較先）。
    pub const LOCAL: [u8; 4] = (RTN_LOCAL as u32).to_ne_bytes();

    /// `dreg` へ宛先アドレスの種別を load する。`dreg` の容量が 4 バイト未満なら `InvalidArgument`。
    pub fn daddr_type(dreg: NftRegister) -> Result<Self, NetError> {
        if dreg.capacity() < ADDRTYPE_LOAD_LEN {
            return Err(invalid("fib load exceeds destination register capacity"));
        }
        Ok(Self { dreg })
    }

    /// 格納先レジスタ。
    pub fn dreg(&self) -> NftRegister {
        self.dreg
    }

    /// `dreg` へ書くバイト長。
    pub fn byte_len(&self) -> usize {
        ADDRTYPE_LOAD_LEN as usize
    }

    /// 汎用 [`NftExpr`] へ変換する。
    pub fn to_expr(&self) -> Result<NftExpr, NetError> {
        NftExpr::new(
            NftExprName::new(FIB_EXPR_NAME)?,
            vec![
                NftExprAttr::u32_be(NFTA_FIB_DREG, self.dreg.wire_value())?,
                NftExprAttr::u32_be(NFTA_FIB_RESULT, NFT_FIB_RESULT_ADDRTYPE)?,
                NftExprAttr::u32_be(NFTA_FIB_FLAGS, NFTA_FIB_F_DADDR)?,
            ],
        )
    }

    /// 汎用 [`NftExpr`] から復元する。違反はすべて `DataLoss`（fail-closed）。
    pub fn from_expr(expr: &NftExpr) -> Result<Self, NetError> {
        let (mut dreg, mut result, mut flags) = (None, None, None);
        for (t, v) in collect_u32_attrs(expr, FIB_EXPR_NAME)? {
            match t {
                NFTA_FIB_DREG => dreg = Some(v),
                NFTA_FIB_RESULT => result = Some(v),
                NFTA_FIB_FLAGS => flags = Some(v),
                _ => return Err(data_loss("unknown attribute in fib expr")),
            }
        }
        let Some(dreg) = dreg else {
            return Err(data_loss("missing attribute in fib expr"));
        };
        if result != Some(NFT_FIB_RESULT_ADDRTYPE) || flags != Some(NFTA_FIB_F_DADDR) {
            return Err(data_loss("unsupported fib lookup"));
        }
        let dreg = NftRegister::from_wire(dreg).map_err(|_| data_loss("invalid fib dreg"))?;
        Self::daddr_type(dreg)
            .map_err(|_| data_loss("fib load exceeds destination register capacity"))
    }
}

/// `RTN_LOCAL` の `libc` 照合（MVM-4・REPAIR-12。方式は `docs/design/ffi-libc-check.md`）。
#[cfg(all(test, target_os = "linux"))]
mod libc_abi {
    const _: () = libc_const_eq!(RTN_LOCAL, u8, core::ffi::c_uchar);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::NetErrorCode;

    fn fib(name: &str, attrs: &[(u16, u32)]) -> NftExpr {
        let attrs = attrs
            .iter()
            .map(|(t, v)| NftExprAttr::u32_be(*t, *v).unwrap())
            .collect();
        NftExpr::new(NftExprName::new(name).unwrap(), attrs).unwrap()
    }

    /// NET-1・SEC-1・REPAIR-2: `fib daddr type` の 3 属性の具体値と、比較先のバイト列。
    #[test]
    fn net1_6173_fib_daddr_type_has_expected_wire_values() {
        let f = NftFib::daddr_type(NftRegister::REG_1).unwrap();
        let e = f.to_expr().unwrap();
        assert_eq!(e, fib("fib", &[(1, 1), (2, 3), (3, 2)]));
        assert_eq!(NftFib::from_expr(&e).unwrap(), f);
        assert_eq!(u32::from_ne_bytes(NftFib::LOCAL), 2);
    }

    /// SEC-1・REPAIR-2: 3 属性ちょうどでない式（欠落・余分・重複・別の照会・壊れた値）は復号しない。
    #[test]
    fn sec1_6173_other_fib_exprs_are_data_loss() {
        for (name, attrs) in [
            ("meta", &[(1, 1), (2, 3), (3, 2)][..]),
            ("fib", &[(2, 3), (3, 2)]),
            ("fib", &[(1, 1), (3, 2)]),
            ("fib", &[(1, 1), (2, 3)]),
            ("fib", &[(1, 1), (2, 3), (3, 2), (4, 0)]),
            ("fib", &[(1, 1), (1, 1), (2, 3), (3, 2)]),
            ("fib", &[(1, 1), (2, 1), (3, 2)]),
            ("fib", &[(1, 1), (2, 3), (3, 1)]),
            ("fib", &[(1, 1), (2, 3), (3, 2 | 8)]),
            ("fib", &[(1, 0), (2, 3), (3, 2)]),
        ] {
            let e = NftFib::from_expr(&fib(name, attrs)).unwrap_err();
            assert_eq!(e.code(), NetErrorCode::DataLoss, "{name} {attrs:?}");
        }
    }
}
