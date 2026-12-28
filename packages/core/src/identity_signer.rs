//! 柜根身份服务注入点（ADR 0116）：同步/恢复所需的柜根身份可用性、初始化与签名。
//!
//! 内核只定义领域中性的契约与注入槽；产品包实现 `IdentitySigner`（保留既有磁盘位置与
//! 签名输入格式）并在宿主构造 `Kernel` 时注入。未注入时相关入口 fail-closed
//! （稳定错误码 `domain.service-unavailable`）。

use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::KernelError;

pub const IDENTITY_SERVICE_UNAVAILABLE: &str = "domain.service-unavailable";

/// 柜根/设备身份只读视图（不含任何私钥）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IdentityView {
    pub person_id: String,
    pub person_public_key: String,
    pub device_id: String,
    pub device_ed25519: String,
    pub device_curve25519: String,
}

/// 柜根签名结果（只返回公钥/签名，不导出根私钥）。
#[derive(Debug, Clone)]
pub struct IdentitySignature {
    pub person_id: String,
    pub person_public_key: String,
    pub signature: String,
}

/// 产品域身份签名服务扩展点。
pub trait IdentitySigner: Send + Sync {
    fn initialize(
        &self,
        data_dir: &Path,
        vmk: &[u8; 32],
        now_ms: u64,
    ) -> Result<(IdentityView, bool), KernelError>;

    fn identity(
        &self,
        data_dir: &Path,
        vmk: &[u8; 32],
    ) -> Result<Option<IdentityView>, KernelError>;

    fn sign(
        &self,
        data_dir: &Path,
        vmk: &[u8; 32],
        message: &[u8],
    ) -> Result<IdentitySignature, KernelError>;

    /// 首次初始化需要追加的领域事实（kind + payload）；None 表示不追加。
    fn created_fact(&self, _view: &IdentityView) -> Option<(&'static str, Value)> {
        None
    }
}

pub fn unavailable() -> KernelError {
    KernelError::coded(
        IDENTITY_SERVICE_UNAVAILABLE,
        "未注入身份签名服务，同步/恢复身份入口不可用（fail-closed）",
    )
}

pub fn require_signer(
    signer: &Option<Arc<dyn IdentitySigner>>,
) -> Result<Arc<dyn IdentitySigner>, KernelError> {
    signer.clone().ok_or_else(unavailable)
}
