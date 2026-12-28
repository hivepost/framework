//! 应用运行扩展点（ADR 0116）：支持宿主注入运行期桥、审计与扩展事实字段。
//!
//! 内核只定义领域中性的契约与注入槽（`Kernel::with_app_run_extension`）；
//! 产品包实现 `AppRunExtension` 并在宿主构造 `Kernel` 时注入。
//! 未注入时，走带口令运行入口 fail-closed（稳定错误码 `domain.service-unavailable`）。

use std::rc::Rc;

use serde_json::Value;

use crate::error::KernelError;
use crate::js_runtime::HostReadHook;
use crate::kernel::Kernel;

/// 注入槽：一次带桥应用运行的准备入口。
///
/// 实现方可在 `begin_app_run` 里完成口令校验、授权判定与读桥构造；
/// 返回的会话对象负责提供 JS 读回调、运行后审计与 `app.ran` 扩展字段。
pub trait AppRunExtension: Send + Sync {
    fn begin_app_run(
        &self,
        kernel: &Kernel,
        request: AppRunRequest<'_>,
    ) -> Result<Box<dyn AppRunSession>, KernelError>;
}

/// 一次带桥运行的上下文信息（只读借用）。
pub struct AppRunRequest<'a> {
    pub plugin_id: &'a str,
    pub user_id: &'a str,
    pub run_id: &'a str,
    pub password: &'a str,
    /// 本次运行允许注入的宿主操作集合（已按插件权限与运行作用域过滤）。
    pub host_ops: &'a [&'a str],
}

/// 一次带桥运行的会话：读回调、审计与事实字段由产品扩展实现。
pub trait AppRunSession {
    /// 供 JS 运行时注入的读回调；`None` 表示本次不启用桥（插件未声明或不具备读桥操作）。
    fn reader(&self) -> Option<Rc<HostReadHook>>;

    /// 运行结束后（即使 JS 抛错/超时也）通过扩展事实日志补记审计事实。
    fn audit(&self, kernel: &mut Kernel) -> Result<(), KernelError>;

    /// 返回 `Some` 时作为 `app.ran` 的扩展字段，并抑制 `output`/`hostLogs` 落盘（防正文进事实日志）。
    fn fact_fields(&self) -> Option<Value>;
}
