//! 产品扩展点：`hivepost-server` 是通用服务器宿主，不认识任何具体产品域。
//!
//! 产品服务器二进制在启动入口调用 [`set_product`] 注入一个 [`ServerProduct`] 实现，由它提供：
//! - 品牌名（日志与页面标题，默认 `HivePost`）；
//! - 内核扩展（备份域 / 状态审计 / 身份签名 / 应用运行扩展）与对应的备份域列表；
//! - 第一方 Runtime A 应用模块注册表；
//! - 开发期默认插件来源目录；
//! - 产品域工作区 API 路由（例如产品自有的记录/版本接口），由平台工作区路由 `merge` 挂载。
//!
//! 未注入时使用内置通用默认实现（品牌 `HivePost`、无产品扩展、开源内核插件目录）。

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use hivepost_core::backup::BackupDomain;
use hivepost_core::kernel::Kernel;

#[cfg(feature = "platform")]
use axum::Router;

#[cfg(feature = "platform")]
use crate::platform::apps::runtime::AppRuntimeRegistry;
#[cfg(feature = "platform")]
use crate::platform::web::PlatformWebState;

/// 产品服务器扩展：隐藏在产品二进制里的产品域接入点。
pub trait ServerProduct: Send + Sync + 'static {
    /// 展示品牌名（启动日志、登录/后台/工作区页面标题）。
    fn brand(&self) -> &'static str {
        "HivePost"
    }

    /// 启动早期调用一次（注册宿主层能力解析器、内置主题等）。
    fn on_init(&self) {}

    /// 构造内核时追加产品域扩展（备份域 / 状态审计 / 身份签名 / 应用运行扩展）。
    fn configure_kernel(&self, kernel: Kernel) -> Kernel {
        kernel
    }

    /// 内核备份包结构校验所需的产品备份域（必须与 [`Self::configure_kernel`] 注入的一致）。
    fn backup_domains(&self) -> Vec<Arc<dyn BackupDomain>> {
        Vec::new()
    }

    /// 第一方 Runtime A 应用模块；默认只含本仓内置的非产品参考模块。
    #[cfg(feature = "platform")]
    fn first_party_apps(&self) -> AppRuntimeRegistry {
        crate::first_party_apps::builtin_registry()
    }

    /// 开发期默认插件来源目录（未显式传 `--plugins-dir` 时使用）。
    fn default_plugin_sources(&self) -> PathBuf {
        default_plugin_sources()
    }

    /// 单用户服务器宿主的 HTTP API 路由扩展：产品在通用路由之上追加产品域路由
    /// （例如产品自有的数据记录接口与带上下文运行入口）。默认原样返回。
    fn extend_api_routes(
        &self,
        routes: axum::Router<hivepost_host::api::AppState>,
    ) -> axum::Router<hivepost_host::api::AppState> {
        routes
    }

    /// 带上下文口令运行应用插件（Agent 上下文桥）。未实现时 fail-closed：
    /// 返回 `domain.service-unavailable`，普通插件运行（不带上下文口令）不受影响。
    #[cfg(feature = "platform")]
    fn run_app_with_context(
        &self,
        _kernel: &mut Kernel,
        _plugin_id: &str,
        _input: &str,
        _context_password: &str,
        _user_id: &str,
    ) -> Result<hivepost_core::kernel::AppRunResult, hivepost_core::KernelError> {
        Err(hivepost_core::KernelError::coded(
            "domain.service-unavailable",
            "未启用 Agent 上下文模块，带上下文口令的应用运行不可用",
        ))
    }

    /// 产品域工作区 API 路由，合并进平台工作区路由（`/api/workspace/*` 命名空间之外由产品自定）。
    #[cfg(feature = "platform")]
    fn workspace_routes(&self) -> Option<Router<PlatformWebState>> {
        None
    }
}

/// 通用默认产品：无任何产品扩展。
struct DefaultProduct;

impl ServerProduct for DefaultProduct {}

/// 默认插件来源：发行包形态优先取 exe 相邻的 `plugins/`（解压目录或 `../plugins`），
/// 开发期回退到本仓开源内核官方插件目录 `packages/core/plugins`。
pub fn default_plugin_sources() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            let candidates = [
                exe_dir.join("plugins"),
                exe_dir
                    .parent()
                    .map(|parent| parent.join("plugins"))
                    .unwrap_or_default(),
            ];
            for candidate in candidates {
                if candidate.is_dir() {
                    return candidate;
                }
            }
        }
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("core")
        .join("plugins")
}

static DEFAULT_PRODUCT: DefaultProduct = DefaultProduct;
static PRODUCT: OnceLock<Box<dyn ServerProduct>> = OnceLock::new();

/// 注册产品扩展（进程内首次调用生效；后调用被忽略）。
pub fn set_product<F: FnOnce() -> Box<dyn ServerProduct>>(init: F) {
    let _ = PRODUCT.set(init());
}

/// 当前进程的产品扩展；未注册时返回通用默认实现。
pub fn product() -> &'static dyn ServerProduct {
    match PRODUCT.get() {
        Some(product) => product.as_ref(),
        None => &DEFAULT_PRODUCT,
    }
}
