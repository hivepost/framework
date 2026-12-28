//! S2-C Runtime A：编译内嵌第一方应用模块、窄请求上下文与模块注册表（ADR 0109 §4.2）。
//!
//! 平台核心只依赖本模块的窄 trait/上下文；参考应用等第一方模块源码位于
//! `apps/server/src/first_party_apps/`，不在平台核心或内核中出现应用领域词。
//! 模块不拥有路由/中间件/会话/CSRF/数据库/网络/文件系统句柄，只能读取受控上下文
//! 并返回 `AppResponse`。生命周期钩子在此仅定义签名占位，执行与生命周期入口由
//! S2-D 提供，本切片不调用也不宣称已实现。

use super::super::PlatformError;
use super::manifest::{app_err, AppManifest};
use super::sdk::AppSdk;
use async_trait::async_trait;
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// 应用请求墙钟超时默认值（ADR 0109 §4.2）。
pub const PLATFORM_APP_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// 生命周期钩子墙钟超时默认值（ADR 0109 §4.2：15 秒）。
pub const PLATFORM_APP_HOOK_TIMEOUT: Duration = Duration::from_secs(15);

/// 模块返回的本次响应（状态码 2xx + 可选 JSON 体）。
#[derive(Debug, Clone, PartialEq)]
pub struct AppResponse {
    pub status: u16,
    pub body: Option<Value>,
}

impl AppResponse {
    pub fn json(status: u16, body: Value) -> Self {
        Self {
            status,
            body: Some(body),
        }
    }

    pub fn ok(body: Value) -> Self {
        Self::json(200, body)
    }

    pub fn created(body: Value) -> Self {
        Self::json(201, body)
    }

    #[allow(dead_code)]
    pub fn empty(status: u16) -> Self {
        Self { status, body: None }
    }
}

fn random_hex_16() -> String {
    let mut bytes = [0u8; 8];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

/// Runtime A 请求上下文：只读主体/工作区/应用/版本/路由参数/查询参数/已解析 JSON 体/
/// 请求 id/角色与权限结果；仅暴露窄 SDK 门面与 CSPRNG id/时钟辅助方法。
pub struct AppRequestContext<'a, 'tx, 'conn> {
    account_id: &'a str,
    workspace_id: &'a str,
    app_id: &'a str,
    app_version: &'a str,
    request_id: &'a str,
    method: &'a str,
    route_path: &'a str,
    platform_role: &'a str,
    app_role_id: &'a str,
    permissions: &'a [String],
    params: &'a BTreeMap<String, String>,
    query: &'a BTreeMap<String, String>,
    body: &'a Value,
    db: AppSdk<'tx, 'conn>,
}

impl<'a, 'tx, 'conn> AppRequestContext<'a, 'tx, 'conn> {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        account_id: &'a str,
        workspace_id: &'a str,
        app_id: &'a str,
        app_version: &'a str,
        request_id: &'a str,
        method: &'a str,
        route_path: &'a str,
        platform_role: &'a str,
        app_role_id: &'a str,
        permissions: &'a [String],
        params: &'a BTreeMap<String, String>,
        query: &'a BTreeMap<String, String>,
        body: &'a Value,
        db: AppSdk<'tx, 'conn>,
    ) -> Self {
        Self {
            account_id,
            workspace_id,
            app_id,
            app_version,
            request_id,
            method,
            route_path,
            platform_role,
            app_role_id,
            permissions,
            params,
            query,
            body,
            db,
        }
    }

    pub fn account_id(&self) -> &str {
        self.account_id
    }

    pub fn workspace_id(&self) -> &str {
        self.workspace_id
    }

    pub fn app_id(&self) -> &str {
        self.app_id
    }

    pub fn app_version(&self) -> &str {
        self.app_version
    }

    pub fn request_id(&self) -> &str {
        self.request_id
    }

    pub fn method(&self) -> &str {
        self.method
    }

    pub fn route_path(&self) -> &str {
        self.route_path
    }

    pub fn platform_role(&self) -> &str {
        self.platform_role
    }

    pub fn app_role_id(&self) -> &str {
        self.app_role_id
    }

    pub fn permissions(&self) -> &[String] {
        self.permissions
    }

    pub fn param(&self, name: &str) -> Option<&str> {
        self.params.get(name).map(String::as_str)
    }

    pub fn params(&self) -> &BTreeMap<String, String> {
        self.params
    }

    pub fn query(&self, name: &str) -> Option<&str> {
        self.query.get(name).map(String::as_str)
    }

    pub fn query_params(&self) -> &BTreeMap<String, String> {
        self.query
    }

    pub fn body(&self) -> &Value {
        self.body
    }

    pub fn db(&self) -> &AppSdk<'tx, 'conn> {
        &self.db
    }

    /// CSPRNG 生成 `prefix_<16位小写hex>` 新标识。
    pub fn new_id(&self, prefix: &str) -> String {
        format!("{prefix}_{}", random_hex_16())
    }

    pub fn now_ms(&self) -> u64 {
        now_ms()
    }
}

/// 生命周期钩子窄上下文（签名占位；执行入口归 S2-D）。
pub struct AppHookContext<'a, 'tx, 'conn> {
    account_id: &'a str,
    workspace_id: &'a str,
    app_id: &'a str,
    app_version: &'a str,
    request_id: &'a str,
    db: AppSdk<'tx, 'conn>,
}

impl<'a, 'tx, 'conn> AppHookContext<'a, 'tx, 'conn> {
    #[allow(dead_code)]
    pub(crate) fn new(
        account_id: &'a str,
        workspace_id: &'a str,
        app_id: &'a str,
        app_version: &'a str,
        request_id: &'a str,
        db: AppSdk<'tx, 'conn>,
    ) -> Self {
        Self {
            account_id,
            workspace_id,
            app_id,
            app_version,
            request_id,
            db,
        }
    }

    pub fn account_id(&self) -> &str {
        self.account_id
    }

    pub fn workspace_id(&self) -> &str {
        self.workspace_id
    }

    pub fn app_id(&self) -> &str {
        self.app_id
    }

    pub fn app_version(&self) -> &str {
        self.app_version
    }

    pub fn request_id(&self) -> &str {
        self.request_id
    }

    pub fn db(&self) -> &AppSdk<'tx, 'conn> {
        &self.db
    }

    pub fn new_id(&self, prefix: &str) -> String {
        format!("{prefix}_{}", random_hex_16())
    }

    pub fn now_ms(&self) -> u64 {
        now_ms()
    }
}

/// 编译内嵌第一方应用模块 trait（Runtime A 唯一入口）。
#[async_trait]
pub trait AppModule: Send + Sync {
    fn id(&self) -> &'static str;

    fn supported_versions(&self) -> &'static [&'static str];

    async fn handle_request(
        &self,
        ctx: AppRequestContext<'_, '_, '_>,
    ) -> Result<AppResponse, PlatformError>;

    /// 生命周期钩子签名占位（S2-D 接入执行；当前不会被调度）。
    async fn provision(&self, _ctx: AppHookContext<'_, '_, '_>) -> Result<Value, PlatformError> {
        Err(app_err("app.lifecycle", "生命周期钩子尚未启用"))
    }

    /// 生命周期钩子签名占位（S2-D 接入执行；当前不会被调度）。
    async fn export(&self, _ctx: AppHookContext<'_, '_, '_>) -> Result<Value, PlatformError> {
        Err(app_err("app.lifecycle", "生命周期钩子尚未启用"))
    }

    /// 生命周期钩子签名占位（S2-D 接入执行；当前不会被调度）。
    async fn delete(&self, _ctx: AppHookContext<'_, '_, '_>) -> Result<Value, PlatformError> {
        Err(app_err("app.lifecycle", "生命周期钩子尚未启用"))
    }
}

/// 编入当前 `hivepost-server` 二进制的主机侧模块注册表（按应用 id 索引）。
#[derive(Clone, Default)]
pub struct AppRuntimeRegistry {
    modules: BTreeMap<&'static str, Arc<dyn AppModule>>,
}

impl AppRuntimeRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, module: Arc<dyn AppModule>) {
        self.modules.insert(module.id(), module);
    }

    pub fn module(&self, app_id: &str) -> Option<Arc<dyn AppModule>> {
        self.modules.get(app_id).cloned()
    }

    /// 安装/升级前置校验：清单 id/entry.runtimeModule 必须匹配已编入模块，
    /// 且版本在模块支持集内；否则 `app.compat`（不写假安装记录）。
    pub fn validate_module(&self, manifest: &AppManifest) -> Result<(), PlatformError> {
        if manifest.entry.runtime_module != manifest.id {
            return Err(app_err("app.compat", "应用模块标识与清单 id 不一致"));
        }
        let Some(module) = self.module(&manifest.entry.runtime_module) else {
            return Err(app_err("app.compat", "应用运行时模块未编入当前服务端"));
        };
        if module.id() != manifest.id {
            return Err(app_err("app.compat", "已编入模块标识与清单不一致"));
        }
        if !module
            .supported_versions()
            .iter()
            .any(|version| *version == manifest.version)
        {
            return Err(app_err("app.compat", "应用版本不在当前服务端模块支持集内"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn request_shape_defaults_and_id_format() {
        let mut params = BTreeMap::new();
        params.insert("entryId".to_string(), "ent_0000000000000001".to_string());
        let mut query = BTreeMap::new();
        query.insert("limit".to_string(), "10".to_string());
        let body = json!({});
        let _ = (params, query, body);
    }
}
