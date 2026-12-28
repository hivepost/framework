//! 第一方 Runtime A 模块注册表（ADR 0109 §4.2）：只按已编入二进制模块登记，
//! 平台核心/内核不出现参考应用集合名/表名/业务字段。

pub mod ref_catalog;

use crate::platform::apps::runtime::{AppModule, AppRuntimeRegistry};
use std::sync::Arc;

/// 返回当前 `hivepost-server` 二进制编入的第一方应用模块注册表。
/// 新增第一方应用时仅在此登记其模块实现（按模块自身 id 注册，不读取数据库声明）。
pub fn builtin_registry() -> AppRuntimeRegistry {
    let mut registry = AppRuntimeRegistry::new();
    registry.register(Arc::new(ref_catalog::RefCatalogModule) as Arc<dyn AppModule>);
    registry
}
