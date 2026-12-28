//! S2 服务端应用包基础（ADR 0109）：清单 schema 1 严格解析、独立签名与包校验、
//! 应用 schema 迁移器/自动 RLS/内省、窄 SDK 与 `db.query` 能力门控、Runtime A
//! 编译内嵌模块注册表/通用分发网关/只读页面与快照（S2-C）、生命周期状态机/钩子/
//! CLI 与 HTTP 入口（S2-D）；备份 v3 应用数据闭包归 S2-E。

pub mod consent;
pub mod http;
pub mod lifecycle;
pub mod lifecycle_http;
pub mod manifest;
pub mod migrator;
pub mod package;
pub mod runtime;
pub mod sdk;
pub mod snapshot;

pub use consent::{app_consent_payload, compute_app_consent_sha256, APP_CONSENT_DOMAIN};
pub use lifecycle::{
    check_app_registry_path, check_registry_policy, delete_workspace_app_data,
    export_workspace_app, get_app_detail, list_apps, list_workspace_apps, purge_app_schema,
    set_global_disabled, set_workspace_app, uninstall_app_retained, AppExportResult,
    AppLifecycleReport, WorkspaceAppUpdate,
};
pub use manifest::{
    app_schema_name, parse_app_manifest, parse_app_manifest_shape, validate_app_platform_support,
    AppCapability, AppCollection, AppEntry, AppLifecycle, AppLimits, AppManifest, AppMigration,
    AppPublisher, AppRole, AppRoute, DbQueryParams,
};
pub use migrator::{
    install_app_package, install_app_package_with_runtime, validate_app_migration_sql,
    AppInstallReport,
};
pub use package::{
    inspect_ui_files, load_publisher_registry, sign_app_package, verify_app_package,
    AppMigrationSource, AppSignature, VerifiedAppPackage,
};
pub use runtime::{
    AppHookContext, AppModule, AppRequestContext, AppResponse, AppRuntimeRegistry,
    PLATFORM_APP_REQUEST_TIMEOUT,
};
pub use sdk::{check_db_query_gate, AppSdk};
pub use snapshot::{read_snapshot_index, read_snapshot_ui_file, snapshot_root, write_app_snapshot};
