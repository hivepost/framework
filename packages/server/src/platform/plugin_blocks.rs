//! 插件自定义块注册表装配：从内核已启用插件清单的 `blocks[]` 构建统一块注册表。
//! 仅宿主声明式渲染（纯文本字段 + HTML 转义），不执行插件代码；未启用/未安装插件不进入注册表，
//! 已落库内容中的对应块在宽松解析路径降级为安全纯文本。

use super::web::PlatformWebState;
use hivepost_core::kernel::Kernel;
use hivepost_core::manifest::{plugin_block_key, Manifest};
use hivepost_host::blocks::{BlockRegistry, PluginBlockDef, PluginBlockField};

pub fn registry_from_manifests(manifests: &[Manifest]) -> BlockRegistry {
    let mut defs = Vec::new();
    for manifest in manifests {
        for block in &manifest.blocks {
            defs.push(PluginBlockDef {
                key: plugin_block_key(&manifest.id, &block.id),
                plugin_id: manifest.id.clone(),
                id: block.id.clone(),
                title: block.title.clone(),
                purpose: block.purpose.clone(),
                fields: block
                    .fields
                    .iter()
                    .map(|field| PluginBlockField {
                        name: field.name.clone(),
                        label: field.label.clone(),
                        required: field.required,
                        max_chars: field.max_chars,
                        multiline: field.multiline,
                    })
                    .collect(),
            });
        }
    }
    BlockRegistry::with_plugin_blocks(defs).unwrap_or_else(|_| BlockRegistry::builtin().clone())
}

pub fn registry_from_kernel(kernel: &Kernel) -> BlockRegistry {
    match kernel.extension_enabled_plugin_manifests() {
        Ok(manifests) => registry_from_manifests(&manifests),
        Err(_) => BlockRegistry::builtin().clone(),
    }
}

pub fn registry_for_state(state: &PlatformWebState) -> BlockRegistry {
    match state.kernel.lock() {
        Ok(kernel) => registry_from_kernel(&kernel),
        Err(_) => BlockRegistry::builtin().clone(),
    }
}
