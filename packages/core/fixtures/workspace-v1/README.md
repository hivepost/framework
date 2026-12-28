# 工作区保险柜 v1 golden 夹具（ADR 0102 §9）

本目录存放 **S1 切片 1** 的工作区保险柜格式 golden 夹具。所有密钥、恢复码、口令、正文与资产字节均为**合成测试数据**（见 `keys.synthetic.json` 与生成器源码），禁止用于生产、真实数据、真实账号或任何真实密钥。

## 生成方式

夹具由内核集成测试中的 ignored 再生器按确定性参数生成（修改格式后重新运行）：

```bash
cargo test -p hivepost-kernel --test workspace_vault_fixtures regenerate_workspace_v1_fixtures -- --ignored --nocapture
```

- JSON 夹具均为 **JCS-1 规范 JSON 字节**（键按码点排序、无多余空白、无尾随换行）；`manifest.json` 记录每个夹具文件的 SHA-256 与期望结果。
- 每次常规测试 `cargo test -p hivepost-kernel --test workspace_vault_fixtures` 会重新计算所有文件 SHA-256、加载夹具并验证正向/负向期望，同时断言 `manifest.json` 的 `syntheticOnly=true`。
- `manifest.json` 自身不列入 `files`（避免自引用哈希）。

## 覆盖范围

| 目录/文件 | 覆盖点 | 期望 |
|---|---|---|
| `device-credential-owner.json` / `device-credential-editor.json` | `DeviceCredential` schema 1 签名与验签 | `ok` |
| `device-fingerprint-owner.json` | 设备指纹 / 安全码（10×4）/ 二维码载荷 / credentialSha256 | `ok` |
| `directories/directory-v1.json` | 首版目录 `version=1, previousSha256=null`, `keyEpoch=1` | `ok` |
| `directories/directory-v2.json` | 哈希链新增 editor、签名者链式授权 | `ok` |
| `directories/directory-pending.json` | `rotationState=pending` 移除 editor、`targetEpoch=2` | `ok` |
| `directories/directory-completed.json` | 轮换完成 `keyEpoch=2, rotationState=steady` | `ok` |
| `envelopes/envelope-valid.json` | X25519+HKDF-SHA256+AES-256-GCM 打开得到 WK_2 | `ok` |
| `envelopes/envelope-tampered-field.json` | 改字段不重签 | `workspace.key-envelope` |
| `envelopes/envelope-wrong-recipient.json` | 收件公钥与目录设备不匹配 | `workspace.key-envelope` |
| `envelopes/envelope-wrong-epoch.json` | 目录已完成 epoch 2，信封仍声称 epoch 1 | `workspace.key-envelope` |
| `envelopes/envelope-bad-signature.json` | 签名篡改 | `workspace.key-envelope` |
| `envelopes/envelope-unknown-suite.json` | 未知加密套件 fail-closed | `workspace.unsupported` |
| `objects/object-short-text.hpwobj` | 短文本 `version_body` | `ok` |
| `objects/object-asset.hpwobj` | 资产字节 | `ok` |
| `objects/object-empty.hpwobj` | 空明文（仅 16B tag） | `ok` |
| `objects/object-header-tampered.hpwobj` | header `objectKey` 被改（长度不变）→ AAD/tag 失败 | `workspace.object` |
| `objects/object-truncated.hpwobj` | 截断 1 字节 → tag 失败 | `workspace.object` |
| `objects/object-appended.hpwobj` | 追加 1 字节 → tag 失败 | `workspace.object` |
| `objects/object-max-boundary.spec.json` | 16 MiB 最大边界容器规格（含期望文件 SHA-256 与 `containerDigest`） | `ok` |
| `objects/object-oversize.spec.json` | 超 16 MiB 上限规格 | `workspace.object-too-large` |
| `recovery/recovery-2of2.json` | 2-of-2（恢复码+保管人码），keyring epoch 1 | `ok` |
| `recovery/recovery-2of3.json` | 2-of-3（恢复码+保管人码+平台 HSM），keyring epoch 1/2 | `ok` |
| `recovery/recovery-unknown-suite.json` | 份额 alg 未知（已重签，验证验签→格式顺序） | `workspace.unsupported` |
| `keystore/workspace-device-keys.sealed.json` | 口令密封设备密钥文件（正确口令） | `ok`；错误口令 `workspace.keystore-unseal` |

**关于 `HPWOBJ01` 的 `containerDigest`**：按 ADR 0102 §6（2026-12-20 裁决 B），header 只放加密前参数（不含 `ciphertextSha256`）；`containerDigest = SHA-256(offset 12+N 到文件末尾的 ciphertext 字节，含 16B tag)` 由服务端/读取端按实际字节计算。`manifest.json` 的 `objects[]` 记录每个 `.hpwobj` 的 `containerDigest` 期望值。

**关于最大边界/超限 spec**：16 MiB 最大边界容器为不可压缩随机密文，为避免把约 32 MiB 二进制提交入库，夹具保存**确定性规格文件**（字段、模式 `index-mod-251`、长度、nonce、期望文件 SHA-256 与 `containerDigest`）；测试按 spec 重建明文、用固定合成 WK/材料重新封装并断言摘要一致，再对 `max+1` 期望 `workspace.object-too-large`。

## 负向稳定错误码补充（测试内构造，非独立文件）

`packages/kernel/tests/workspace_vault.rs` 另覆盖：目录回滚/跳号/分叉/错误 previous（`workspace.directory`）、epoch 状态冲突（`workspace.key-epoch`）、目录权限/角色/重复设备/上限（`workspace.directory`）、信封错发送者/错 epoch/未知套件/超 16 KiB（`workspace.key-envelope` / `workspace.unsupported`）、对象 header 任一字段篡改/非规范 JSON/未知字段/截断/超限（`workspace.object` / `workspace.object-too-large` / `workspace.unsupported`）、恢复包缺份（`workspace.recovery-shares`）、错恢复码/错保管人码/篡改密文或元数据（`workspace.recovery-unseal`）、错误签名（`workspace.recovery`）、keystore 错口令/篡改/参数降级（`workspace.keystore-unseal` / `workspace.keystore` / `workspace.unsupported`）。

## 明确不包含

- 不包含任何真实账号、真实密钥、生产恢复码或真实正文/资产数据。
- 不包含服务器路由、PG 迁移或对象存储（属 S1 切片 2+）。
- 不修改旧单用户 `vault.json` / `escrow.json` / `HPBLOB01` / `HPEXP001` / 同步格式。
