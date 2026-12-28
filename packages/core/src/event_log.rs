use crate::error::KernelError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Fact {
    pub seq: u64,
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(rename = "timeMs")]
    pub time_ms: u64,
    pub actor: String,
    pub payload: Value,
    pub prev: String,
    pub hash: String,
}

pub fn compute_fact_hash(
    seq: u64,
    id: &str,
    kind: &str,
    time_ms: u64,
    actor: &str,
    prev: &str,
    payload: &Value,
) -> String {
    let payload_json = serde_json::to_string(payload).unwrap_or_default();
    let input = format!("{seq}|{id}|{kind}|{time_ms}|{actor}|{prev}|{payload_json}");
    hex::encode(Sha256::digest(input.as_bytes()))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Debug, Clone)]
struct SyncLogConfig {
    device_id: String,
    vclock: BTreeMap<String, u64>,
}

/// 只追加事实日志：一行一条事实，带前向哈希链；打开时逐条校验。
/// 跨进程用 `facts.jsonl.lock` 串行化 open/append；append 前检查文件长度，防止两个写者生成重复 seq。
pub struct EventLog {
    path: PathBuf,
    facts: Vec<Fact>,
    file_len: u64,
    /// 多设备同步上下文（ADR 0010 / 0044）：启用后仅对新追加事实注入 `_sync`，旧事实与哈希链不受影响。
    sync_log: Option<SyncLogConfig>,
}

impl EventLog {
    fn lock_file(data_dir: &Path) -> Result<std::fs::File, KernelError> {
        let lock_path = data_dir.join("facts.jsonl.lock");
        Ok(OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)?)
    }

    pub fn open(data_dir: &Path) -> Result<Self, KernelError> {
        fs::create_dir_all(data_dir)?;
        let path = data_dir.join("facts.jsonl");
        let lock_file = Self::lock_file(data_dir)?;
        lock_file.lock()?;
        let mut facts = Vec::new();
        if path.exists() {
            let raw = fs::read_to_string(&path)?;
            for (idx, line) in raw.lines().enumerate() {
                if line.trim().is_empty() {
                    continue;
                }
                let fact: Fact = serde_json::from_str(line).map_err(|e| {
                    KernelError::Validation(format!("事实日志第 {} 行不是合法 JSON：{e}", idx + 1))
                })?;
                let expected_seq = facts.len() as u64 + 1;
                if fact.seq != expected_seq {
                    return Err(KernelError::Validation(format!(
                        "事实日志第 {} 条 seq 应为 {}，实际 {}",
                        idx + 1,
                        expected_seq,
                        fact.seq
                    )));
                }
                let expected_prev = facts
                    .last()
                    .map(|f: &Fact| f.hash.as_str())
                    .unwrap_or(GENESIS_HASH);
                if fact.prev != expected_prev {
                    return Err(KernelError::Validation(format!(
                        "事实日志第 {} 条 prev 断链",
                        idx + 1
                    )));
                }
                let expected_hash = compute_fact_hash(
                    fact.seq,
                    &fact.id,
                    &fact.kind,
                    fact.time_ms,
                    &fact.actor,
                    &fact.prev,
                    &fact.payload,
                );
                if fact.hash != expected_hash {
                    return Err(KernelError::Validation(format!(
                        "事实日志第 {} 条 hash 不匹配（被改动）",
                        idx + 1
                    )));
                }
                facts.push(fact);
            }
        }
        let file_len = if path.exists() {
            fs::metadata(&path)?.len()
        } else {
            0
        };
        drop(lock_file);
        Ok(Self {
            path,
            facts,
            file_len,
            sync_log: None,
        })
    }

    /// 启用同步上下文：从事实日志重建向量时钟水位；之后 append 的本地事实会带 `_sync` 元数据。
    /// 旧事实（无 `_sync`）保留原样，导出时按本机设备历史事件合成事件身份（ADR 0010）。
    pub fn attach_sync(&mut self, device_id: &str) {
        let mut vclock: BTreeMap<String, u64> = BTreeMap::new();
        let mut legacy_local_max = 0u64;
        for fact in &self.facts {
            if let Some(sync) = fact.payload.get("_sync") {
                if let Some(dev) = sync.get("sourceDeviceId").and_then(Value::as_str) {
                    if let Some(seq) = sync.get("authorSeq").and_then(Value::as_u64) {
                        let entry = vclock.entry(dev.to_string()).or_insert(0);
                        if seq > *entry {
                            *entry = seq;
                        }
                    }
                }
                if let Some(vc) = sync.get("vclock").and_then(Value::as_object) {
                    for (dev, value) in vc {
                        if let Some(seq) = value.as_u64() {
                            let entry = vclock.entry(dev.clone()).or_insert(0);
                            if seq > *entry {
                                *entry = seq;
                            }
                        }
                    }
                }
            } else {
                legacy_local_max = legacy_local_max.max(fact.seq);
            }
        }
        if legacy_local_max > 0 {
            let entry = vclock.entry(device_id.to_string()).or_insert(0);
            if legacy_local_max > *entry {
                *entry = legacy_local_max;
            }
        }
        self.sync_log = Some(SyncLogConfig {
            device_id: device_id.to_string(),
            vclock,
        });
    }

    pub fn has_sync_log(&self) -> bool {
        self.sync_log.is_some()
    }

    pub fn append(&mut self, kind: &str, actor: &str, payload: Value) -> Result<Fact, KernelError> {
        self.append_at(kind, now_ms(), actor, payload)
    }

    /// 以调用方给定的时间戳追加本地事实：用于「payload 内含基于同一时刻计算的
    /// 时间字段（如 action.requested.expiresAtMs）」的场景，保证 payload 时间与
    /// `Fact.time_ms` 同一时钟原点、不因跨毫秒抖动破坏边界断言（ADR 0081 稳定性修复）。
    pub fn append_at(
        &mut self,
        kind: &str,
        time_ms: u64,
        actor: &str,
        mut payload: Value,
    ) -> Result<Fact, KernelError> {
        let mut next_vclock = None;
        if let Some(ctx) = &self.sync_log {
            let device_id = ctx.device_id.clone();
            let local_seen = ctx.vclock.get(&device_id).copied().unwrap_or(0);
            let author_seq = (self.facts.len() as u64 + 1).max(local_seen + 1);
            let mut vclock = ctx.vclock.clone();
            vclock.insert(device_id.clone(), author_seq);
            let object = payload.as_object_mut().ok_or_else(|| {
                KernelError::Validation("启用同步后的事实 payload 必须是对象".into())
            })?;
            object.insert(
                "_sync".to_string(),
                serde_json::json!({
                    "eventId": format!("ev-{device_id}-{author_seq}"),
                    "sourceDeviceId": device_id,
                    "authorSeq": author_seq,
                    "vclock": vclock,
                }),
            );
            next_vclock = Some(vclock);
        }
        let fact = self.append_fact_raw(kind, time_ms, actor, payload)?;
        if let Some(vclock) = next_vclock {
            if let Some(ctx) = &mut self.sync_log {
                ctx.vclock = vclock;
            }
        }
        Ok(fact)
    }

    /// 追加从同步对端导入的原始事实：保留对端时戳/actor/payload（已含 `_sync`），
    /// 本地只分配 seq/id/prev/hash 写入本地哈希链；不覆盖原始事件身份。
    pub fn append_remote(
        &mut self,
        kind: &str,
        time_ms: u64,
        actor: &str,
        payload: Value,
    ) -> Result<Fact, KernelError> {
        let fact = self.append_fact_raw(kind, time_ms, actor, payload)?;
        if let Some(ctx) = &mut self.sync_log {
            if let Some(sync) = fact.payload.get("_sync") {
                if let Some(vc) = sync.get("vclock").and_then(Value::as_object) {
                    for (dev, value) in vc {
                        if let Some(seq) = value.as_u64() {
                            let entry = ctx.vclock.entry(dev.clone()).or_insert(0);
                            if seq > *entry {
                                *entry = seq;
                            }
                        }
                    }
                }
                if let (Some(dev), Some(seq)) = (
                    sync.get("sourceDeviceId").and_then(Value::as_str),
                    sync.get("authorSeq").and_then(Value::as_u64),
                ) {
                    let entry = ctx.vclock.entry(dev.to_string()).or_insert(0);
                    if seq > *entry {
                        *entry = seq;
                    }
                }
            }
        }
        Ok(fact)
    }

    fn append_fact_raw(
        &mut self,
        kind: &str,
        time_ms: u64,
        actor: &str,
        payload: Value,
    ) -> Result<Fact, KernelError> {
        let seq = self.facts.len() as u64 + 1;
        let prev = self
            .facts
            .last()
            .map(|f| f.hash.clone())
            .unwrap_or_else(|| GENESIS_HASH.to_string());
        let id = format!("evt-{seq:06}");
        let hash = compute_fact_hash(seq, &id, kind, time_ms, actor, &prev, &payload);
        let fact = Fact {
            seq,
            id,
            kind: kind.to_string(),
            time_ms,
            actor: actor.to_string(),
            payload,
            prev,
            hash,
        };
        let line = serde_json::to_string(&fact)?;
        let lock_file = Self::lock_file(self.path.parent().unwrap_or_else(|| Path::new(".")))?;
        lock_file.lock()?;
        let on_disk_len = match fs::metadata(&self.path) {
            Ok(meta) => meta.len(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
            Err(e) => return Err(e.into()),
        };
        if on_disk_len != self.file_len {
            return Err(KernelError::Conflict(
                "事实日志已被另一个写者改动，请重新打开数据目录".into(),
            ));
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(file, "{line}")?;
        file.flush()?;
        file.sync_data()?;
        self.file_len = on_disk_len + line.len() as u64 + 1;
        drop(lock_file);
        self.facts.push(fact.clone());
        Ok(fact)
    }

    pub fn facts(&self) -> &[Fact] {
        &self.facts
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_and_reopen_verifies_hash_chain() {
        let tmp = tempfile::tempdir().unwrap();
        {
            let mut log = EventLog::open(tmp.path()).unwrap();
            log.append("test.one", "user", serde_json::json!({"a": 1}))
                .unwrap();
            log.append("test.two", "user", serde_json::json!({"b": 2}))
                .unwrap();
        }
        let log = EventLog::open(tmp.path()).unwrap();
        assert_eq!(log.facts().len(), 2);
        assert_eq!(log.facts()[1].prev, log.facts()[0].hash);

        let raw = fs::read_to_string(tmp.path().join("facts.jsonl")).unwrap();
        let tampered = raw.replacen("\"a\":1", "\"a\":9", 1);
        fs::write(tmp.path().join("facts.jsonl"), tampered).unwrap();
        assert!(EventLog::open(tmp.path()).is_err());
    }

    #[test]
    fn stale_second_writer_is_rejected_instead_of_forking_chain() {
        let tmp = tempfile::tempdir().unwrap();
        let mut first = EventLog::open(tmp.path()).unwrap();
        let mut second = EventLog::open(tmp.path()).unwrap();
        first
            .append("test.one", "user", serde_json::json!({"a": 1}))
            .unwrap();
        let err = second
            .append("test.two", "user", serde_json::json!({"b": 2}))
            .unwrap_err();
        assert!(matches!(err, KernelError::Conflict(_)));
        drop(first);
        drop(second);
        let reopened = EventLog::open(tmp.path()).unwrap();
        assert_eq!(reopened.facts().len(), 1);
    }
}
