function run(input) {
  const text = String(input || '').trim();
  const digest = host.sha256(text);
  const result = {
    surface: 'agent-workbench',
    mode: 'read-only',
    chars: text.length,
    digest,
    preview: text.slice(0, 64),
    proposed: false
  };
  if (text.indexOf('action:') === 0) {
    const payloadText = text.slice('action:'.length).trim();
    const payloadDigest = host.sha256(payloadText);
    const proposal = host.proposeAction(JSON.stringify({
      kind: 'write-local-file',
      intent: '把 Agent 工作台摘要写入工作区备注（需人工确认）',
      target: 'notes/agent-workbench.txt',
      payloadSha256: payloadDigest
    }), payloadText);
    result.mode = 'read-and-propose';
    result.proposed = true;
    result.actionProposal = proposal;
  }
  return result;
}
