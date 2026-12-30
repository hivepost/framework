function run(input) {
  let request = {};
  try {
    request = JSON.parse(String(input || '{}'));
  } catch (err) {
    request = {};
  }
  const event = (request && request.input) || {};
  const payload = event.payload && typeof event.payload === 'object' ? event.payload : {};
  const kind = String(event.kind || '');
  const taskId = payload.taskId ? String(payload.taskId) : '';
  const digest = host.sha256(kind + '|' + taskId);
  host.log('info', `task-receipt: ${kind} ${taskId}`);
  return {
    handled: kind,
    taskId: taskId,
    ok: kind === 'task.succeeded',
    atMs: Number(event.atMs || 0),
    digest: digest
  };
}
