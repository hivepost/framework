// HivePost TS 应用插件示例：由宿主用受限 QuickJS 执行，只注入 host.log / host.sha256 / host.config。
declare const host: {
  log(level: string, message: string): void;
  sha256(text: string): string;
  config?: {
    tag?: string;
    source?: string;
  };
};

interface NoteSummary {
  title: string;
  preview: string;
  chars: number;
  digest: string;
  tag: string;
  tagSource: string;
}

function run(input: string): NoteSummary {
  const text = String(input || '').trim();
  const cfg = host.config || {};
  const tag = cfg.tag ? String(cfg.tag) : '已记录';
  const tagSource = cfg.source ? String(cfg.source) : 'default';
  host.log('info', `notes: analyzing ${text.length} chars, tag=${tag}`);
  const digest = host.sha256(text);
  const firstLine = text.split(/\r?\n/)[0] || '（空便签）';
  return {
    title: '便签摘要',
    preview: firstLine.slice(0, 48),
    chars: text.length,
    digest,
    tag,
    tagSource
  };
}
