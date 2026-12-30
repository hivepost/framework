function run(input) {
  let request = {};
  try {
    request = JSON.parse(String(input || '{}'));
  } catch (err) {
    request = {};
  }
  const route =
    request && request.input && typeof request.input.path === 'string'
      ? request.input.path
      : '/p/notice';
  host.log('info', `public-notice: rendering ${route}`);
  return {
    title: '站点公告',
    description: '这是由官方示例插件提供的公开只读页，演示清单公开路由、公开服务层与主题服务端渲染。',
    blocks: [
      {
        type: 'paragraph',
        text: '页面内容由已启用的本机插件只读动作生成结构化文档，再由当前主题在服务端渲染；访客无需登录即可访问。'
      },
      { type: 'heading', level: 2, text: '它是如何工作的' },
      {
        type: 'list',
        items: [
          '插件清单的 publicPages 声明 /p/notice 路由与 render-notice 只读动作；',
          '宿主公开服务层匹配路由、检查插件启用与授权（read-local + network），并调用只读动作；',
          '当前主题的 publicLayout 决定页面外壳，宿主负责布局、HTML 转义与严格 CSP。'
        ]
      },
      {
        type: 'note',
        text: '如需下线该页面，在控制台停用插件或撤销 network 权限即可，公开访问会立即返回 404。'
      }
    ]
  };
}
