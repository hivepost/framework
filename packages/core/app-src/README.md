# app-src

TS 应用插件的源码（TypeScript），编译产物放到对应插件包的 `app/` 目录。

当前只有 `notes/`：

```bash
cd packages/kernel
# 仓里 TypeScript 在 packages/core 的依赖下
node ../../packages/core/node_modules/typescript/bin/tsc app-src/notes/index.ts --target ES2020 --skipLibCheck --outFile plugins/notes/app/index.js
```

或任意可用的 `tsc`：

```bash
tsc app-src/notes/index.ts --target ES2020 --skipLibCheck --outFile plugins/notes/app/index.js
```
