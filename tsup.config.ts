import { defineConfig } from 'tsup';

export default defineConfig({
  entry: {
    index: 'src/index.ts',
    'net/index': 'src/net/index.ts',
    'bus/index': 'src/bus/index.ts',
    'usermsg/index': 'src/usermsg/index.ts',
    'stores/index': 'src/stores/index.ts',
    'archive/index': 'src/archive/index.ts',
    'chat/index': 'src/chat/index.ts',
    'devices/index': 'src/devices/index.ts',
    'backup/index': 'src/backup/index.ts',
    'stream/index': 'src/stream/index.ts',
    // The grinder resolves its worker next to the file it was bundled into, and
    // without splitting that is each of these three. Where the worker is
    // missing, the proof of work silently runs on the main thread.
    'pow-worker': 'src/bus/pow-worker.ts',
    'bus/pow-worker': 'src/bus/pow-worker.ts',
    'usermsg/pow-worker': 'src/bus/pow-worker.ts',
  },
  format: ['esm', 'cjs'],
  dts: true,
  splitting: false,
  sourcemap: true,
  clean: true,
  treeshake: true,
  target: 'es2022',
  external: ['ws', 'node:net', 'node:dns', 'node:fs', 'node:worker_threads', 'node:path'],
});
