/** Checks the build, not the source: each published entry must find its worker. */
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import config from '../../tsup.config.js';
import { randomBytes } from '../common/bytes.js';
import type { PowGrinder } from './pow-grinder.js';

// Inside the repository, so that the output resolves its dependencies.
let outDir: string;

beforeAll(async () => {
  mkdirSync('.tmpgen', { recursive: true });
  outDir = mkdtempSync(join(process.cwd(), '.tmpgen', 'dist-'));
  const { build } = await import('tsup');
  await build({ ...(config as object), config: false, outDir, dts: false, sourcemap: false, clean: false, silent: true });
}, 60_000);

afterAll(() => rmSync(outDir, { recursive: true, force: true }));

describe('published entries', () => {
  for (const entry of ['index', 'bus/index', 'usermsg/index']) {
    for (const extension of ['js', 'cjs']) {
      it(`${entry}.${extension} grinds in workers`, async () => {
        const module = (await import(/* @vite-ignore */ pathToFileURL(join(outDir, `${entry}.${extension}`)).href)) as {
          PowGrinder?: typeof PowGrinder;
          MessagingClient?: { create(o: object): Promise<{ close(): void }> };
        };
        const client = module.PowGrinder ? undefined : await module.MessagingClient!.create({ network: 'regtest', seed: randomBytes(32), powWorkers: 2 });
        const grinder = module.PowGrinder ? new module.PowGrinder({ workers: 2 }) : (client as unknown as { grinder: PowGrinder }).grinder;
        try {
          await grinder.grind(
            { version: 2, timestamp: 1n, kind: 0, sessionEph: randomBytes(48), payloadHash: randomBytes(32), nonce: 0n },
            12,
          );
          expect(grinder.liveWorkers).toBe(2);
        } finally {
          grinder.close();
          client?.close();
        }
      });
    }
  }
});
