#!/usr/bin/env node
import { cpSync, existsSync, mkdirSync, rmSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const isWin = process.platform === 'win32';
const npmCmd = isWin ? 'npm.cmd' : 'npm';

function run(label, args, extraEnv = {}) {
  console.log(`[prepare-firebase] ${label}...`);
  const res = spawnSync(npmCmd, args, {
    cwd: root,
    stdio: 'inherit',
    shell: isWin,
    env: { ...process.env, ...extraEnv },
  });
  if (res.status !== 0) {
    process.exit(res.status ?? 1);
  }
}

run('Building shared, sdk, api, and web static export', ['run', 'build'], {
  NEXT_STATIC_EXPORT: '1',
});

const fnSharedDir = resolve(root, 'functions/shared-pkg');
const fnApiDistDir = resolve(root, 'functions/api-dist');

rmSync(fnSharedDir, { recursive: true, force: true });
rmSync(fnApiDistDir, { recursive: true, force: true });
mkdirSync(fnSharedDir, { recursive: true });
mkdirSync(fnApiDistDir, { recursive: true });

cpSync(resolve(root, 'packages/shared/package.json'), resolve(fnSharedDir, 'package.json'));
cpSync(resolve(root, 'packages/shared/dist'), resolve(fnSharedDir, 'dist'), { recursive: true });
cpSync(resolve(root, 'apps/api/dist'), fnApiDistDir, { recursive: true });

if (!existsSync(resolve(root, 'apps/web/out/index.html'))) {
  console.error('[prepare-firebase] Missing apps/web/out/index.html after build!');
  process.exit(1);
}

console.log('[prepare-firebase] Static web export and Cloud Functions bundle ready.');
