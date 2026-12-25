import { spawn } from 'node:child_process';
import { existsSync, copyFileSync } from 'node:fs';
import { resolve } from 'node:path';

const root = process.cwd();
const envPath = resolve(root, '.env');
const envExamplePath = resolve(root, '.env.example');

if (!existsSync(envPath) && existsSync(envExamplePath)) {
  copyFileSync(envExamplePath, envPath);
  console.log('[AEGIS] Created .env from .env.example');
}

const isWin = process.platform === 'win32';
const npmCmd = isWin ? 'npm.cmd' : 'npm';

function launch(name, args) {
  const proc = spawn(npmCmd, args, {
    cwd: root,
    stdio: 'inherit',
    env: process.env,
    shell: isWin,
  });
  proc.on('exit', (code) => {
    console.log(`[AEGIS] ${name} exited with code ${code}`);
    process.exit(code ?? 0);
  });
  return proc;
}

const api = launch('API', ['run', 'dev:api']);
const web = launch('WEB', ['run', 'dev:web']);

process.on('SIGINT', () => {
  api.kill('SIGINT');
  web.kill('SIGINT');
  process.exit(0);
});
process.on('SIGTERM', () => {
  api.kill('SIGTERM');
  web.kill('SIGTERM');
  process.exit(0);
});
