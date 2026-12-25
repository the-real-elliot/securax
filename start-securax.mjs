#!/usr/bin/env node
import { spawn, spawnSync } from 'node:child_process';
import { copyFileSync, existsSync } from 'node:fs';
import { networkInterfaces } from 'node:os';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const root = __dirname;

const args = new Set(process.argv.slice(2));
const noOpen = args.has('--no-open');
const forceRebuild = args.has('--rebuild');

const majorNode = Number(process.versions.node.split('.')[0] ?? 0);
if (majorNode < 22) {
  console.error(
    `[SECURAX] Node.js v22+ is required (built-in node:sqlite). Detected v${process.versions.node}.`
  );
  process.exit(1);
}

const isWin = process.platform === 'win32';
const npmCmd = isWin ? 'npm.cmd' : 'npm';

function runStepSync(label, cmd, cmdArgs) {
  console.log(`[SECURAX] ${label}...`);
  const res = spawnSync(cmd, cmdArgs, {
    cwd: root,
    stdio: 'inherit',
    shell: isWin,
  });
  if (res.status !== 0) {
    console.error(`[SECURAX] Failed during "${label}" (exit ${res.status ?? 1}).`);
    process.exit(res.status ?? 1);
  }
}

// 1. Ensure .env exists
const envPath = resolve(root, '.env');
const envExamplePath = resolve(root, '.env.example');
if (!existsSync(envPath) && existsSync(envExamplePath)) {
  copyFileSync(envExamplePath, envPath);
  console.log('[SECURAX] Created .env from .env.example');
}

// 2. Ensure dependencies are installed
if (!existsSync(resolve(root, 'node_modules'))) {
  runStepSync('Installing dependencies (first-time setup)', npmCmd, ['install']);
}

// 3. Ensure production build artifacts exist
const buildOutputs = [
  resolve(root, 'packages/shared/dist/index.js'),
  resolve(root, 'packages/sdk/dist/index.js'),
  resolve(root, 'apps/api/dist/index.js'),
  resolve(root, 'apps/web/.next/BUILD_ID'),
];
if (forceRebuild || buildOutputs.some((p) => !existsSync(p))) {
  runStepSync('Building SECURAX platform packages', npmCmd, ['run', 'build']);
}

async function isReachable(url) {
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(1200) });
    return res.ok;
  } catch {
    return false;
  }
}

async function waitForUrl(url, label, timeoutMs = 45_000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (await isReachable(url)) return;
    await new Promise((r) => setTimeout(r, 350));
  }
  throw new Error(`Timed out waiting for ${label} at ${url}`);
}

function isRfc1918(ip) {
  return (
    /^192\.168\./.test(ip) ||
    /^10\./.test(ip) ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(ip)
  );
}

function getLanAddresses() {
  const addrs = [];
  const nets = networkInterfaces();
  for (const entries of Object.values(nets)) {
    for (const net of entries ?? []) {
      if (
        net.family === 'IPv4' &&
        !net.internal &&
        !net.address.startsWith('169.254.')
      ) {
        addrs.push(net.address);
      }
    }
  }
  return addrs.sort((a, b) => Number(isRfc1918(b)) - Number(isRfc1918(a)));
}

function openBrowser(url) {
  if (noOpen) return;
  try {
    if (process.platform === 'win32') {
      spawn('cmd', ['/c', 'start', '', url], { detached: true, stdio: 'ignore' }).unref();
    } else if (process.platform === 'darwin') {
      spawn('open', [url], { detached: true, stdio: 'ignore' }).unref();
    } else {
      spawn('xdg-open', [url], { detached: true, stdio: 'ignore' }).unref();
    }
  } catch {
    // Non-fatal if headless environment
  }
}

const apiPort = Number(process.env.PORT ?? 4000);
const webPort = Number(process.env.WEB_PORT ?? 3000);

const apiAlreadyUp = await isReachable(`http://127.0.0.1:${apiPort}/health`);
const webAlreadyUp = await isReachable(`http://127.0.0.1:${webPort}/`);

const children = [];

if (!apiAlreadyUp) {
  console.log(`[SECURAX] Starting Central Security API on port ${apiPort}...`);
  const apiProc = spawn(process.execPath, [resolve(root, 'apps/api/dist/index.js')], {
    cwd: root,
    stdio: 'inherit',
    env: { ...process.env, PORT: String(apiPort), HOST: '0.0.0.0' },
  });
  children.push(apiProc);
} else {
  console.log(`[SECURAX] Central Security API already running on port ${apiPort}.`);
}

if (!webAlreadyUp) {
  console.log(`[SECURAX] Starting Web Console on port ${webPort}...`);
  const nextBin = resolve(root, 'node_modules/next/dist/bin/next');
  const webProc = spawn(
    process.execPath,
    [nextBin, 'start', '-p', String(webPort), '-H', '0.0.0.0'],
    {
      cwd: resolve(root, 'apps/web'),
      stdio: 'inherit',
      env: process.env,
    }
  );
  children.push(webProc);
} else {
  console.log(`[SECURAX] Web Console already running on port ${webPort}.`);
}

await waitForUrl(`http://127.0.0.1:${apiPort}/health`, 'SECURAX API');
await waitForUrl(`http://127.0.0.1:${webPort}/`, 'SECURAX Web Console');

const localUrl = `http://localhost:${webPort}`;
const lanUrls = getLanAddresses().map((ip) => `http://${ip}:${webPort}`);

console.log('\n============================================================');
console.log('  SECURAX™ — AUTONOMOUS AI SECURITY ANALYST IS RUNNING');
console.log('============================================================');
console.log(`  Local Console    : ${localUrl}`);
for (const lanUrl of lanUrls) {
  console.log(`  LAN / Mobile URL : ${lanUrl}`);
}
console.log(`  Platform Admin   : ${localUrl}/platform`);
console.log(`  Central API      : http://localhost:${apiPort}/api/v1/`);
console.log('  Press Ctrl+C in this window to stop SECURAX.');
console.log('============================================================\n');

openBrowser(localUrl);

if (children.length === 0) {
  process.exit(0);
}

let stopping = false;
function shutdown(signal) {
  if (stopping) return;
  stopping = true;
  console.log(`\n[SECURAX] Shutting down (${signal})...`);
  for (const child of children) {
    try {
      child.kill('SIGTERM');
    } catch {
      // ignore
    }
  }
  setTimeout(() => process.exit(0), 500);
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));

for (const child of children) {
  child.on('exit', (code) => {
    if (!stopping) {
      console.error(`[SECURAX] Process exited unexpectedly with code ${code ?? 1}`);
      shutdown('CHILD_EXIT');
    }
  });
}
