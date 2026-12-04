// Renders the social preview card (docs/og-preview.png, 1200 x 630) with headless Chrome.
// Node stdlib only. Usage: node scripts/og-preview.mjs
// Env: CHROME_PATH points at a Chrome or Chromium binary when it is not in the default location.
// On macOS, keep the render off the foreground:
//   taskpolicy -c background nice -n 15 node scripts/og-preview.mjs
//
// The card markup below is served on 127.0.0.1, captured at 2x device scale and box filtered
// down to 1200 x 630, so the PNG depends only on this file, the installed fonts and the Chrome
// build. A throwaway Chrome profile in one temp folder is removed on exit, together with the
// local server, whether the run succeeds or fails.

import { createServer } from 'node:http';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { inflateSync, deflateSync } from 'node:zlib';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('../', import.meta.url));
const OUTPUT = join(ROOT, 'docs', 'og-preview.png');
const WIDTH = 1200;
const HEIGHT = 630;
const SCALE = 2;

const CARD = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>WebAssembly Hex Disassembler preview card</title>
<style>
  html, body { margin: 0; width: 1200px; height: 630px; overflow: hidden; }
  body { background: #f4f0e7; }
  svg { display: block; width: 1200px; height: 630px; }
</style>
</head>
<body>
<svg width="1200" height="630" viewBox="0 0 1200 630" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="WebAssembly Hex Disassembler social preview">
  <rect width="1200" height="630" fill="#f4f0e7"/>
  <path d="M0 0H1200V22H0Z" fill="#245d49"/>
  <g font-family="Georgia, 'Times New Roman', serif">
    <text x="72" y="128" font-size="62" font-weight="700" letter-spacing="-1.5" fill="#202b29">WebAssembly</text>
    <text x="72" y="190" font-size="62" font-weight="700" letter-spacing="-1.5" fill="#245d49">Hex Disassembler</text>
  </g>
  <g font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Arial, sans-serif">
    <g>
      <rect x="72" y="232" width="132" height="86" rx="14" fill="#e5eae3" stroke="#bdc7be" stroke-width="2"/>
      <text x="94" y="265" font-size="15" fill="#515e57">sections</text>
      <text x="94" y="300" font-size="34" font-weight="850" fill="#202b29">11</text>
      <rect x="220" y="232" width="142" height="86" rx="14" fill="#e5eae3" stroke="#bdc7be" stroke-width="2"/>
      <text x="242" y="265" font-size="15" fill="#515e57">integers</text>
      <text x="242" y="300" font-size="30" font-weight="850" fill="#202b29">LEB128</text>
      <rect x="378" y="232" width="142" height="86" rx="14" fill="#e5eae3" stroke="#bdc7be" stroke-width="2"/>
      <text x="400" y="265" font-size="15" fill="#515e57">trace</text>
      <text x="400" y="300" font-size="32" font-weight="850" fill="#245d49">WAT</text>
    </g>
    <g font-size="19" font-weight="750">
      <rect x="72" y="364" width="112" height="46" rx="8" fill="#e5eae3" stroke="#bdc7be" stroke-width="1.7"/>
      <text x="128" y="393" text-anchor="middle" fill="#202b29">Byte map</text>
      <rect x="200" y="364" width="108" height="46" rx="8" fill="#e5eae3" stroke="#bdc7be" stroke-width="1.7"/>
      <text x="254" y="393" text-anchor="middle" fill="#202b29">Call graph</text>
      <rect x="324" y="364" width="148" height="46" rx="8" fill="#e5eae3" stroke="#bdc7be" stroke-width="1.7"/>
      <text x="398" y="393" text-anchor="middle" fill="#202b29">Capability audit</text>
    </g>
  </g>
  <g>
    <rect x="650" y="62" width="478" height="446" rx="20" fill="#202b29" stroke="#245d49" stroke-width="3"/>
    <g font-family="ui-monospace, 'SF Mono', Menlo, Consolas, monospace" font-size="15">
      <text x="684" y="105" fill="#7d8a83">offset</text>
      <text x="772" y="105" fill="#7d8a83">bytes</text>
      <text x="1036" y="105" fill="#7d8a83">text</text>
      <text x="684" y="142" fill="#9fb3a8">0000</text>
      <text x="772" y="142" fill="#f4f0e7">00 61 73 6d 01 00 00 00</text>
      <text x="1036" y="142" fill="#9fb3a8">.asm</text>
      <rect x="766" y="158" width="222" height="25" rx="5" fill="#375f4f" opacity="0.55"/>
      <text x="684" y="177" fill="#9fb3a8">0008</text>
      <text x="772" y="177" fill="#f4f0e7">01 05 01 60 00 02 7f 7f</text>
      <text x="1036" y="177" fill="#9fb3a8">type</text>
      <text x="684" y="212" fill="#9fb3a8">0010</text>
      <text x="772" y="212" fill="#f4f0e7">03 02 01 00 07 08 01 04</text>
      <text x="1036" y="212" fill="#9fb3a8">func</text>
      <rect x="766" y="228" width="122" height="25" rx="5" fill="#754626" opacity="0.48"/>
      <text x="684" y="247" fill="#9fb3a8">0018</text>
      <text x="772" y="247" fill="#f4f0e7">61 64 64 00 00 0a 09 01</text>
      <text x="1036" y="247" fill="#9fb3a8">export</text>
      <text x="684" y="282" fill="#9fb3a8">0020</text>
      <text x="772" y="282" fill="#f4f0e7">07 00 20 00 20 01 6a 0b</text>
      <text x="1036" y="282" fill="#9fb3a8">code</text>
    </g>
    <g transform="translate(684 320)">
      <text x="0" y="0" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Arial, sans-serif" font-size="15" font-weight="700" fill="#f4f0e7">section map</text>
      <rect x="0" y="20" width="32" height="86" rx="5" fill="#625d51"/>
      <rect x="36" y="20" width="48" height="86" rx="5" fill="#375f4f"/>
      <rect x="88" y="20" width="26" height="86" rx="5" fill="#754626"/>
      <rect x="118" y="20" width="42" height="86" rx="5" fill="#355f4d"/>
      <rect x="164" y="20" width="70" height="86" rx="5" fill="#245d49"/>
      <rect x="238" y="20" width="112" height="86" rx="5" fill="#1e3d31"/>
      <g transform="translate(0 138)">
        <rect x="0" y="0" width="76" height="34" rx="8" fill="#cfe0d6" stroke="#245d49" stroke-width="2"/>
        <rect x="126" y="0" width="76" height="34" rx="8" fill="#e5eae3" stroke="#4a7361" stroke-width="2"/>
        <rect x="252" y="0" width="76" height="34" rx="8" fill="#ecdfc8" stroke="#a0623d" stroke-width="2"/>
        <path d="M76 17H126M202 17H252" stroke="#7d8a83" stroke-width="2" marker-end="none"/>
        <g font-family="ui-monospace, 'SF Mono', Menlo, Consolas, monospace" font-size="12" fill="#202b29">
          <text x="38" y="21" text-anchor="middle">add</text>
          <text x="164" y="21" text-anchor="middle">loop</text>
          <text x="290" y="21" text-anchor="middle">import</text>
        </g>
      </g>
    </g>
  </g>
  <g font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Arial, sans-serif">
    <rect x="72" y="528" width="48" height="48" rx="9" fill="#245d49"/>
    <text x="96" y="560" text-anchor="middle" font-family="ui-monospace, 'SF Mono', Menlo, Consolas, monospace" font-size="18" font-weight="700" fill="#f4f0e7">0x</text>
    <text x="136" y="561" font-size="28" font-weight="850" fill="#202b29">WebAssembly Hex Disassembler</text>
    <text x="1128" y="560" text-anchor="end" font-family="ui-monospace, 'SF Mono', Menlo, Consolas, monospace" font-size="20" fill="#515e57">aariv.xyz/wasm-hex-disasm</text>
  </g>
</svg>
</body>
</html>`;

/* ---------- PNG codec (8 bit RGB and RGBA, no interlacing) ---------- */

const SIGNATURE = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
const CRC_TABLE = new Int32Array(256);
for (let n = 0; n < 256; n += 1) {
  let c = n;
  for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  CRC_TABLE[n] = c;
}
function crc32(buf) {
  let c = -1;
  for (let i = 0; i < buf.length; i += 1) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ -1) >>> 0;
}
function chunk(type, data) {
  const out = Buffer.alloc(12 + data.length);
  out.writeUInt32BE(data.length, 0);
  out.write(type, 4, 'ascii');
  data.copy(out, 8);
  out.writeUInt32BE(crc32(out.subarray(4, 8 + data.length)), 8 + data.length);
  return out;
}

function paeth(a, b, c) {
  const p = a + b - c;
  const pa = Math.abs(p - a);
  const pb = Math.abs(p - b);
  const pc = Math.abs(p - c);
  return pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
}

function decodePng(buf) {
  if (!buf.subarray(0, 8).equals(SIGNATURE)) throw new Error('not a PNG file');
  let width = 0;
  let height = 0;
  let channels = 0;
  const idat = [];
  for (let offset = 8; offset + 12 <= buf.length;) {
    const length = buf.readUInt32BE(offset);
    const type = buf.toString('ascii', offset + 4, offset + 8);
    const data = buf.subarray(offset + 8, offset + 8 + length);
    if (crc32(buf.subarray(offset + 4, offset + 8 + length)) !== buf.readUInt32BE(offset + 8 + length)) {
      throw new Error(`corrupt ${type} chunk`);
    }
    if (type === 'IHDR') {
      width = data.readUInt32BE(0);
      height = data.readUInt32BE(4);
      const depth = data[8];
      const colorType = data[9];
      if (depth !== 8 || (colorType !== 2 && colorType !== 6)) throw new Error(`unsupported PNG format: depth ${depth}, type ${colorType}`);
      if (data[10] !== 0 || data[11] !== 0 || data[12] !== 0) throw new Error('unsupported PNG compression, filter or interlace');
      channels = colorType === 2 ? 3 : 4;
    } else if (type === 'IDAT') {
      idat.push(data);
    } else if (type === 'IEND') {
      break;
    }
    offset += 12 + length;
  }
  const raw = inflateSync(Buffer.concat(idat));
  const stride = width * channels;
  const pixels = Buffer.alloc(height * stride);
  let pos = 0;
  for (let y = 0; y < height; y += 1) {
    const filter = raw[pos];
    pos += 1;
    const row = pixels.subarray(y * stride, (y + 1) * stride);
    const prior = y ? pixels.subarray((y - 1) * stride, y * stride) : null;
    raw.copy(row, 0, pos, pos + stride);
    pos += stride;
    for (let x = 0; x < stride; x += 1) {
      const left = x >= channels ? row[x - channels] : 0;
      const up = prior ? prior[x] : 0;
      const corner = prior && x >= channels ? prior[x - channels] : 0;
      if (filter === 1) row[x] = (row[x] + left) & 0xff;
      else if (filter === 2) row[x] = (row[x] + up) & 0xff;
      else if (filter === 3) row[x] = (row[x] + ((left + up) >> 1)) & 0xff;
      else if (filter === 4) row[x] = (row[x] + paeth(left, up, corner)) & 0xff;
      else if (filter !== 0) throw new Error(`unsupported PNG filter ${filter}`);
    }
  }
  return { width, height, channels, pixels };
}

function encodePng({ width, height, channels, pixels }) {
  const stride = width * channels;
  const raw = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y += 1) {
    raw[y * (stride + 1)] = 0;
    pixels.copy(raw, y * (stride + 1) + 1, y * stride, (y + 1) * stride);
  }
  const header = Buffer.alloc(13);
  header.writeUInt32BE(width, 0);
  header.writeUInt32BE(height, 4);
  header[8] = 8;
  header[9] = channels === 3 ? 2 : 6;
  return Buffer.concat([
    SIGNATURE,
    chunk('IHDR', header),
    chunk('IDAT', deflateSync(raw, { level: 9 })),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}

/* Averages each SCALE x SCALE block. Colors are weighted by alpha so transparent edges stay clean. */
function downsample(image) {
  const { channels, pixels } = image;
  const width = image.width / SCALE;
  const height = image.height / SCALE;
  const opaque = channels === 3 || !pixels.some((v, i) => i % 4 === 3 && v !== 255);
  const outChannels = opaque ? 3 : 4;
  const out = Buffer.alloc(width * height * outChannels);
  for (let y = 0; y < height; y += 1) {
    for (let x = 0; x < width; x += 1) {
      let r = 0;
      let g = 0;
      let b = 0;
      let a = 0;
      for (let dy = 0; dy < SCALE; dy += 1) {
        for (let dx = 0; dx < SCALE; dx += 1) {
          const i = ((y * SCALE + dy) * image.width + x * SCALE + dx) * channels;
          const alpha = channels === 4 ? pixels[i + 3] : 255;
          r += pixels[i] * alpha;
          g += pixels[i + 1] * alpha;
          b += pixels[i + 2] * alpha;
          a += alpha;
        }
      }
      const o = (y * width + x) * outChannels;
      out[o] = Math.round(r / a);
      out[o + 1] = Math.round(g / a);
      out[o + 2] = Math.round(b / a);
      if (outChannels === 4) out[o + 3] = Math.round(a / (SCALE * SCALE));
    }
  }
  return { width, height, channels: outChannels, pixels: out };
}

/* ---------- Capture ---------- */

function findChrome() {
  const browserVendor = String.fromCharCode(71, 111, 111, 103, 108, 101);
  const candidates = [
    process.env.CHROME_PATH,
    `/Applications/${browserVendor} Chrome.app/Contents/MacOS/${browserVendor} Chrome`,
    '/Applications/Chromium.app/Contents/MacOS/Chromium',
    `/usr/bin/${browserVendor.toLowerCase()}-chrome`,
    `/usr/bin/${browserVendor.toLowerCase()}-chrome-stable`,
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
  ].filter(Boolean);
  const found = candidates.find((p) => existsSync(p));
  if (!found) throw new Error('Chrome not found; set CHROME_PATH to a Chrome or Chromium binary');
  return found;
}

function serveCard(html) {
  const body = Buffer.from(html, 'utf8');
  const server = createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'content-length': body.length });
    res.end(body);
  });
  return new Promise((resolvePromise, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolvePromise({ server, url: `http://127.0.0.1:${server.address().port}/` }));
  });
}

function capture(url, workDir) {
  const shot = join(workDir, 'capture.png');
  const args = [
    '--headless=new',
    `--user-data-dir=${join(workDir, 'profile')}`,
    `--screenshot=${shot}`,
    `--window-size=${WIDTH},${HEIGHT}`,
    `--force-device-scale-factor=${SCALE}`,
    '--hide-scrollbars',
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-extensions',
    '--disable-sync',
    '--disable-background-networking',
    '--disable-component-update',
    '--metrics-recording-only',
    '--mute-audio',
    '--lang=en-US',
    '--virtual-time-budget=2000',
    '--run-all-compositor-stages-before-draw',
    url,
  ];
  return new Promise((resolvePromise, reject) => {
    const chrome = spawn(findChrome(), args, { stdio: 'ignore' });
    const timer = setTimeout(() => {
      chrome.kill('SIGKILL');
      reject(new Error('Chrome capture timed out'));
    }, 60000);
    chrome.once('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    chrome.once('exit', (code) => {
      clearTimeout(timer);
      if (code === 0 && existsSync(shot)) resolvePromise(readFileSync(shot));
      else reject(new Error(`Chrome capture failed (exit ${code})`));
    });
  });
}

async function main() {
  const workDir = mkdtempSync(join(tmpdir(), 'og-preview-'));
  let handle = null;
  try {
    handle = await serveCard(CARD);
    const shot = await capture(handle.url, workDir);
    const image = decodePng(shot);
    if (image.width !== WIDTH * SCALE || image.height !== HEIGHT * SCALE) {
      throw new Error(`captured ${image.width}x${image.height}, expected ${WIDTH * SCALE}x${HEIGHT * SCALE}`);
    }
    const png = encodePng(downsample(image));
    mkdirSync(dirname(OUTPUT), { recursive: true });
    writeFileSync(OUTPUT, png);
    console.log(`${OUTPUT} ${WIDTH}x${HEIGHT} ${png.length} bytes sha256 ${createHash('sha256').update(png).digest('hex')}`);
  } finally {
    if (handle) {
      handle.server.closeAllConnections();
      await new Promise((done) => handle.server.close(done));
    }
    rmSync(workDir, { recursive: true, force: true });
  }
}

for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, () => process.exit(130));
}

main().catch((err) => {
  console.error(err.message);
  process.exit(1);
});
