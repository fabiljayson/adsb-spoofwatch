// Records a short dashboard demo GIF: seed 42 sim, one TELEPORT and one
// GHOST_SPAWN injection. Requires the `ui` extra installed, the frontend
// built (web/ -> src/spoofwatch/ui/static), playwright-core, a Chromium
// binary and ffmpeg on PATH.
//
//   node scripts/demo/dashboard_gif.mjs [out.gif]
//
import { chromium } from "../../scripts/a11y/node_modules/playwright-core/index.mjs";
import { spawn } from "node:child_process";
import { mkdirSync, rmSync } from "node:fs";
import { execFileSync } from "node:child_process";

const PORT = 8917;
const OUT = process.argv[2] ?? "docs/assets/dashboard.gif";
const FRAMES = "/tmp/dash_frames";
const SPOOFWATCH = process.env.SPOOFWATCH_BIN ?? "spoofwatch";

rmSync(FRAMES, { recursive: true, force: true });
mkdirSync(FRAMES, { recursive: true });

const server = spawn(
  SPOOFWATCH,
  ["ui", "--port", String(PORT), "--seed", "42", "--aircraft", "12", "--minutes", "10", "--speed", "25"],
  { stdio: "ignore" },
);

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitReady() {
  for (let i = 0; i < 60; i++) {
    try {
      const res = await fetch(`http://127.0.0.1:${PORT}/api/status`);
      if (res.ok) return;
    } catch {
      /* not up yet */
    }
    await sleep(500);
  }
  throw new Error("dashboard did not start");
}

try {
  await waitReady();
  const exe =
    process.env.CHROMIUM_PATH ??
    ["/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/google-chrome"].find((p) => {
      try {
        execFileSync("test", ["-x", p]);
        return true;
      } catch {
        return false;
      }
    });
  const browser = await chromium.launch({
    executablePath: exe,
    args: ["--no-sandbox", "--disable-gpu"],
  });
  const page = await browser.newPage({ viewport: { width: 1440, height: 860 } });
  await page.goto(`http://127.0.0.1:${PORT}/`);
  await page.waitForSelector(".maplibregl-canvas", { timeout: 20000 });
  await sleep(2500); // let tracks populate

  const inject = (type) =>
    page.evaluate(
      (t) =>
        fetch("/api/sim/inject", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ type: t }),
        }),
      type,
    );

  // ~36 frames at ~700 ms; inject teleport mid-way, ghost spawn later.
  for (let i = 0; i < 36; i++) {
    if (i === 8) void inject("TELEPORT");
    if (i === 18) void inject("GHOST_SPAWN");
    await page.screenshot({ path: `${FRAMES}/f${String(i).padStart(3, "0")}.png` });
    await sleep(700);
  }
  await browser.close();
} finally {
  server.kill("SIGTERM");
}

execFileSync("ffmpeg", [
  "-y",
  "-framerate", "3",
  "-i", `${FRAMES}/f%03d.png`,
  "-vf", "scale=1440:-1:flags=lanczos,split[s0][s1];[s0]palettegen[p];[s1][p]paletteuse",
  "-loop", "0",
  OUT,
]);
console.log(`wrote ${OUT}`);
