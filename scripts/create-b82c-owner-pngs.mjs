import { chromium } from "/tmp/hapi-b82c-deps/node_modules/playwright/index.mjs";
import fs from "node:fs";
import path from "node:path";

const inDir = "/tmp/hapi-b8-2a-foundation/docs/design/B8.2B/review/screenshots";
const outDir = "/tmp/hapi-b82c-staging-candidate/docs/design/B8.2C/review";
fs.mkdirSync(outDir, { recursive: true });
const uri = file => `data:image/png;base64,${fs.readFileSync(file).toString("base64")}`;

const browser = await chromium.launch({ headless: true });
async function render(html, file, width, height) {
  const context = await browser.newContext({ viewport: { width, height } });
  const page = await context.newPage();
  await page.setContent(html, { waitUntil: "load" });
  await page.screenshot({ path: file, fullPage: true });
  await context.close();
}

function tile(file, label) {
  return `<section><h3>${label}</h3><div class="shot"><img src="${uri(file)}" alt="${label}"></div></section>`;
}

const individual = [
  ["01-HAPI-ID-Mobile-Light.png","light","mobile","signin",390,844],
  ["02-HAPI-ID-Mobile-Midnight.png","dark","mobile","signin",390,844],
  ["03-HAPI-ID-Desktop-Light.png","light","desktop","signin",1440,900],
  ["04-HAPI-ID-Desktop-Midnight.png","dark","desktop","signin",1440,900],
];
for (const [name,mode,viewport,screen,width,height] of individual) {
  const file=path.join(inDir,`${screen}-${mode}-${viewport}.png`);
  const html=`<!doctype html><html><head><meta charset="utf-8"><style>*{box-sizing:border-box}body{margin:0;background:#edf5fa;font-family:Inter,Open Sans,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}.board{width:${width}px;height:${height}px;display:grid;place-items:center;padding:${width===390?20:44}px}.shot{width:100%;height:100%;display:grid;place-items:center;background:white;border:1px solid #d8e8f5;border-radius:16px;overflow:hidden}.shot img{max-width:100%;max-height:100%;object-fit:contain}</style></head><body><div class="board"><div class="shot"><img src="${uri(file)}"></div></div></body></html>`;
  await render(html,path.join(outDir,name),width,height);
}

const four = [
  ["01-HAPI-ID-Mobile-Light.png","light","mobile"],
  ["02-HAPI-ID-Mobile-Midnight.png","dark","mobile"],
  ["03-HAPI-ID-Light-Desktop-Sign-In.png","light","desktop"],
  ["04-HAPI-ID-Dark-Desktop-Sign-In.png","dark","desktop"],
];
const map = {
  "light-mobile": ["signin","returning","email","verification","consent","success","account"],
  "dark-mobile": ["signin","returning","email","verification","consent","success","account"],
  "light-desktop": ["signin","returning","email","verification","consent","success","account"],
  "dark-desktop": ["signin","returning","email","verification","consent","success","account"],
};
for (const [name,mode,viewport] of four) {
  let fileName=name;
  if (name==="03-HAPI-ID-Light-Desktop-Sign-In.png") fileName=name;
  if (name==="04-HAPI-ID-Dark-Desktop-Sign-In.png") fileName=name;
  void fileName;
}

const journeyTiles=(mode,viewport)=>{
  return map[`${mode}-${viewport}`].map(screen=>{
    const file=path.join(inDir,`${screen}-${mode}-${viewport}.png`);
    const label=screen==="verification"?"OTP verification":screen[0].toUpperCase()+screen.slice(1);
    return tile(file,label);
  }).join("");
};
const journeyNames=[
  ["light","mobile",390,844],
  ["dark","mobile",390,844],
  ["light","desktop",1440,900],
  ["dark","desktop",1440,900],
];
for (const [mode,viewport,width,height] of journeyNames) {
  const name=viewport==="mobile"
    ? (mode==="light"?"01-HAPI-ID-Mobile-Light.png":"02-HAPI-ID-Mobile-Midnight.png")
    : (mode==="light"?"03-HAPI-ID-Light-Desktop-Sign-In.png":"04-HAPI-ID-Dark-Desktop-Sign-In.png");
  const tiles=journeyTiles(mode,viewport);
  const html=`<!doctype html><html><head><meta charset="utf-8"><style>*{box-sizing:border-box}body{margin:0;background:#edf5fa;font-family:Inter,Open Sans,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}.board{width:${viewport==="desktop"?2400:1000}px;padding:24px}.grid{display:grid;grid-template-columns:${viewport==="desktop"? "repeat(4,1fr)" : "repeat(2,1fr)" };gap:10px}section{background:#fff;border:1px solid #d8e8f5;border-radius:10px;padding:8px}section h3{height:34px;margin:0;font-size:14px}.shot{height:${viewport==="desktop"?430:330}px;display:grid;place-items:center;overflow:hidden;border-radius:8px;background:#eef6fb}.shot img{max-width:100%;max-height:100%;object-fit:contain}</style></head><body><div class="board"><div class="grid">${tiles}</div></div></body></html>`;
  await render(html,path.join(outDir,name),viewport==="desktop"?2400:1000,viewport==="desktop"?1000:1100);
}

const errorTiles=[
 ["email-light-mobile","Email error / recovery"],
 ["verification-light-mobile","Incorrect OTP"],
 ["consent-light-mobile","Consent cancellation"],
 ["account-light-mobile","Session unavailable"],
].map(([key,label])=>{
  const file=path.join(inDir,`${key==="email-light-mobile"?"email-light-mobile":key==="verification-light-mobile"?"verification-light-mobile":key==="consent-light-mobile"?"consent-light-mobile":"account-light-mobile"}.png`);
  return tile(file,label);
}).join("");
const errorHtml=`<!doctype html><html><head><meta charset="utf-8"><style>*{box-sizing:border-box}body{margin:0;background:#edf5fa;font-family:Inter,Open Sans,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}.board{width:1800px;padding:36px}.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:14px}section{background:#fff;border:1px solid #d8e8f5;border-radius:12px;padding:10px}section h3{height:42px;margin:0;font-size:16px}.shot{height:760px;display:grid;place-items:center;overflow:hidden;background:#eef6fb;border-radius:8px}.shot img{max-width:100%;max-height:100%;object-fit:contain}</style></head><body><div class="board"><div class="grid">${errorTiles}</div></div></body></html>`;
await render(errorHtml,path.join(outDir,"05-HAPI-ID-Errors-Cancellation-Recovery.png"),1800,900);

await browser.close();
