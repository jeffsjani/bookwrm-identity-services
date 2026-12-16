import { chromium } from "playwright";
import fs from "node:fs";
import path from "node:path";

const inDir = "/tmp/hapi-b82b-captures";
const outDir = "/tmp/hapi-b82b";
fs.mkdirSync(outDir, { recursive: true });
const uri = (file) => `data:image/png;base64,${fs.readFileSync(file).toString("base64")}`;
const screens = ["signin","returning","email","verification","consent","success","account"];
const modes = [["light","desktop"],["light","mobile"],["dark","desktop"],["dark","mobile"]];

const browser = await chromium.launch({ headless:true });
const tiles = [];
for (const [mode,viewport] of modes) {
  for (const screen of screens) {
    const file = path.join(inDir, `${screen}-${mode}-${viewport}.png`);
    if (fs.existsSync(file)) tiles.push(`<section><h3>${screen === "verification" ? "Email verification" : screen[0].toUpperCase()+screen.slice(1)} · ${mode} · ${viewport}</h3><div><img src="${uri(file)}" alt="${screen}"></div></section>`);
  }
}
const html=`<!doctype html><html><head><meta charset="utf-8"><style>*{box-sizing:border-box}body{margin:0;background:#edf5fa;color:#071e49;font-family:Inter,Open Sans,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}.board{width:3600px;padding:48px;background:linear-gradient(135deg,#f8fcff,#edf5fa)}header{height:100px;border-bottom:2px solid #d8e8f5;display:flex;justify-content:space-between;align-items:end;margin-bottom:22px}h1{margin:0;font-size:46px}header p{margin:0 0 10px;color:#334e68;font-size:22px;font-weight:800}.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:14px}section{background:#fff;border:1px solid #d8e8f5;border-radius:14px;padding:10px}section h3{height:50px;margin:0;font-size:16px;display:flex;align-items:center}section div{height:520px;display:grid;place-items:center;background:#eef6fb;border-radius:8px;overflow:hidden}section img{max-width:100%;max-height:100%;object-fit:contain}footer{margin-top:14px;color:#334e68;font-size:16px}</style></head><body><div class="board"><header><h1>One HAPI Blue Wellness · Implemented Route Review</h1><p>Synthetic fixtures · B8.2B</p></header><div class="grid">${tiles.join("")}</div><footer>Actual presentation routes from the default-off feature branch. No production UI or live authentication behavior is changed.</footer></div></body></html>`;
const context=await browser.newContext({viewport:{width:3600,height:2800}});
const page=await context.newPage();
await page.setContent(html,{waitUntil:"load"});
await page.screenshot({path:path.join(outDir,"HAPI-ID-B8.2B-Implemented-Route-Overview.png"),fullPage:true});
await context.close();
await browser.close();
