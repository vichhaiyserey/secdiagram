"use strict";

const assert = require("node:assert/strict");
const puppeteer = require("/opt/mermaid/node_modules/puppeteer");

async function main() {
  const origin = process.argv[2];
  const browser = await puppeteer.launch({
    args: ["--no-sandbox", "--disable-setuid-sandbox"],
  });
  try {
    const page = await browser.newPage();
    const svg = await page.goto(`${origin}/api/v1/studio/render?format=svg&detail=architecture`);
    assert.equal(svg.status(), 200);
    const headers = svg.headers();
    assert.equal(headers["content-type"], "image/svg+xml");
    assert.equal(headers["x-content-type-options"], "nosniff");
    const policy = headers["content-security-policy"].split(";").map((value) => value.trim());
    assert.ok(policy.includes("sandbox"), "direct SVG must have a restrictive sandbox");
    assert.ok(policy.includes("script-src 'none'"));
    assert.ok(policy.includes("frame-ancestors 'none'"));
    const rendered = await page.evaluate(() => document.documentElement.textContent);
    assert.ok(rendered.includes("Review label"), "rendered diagram must include the renamed function");
    assert.equal(await page.$("label"), null);

    await page.goto(`${origin}/studio`);
    await page.click("#tab-diagram");
    await page.click("#render-svg");
    await page.waitForFunction(() => {
      const preview = document.querySelector("#diagram-preview img");
      return preview?.complete && preview.naturalWidth > 0;
    });
    assert.equal(await page.$("#diagram-preview svg"), null);
  } finally {
    await browser.close();
  }
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
