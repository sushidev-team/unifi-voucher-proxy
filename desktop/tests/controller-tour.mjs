// Start the opt-in loopback simulator before running this capture.
import { strict as assert } from "node:assert";
import { mkdir } from "node:fs/promises";
import { chromium } from "playwright";

const output = process.argv[2] || "target/controller-tour";
await mkdir(output, { recursive: true });
const browser = await chromium.launch({ channel: "chrome" });
try {
  const page = await browser.newPage({ viewport: { width: 940, height: 610 }, deviceScaleFactor: 1.5 });
  page.setDefaultTimeout(5000);
  const base = "http://127.0.0.1:18796";
  await page.route("**/*", route => new URL(route.request().url()).origin === base ? route.continue() : route.abort());
  await page.goto(base + "/setup");
  const steps = ["hotspot", "voucher", "network", "control-plane", "create", "copy", "test", "result"];
  for (const [i, name] of steps.entries()) {
    await page.getByText((i + 1) + " / 8", { exact: true }).waitFor();
    if (i < 2) {
      assert(await page.locator("button").isDisabled());
      for (const option of await page.locator("input:enabled").all()) await option.check();
    }
    assert(await page.locator("button").isEnabled());
    if (name === "result") assert.match(await page.textContent("#code"), /^\d{5}-\d{5}$/);
    assert(await page.evaluate(() => document.querySelector("section").getBoundingClientRect().bottom <= innerHeight));
    await page.mouse.move(0, 0);
    await page.screenshot({path:output + "/" + name + ".png"});
    await page.click("button");
  }
  await page.getByText("1 / 8", {exact:true}).waitFor();
  console.log("8 simulator screens, guest voucher and reset verified");
} finally {
  await browser.close();
}
