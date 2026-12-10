import { mkdir, readFile, writeFile } from "node:fs/promises";

const here = (path) => new URL(path, import.meta.url);
const source = await readFile(here("./worker.mjs"), "utf8");
const widget = await readFile(here("./widget.html"), "utf8");
const marker = 'const page = /*__WIDGET__*/ "";';
if (source.split(marker).length !== 2) throw new Error("Missing or duplicated widget build marker");
const bundled = source.replace(marker, () => "const page = " + JSON.stringify(widget) + ";");
await mkdir(here("./dist/server/"), { recursive: true });
await writeFile(here("./dist/server/index.js"), bundled);
