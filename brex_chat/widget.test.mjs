import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { readFile } from "node:fs/promises";
import test from "node:test";
import vm from "node:vm";

const html = await readFile(new URL("widget.html", import.meta.url), "utf8");
const [, script] = html.match(/<script>([\s\S]*?)<\/script>/);
const tick = () => new Promise(resolve => setImmediate(resolve));

// The transport and DOM objects are deliberately small test doubles. Execute
// the widget's actual event handlers without a browser, site, or external calls.
function mount(embedded) {
  const elements = new Map();
  function element(id) {
    if (!elements.has(id)) {
      const listeners = new Map();
      elements.set(id, {
        dataset: {}, value: "", hidden: false, disabled: false,
        addEventListener: (type, callback) => listeners.set(type, callback),
        trigger: type => listeners.get(type)?.()
      });
    }
    return elements.get(id);
  }
  const radios = ["maths", "terminal", "file"].map(value => {
    const radio = element("radio-" + value);
    radio.value = value;
    return radio;
  });
  const messages = [];
  const hostOrigin = "https://host.example";
  let onMessage;
  const parent = {postMessage(packet) { messages.push(structuredClone(packet)); }};
  const window = {
    parent, addEventListener(type, listener) { if (type === "message") onMessage = listener; }
  };
  if (!embedded) window.parent = window;
  const document = {
    getElementById: element,
    querySelectorAll() { return radios; }
  };
  vm.runInNewContext(script, {window, document, crypto: webcrypto, setTimeout, clearTimeout});
  function reply(id, result) {
    onMessage({source: parent, origin: hostOrigin, data: {jsonrpc: "2.0", id, result}});
  }
  async function connect() {
    const init = messages.find(message => message.method === "ui/initialize");
    assert.ok(init);
    reply(init.id, {protocolVersion: "2026-01-26", hostCapabilities: {message: {text: {}}}});
    await tick();
    assert.ok(messages.some(message => message.method === "ui/notifications/initialized"));
  }
  function input(id, text) {
    element(id).value = text;
    element(id).trigger("input");
  }
  return {element, messages, connect, reply, input};
}

test("computes exact, signed multiline offsets and clears partial results on invalid input", async () => {
  const {element, input} = mount(false);
  input("maths", "-2.5 + .000001\n9007199254740993.999999 + .000001");
  await element("run").trigger("click");
  assert.equal(element("result").textContent,
    "-2.5 + .000001 = -2.499999\n9007199254740993.999999 + .000001 = 9007199254740994.000000");
  assert.equal(element("send").hidden, true);
  for (const invalid of ["0.0000001", "12 +", "2 * 3"]) {
    input("maths", "1 + 2\n" + invalid);
    await element("run").trigger("click");
    assert.match(element("feedback").textContent, /Line 2/);
    assert.equal(element("result").textContent, "");
  }
});

test("previews literal text and computes the known SHA-256 digest for abc", async () => {
  const {element, input} = mount(false);
  element("radio-terminal").trigger("change");
  const sample = "  <b>literal markup</b>\n";
  input("terminal", sample);
  await element("run").trigger("click");
  assert.equal(element("result").textContent, sample);
  element("radio-file").trigger("change");
  element("file").files = [new File(["abc"], "sample.txt")];
  element("file").trigger("change");
  await element("run").trigger("click");
  assert.equal(element("result").textContent,
    "sample.txt\n3 bytes\nSHA-256 ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
});

test("rejected chat sends can be retried and only the matching acknowledgement marks a result sent", async () => {
  const {element, messages, connect, input, reply} = mount(true);
  const outgoing = () => messages.filter(message => message.method === "ui/message");
  await connect();
  input("maths", "4 - 1");
  await element("run").trigger("click");
  assert.equal(outgoing().length, 0);
  const first = element("send").trigger("click");
  assert.equal(element("send").disabled, true);
  assert.deepEqual(outgoing()[0].params, {
    role: "user", content: [{type: "text", text: "4 - 1 = 3.000000"}]
  });
  reply(outgoing()[0].id, {isError: true});
  await first;
  assert.match(element("feedback").textContent, /unconfirmed/i);
  assert.equal(element("send").disabled, false);
  const retry = element("send").trigger("click");
  reply(outgoing()[0].id, {});
  await tick();
  assert.doesNotMatch(element("feedback").textContent, /accepted/);
  reply(outgoing()[1].id, {});
  await retry;
  assert.match(element("feedback").textContent, /accepted/);
  assert.equal(element("send").disabled, true);
  await element("send").trigger("click");
  assert.equal(outgoing().length, 2);
});

test("editing the input invalidates the outstanding result and acknowledgement", async () => {
  const {element, messages, connect, input, reply} = mount(true);
  await connect();
  input("maths", "4 - 1");
  await element("run").trigger("click");
  const sending = element("send").trigger("click");
  const submission = messages.find(message => message.method === "ui/message");
  input("maths", "5 + 1");
  assert.equal(element("result").textContent, "");
  await element("run").trigger("click");
  reply(submission.id, {});
  await sending;
  assert.equal(element("result").textContent, "5 + 1 = 6.000000");
  assert.doesNotMatch(element("feedback").textContent, /accepted/);
  assert.equal(element("send").disabled, false);
  assert.equal(messages.filter(message => message.method === "ui/message").length, 1);
});
