"""Offline Chromium tests. Run with python -m unittest test_widget from this directory."""

import os
from pathlib import Path
import shutil
import unittest

from playwright.sync_api import expect, sync_playwright


WIDGET_HTML = Path(__file__).with_name("widget.html").read_text(encoding="utf-8")
ORIGIN = "https://fixture.test"
# The simulated host uses the browser's real postMessage transport. It records
# messages and lets each test decide when and whether to acknowledge delivery.
HOST_HTML = """
<!DOCTYPE html><html lang="en"><title>Chat host fixture</title>
<iframe title="REX"></iframe>
<script>
  window.messages = [];
  window.acknowledge = (id, result) => {
    document.querySelector("iframe").contentWindow.postMessage(
      {jsonrpc: "2.0", id, result}, location.origin
    );
  };
  addEventListener("message", event => {
    if (event.origin !== location.origin ||
        event.source !== document.querySelector("iframe").contentWindow) return;
    messages.push(event.data);
    if (event.data.method === "ui/initialize") {
      acknowledge(event.data.id, {
        protocolVersion: "2026-01-26", hostCapabilities: {message: {text: {}}}
      });
    }
  });
</script></html>
"""


class BrowserTerminalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        playwright = sync_playwright().start()
        cls.addClassCleanup(playwright.stop)
        executable = os.environ.get("CHROMIUM_EXECUTABLE") or shutil.which("chromium")
        cls.browser = playwright.chromium.launch(executable_path=executable)
        cls.addClassCleanup(cls.browser.close)

    def setUp(self):
        self.context = self.browser.new_context()
        self.addCleanup(self.context.close)
        self.page = self.context.new_page()
        self.page.set_default_timeout(4000)
        self.page.route("**/*", self.serve_fixture)

    def serve_fixture(self, route):
        pages = {ORIGIN + "/widget": WIDGET_HTML, ORIGIN + "/host": HOST_HTML}
        if route.request.url in pages:
            route.fulfill(content_type="text/html; charset=utf-8", body=pages[route.request.url])
        else:
            route.abort()

    def open_host(self):
        self.page.goto(ORIGIN + "/host")
        self.page.locator("iframe").evaluate("(frame, html) => frame.srcdoc = html", WIDGET_HTML)
        self.page.wait_for_function(
            "messages.some(message => message.method === 'ui/notifications/initialized')"
        )
        return self.page.frame_locator("iframe")

    def submissions(self):
        return self.page.evaluate("messages.filter(message => message.method === 'ui/message')")

    def test_exact_multiline_arithmetic_and_invalid_input(self):
        self.page.goto(ORIGIN + "/widget")
        maths = self.page.get_by_label("Calculation")
        maths.fill("-2.5 + .000001\n9007199254740993.999999 + .000001\n0 − 0.000001")
        self.page.get_by_role("button", name="Calculate").click()
        output = self.page.locator("#result")
        self.assertEqual(output.text_content(), "\n".join([
            "-2.5 + .000001 = -2.499999",
            "9007199254740993.999999 + .000001 = 9007199254740994.000000",
            "0 − 0.000001 = -0.000001",
        ]))
        for invalid in ["0.0000001", "2 * 3", "12.5 +"]:
            with self.subTest(invalid=invalid):
                maths.fill("1 + 2\n" + invalid)
                self.page.get_by_role("button", name="Calculate").click()
                expect(self.page.get_by_role("status")).to_contain_text("Line 2")
                expect(output).to_be_hidden()
                self.assertEqual(output.text_content(), "")

    def test_standalone_previews_and_copies_plain_text(self):
        self.context.grant_permissions(["clipboard-read", "clipboard-write"], origin=ORIGIN)
        self.page.goto(ORIGIN + "/widget")
        self.page.get_by_text("Terminal text", exact=True).click()
        sample = "$ echo example\n  <strong>literal markup</strong> & 2 > 1\n"
        self.page.get_by_label("Paste terminal output").fill(sample)
        self.page.get_by_role("button", name="Preview text").click()
        self.assertEqual(self.page.locator("#result").text_content(), sample)
        self.assertEqual(self.page.locator("#result *").count(), 0)
        expect(self.page.locator("#send")).to_be_hidden()
        self.page.get_by_role("button", name="Copy result").click()
        expect(self.page.get_by_role("status")).to_contain_text("copied")
        self.assertEqual(self.page.evaluate("navigator.clipboard.readText()"), sample)

    def test_file_fingerprint(self):
        self.page.goto(ORIGIN + "/widget")
        self.page.get_by_text("File fingerprint", exact=True).click()
        self.page.get_by_label("Choose a file").set_input_files(
            {"name": "sample.txt", "mimeType": "text/plain", "buffer": b"abc"}
        )
        self.page.get_by_role("button", name="Get fingerprint").click()
        fingerprint = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        expect(self.page.locator("#result")).to_have_text("sample.txt\n3 bytes\nSHA-256 " + fingerprint)

    def test_delivery_requires_click_and_acknowledgement(self):
        widget = self.open_host()
        widget.get_by_label("Calculation").fill("1.000001 - 1")
        widget.get_by_role("button", name="Calculate").click()
        send = widget.get_by_role("button", name="Send to this chat")
        expect(send).to_be_enabled()
        self.assertEqual(self.submissions(), [])
        send.click()
        self.page.wait_for_function("messages.some(message => message.method === 'ui/message')")
        [submission] = self.submissions()
        self.assertEqual(submission["params"], {
            "role": "user", "content": [{"type": "text", "text": "1.000001 - 1 = 0.000001"}]
        })
        expect(widget.locator("#send")).to_be_disabled()
        expect(widget.get_by_role("status")).not_to_contain_text("accepted")
        self.page.evaluate("id => acknowledge(id, {})", submission["id"])
        expect(widget.get_by_role("status")).to_contain_text("accepted")
        expect(widget.locator("#send")).to_be_disabled()

    def test_rejection_and_stale_ack_after_edit(self):
        widget = self.open_host()
        field = widget.get_by_label("Calculation")
        field.fill("5 - 1")
        widget.get_by_role("button", name="Calculate").click()
        widget.get_by_role("button", name="Send to this chat").click()
        self.page.wait_for_function("messages.some(message => message.method === 'ui/message')")
        [first] = self.submissions()
        self.page.evaluate("id => acknowledge(id, {isError: true})", first["id"])
        expect(widget.get_by_role("status")).to_contain_text("unconfirmed")
        widget.get_by_role("button", name="Send to this chat").click()
        self.page.wait_for_function("messages.filter(message => message.method === 'ui/message').length === 2")
        field.fill("7 + 1")
        expect(widget.locator("#result")).to_be_hidden()
        widget.get_by_role("button", name="Calculate").click()
        self.page.evaluate("id => acknowledge(id, {})", self.submissions()[1]["id"])
        expect(widget.get_by_role("button", name="Send to this chat")).to_be_enabled()
        expect(widget.get_by_role("status")).not_to_contain_text("accepted")
        expect(widget.locator("#result")).to_have_text("7 + 1 = 8.000000")
        self.assertEqual(len(self.submissions()), 2)


if __name__ == "__main__":
    unittest.main()
