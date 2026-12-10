# BREX Chat Terminal

Open the BREX Chat Terminal plugin in a ChatGPT conversation and ask **Open BREX Terminal**. Choose a tool, review its result, then select **Send to this chat**. The standalone browser page offers **Copy result**.

| Tool | Input | Result |
| --- | --- | --- |
| Maths | Paste one addition or subtraction per line, with up to six decimal places per number. | `12.500001 - 2.500000` gives `10.000001`. Integer arithmetic preserves every decimal place. |
| Terminal text | Paste output from a command you already ran. | A plain-text preview of the message that will go into the conversation. |
| File fingerprint | Choose a local file within the limit shown on screen. | Its name, byte count and SHA-256 fingerprint. |

The browser handles inputs in memory. Only the result you choose to send goes to the conversation. Closing the page clears its working state.

## Run and check the code

Open `widget.html` in a browser for standalone use. Embedded delivery requires a connected MCP host. The bundled Worker serves the standalone page at `/` and the MCP endpoint at `/mcp`.

```sh
node --test worker.test.mjs widget.test.mjs
node build.mjs
```

The build writes the deployable ES module to `dist/server/index.js`. Browser regression tests use Python Playwright with Chromium. Run `python3 -m unittest discover -p 'test_widget.py'` in this directory.

## Origins

The file check follows the repository's [BREX terminal](https://github.com/bennyellis1982-lang/R.E.X.C.S/blob/7610ec274add19d276c546d87cd2862777be20c7/brex). The calculator takes its six-place convention from [draft PR #32](https://github.com/bennyellis1982-lang/R.E.X.C.S/pull/32). Calculations run independently of ledger records, balances and reports.
