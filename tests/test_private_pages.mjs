import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

function load(name, context) {
    const file = new URL("../secrets_service/static/" + name, import.meta.url);
    vm.runInNewContext(readFileSync(file, "utf8"), context);
}

test("leaving clears the edited field, its original text and the issued token", () => {
    const listeners = {};
    const field = { value: "edited fixture", defaultValue: "original fixture" };
    const token = { textContent: "issued fixture" };
    const navigations = [];
    load("clear-private.js", {
        window: { addEventListener: (name, fn) => { listeners[name] = fn; } },
        document: { getElementById: id => id === "secret-value" ? field : token },
        location: { replace: url => navigations.push(url) },
    });
    listeners.pagehide();
    assert.equal(field.value, "");
    assert.equal(field.defaultValue, "");
    assert.equal(token.textContent, "");
    listeners.pageshow({ persisted: false });
    assert.deepEqual(navigations, []);
    listeners.pageshow({ persisted: true });
    assert.deepEqual(navigations, ["/"]);
});

test("copy runs on demand and announces success or the manual fallback", async () => {
    let click;
    const button = {
        hidden: true, dataset: { ok: "Copied", fail: "Select manually" },
        addEventListener: (name, fn) => { assert.equal(name, "click"); click = fn; },
    };
    const status = { textContent: "" };
    const token = { textContent: "issued fixture" };
    const fields = { "copy-issued": button, "copy-status": status, "issued-value": token };
    const clipboard = [];
    const context = {
        document: { getElementById: id => fields[id] },
        navigator: { clipboard: { writeText: async value => clipboard.push(value) } },
    };
    load("copy-issued.js", context);
    assert.deepEqual(clipboard, []);
    assert.equal(button.hidden, false);
    await click();
    assert.deepEqual(clipboard, [token.textContent]);
    assert.equal(status.textContent, button.dataset.ok);
    context.navigator.clipboard.writeText = async () => { throw Error(); };
    await click();
    assert.equal(status.textContent, button.dataset.fail);
});
