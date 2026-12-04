"use strict";
const copyButton = document.getElementById("copy-issued");
const issuedValue = document.getElementById("issued-value");
const copyStatus = document.getElementById("copy-status");
if (copyButton && issuedValue && copyStatus && navigator.clipboard) {
    copyButton.hidden = false;
    copyButton.addEventListener("click", async () => {
        try {
            await navigator.clipboard.writeText(issuedValue.textContent);
            copyStatus.textContent = copyButton.dataset.ok;
        } catch {
            copyStatus.textContent = copyButton.dataset.fail;
        }
    });
}
