// Clear both the editable value and the original text node before a history snapshot.
window.addEventListener("pagehide", () => {
    const field = document.getElementById("secret-value");
    if (field) {
        field.value = "";
        field.defaultValue = "";
    }
    const token = document.getElementById("issued-value");
    if (token) token.textContent = "";
});
window.addEventListener("pageshow", event => {
    if (event.persisted) location.replace("/");
});
