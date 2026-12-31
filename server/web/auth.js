// If the server needs an API key, ask for it once and remember it in this browser.
const apiKey = localStorage.getItem("tinytuya_api_key");
let askedForKey = false;

if (apiKey) $.ajaxSetup({ headers: { "X-API-Key": apiKey } });

$(document).ajaxError(function(event, xhr) {
    if (xhr.status != 401 || askedForKey) return;
    askedForKey = true; // several requests can fail at once
    const key = prompt((apiKey ? "That API key was not accepted. " : "") + "Enter the API key for this TinyTuya server:");
    if (key) {
        localStorage.setItem("tinytuya_api_key", key.trim());
        location.reload();
    } else {
        $("body").prepend("<p>This server needs an API key. Reload the page to enter it.</p>");
    }
});
