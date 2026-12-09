
const form = document.getElementById("scanForm");
const urlInput = document.getElementById("urlInput");
const scanButton = document.getElementById("scanButton");
const resultContainer = document.getElementById("resultContainer");

function escapeHTML(value) {
    return String(value ?? "").replace(/[&<>"']/g, char => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#039;"
    })[char]);
}

function showResult(data) {
    const verdict = data.verdict || "Unable to verify";

    let color = "warning";

    if (verdict === "Known malicious") {
        color = "danger";
    } else if (verdict === "No known threat") {
        color = "success";
    }

    const ips = Array.isArray(data.ip_addresses)
        ? data.ip_addresses.join(", ")
        : "Unavailable";

    resultContainer.innerHTML = `
        <div class="result-card ${color}">
            <h2>${escapeHTML(verdict)}</h2>

            <p><strong>URL:</strong> ${escapeHTML(data.url)}</p>
            <p><strong>Domain:</strong> ${escapeHTML(data.domain)}</p>

            <hr>

            <p><strong>DNS:</strong> ${escapeHTML(data.dns)}</p>
            <p><strong>IP addresses:</strong> ${escapeHTML(ips)}</p>

            <p><strong>Website reachable:</strong>
                ${data.reachable ? "Yes" : "No"}
            </p>

            <p><strong>HTTP status:</strong>
                ${escapeHTML(data.http_status ?? "Unavailable")}
            </p>

            <p><strong>Google Safe Browsing:</strong>
                ${escapeHTML(data.safe_browsing)}
            </p>

            <p><strong>Known threat found:</strong>
                ${data.threat_found ? "Yes" : "No"}
            </p>

            <hr>

            <p><strong>Experimental ML score:</strong>
                ${data.risk_score == null
                    ? "Unavailable"
                    : escapeHTML(data.risk_score + "%")}
            </p>

            <p class="note">${escapeHTML(data.note || "")}</p>
        </div>
    `;
}

form.addEventListener("submit", async function(event) {
    event.preventDefault();

    const url = urlInput.value.trim();

    if (!url) {
        alert("Please enter a website URL.");
        return;
    }

    scanButton.disabled = true;
    scanButton.textContent = "Scanning...";
    resultContainer.innerHTML = "<p>Checking website...</p>";

    try {
        const response = await fetch("/scan", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ url })
        });

        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(data.error || "Scanning failed.");
        }

        showResult(data);

    } catch (error) {
        resultContainer.innerHTML = `
            <div class="result-card danger">
                <h2>Scan failed</h2>
                <p>${escapeHTML(error.message)}</p>
            </div>
        `;
    } finally {
        scanButton.disabled = false;
        scanButton.textContent = "Scan Website";
    }
});
