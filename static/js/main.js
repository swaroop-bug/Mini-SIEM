/**
 * MiniSIEM Dashboard, Evidence Viewer & Triage Operations
 */

document.addEventListener("DOMContentLoaded", () => {
    initSeverityChart();
    highlightThreatKeywords();
    initAutoRefreshState();
});

let autoRefreshTimer = null;

function initAutoRefreshState() {
    const btn = document.getElementById("autoRefreshBtn");
    const label = document.getElementById("autoRefreshLabel");
    if (!btn || !label) return;

    if (localStorage.getItem("minisiem_autorefresh") === "on") {
        label.textContent = "Auto-Refresh: ON (30s)";
        btn.style.borderColor = "#10b981";
        btn.style.color = "#34d399";
        autoRefreshTimer = setTimeout(() => window.location.reload(), 30000);
    }
}

function toggleAutoRefresh() {
    const isOn = localStorage.getItem("minisiem_autorefresh") === "on";
    if (isOn) {
        localStorage.setItem("minisiem_autorefresh", "off");
        if (autoRefreshTimer) clearTimeout(autoRefreshTimer);
        const btn = document.getElementById("autoRefreshBtn");
        const label = document.getElementById("autoRefreshLabel");
        if (label) label.textContent = "Auto-Refresh: OFF";
        if (btn) {
            btn.style.borderColor = "";
            btn.style.color = "";
        }
        showToast("Auto-refresh disabled", "success");
    } else {
        localStorage.setItem("minisiem_autorefresh", "on");
        initAutoRefreshState();
        showToast("Auto-refresh enabled (every 30s)", "success");
    }
}

/**
 * Toast Notification Utility
 */
function showToast(message, type = "success") {
    const container = document.getElementById("toastContainer");
    if (!container) return;

    const toast = document.createElement("div");
    toast.className = `toast toast-${type}`;
    toast.innerHTML = `
        <span>${type === "success" ? "✓" : "⚠"}</span>
        <span>${message}</span>
    `;

    container.appendChild(toast);
    setTimeout(() => {
        toast.style.opacity = "0";
        toast.style.transform = "translateY(10px)";
        toast.style.transition = "all 0.3s ease";
        setTimeout(() => toast.remove(), 300);
    }, 3200);
}

/**
 * Initialize Severity Distribution Chart
 */
function initSeverityChart() {
    const canvas = document.getElementById("severityDonutChart");
    if (!canvas || !window.SEVERITY_DATA) return;

    const data = window.SEVERITY_DATA;
    const values = [
        data.critical || 0,
        data.high || 0,
        data.medium || 0,
        data.low || 0
    ];
    const total = values.reduce((a, b) => a + b, 0);

    if (typeof Chart !== "undefined") {
        const ctx = canvas.getContext("2d");
        new Chart(ctx, {
            type: "doughnut",
            data: {
                labels: ["Critical", "High", "Medium", "Low"],
                datasets: [{
                    data: values,
                    backgroundColor: [
                        "#ef4444", // Critical Red
                        "#f97316", // High Orange
                        "#eab308", // Medium Yellow
                        "#38bdf8"  // Low Blue
                    ],
                    borderColor: "#111726",
                    borderWidth: 2,
                    hoverOffset: 4
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: "70%",
                plugins: {
                    legend: { display: false },
                    tooltip: {
                        backgroundColor: "#0d1320",
                        titleColor: "#f1f5f9",
                        bodyColor: "#94a3b8",
                        borderColor: "#1f2b3e",
                        borderWidth: 1,
                        padding: 10,
                        callbacks: {
                            label: function(context) {
                                const val = context.raw || 0;
                                const pct = total > 0 ? Math.round((val / total) * 100) : 0;
                                return ` ${context.label}: ${val} (${pct}%)`;
                            }
                        }
                    }
                },
                onClick: (evt, activeElements) => {
                    if (activeElements && activeElements.length > 0) {
                        const index = activeElements[0].index;
                        const sevs = ["critical", "high", "medium", "low"];
                        const targetSev = sevs[index];
                        window.location.href = `/?severity=${targetSev}`;
                    }
                }
            }
        });
    } else {
        renderSvgDonutFallback(canvas, values, total);
    }
}

/**
 * Fallback SVG Donut Chart
 */
function renderSvgDonutFallback(canvas, values, total) {
    const parent = canvas.parentElement;
    if (!parent) return;

    const colors = ["#ef4444", "#f97316", "#eab308", "#38bdf8"];
    let accumulatedAngle = 0;

    let svgHtml = `<svg width="170" height="170" viewBox="0 0 42 42" class="donut-svg">
        <circle class="donut-ring" cx="21" cy="21" r="15.91549430918954" fill="transparent" stroke="#1f2b3e" stroke-width="5"></circle>`;

    if (total > 0) {
        values.forEach((val, i) => {
            if (val === 0) return;
            const pct = (val / total) * 100;
            const strokeDash = `${pct} ${100 - pct}`;
            const strokeOffset = 100 - accumulatedAngle + 25;
            svgHtml += `<circle cx="21" cy="21" r="15.91549430918954" fill="transparent" 
                stroke="${colors[i]}" stroke-width="5" stroke-dasharray="${strokeDash}" 
                stroke-dashoffset="${strokeOffset}"></circle>`;
            accumulatedAngle += pct;
        });
    }

    svgHtml += `
        <g class="chart-text">
            <text x="50%" y="48%" dominant-baseline="middle" text-anchor="middle" fill="#f1f5f9" font-size="6" font-weight="700" font-family="sans-serif">${total}</text>
            <text x="50%" y="62%" dominant-baseline="middle" text-anchor="middle" fill="#64748b" font-size="3" font-family="sans-serif">ALERTS</text>
        </g>
    </svg>`;

    canvas.remove();
    parent.innerHTML = svgHtml;
}

/**
 * Highlight Suspicious Forensic Tokens Inside Raw Logs
 */
function highlightThreatKeywords() {
    const elements = document.querySelectorAll(".highlightable-log");
    if (!elements || elements.length === 0) return;

    const escapeHtml = (str) => {
        return str.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
    };

    elements.forEach(el => {
        let text = escapeHtml(el.textContent);

        // SQL Injection highlights
        text = text.replace(/('(?:\s*--|--)|ORDER\s+BY|\bUNION\b|\bSELECT\b|sqlmap\/[\d.]+|%27|\bOR\s+1=1\b)/gi,
            `<span class="hl-sqli">$1</span>`);

        // XSS highlights
        text = text.replace(/(&lt;script.*?&gt;|&lt;\/script&gt;|alert\(|onerror=|onload=|<script.*?>|<\/script>)/gi,
            `<span class="hl-xss">$1</span>`);

        // SSH Auth highlights
        text = text.replace(/(Failed password|Invalid user)/g, `<span class="hl-fail">$1</span>`);
        text = text.replace(/(Accepted password)/g, `<span class="hl-success">$1</span>`);
        text = text.replace(/(for (?:invalid user )?)(root|admin|oracle)(\b)/g, `$1<span class="hl-target">$2</span>$3`);

        el.innerHTML = text;
    });
}

/**
 * Filter raw logs on the Alert Detail page in real-time
 */
function filterRawLogs() {
    const input = document.getElementById("rawLogFilter");
    if (!input) return;

    const query = input.value.toLowerCase().trim();
    const entries = document.querySelectorAll(".raw-log-entry");
    let visibleCount = 0;

    entries.forEach(entry => {
        const rawText = (entry.getAttribute("data-raw") || "").toLowerCase();
        if (!query || rawText.includes(query)) {
            entry.style.display = "";
            visibleCount++;
        } else {
            entry.style.display = "none";
        }
    });

    const countDisplay = document.getElementById("visibleLogCount");
    if (countDisplay) {
        countDisplay.textContent = `${visibleCount} / ${entries.length}`;
    }
}

/**
 * Save Alert Triage Status & Analyst Notes
 */
function saveAlertTriage(event, alertId) {
    event.preventDefault();
    const statusSelect = document.getElementById("alertStatusSelect");
    const notesInput = document.getElementById("analystNotesInput");
    const btn = document.getElementById("btnSaveTriage");
    const feedback = document.getElementById("triageSaveFeedback");

    if (!statusSelect) return;
    const newStatus = statusSelect.value;
    const notes = notesInput ? notesInput.value : "";

    btn.disabled = true;
    btn.textContent = "Saving...";

    fetch(`/api/alerts/${alertId}/status`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: newStatus, notes: notes })
    })
    .then(res => res.json())
    .then(data => {
        btn.disabled = false;
        btn.textContent = "Save Triage State";

        if (data.success) {
            feedback.textContent = "✓ Triage updated";
            feedback.style.color = "#34d399";
            showToast(`Alert #${alertId} triage updated to ${newStatus.toUpperCase()}`, "success");

            // Update hero status badge dynamically
            const heroStatus = document.querySelector(".hero-badges .status-badge");
            if (heroStatus) {
                heroStatus.className = `status-badge status-${newStatus} status-badge-lg`;
                heroStatus.textContent = newStatus.replace("_", " ").toUpperCase();
            }

            setTimeout(() => { feedback.textContent = ""; }, 2500);
        } else {
            feedback.textContent = "⚠ Failed to update: " + (data.error || "Unknown error");
            feedback.style.color = "#f87171";
            showToast("Failed to update triage state", "error");
        }
    })
    .catch(err => {
        btn.disabled = false;
        btn.textContent = "Save Triage State";
        feedback.textContent = "⚠ Network error";
        feedback.style.color = "#f87171";
        showToast("Network error updating triage", "error");
        console.error(err);
    });
}

/**
 * Re-evaluate Detection Rules On-Demand
 */
function runDetectionRules(btn) {
    if (btn) {
        btn.classList.add("spinning");
        btn.disabled = true;
    }

    fetch("/api/detection/run", { method: "POST" })
    .then(res => res.json())
    .then(data => {
        if (data.success) {
            showToast(`Detection complete: ${data.rules_loaded} rules evaluated, ${data.alerts_generated} alerts updated!`, "success");
            setTimeout(() => {
                window.location.reload();
            }, 1200);
        } else {
            showToast("Detection run error: " + (data.error || "Failed"), "error");
            if (btn) {
                btn.classList.remove("spinning");
                btn.disabled = false;
            }
        }
    })
    .catch(err => {
        showToast("Failed to reach detection engine", "error");
        if (btn) {
            btn.classList.remove("spinning");
            btn.disabled = false;
        }
        console.error(err);
    });
}

/**
 * Copy single raw log line
 */
function copySingleLine(btn) {
    const entry = btn.closest(".raw-log-entry");
    if (!entry) return;

    const raw = entry.getAttribute("data-raw");
    if (raw) {
        navigator.clipboard.writeText(raw).then(() => {
            const originalHtml = btn.innerHTML;
            btn.innerHTML = `<span style="color:#34d399;">✓ Copied</span>`;
            setTimeout(() => {
                btn.innerHTML = originalHtml;
            }, 1800);
        }).catch(err => {
            console.error("Failed to copy log line: ", err);
        });
    }
}

/**
 * Copy all raw logs of the alert
 */
function copyAllRawLogs() {
    const btn = document.getElementById("btnCopyAllLogs");
    if (!window.RAW_LOGS || window.RAW_LOGS.length === 0) return;

    const fullText = window.RAW_LOGS.join("\n");
    navigator.clipboard.writeText(fullText).then(() => {
        if (btn) {
            const originalHtml = btn.innerHTML;
            btn.innerHTML = `✓ Copied ${window.RAW_LOGS.length} Logs`;
            setTimeout(() => {
                btn.innerHTML = originalHtml;
            }, 2500);
        }
        showToast(`Copied all ${window.RAW_LOGS.length} raw log records to clipboard`, "success");
    }).catch(err => {
        console.error("Failed to copy all raw logs: ", err);
    });
}
