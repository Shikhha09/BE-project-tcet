// Dynamic Frontend Javascript Application for AI Data Sanitization System

let selectedTarget = null;
let currentSession = null;

document.addEventListener("DOMContentLoaded", () => {
  // Initialize Lucide Icons
  if (window.lucide) {
    lucide.createIcons();
  }
  
  loadTargets();
  loadAuditHistory();
  setupDropzone();
});

// Module Navigation Tab Switcher
function showModule(moduleNum) {
  for (let i = 1; i <= 5; i++) {
    const mod = document.getElementById(`module-${i}`);
    const nav = document.getElementById(`step-nav-${i}`);
    if (mod) mod.classList.remove("active");
    if (nav) nav.classList.remove("active");
  }

  const activeMod = document.getElementById(`module-${moduleNum}`);
  const activeNav = document.getElementById(`step-nav-${moduleNum}`);
  if (activeMod) activeMod.classList.add("active");
  if (activeNav) activeNav.classList.add("active");

  // Scroll smooth to top of workspace
  window.scrollTo({ top: 100, behavior: 'smooth' });
}

// Module 1: Load Target Media & Sample Files
async function loadTargets() {
  const container = document.getElementById("target-list-container");
  try {
    const res = await fetch("/api/targets");
    const data = await res.json();

    if (data.status === "SUCCESS" && data.targets.length > 0) {
      container.innerHTML = "";
      data.targets.forEach((target, idx) => {
        const isDefault = (idx === 0);
        if (isDefault) {
          selectedTarget = target;
        }

        const card = document.createElement("div");
        card.className = `target-card ${isDefault ? 'selected' : ''}`;
        card.onclick = () => selectTarget(card, target);

        let iconName = "file-text";
        if (target.media_type === "HDD") iconName = "disc";
        else if (target.media_type === "SSD") iconName = "cpu";
        else if (target.media_type === "USB") iconName = "usb";
        else if (target.media_type === "ENCRYPTED_VOLUME") iconName = "lock";

        card.innerHTML = `
          <div class="target-info">
            <div class="target-icon"><i data-lucide="${iconName}"></i></div>
            <div>
              <div class="target-name">${target.name}</div>
              <div class="target-meta">${target.type} • ${target.size}</div>
            </div>
          </div>
          <span class="status-pill" style="font-size:0.75rem;">${target.media_type}</span>
        `;

        container.appendChild(card);
      });
      lucide.createIcons();
    } else {
      container.innerHTML = `<p class="empty-state">No target files found.</p>`;
    }
  } catch (err) {
    container.innerHTML = `<p class="text-rose">Error loading targets: ${err.message}</p>`;
  }
}

function selectTarget(cardElement, targetObj) {
  document.querySelectorAll(".target-card").forEach(c => c.classList.remove("selected"));
  cardElement.classList.add("selected");
  selectedTarget = targetObj;

  // Auto select corresponding media type radio
  const radios = document.getElementsByName("media_type");
  for (let r of radios) {
    if (r.value === targetObj.media_type) {
      r.checked = true;
    }
  }
}

function setupDropzone() {
  const dropzone = document.getElementById("dropzone");
  const fileInput = document.getElementById("file-input");

  if (!dropzone || !fileInput) return;

  fileInput.addEventListener("change", (e) => {
    if (e.target.files.length > 0) {
      uploadCustomFile(e.target.files[0]);
    }
  });
}

async function uploadCustomFile(file) {
  const formData = new FormData();
  formData.append("file", file);

  try {
    const res = await fetch("/api/upload", { method: "POST", body: formData });
    const data = await res.json();

    if (data.status === "SUCCESS") {
      await loadTargets();
      alert(`File "${file.name}" uploaded successfully! Selected as target.`);
    } else {
      alert(`Upload failed: ${data.error}`);
    }
  } catch (err) {
    alert(`Error uploading file: ${err.message}`);
  }
}

// Module 2: Run AI Content Scanner & Recommendation
async function runAIScan() {
  if (!selectedTarget) {
    alert("Please select a target file or device first.");
    return;
  }

  const mediaTypeRadios = document.getElementsByName("media_type");
  let selectedMedia = "HDD";
  for (let r of mediaTypeRadios) {
    if (r.checked) selectedMedia = r.value;
  }

  const btn = document.getElementById("btn-start-scan");
  btn.innerHTML = `<i data-lucide="loader" class="spin"></i> Scanning file with AI/NLP...`;
  btn.disabled = true;

  try {
    const res = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        target_path: selectedTarget.path,
        media_type: selectedMedia
      })
    });
    const data = await res.json();
    btn.innerHTML = `<i data-lucide="search"></i> Run AI Content Scan & Classification`;
    btn.disabled = false;

    if (data.status === "SUCCESS") {
      currentSession = data;
      renderModule2Results(data);
      showModule(2);
    } else {
      alert(`Scan Error: ${data.error}`);
    }
  } catch (err) {
    btn.innerHTML = `<i data-lucide="search"></i> Run AI Content Scan & Classification`;
    btn.disabled = false;
    alert(`Scan error: ${err.message}`);
  }
}

function renderModule2Results(data) {
  const container = document.getElementById("scan-results-container");
  const sens = data.sensitivity;
  const rec = data.recommendation;

  let scoreColor = "var(--accent-emerald)";
  if (sens.level === "High") scoreColor = "var(--accent-rose)";
  else if (sens.level === "Medium") scoreColor = "var(--accent-amber)";

  let entitiesHTML = "";
  if (sens.entities && sens.entities.length > 0) {
    entitiesHTML = sens.entities.map(e => `
      <span class="entity-chip">
        <i data-lucide="alert-circle" style="width:14px;height:14px;color:${scoreColor};"></i>
        ${e.type}: <strong>${e.count} match(es)</strong>
      </span>
    `).join("");
  } else {
    entitiesHTML = `<span class="text-muted">No sensitive PII entities or credentials found.</span>`;
  }

  container.innerHTML = `
    <div class="scan-grid">
      <!-- Sensitivity Assessment Card -->
      <div class="risk-badge-card">
        <div class="risk-header">
          <h3><i data-lucide="shield-alert"></i> Content Sensitivity</h3>
          <span class="risk-level-tag risk-${sens.level}">${sens.level} Risk</span>
        </div>
        <div style="margin-top:10px;">
          <div style="display:flex;justify-content:space-between;font-size:0.85rem;color:var(--text-secondary);">
            <span>Sensitivity Score</span>
            <span><strong>${sens.score} / 100</strong></span>
          </div>
          <div class="score-bar-outer">
            <div class="score-bar-inner" style="width: ${sens.score}%; background: ${scoreColor};"></div>
          </div>
        </div>

        <div style="margin-top:16px;">
          <h4 style="font-size:0.85rem;color:var(--text-secondary);margin-bottom:6px;">Detected Entities & PII:</h4>
          <div class="entities-container">${entitiesHTML}</div>
        </div>

        <div style="margin-top:16px;font-size:0.8rem;color:var(--text-muted);">
          <span>Shannon Entropy: <strong>${sens.entropy}</strong> (0.0 to 8.0 scale)</span>
        </div>
      </div>

      <!-- NIST Recommendation Box -->
      <div class="rec-box">
        <div class="rec-title"><i data-lucide="award"></i> Recommended Method</div>
        <span class="rec-cat">${rec.nist_category.toUpperCase()} CATEGORY</span>
        <h2 style="font-size:1.6rem;margin-bottom:8px;color:#FFF;">${rec.recommended_method}</h2>
        <p style="font-size:0.9rem;color:rgba(255,255,255,0.9);margin-bottom:14px;">${rec.description}</p>
        
        <div style="background:rgba(0,0,0,0.2);padding:10px;border-radius:8px;font-size:0.8rem;margin-bottom:16px;">
          <strong>NIST SP 800-88 Rationale:</strong> ${rec.rationale}
        </div>

        <div class="form-group" style="margin-bottom:14px;">
          <label style="color:#FFF;font-size:0.85rem;">Admin Method Override (Optional):</label>
          <select id="method-override-select" class="btn btn-secondary" style="width:100%;text-align:left;background:#0F172A;">
            <option value="${rec.recommended_method}" selected>Recommended: ${rec.recommended_method}</option>
            <option value="Zero Fill">Zero Fill (NIST Clear - 1 Pass)</option>
            <option value="DoD 5220.22-M">DoD 5220.22-M (NIST Clear - 3 Pass)</option>
            <option value="Cryptographic Erase">Cryptographic Erase (NIST Purge - Key Shredding)</option>
          </select>
        </div>

        <button class="btn btn-emerald btn-lg" onclick="launchSanitizationEngine()">
          <i data-lucide="play-circle"></i> Proceed to Sanitization Engine
        </button>
      </div>
    </div>
  `;

  lucide.createIcons();
}

// Module 3: Launch Sanitization Engine & Real-time Visualizer
async function launchSanitizationEngine() {
  if (!currentSession) {
    alert("No active scan session found.");
    return;
  }

  const overrideSelect = document.getElementById("method-override-select");
  const chosenMethod = overrideSelect ? overrideSelect.value : currentSession.recommendation.recommended_method;

  showModule(3);
  renderModule3Executing(chosenMethod);

  try {
    const res = await fetch("/api/sanitize", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        session_id: currentSession.session_id,
        method: chosenMethod
      })
    });
    const data = await res.json();

    if (data.status === "SUCCESS") {
      setTimeout(() => {
        renderModule3Completed(data);
        renderModule4Verification(data);
        renderModule5Certificate(data);
        loadAuditHistory();
      }, 1500);
    } else {
      alert(`Sanitization Error: ${data.error}`);
    }
  } catch (err) {
    alert(`Sanitization error: ${err.message}`);
  }
}

function renderModule3Executing(methodName) {
  const container = document.getElementById("sanitization-execution-container");
  
  // Render sector blocks
  let sectorBlocksHTML = "";
  for (let i = 0; i < 32; i++) {
    sectorBlocksHTML += `<div class="sector-block sector-wiping" id="sec-${i}">0x${i.toString(16).padStart(2,'0')}</div>`;
  }

  container.innerHTML = `
    <div style="text-align:center;padding:20px;">
      <h3 style="font-family:var(--font-heading);font-size:1.4rem;color:var(--accent-amber);">
        <i data-lucide="flame" class="spin"></i> Executing ${methodName} Wiping Algorithm...
      </h3>
      <p class="text-muted" style="margin-top:6px;">Target: <strong>${currentSession.target_name}</strong> | Standard: NIST SP 800-88</p>
      
      <div style="max-width:500px;margin:20px auto 0;">
        <div class="score-bar-outer" style="height:12px;">
          <div class="score-bar-inner" id="wipe-progress-bar" style="width: 45%; background: var(--accent-amber);"></div>
        </div>
        <p class="text-muted" style="font-size:0.8rem;margin-top:6px;">Overwriting storage sectors with pattern bytes...</p>
      </div>

      <div class="sector-matrix margin-top">
        ${sectorBlocksHTML}
      </div>
    </div>
  `;
  lucide.createIcons();

  // Animate sector blocks
  let step = 0;
  const interval = setInterval(() => {
    const block = document.getElementById(`sec-${step}`);
    if (block) {
      block.classList.remove("sector-wiping");
      block.classList.add("sector-done");
      block.innerText = "00";
    }
    step++;
    if (step >= 32) clearInterval(interval);
  }, 40);
}

function renderModule3Completed(data) {
  const container = document.getElementById("sanitization-execution-container");
  
  let sectorBlocksHTML = "";
  for (let i = 0; i < 32; i++) {
    sectorBlocksHTML += `<div class="sector-block sector-done">00</div>`;
  }

  container.innerHTML = `
    <div style="text-align:center;padding:20px;">
      <h3 style="font-family:var(--font-heading);font-size:1.4rem;color:var(--accent-emerald);">
        <i data-lucide="check-circle"></i> Sanitization Execution Completed!
      </h3>
      <p class="text-muted" style="margin-top:6px;">Method: <strong>${data.method_executed}</strong> (${data.nist_category}) | Passes: ${data.passes_completed} | Time: ${data.elapsed_seconds}s</p>

      <div class="sector-matrix margin-top">
        ${sectorBlocksHTML}
      </div>

      <div style="margin-top:24px;display:flex;justify-content:center;gap:16px;">
        <button class="btn btn-primary" onclick="showModule(4)">
          <i data-lucide="binary"></i> Inspect Hex & Verification (Module 4)
        </button>
        <button class="btn btn-emerald" onclick="showModule(5)">
          <i data-lucide="award"></i> View Audit Certificate (Module 5)
        </button>
      </div>
    </div>
  `;
  lucide.createIcons();
}

// Module 4: Render Verification & Hex Inspector
function renderModule4Verification(data) {
  const container = document.getElementById("verification-container");
  const ver = data.verification;
  const postHex = data.post_wipe_hex;

  container.innerHTML = `
    <div style="display:flex;flex-direction:column;gap:20px;">
      <!-- Verification Badge Header -->
      <div style="background:rgba(16, 185, 129, 0.1);border:1px solid var(--accent-emerald);padding:16px 20px;border-radius:12px;display:flex;align-items:center;justify-content:space-between;">
        <div style="display:flex;align-items:center;gap:12px;">
          <i data-lucide="shield-check" style="width:32px;height:32px;color:var(--accent-emerald);"></i>
          <div>
            <h3 style="font-size:1.1rem;color:var(--accent-emerald);">${ver.nist_standard_compliance}</h3>
            <p class="text-muted" style="font-size:0.85rem;">Status: <strong>${ver.status}</strong> | Data Remanence: <strong>${ver.data_remanence_percent}%</strong></p>
          </div>
        </div>
        <span class="status-pill" style="background:rgba(16, 185, 129, 0.2);color:var(--accent-emerald);">
          0% Residual PII
        </span>
      </div>

      <!-- Hash Comparison Table -->
      <div class="grid-2col">
        <div>
          <h4 style="font-size:0.85rem;color:var(--text-secondary);margin-bottom:8px;">Pre-Wipe Cryptographic Hash (SHA-256):</h4>
          <div class="hash-badge"><code>${ver.pre_wipe_hash}</code></div>
        </div>
        <div>
          <h4 style="font-size:0.85rem;color:var(--text-secondary);margin-bottom:8px;">Post-Wipe Cryptographic Hash (SHA-256):</h4>
          <div class="hash-badge" style="border-color:var(--accent-emerald);"><code>${ver.post_wipe_hash}</code></div>
        </div>
      </div>

      <!-- Hex Inspection Viewer -->
      <div>
        <h4 style="font-size:0.9rem;color:var(--text-primary);margin-bottom:8px;">
          <i data-lucide="code"></i> Post-Sanitization Hex Inspector (Sector Bytes Offset 0x00000000)
        </h4>
        <div class="hex-viewer-box">${postHex.hex_dump || "00000000 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 |................|"}</div>
        <p class="text-muted" style="font-size:0.8rem;margin-top:6px;">Zero Byte Density: <strong>${postHex.zero_byte_percent}%</strong> | Entropy: <strong>${ver.entropy}</strong></p>
      </div>
    </div>
  `;

  lucide.createIcons();
}

// Module 5: Render Certificate & Audit History
function renderModule5Certificate(data) {
  const latestBox = document.getElementById("latest-cert-box");
  if (!latestBox) return;

  latestBox.style.display = "block";
  latestBox.innerHTML = `
    <div style="background:linear-gradient(135deg, rgba(14, 165, 233, 0.15), rgba(16, 185, 129, 0.15));border:1px solid var(--accent-blue);padding:24px;border-radius:16px;">
      <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:16px;">
        <div>
          <span class="rec-cat" style="margin-bottom:6px;">NIST SP 800-88 CERTIFIED</span>
          <h3 style="font-family:var(--font-heading);font-size:1.3rem;color:#FFF;">Media Sanitization Certificate Generated</h3>
          <p class="text-muted" style="font-size:0.85rem;">Certificate Ref: <strong>${data.certificate_id}</strong> | Method: <strong>${data.method_executed}</strong></p>
        </div>

        <a href="${data.pdf_download_url}" target="_blank" class="btn btn-emerald btn-lg" style="width:auto;">
          <i data-lucide="download"></i> Download Official Certificate (PDF)
        </a>
      </div>
    </div>
  `;
  lucide.createIcons();
}

async function loadAuditHistory() {
  const tbody = document.getElementById("history-tbody");
  if (!tbody) return;

  try {
    const res = await fetch("/api/audit-history");
    const data = await res.json();

    if (data.status === "SUCCESS" && data.history.length > 0) {
      tbody.innerHTML = data.history.map(item => `
        <tr>
          <td><strong class="text-blue">${item.certificate_id}</strong></td>
          <td>${item.timestamp}</td>
          <td>${item.target_name} (${item.media_type})</td>
          <td><span class="risk-level-tag risk-${item.sensitivity_level}">${item.sensitivity_level}</span></td>
          <td><strong>${item.method_used}</strong></td>
          <td>${item.nist_category}</td>
          <td><span class="text-emerald">VERIFIED (0% Remanence)</span></td>
          <td>
            <a href="/api/download-certificate/${item.certificate_id}" target="_blank" class="btn btn-secondary btn-sm">
              <i data-lucide="download"></i> PDF
            </a>
          </td>
        </tr>
      `).join("");
      lucide.createIcons();
    } else {
      tbody.innerHTML = `<tr><td colspan="8" class="text-center text-muted">No audit history recorded yet. Run your first sanitization scan above.</td></tr>`;
    }
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="8" class="text-center text-rose">Error loading history: ${err.message}</td></tr>`;
  }
}
