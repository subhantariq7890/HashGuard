"use strict";
const $ = id => document.getElementById(id);
const MAX_FILE = 128 * 1024 * 1024;
const MAX_FILES = 1000;
const MAX_JSON = 4 * 1024 * 1024;
const algorithms = ["sha256", "sha1", "md5"];
let selected = null, hashResult = null, verification = null, hashBusy = false;
let baseline = null, report = null, monitorBusy = false;

function showError(id, message = "") {
  $(id).textContent = message;
  $(id).hidden = !message;
}
function text(id, value) { $(id).textContent = value; }
function formatSize(bytes) {
  if (bytes < 1024) return bytes + " B";
  if (bytes < 1024 ** 2) return (bytes / 1024).toFixed(1) + " KiB";
  return (bytes / 1024 ** 2).toFixed(2) + " MiB";
}
async function request(path, data, binary = false) {
  const response = await fetch(path, {
    method: "POST", headers: {"X-HashGuard": "1", "Content-Type": binary ? "application/octet-stream" : "application/json"},
    body: binary ? data : JSON.stringify(data)
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || "Request failed.");
  return result;
}
function downloadJSON(filename, value) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(value, null, 2) + "\n"], {type:"application/json"}));
  const link = document.createElement("a");
  link.href = url; link.download = filename;
  document.body.append(link); link.click(); link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function selectMode(mode) {
  document.querySelectorAll(".tab").forEach(button => {
    const active = button.dataset.mode === mode;
    button.classList.toggle("active", active);
    button.setAttribute("aria-pressed", String(active));
  });
  $("hash-panel").hidden = mode !== "hash";
  $("monitor-panel").hidden = mode !== "monitor";
}
document.querySelectorAll(".tab").forEach(button => button.addEventListener("click", () => selectMode(button.dataset.mode)));

function updateHashControls() {
  $("file-input").disabled = hashBusy;
  $("expected").disabled = hashBusy;
  $("hash-button").disabled = hashBusy || !selected;
  $("verify-button").disabled = hashBusy || !hashResult || !$("expected").value.trim();
  $("export-hash").disabled = hashBusy || !hashResult;
  $("demo-hash").disabled = hashBusy;
  document.querySelectorAll(".copy").forEach(b => b.disabled = hashBusy || !hashResult);
}
function resetVerification() {
  verification = null;
  text("verification-status", "Not verified");
  const detail = $("verify-detail");
  detail.className = "empty";
  const title = document.createElement("strong"); title.textContent = "No verification yet";
  const message = document.createElement("p");
  message.textContent = "Calculate hashes, enter your trusted digest and select Verify integrity.";
  detail.replaceChildren(title, message);
}
function resetHashResult() {
  hashResult = null; resetVerification();
  for (const name of algorithms) text(name, "—");
  text("file-size", "—"); text("copy-status", "");
}
function setFile(file) {
  if (hashBusy) return;
  selected = file || null;
  resetHashResult();
  showError("hash-error");
  if (file && file.size > MAX_FILE) {
    selected = null;
    showError("hash-error","File exceeds the 128 MiB limit.");
  }
  text("file-label", file ? file.name + " · " + formatSize(file.size) : "No file selected");
  updateHashControls();
}
$("file-input").addEventListener("change", e => setFile(e.target.files[0]));
const zone = $("drop-zone");
for (const event of ["dragenter", "dragover"]) zone.addEventListener(event, e => {
  e.preventDefault(); if (!hashBusy) zone.classList.add("drag");
});
zone.addEventListener("dragleave", () => zone.classList.remove("drag"));
zone.addEventListener("drop", e => {
  e.preventDefault(); zone.classList.remove("drag");
  if (!hashBusy && e.dataTransfer.files.length === 1) {
    $("file-input").value = "";
    setFile(e.dataTransfer.files[0]);
  } else if (!hashBusy) showError("hash-error", "Choose exactly one file.");
});
async function calculate() {
  if (!selected || hashBusy) return;
  resetHashResult();
  hashBusy = true; updateHashControls(); showError("hash-error");
  text("file-size", "Calculating…");
  try {
    hashResult = await request("/api/hash", selected, true);
    text("file-size", formatSize(hashResult.size));
    for (const name of algorithms) text(name, hashResult.hashes[name]);
  } catch (error) {
    resetHashResult(); showError("hash-error", error.message);
  } finally { hashBusy = false; updateHashControls(); }
}
$("hash-button").addEventListener("click", calculate);
$("expected").addEventListener("input", () => {
  resetVerification(); showError("hash-error"); updateHashControls();
});
$("verify-button").addEventListener("click", async () => {
  if (hashBusy || !hashResult) return;
  hashBusy = true; resetVerification(); updateHashControls(); showError("hash-error");
  try {
    verification = await request("/api/verify", {hashes:hashResult.hashes, expected:$("expected").value});
    text("verification-status", verification.match ? "Match ✓" : "Mismatch !");
    const box = $("verify-detail"); box.className = "verification-result";
    const title = document.createElement("strong"); title.textContent = verification.match ? "Digest matches" : "Digest does not match";
    const message = document.createElement("p");
    message.textContent = verification.match ? "The selected file matches the supplied digest. This does not establish that the file is safe." : "The selected file differs from the supplied digest. Check the file and the trusted reference.";
    const expected = document.createElement("code"); expected.textContent = "Expected: " + verification.expected;
    const actual = document.createElement("code"); actual.textContent = "Actual: " + verification.actual;
    box.replaceChildren(title, message, expected, actual);
  } catch (error) { showError("hash-error", error.message); }
  finally { hashBusy = false; updateHashControls(); }
});
document.querySelectorAll(".copy").forEach(button => button.addEventListener("click", async () => {
  if (!hashResult) return;
  try { await navigator.clipboard.writeText(hashResult.hashes[button.dataset.copy]); text("copy-status","Hash copied to clipboard."); }
  catch { text("copy-status","Clipboard unavailable. Select and copy the digest manually."); }
}));
$("export-hash").addEventListener("click", () => {
  if (hashResult) downloadJSON("hashguard-file-report.json", {checked_at:new Date().toISOString(),file:selected.name,...hashResult,verification});
});
$("demo-hash").addEventListener("click", async () => {
  if (hashBusy) return;
  $("file-input").value = "";
  // Known SHA-256 of exactly three ASCII bytes, no trailing newline.
  setFile(new File(["abc"], "sample.txt", {type:"text/plain"}));
  $("expected").value = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
  await calculate();
});

function updateMonitorControls() {
  for (const id of ["baseline-folder","baseline-import","current-folder","demo-monitor"]) $(id).disabled = monitorBusy;
  $("create-baseline").disabled = monitorBusy || !$("baseline-folder").files.length;
  $("save-baseline").disabled = monitorBusy || !baseline;
  $("compare-button").disabled = monitorBusy || !baseline || !$("current-folder").files.length;
  $("export-report").disabled = monitorBusy || !report;
  $("search").disabled = monitorBusy || !report;
  $("filter").disabled = monitorBusy || !report;
}
function renderBaseline() {
  text("baseline-label", baseline ? baseline.files.length + " files recorded" : "No baseline loaded");
  text("baseline-count", baseline ? baseline.files.length : "—");
  text("baseline-created", baseline ? baseline.created_at : "—");
  text("baseline-name", baseline ? baseline.label : "—");
}
function renderReport() {
  for (const key of ["added","modified","deleted","unchanged"]) text("count-"+key,report ? report.counts[key] : "—");
  if (!report) {
    text("report-summary","Compare a folder with a SHA-256 baseline.");
    text("row-count", "");
    $("report-rows").replaceChildren(emptyRow("No comparison results yet."));
    return;
  }
  const differences = report.counts.added + report.counts.modified + report.counts.deleted;
  text("report-summary", differences + " difference" + (differences === 1 ? "" : "s") + " · " + report.baseline_files + " baseline files · " + report.current_files + " current files");
  renderRows();
}
function emptyRow(message) {
  const row = document.createElement("tr"), cell = document.createElement("td");
  cell.colSpan = 3; cell.className = "empty-cell"; cell.textContent = message; row.append(cell); return row;
}
function renderRows() {
  if (!report) return;
  const search = $("search").value.toLowerCase().trim(), filter = $("filter").value;
  const rows = report.changes.filter(row => row.path.toLowerCase().includes(search) && (filter === "all" || row.status === filter));
  const fragment = document.createDocumentFragment();
  for (const item of rows) {
    const row = document.createElement("tr"), path = document.createElement("td"), status = document.createElement("td"), digest = document.createElement("td");
    path.textContent = item.path;
    const badge = document.createElement("span"); badge.className = "status " + item.status; badge.textContent = item.status; status.append(badge);
    const before = item.before?.sha256, after = item.after?.sha256;
    digest.textContent = item.status === "modified" ? before.slice(0,12) + " → " + after.slice(0,12) : (after || before).slice(0,16) + "…";
    digest.title = (before ? "Before: "+before : "") + (after ? "\nAfter: "+after : "");
    row.append(path,status,digest); fragment.append(row);
  }
  if (!rows.length) fragment.append(emptyRow("No files match this filter."));
  $("report-rows").replaceChildren(fragment);
  text("row-count", "Showing "+rows.length+" of "+report.changes.length+" files");
}
function clearReport() {
  report = null; $("search").value = ""; $("filter").value = "all"; renderReport(); updateMonitorControls();
}
$("search").addEventListener("input", renderRows);
$("filter").addEventListener("change", renderRows);
$("baseline-folder").addEventListener("change", () => { showError("monitor-error"); updateMonitorControls(); });
$("current-folder").addEventListener("change", () => { clearReport(); showError("monitor-error"); updateMonitorControls(); });
async function snapshot(files, label) {
  if (!files.length || files.length > MAX_FILES) throw new Error("Select a folder containing 1–1,000 files.");
  if (files.some(f => f.file.size > MAX_FILE)) throw new Error("At least one file exceeds the 128 MiB limit.");
  const entries = [];
  for (let i=0; i<files.length; i++) {
    text("monitor-status", "Hashing file "+(i+1)+" of "+files.length+"…");
    const result = await request("/api/hash", files[i].file, true);
    entries.push({path:files[i].path,sha256:result.hashes.sha256,size:result.size});
  }
  return request("/api/baseline", {files:entries,label});
}
function folderInput(id) {
  const selectedFiles = [...$(id).files];
  if (!selectedFiles.length) throw new Error("Select a folder first.");
  const root = selectedFiles[0].webkitRelativePath.split("/")[0];
  if (!root || selectedFiles.some(file => !file.webkitRelativePath.startsWith(root+"/"))) throw new Error("Choose a folder using a supported desktop browser.");
  return {label:root,files:selectedFiles.map(file => ({file,path:file.webkitRelativePath.slice(root.length+1)}))};
}
async function monitorOperation(action) {
  if (monitorBusy) return;
  monitorBusy = true; updateMonitorControls(); showError("monitor-error"); text("monitor-status","Working…");
  try { await action(); }
  catch (error) { showError("monitor-error", error.message); text("monitor-status","Operation did not complete."); }
  finally { monitorBusy = false; updateMonitorControls(); }
}
$("create-baseline").addEventListener("click", () => monitorOperation(async () => {
  const {files,label} = folderInput("baseline-folder");
  const manifest = await snapshot(files,label);
  baseline = manifest; clearReport(); renderBaseline();
  text("monitor-status","Baseline created. Download it for future comparisons.");
}));
$("baseline-import").addEventListener("change", () => monitorOperation(async () => {
  const file = $("baseline-import").files[0];
  if (!file) { text("monitor-status","No file selected."); return; }
  try {
    if (file.size > MAX_JSON) throw new Error("Baseline exceeds 4 MiB.");
    let candidate;
    try { candidate = JSON.parse(await file.text()); } catch { throw new Error("Invalid baseline JSON."); }
    // Validate the complete baseline in the Python engine before accepting it.
    await request("/api/compare",{baseline:candidate,current:candidate});
    baseline = candidate; clearReport(); renderBaseline();
    text("monitor-status","Baseline loaded. Select the current folder.");
  } finally { $("baseline-import").value = ""; }
}));
$("compare-button").addEventListener("click", () => monitorOperation(async () => {
  clearReport();
  const {files,label} = folderInput("current-folder");
  const current = await snapshot(files,label);
  report = await request("/api/compare",{baseline,current});
  renderReport(); text("monitor-status","Comparison completed.");
}));
$("save-baseline").addEventListener("click", () => {
  if (baseline) downloadJSON("hashguard-baseline.json",baseline);
});
$("export-report").addEventListener("click", () => {
  if (report) downloadJSON("hashguard-integrity-report.json",report);
});
function sampleFiles(values) {
  return Object.entries(values).map(([path, contents]) => ({path,file:new File([contents],path.split("/").pop(),{type:"text/plain"})}));
}
$("demo-monitor").addEventListener("click", () => monitorOperation(async () => {
  clearReport();
  const older = sampleFiles({"config/settings.ini":"debug=false\n","docs/readme.txt":"HashGuard demo\n","logs/previous.log":"old log\n"});
  const newer = sampleFiles({"config/settings.ini":"debug=true\n","docs/readme.txt":"HashGuard demo\n","logs/current.log":"new log\n"});
  const original = await snapshot(older,"Sample folder");
  const current = await snapshot(newer,"Sample folder");
  const comparison = await request("/api/compare",{baseline:original,current});
  baseline = original; report = comparison; renderBaseline(); renderReport();
  text("monitor-status","Sample comparison completed using generated demo files.");
}));
updateHashControls(); updateMonitorControls();
