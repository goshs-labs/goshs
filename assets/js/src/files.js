// ══ FILE OPERATIONS ══
import { ST, esc, fmtBytes } from './state.js';
import { openModal, closeModal, toast } from './modals.js';
import { rowURL } from './context-menu.js';

export function navigateTo(path) {
  window.location.href = path;
}

// ── search ──
// "This folder" filters the rendered rows in place. "All folders" asks the
// server (GET /?search=<term>) for name matches across the whole webroot;
// the server applies the .goshs ACLs and block lists.
const SEARCH_MIN_LEN = 2;
const SEARCH_DEBOUNCE_MS = 250;
const SEARCH_PREF_KEY = "goshs-search-recursive";
let searchRecursive = false;
let searchTimer = null;
let searchAbort = null;

export function filterFiles() {
  const q = document.getElementById("file-search").value.toLowerCase();
  if (searchRecursive) {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(runRecursiveSearch, SEARCH_DEBOUNCE_MS);
    return;
  }
  document.querySelectorAll("#file-tbody tr").forEach((tr) => {
    const name = (tr.dataset.name || "").toLowerCase();
    tr.style.display = !q || name.includes(q) ? "" : "none";
  });
}

export function toggleRecursiveSearch() {
  setRecursiveSearch(!searchRecursive);
  try {
    localStorage.setItem(SEARCH_PREF_KEY, searchRecursive ? "1" : "0");
  } catch (_) {
    /* storage unavailable: keep the in-page state only */
  }
  if (searchRecursive) {
    // Undo the in-folder filter; the results view takes over.
    document
      .querySelectorAll("#file-tbody tr")
      .forEach((tr) => (tr.style.display = ""));
    runRecursiveSearch();
  } else {
    showSearchResults(false);
    filterFiles();
  }
  document.getElementById("file-search").focus();
}

function setRecursiveSearch(on) {
  searchRecursive = on;
  const btn = document.getElementById("search-recursive");
  if (!btn) return;
  btn.setAttribute("aria-pressed", on ? "true" : "false");
  btn.title = on
    ? "Searching all folders — click to search this folder only"
    : "Searching this folder only — click to search all folders";
  document.getElementById("search-scope-label").textContent = on
    ? "All folders"
    : "This folder";
}

function showSearchResults(show) {
  document.getElementById("search-results").hidden = !show;
  document.getElementById("files-listing").hidden = show;
}

function setSearchStatus(text, isError) {
  const el = document.getElementById("search-status");
  el.textContent = text;
  el.classList.toggle("error", !!isError);
}

// encodePath percent-encodes each segment of a webroot-relative path.
function encodePath(p) {
  return p.split("/").map(encodeURIComponent).join("/");
}

function runRecursiveSearch() {
  const q = document.getElementById("file-search").value.trim();
  if (searchAbort) searchAbort.abort();
  if (q.length < SEARCH_MIN_LEN) {
    showSearchResults(false);
    return;
  }
  showSearchResults(true);
  setSearchStatus("Searching…");
  searchAbort = new AbortController();
  fetch("/?search=" + encodeURIComponent(q), {
    headers: { Accept: "application/json" },
    signal: searchAbort.signal,
  })
    .then((res) => {
      if (res.ok) return res.json();
      if (res.status === 401) throw new Error("Authentication required.");
      if (res.status === 403) throw new Error("Search is not available here.");
      throw new Error("Search failed (" + res.status + ").");
    })
    .then((data) => renderSearchResults(data, q))
    .catch((err) => {
      if (err.name === "AbortError") return;
      document.getElementById("search-tbody").innerHTML = "";
      setSearchStatus(err.message, true);
    });
}

const DIR_ICON =
  '<svg class="file-icon dir" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 19a2 2 0 01-2 2H4a2 2 0 01-2-2V5a2 2 0 012-2h5l2 3h9a2 2 0 012 2z"/></svg>';
const FILE_ICON =
  '<svg class="file-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M13 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V9z"/><polyline points="13 2 13 9 20 9"/></svg>';
const DOWNLOAD_ICON =
  '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>';

// fmtListingDate mirrors the server-rendered listing's Go layout
// "Mon Jan _2 15:04:05 2006" (local time).
function fmtListingDate(ms) {
  const d = new Date(ms);
  const days = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
  const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const p2 = (n) => String(n).padStart(2, "0");
  return `${days[d.getDay()]} ${months[d.getMonth()]} ${String(d.getDate()).padStart(2, " ")} ` +
    `${p2(d.getHours())}:${p2(d.getMinutes())}:${p2(d.getSeconds())} ${d.getFullYear()}`;
}

function renderSearchResults(data, q) {
  const results = (data && data.results) || [];
  const n = results.length;
  let status =
    n === 0
      ? `No matches for "${q}" in any folder.`
      : `${n} match${n === 1 ? "" : "es"} for "${q}" in all folders`;
  if (data && data.truncated) status += " — showing the first results only, refine your search.";
  setSearchStatus(status, false);

  // Every server-supplied string goes through esc(): file names are
  // attacker-controlled (anyone who can upload can name a file).
  document.getElementById("search-tbody").innerHTML = results
    .map((r) => {
      const href = encodePath(r.path) + (r.is_dir ? "/" : "");
      const dir = r.path.slice(0, r.path.length - r.name.length) || "/";
      const mtime = r.last_modified ? fmtListingDate(r.last_modified) : "—";
      const dl = r.is_dir
        ? ""
        : `<a class="btn btn-sm" href="${esc(href)}" download title="Download">${DOWNLOAD_ICON}</a>`;
      return (
        `<tr data-name="${esc(r.name)}">` +
        `<td class="fc-name">${r.is_dir ? DIR_ICON : FILE_ICON}` +
        `<div class="search-hit"><a href="${esc(href)}" title="${esc(r.path)}">${esc(r.name)}${r.is_dir ? "/" : ""}</a>` +
        `<span class="search-hit-path">${esc(dir)}</span></div></td>` +
        `<td class="fc-size">${r.is_dir ? "—" : esc(fmtBytes(r.size_bytes || 0))}</td>` +
        `<td class="fc-mtime">${esc(mtime)}</td>` +
        `<td><div class="fc-actions">${dl}</div></td>` +
        `</tr>`
      );
    })
    .join("");
}

function initSearch() {
  let pref = false;
  try {
    pref = localStorage.getItem(SEARCH_PREF_KEY) === "1";
  } catch (_) {
    /* ignore */
  }
  if (!document.getElementById("search-recursive")) return;
  setRecursiveSearch(pref);
  // A browser may restore the input's value on back/forward navigation.
  if (document.getElementById("file-search").value) filterFiles();
}

let sortDir = { name: true, size: true, mtime: true };
export function sortTable(col) {
  const asc = (sortDir[col] = !sortDir[col]);
  const tbody = document.getElementById("file-tbody");
  const rows = Array.from(tbody.querySelectorAll("tr[data-name]"));
  rows.sort((a, b) => {
    let va = a.dataset[col] || "",
      vb = b.dataset[col] || "";
    if (col === "size" || col === "mtime") {
      va = parseFloat(va) || 0;
      vb = parseFloat(vb) || 0;
      return asc ? va - vb : vb - va;
    }
    return asc ? va.localeCompare(vb) : vb.localeCompare(va);
  });
  rows.forEach((r) => tbody.appendChild(r));
  document.querySelectorAll(".file-table th[id]").forEach((th) => {
    th.classList.remove("sorted");
    th.querySelector(".sort-arrow").textContent = "↕";
  });
  const th = document.getElementById("th-" + col);
  if (th) {
    th.classList.add("sorted");
    th.querySelector(".sort-arrow").textContent = asc ? "↑" : "↓";
  }
}

export function toggleAllChecks(el) {
  // Only select rows the filter shows: bulk delete acts on the selection, so a
  // hidden row must not be picked up. Unchecking clears every row.
  document.querySelectorAll(".row-check-item").forEach((c) => {
    c.checked = el.checked && c.closest("tr").style.display !== "none";
  });
  updateBulkBar();
}
export function updateBulkBar() {
  const checked = document.querySelectorAll(".row-check-item:checked").length;
  const bar = document.getElementById("bulk-bar");
  bar.classList.toggle("show", checked > 0);
  document.getElementById("bulk-count").textContent = checked + " selected";
}
export function clearSelection() {
  document
    .querySelectorAll(".row-check-item")
    .forEach((c) => (c.checked = false));
  const all = document.getElementById("chk-all");
  if (all) all.checked = false;
  updateBulkBar();
}
function getSelectedNames() {
  return Array.from(document.querySelectorAll(".row-check-item:checked"))
    .map((c) => c.closest("tr").dataset.name)
    .filter(Boolean);
}
function getSelectedValues() {
  return Array.from(document.querySelectorAll(".row-check-item:checked"))
    .map((c) => c.closest("tr").dataset.value)
    .filter(Boolean);
}
export function downloadSelected() {
  // This one takes all the selected and forms the right zip download
  const url = new URL(window.location.href);
  getSelectedValues().forEach((val) => {
    url.searchParams.append("file", val);
  });
  url.searchParams.append("bulk", "true");
  window.open(url.href, "_blank");
  clearSelection();
}
export function downloadBulk() {
  // This one selects everything in the current view and forms the right zip download
  document.querySelectorAll("#file-tbody tr[data-name]").forEach((tr) => {
    if (tr.style.display !== "none") {
      const cb = tr.querySelector(".row-check-item");
      if (cb) cb.checked = true;
    }
  });
  updateBulkBar();
  downloadSelected();
}
export function deleteSelected() {
  const vals = getSelectedValues();
  if (!vals.length) return;
  if (!confirm(`Delete ${vals.length} item(s)?`)) return;
  // Reload only once every request has finished, a reload aborts the others.
  Promise.allSettled(vals.map((val) => requestDelete(rowURL(val)))).then(
    (results) => {
      const failed = results.filter((r) => r.status === "rejected").length;
      if (!failed) {
        location.reload();
        return;
      }
      toast(`${failed} of ${vals.length} item(s) could not be deleted`, "error");
      setTimeout(() => location.reload(), 2000);
    },
  );
}
function getCsrfToken() {
  const meta = document.querySelector('meta[name="csrf-token"]');
  return meta ? meta.getAttribute("content") : "";
}
// requestDelete sends the DELETE for an already encoded path (see rowURL) and
// rejects when the server refuses it.
function requestDelete(url) {
  return fetch(window.location.origin + url, {
    method: "DELETE",
    headers: { "X-CSRF-Token": getCsrfToken() },
  }).then((r) => {
    if (!r.ok) throw new Error(`delete failed: ${r.status}`);
  });
}
export function deleteFile(url) {
  if (!confirm("Do you really want to delete the file or directory?")) return;
  requestDelete(url)
    .then(() => location.reload())
    .catch(() => toast("Delete failed", "error"));
}
// deleteRow deletes the entry of the table row that holds btn.
export function deleteRow(btn) {
  deleteFile(rowURL(btn.closest("tr").dataset.value));
}

// ══ UPLOAD ══
export function openUpload() {
  openModal("upload-modal");
}
export function openMkdir() {
  openModal("mkdir-modal");
  setTimeout(() => document.getElementById("mkdir-input").focus(), 50);
}

// addPending merges {file, path} entries into the pending list, de-duplicating
// by relative path + size so the same file dropped twice is not queued twice.
function addPending(entries) {
  entries.forEach(({ file, path }) => {
    if (
      !ST.pendingUploads.find((p) => p.path === path && p.file.size === file.size)
    ) {
      ST.pendingUploads.push({ file, path });
    }
  });
  renderUploadList();
}
export function handleFileSelect(files) {
  // Input elements expose the folder structure via webkitRelativePath (set when
  // the <input webkitdirectory> folder picker is used); plain file inputs leave
  // it empty, so fall back to the flat name.
  addPending(
    Array.from(files).map((f) => ({
      file: f,
      path: f.webkitRelativePath || f.name,
    })),
  );
}
function renderUploadList() {
  const list = document.getElementById("upload-file-list");
  list.innerHTML = "";
  ST.pendingUploads.forEach((p, i) => {
    const item = document.createElement("div");
    item.className = "upload-file-item";
    item.innerHTML = `<span class="fname">${esc(p.path)}</span><span class="fsize">${fmtBytes(p.file.size)}</span>
<button class="fremove" onclick="removeUpload(${i})">✕</button>`;
    list.appendChild(item);
  });
}
export function removeUpload(i) {
  ST.pendingUploads.splice(i, 1);
  renderUploadList();
}
export function startUpload() {
  if (!ST.pendingUploads.length) {
    toast("No files selected", "warn");
    return;
  }
  const fd = new FormData();
  // The third argument sets the multipart part filename to the relative path, so
  // the server can recreate the folder tree (updown.go parses it from the raw
  // Content-Disposition header).
  ST.pendingUploads.forEach((p) => fd.append("file", p.file, p.path));
  const wrap = document.getElementById("upload-progress-wrap");
  const bar = document.getElementById("upload-progress-bar");
  wrap.style.display = "block";
  bar.style.width = "0";

  const xhr = new XMLHttpRequest();
  xhr.open("POST", `${window.location.href}upload`);
  xhr.setRequestHeader("X-CSRF-Token", getCsrfToken());
  xhr.upload.onprogress = (e) => {
    if (e.lengthComputable) bar.style.width = (e.loaded / e.total) * 100 + "%";
  };
  xhr.onload = () => {
    if (xhr.status === 200) {
      toast("Upload complete!", "success");
      closeModal("upload-modal");
      ST.pendingUploads = [];
      setTimeout(() => location.reload(), 600);
    } else if (xhr.status === 413) {
      const limitBytes = parseInt(
        document.querySelector('meta[name="max-upload"]')?.content || "0",
        10,
      );
      const msg =
        limitBytes > 0
          ? "Upload rejected: exceeds the " +
            fmtBytes(limitBytes) +
            " server limit"
          : "Upload rejected: file too large";
      toast(msg, "error");
    } else toast("Upload failed: " + xhr.statusText, "error");
  };
  xhr.onerror = () => toast("Upload failed", "error");
  xhr.send(fd);
}
export function createDir() {
  const name = document.getElementById("mkdir-input").value.trim();
  if (!name) return;

  const target = name.endsWith("/") ? name : name + "/";
  fetch(target, {
    method: "POST",
    headers: { "X-CSRF-Token": getCsrfToken() },
  })
    .then((r) => {
      // if response http.Created
      if (r.status === 201) {
        toast("Created: " + name, "success");
        closeModal("mkdir-modal");
        setTimeout(() => location.reload(), 600);
      } else toast("Failed", "error");
    })
    .catch(() => toast("Network error", "error"));
}

// ══ DRAG-DROP ══
// Recursively walk a dropped DataTransfer entry tree, collecting {file, path}
// pairs. path uses forward slashes so it matches webkitRelativePath and the
// server's relative-path handling.
function readEntries(reader) {
  return new Promise((resolve, reject) => reader.readEntries(resolve, reject));
}
async function traverseEntry(entry, prefix, out) {
  if (entry.isFile) {
    const file = await new Promise((resolve, reject) =>
      entry.file(resolve, reject),
    );
    out.push({ file, path: prefix + entry.name });
  } else if (entry.isDirectory) {
    const reader = entry.createReader();
    // readEntries returns at most 100 entries per call, so drain in batches.
    let batch;
    do {
      batch = await readEntries(reader);
      for (const child of batch) {
        await traverseEntry(child, prefix + entry.name + "/", out);
      }
    } while (batch.length > 0);
  }
}
// itemsToEntries turns a dropped DataTransferItemList into {file, path} pairs,
// preserving any folder structure. webkitGetAsEntry()/getAsFile() must be called
// synchronously before the first await, or the item list becomes invalid.
async function itemsToEntries(items) {
  const roots = [];
  for (const it of items) {
    if (it.kind !== "file") continue;
    const entry = it.webkitGetAsEntry && it.webkitGetAsEntry();
    if (entry) {
      roots.push(entry);
    } else {
      const f = it.getAsFile();
      if (f) roots.push({ isFile: true, name: f.name, _file: f });
    }
  }
  const out = [];
  for (const root of roots) {
    if (root._file) {
      out.push({ file: root._file, path: root.name });
    } else {
      await traverseEntry(root, "", out);
    }
  }
  return out;
}
// entriesFromDrop prefers the entry API (folder-aware) and falls back to the
// flat FileList when it is unavailable.
async function entriesFromDrop(dt) {
  if (dt.items && dt.items.length && dt.items[0].webkitGetAsEntry) {
    return itemsToEntries(dt.items);
  }
  return Array.from(dt.files).map((f) => ({ file: f, path: f.name }));
}
function initDrop() {
  const overlay = document.getElementById("drop-overlay");
  let dragCnt = 0;
  document.addEventListener("dragenter", (e) => {
    if (!e.dataTransfer.types.includes("Files")) return;
    dragCnt++;
    overlay.classList.add("active");
    e.preventDefault();
  });
  document.addEventListener("dragleave", () => {
    if (--dragCnt <= 0) {
      dragCnt = 0;
      overlay.classList.remove("active");
    }
  });
  document.addEventListener("dragover", (e) => {
    e.preventDefault();
  });
  document.addEventListener("drop", async (e) => {
    e.preventDefault();
    dragCnt = 0;
    overlay.classList.remove("active");
    const entries = await entriesFromDrop(e.dataTransfer);
    if (entries.length) {
      addPending(entries);
      openModal("upload-modal");
    }
  });
  // modal drop area
  const mda = document.getElementById("modal-drop-area");
  if (mda) {
    mda.addEventListener("dragover", (e) => {
      e.preventDefault();
      mda.classList.add("hover");
    });
    mda.addEventListener("dragleave", () => mda.classList.remove("hover"));
    mda.addEventListener("drop", async (e) => {
      e.preventDefault();
      mda.classList.remove("hover");
      addPending(await entriesFromDrop(e.dataTransfer));
    });
  }
}

export function initFiles() {
  initDrop();
  initSearch();
}
