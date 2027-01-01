// ══ CONTEXT MENU ══
import { previewFile, getPreviewType } from './preview.js';
import { deleteFile } from './files.js';
import { shareFile } from './share.js';
import { registerCloseCtx } from './modals.js';

// rowURL turns a row's data-value ("{{.RelPath}}/{{.Name}}") into a
// same-origin absolute path with every segment percent-encoded. The raw file
// name must never reach a URL sink: a name such as "javascript:alert(1)" would
// otherwise run in the goshs origin via window.open / iframe.src, bypassing the
// sandbox CSP that only applies to served responses (GHSA-9hw4-3ffw-wpp8).
// Collapsing slashes also stops "//host" from becoming protocol-relative.
export function rowURL(value) {
  return "/" + value.split("/").filter(Boolean).map(encodeURIComponent).join("/");
}

export function initContextMenu() {
  const menu = document.getElementById("ctx-menu");
  document.getElementById("file-tbody").addEventListener("contextmenu", (e) => {
    const tr = e.target.closest("tr[data-name]");
    if (!tr || !tr.dataset.name || tr.dataset.name === "..") return;
    e.preventDefault();
    const name = tr.dataset.name;
    const url = rowURL(tr.dataset.value || name);
    const isDir = tr.dataset.isdir === "true";
    const previewType = !isDir && getPreviewType(name);
    document.getElementById("ctx-download").style.display = isDir ? "none" : "";
    document.getElementById("ctx-preview").style.display = previewType ? "" : "none";
    document.getElementById("ctx-preview").onclick = () => {
      previewFile(url);
      closeCtx();
    };
    document.getElementById("ctx-open").onclick = () => {
      window.open(url + (isDir ? "/" : ""), "_blank");
      closeCtx();
    };
    document.getElementById("ctx-download").onclick = () => {
      const a = document.createElement("a");
      a.href = url;
      a.download = name;
      a.click();
      closeCtx();
    };
    // Not rendered without auth, sharing is refused then.
    const share = document.getElementById("ctx-share");
    if (share) {
      share.onclick = () => {
        shareFile(url);
        closeCtx();
      };
    }
    document.getElementById("ctx-delete").onclick = () => {
      deleteFile(url);
      closeCtx();
    };
    menu.style.left = Math.min(e.clientX, window.innerWidth - 180) + "px";
    menu.style.top = Math.min(e.clientY, window.innerHeight - 180) + "px";
    menu.classList.add("open");
  });
  document.addEventListener("click", closeCtx);
}

function closeCtx() {
  document.getElementById("ctx-menu").classList.remove("open");
}

// Register closeCtx with modals so Escape key can call it
registerCloseCtx(closeCtx);
