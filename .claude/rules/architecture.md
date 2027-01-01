# goshs — Project Architecture & Feature Map

> **Purpose of this file.** This is the standing reference for the goshs codebase so
> Claude does **not** have to re-scan and re-analyze the repo every session. It is
> loaded as project instructions on every session start.
>
> **KEEP THIS FILE UPDATED.** Whenever you add/remove a protocol server, a CLI flag,
> a WebUI module, a TUI pane, or change the build/release pipeline, update the
> relevant section here in the same change. If something below turns out to be stale,
> fix it here rather than working around it. Treat drift between this file and the
> code as a bug. Verify a claim against the code before relying on it if it looks old.

---

## What goshs is

goshs is a multi-protocol "rogue server" + file-server toolkit for pentesting / CTF.
It is far more than an HTTP file server: it bundles a whole arsenal of capture and
delivery protocols, a reverse-shell catcher, a payload generator, an OOB collaborator,
and both a Web UI and an interactive terminal UI (TUI) — all driven from one binary.

Module path: `goshs.de/goshs/v2`. Current version lives in
`goshsversion/version.go` (`var GoshsVersion`, currently `v2.1.2`).

---

## Feature / protocol surface

All of these are toggled via CLI flags / config and launched together by
`server.StartAll(opts)` in `server/server.go` (serving goroutines, one per enabled
protocol; no per-protocol stop handles). **Every listening protocol is bound
synchronously first:** each server exposes a `Bind()` method that acquires its
socket(s) and stores them on the struct, and `StartAll` calls `Bind()` before
`go …Start()`, returning `(*Servers, error)`. So a port conflict (or any bind
error) surfaces to `main.go` and is fatal *before* the `--tui` dashboard takes
over the terminal — instead of a serving goroutine calling `logger.Fatalf` →
`os.Exit` behind Bubble Tea's back (which under `--tui` discarded the message and
left the terminal in raw mode needing `reset`) or, for FTP, silently swallowing
the error in the launching goroutine. Each `Start()` still binds lazily if `Bind()`
was not called first, so direct callers keep working. Coverage: `httpserver`
(`FileServer.Bind(what)`, HTTP + WebDAV), `dnsserver` (UDP+TCP, served via
`ActivateAndServe`), `smtpserver`/`sftpserver` (library `Serve(l)`), `ftpserver`
(ftplib `Listen()`+`Serve()`), `smbserver`/`ldapserver` (hand-rolled
`net.Listen`), `tftpserver` (`net.ListenPacket`). `main.go` orchestrates startup;
`sanity` does flag validation + `FurtherProcessing` (e.g. parsing `--tpl-var`).

| Capability | Package | Notes |
|---|---|---|
| HTTP(S) file server, upload, listing, preview | `httpserver/` | Core. Templates + static assets embedded (see Assets). Auth, ACL (`.goshs` dirs), bulk zip download. |
| HTTP on/off | `options.NoHTTP` (`-nh`/`--no-http`, config `http_server` — a `*bool`, absent = on) | Skips `Bind`/`Start` of the web listener in `StartAll`; the `FileServer` is still constructed (it owns the catcher manager the TUI uses) and `DropPrivs()` is called after all binds since the web goroutine normally drops privs. `sanity.Check` refuses it with `--tunnel` or when no other server / `--tui` is enabled. mDNS skips the web record; TUI status shows `🚫 http off`. (#351) |
| Recursive file-name search | `httpserver/search.go` (`?search=<term>`) + `assets/js/src/files.js` | Web UI search box has a "This folder" / "All folders" toggle (pref in localStorage `goshs-search-recursive`). "This folder" filters rendered rows client-side; "All folders" calls `GET /?search=<term>`, which **always walks from the webroot** (request path ignored) and returns JSON `{results:[{name,path,is_dir,is_symlink,size_bytes,last_modified}],truncated}`. Case-insensitive name substring, term ≥2 runes, ≤500 results, ≤200k entries walked, stops on client disconnect. ACL rules in Security section. (#376) |
| WebDAV | `httpserver/` (WebDav flag), separate port | `WebDavPort` default 8001 |
| FTP / SFTP | `ftpserver/`, `sftpserver/` | `FTP`, `FTPSFTPMode`, port 2121 |
| TFTP (UDP transfer) | `tftpserver/` | `TFTP`, port 69. Hand-rolled, dependency-free (RFC 1350 + blksize/tsize OACK). RRQ download / WRQ upload, octet only, path-traversal-safe, honours whitelist + ReadOnly/UploadOnly/NoDelete (a WRQ that would truncate an existing file is refused under `--no-delete`/`--upload-only`). Registered in mDNS (`_tftp._udp`). |
| SMB (rogue/share + NTLM capture) | `smbserver/` | NTLM hash capture, optional wordlist cracking |
| SMTP (rogue, attachment capture) | `smtpserver/`, `smtpattach/` | port 2525 |
| DNS (rogue) | `dnsserver/` | port 8053 |
| LDAP (rogue + JNDI / log4shell) | `ldapserver/` | `LDAPJNDIEnabled`, NTLM capture + optional wordlist cracking |
| Reverse-shell catcher + listeners | `catcher/` | Session/listener model; surfaced in Web UI catcher + TUI SHELLS pane |
| Reverse-shell payload generator | `assets/js/src/catcher.js` (web) + `tui/generator.go` (TUI) | See "Generator" below |
| OOB callback capture ("HTTP Collaborator") | `assets/js/src/collab.js` | Self-hosted interactsh/requestbin for blind SSRF/RCE/XXE. **Already exists — do not propose building it.** |
| Team chat (web ↔ TUI) | `chat/` | Live, markdown-rendered (+ emoji) message log. Each web browser picks a nickname (localStorage); the TUI authors as `tui@<host>`. In-memory by default; **`--persist-chat`** writes the full log (messages, edit flags, per-emoji reaction authors, monotonic `nextID`) to `<webroot>/.goshs-chat/chat.json` after every mutation and pre-stages it on restart (`chat.Load`/`save`, `persistState`). Web supports **in-place edit** of your own messages (↑ in the composer recalls/cycles your messages; `editMessage`→`chatEdit`, shows `(edited)`), **emoji reactions** (toggle by nickname; `react`→`chatReaction`; `Reactions map[string][]string` on `chat.Message`, rendered server-side via `ChatMessage.ReactionsJSON`→`data-reactions`; the web chip shows a hover tooltip of who reacted), **full `:shortcode:` emoji set** (the Mattermost catalog minus skin-tone variants — ~1800 emoji / ~2300 shortcodes; `generate.py` drops any `unified` containing a Fitzpatrick modifier 1F3FB–1F3FF, keeping the neutral base — generated from `mattermost/webapp/channels/src/utils/emoji.json` by `assets/emoji/generate.py` into the static asset `httpserver/static/js/emoji.json`, fetched at chat init; `chat.js` keeps a tiny built-in fallback if the fetch fails), with **composer autosuggest** and a **searchable reaction picker** (shared `#chat-emoji-picker`, results capped at 180, search matches aliases), **image paste** (inline base64, or written to disk with `--persist-chat-images`), **file upload** (📎 → `POST /?chatUpload` → `.goshs-chat/`, respects `--read-only`, hidden from the dir listing), **collapsible long code blocks** (>10 lines), **own-message highlight** (`.chat-msg.own` when author == nickname; re-evaluated on nick change via `refreshOwnHighlight`), and **opt-in desktop notifications** (Web Notifications API; 🔕/🔔 toggle in the composer, pref in localStorage `goshs-chat-notify`; `maybeNotify` fires for others' messages when the tab is hidden or chat panel inactive). Synced across web clients and the TUI via the ws hub. Evolved from the former shared clipboard. NB: chat messages can inline base64 images, so `ServeWS` raises the coder/websocket read limit to 16 MiB (`wsReadLimit`; the 32 KiB default silently drops such messages). |
| Webhooks (notifications) | `webhook/` | Discord provider; `WebhookEvents` filter |
| Tunneling (public URL) | `tunnel/` | `-t`/`--tunnel`. `tunnel.Run(ctx, …)` runs in the background from `FileServer.startTunnel` (never blocks serving) and reconnects with backoff; the live URL is read via `FileServer.TunnelURL()` (atomic — free domains rotate per reconnect, each new URL replaces the last). Uses a **Cloudflare quick tunnel** (`cloudflared tunnel --url …`, random `*.trycloudflare.com`) when `cloudflared` is on `$PATH`; the URL is only announced after "Registered tunnel connection" (earlier lookups cache NXDOMAIN). With `-s` it targets `https://` + `--no-tls-verify` (self-signed origin). Child is killed via ctx on shutdown and `Pdeathsig` on Linux. Fallback: **localhost.run** over SSH (TOFU `known_hosts` in the config dir), reading its `--output json` event stream (`tunnel.registered`) — scraping its terminal UI broke when localhost.run changed its output (Nov 2026); can't serve `-s`. A host-key mismatch disables the tunnel with an error (not `Fatalf`, which would exit behind the TUI). Ported from the sibling `hytte` project. |
| mDNS advertisement | (MDNS flag) | `utils.RegisterZeroconfMDNS` returns a `shutdown` func that `StartAll` keeps and calls from `Servers.Shutdown` (goodbye packets). Never `defer` the `zeroconf.Server.Shutdown()` inside the register function — that withdrew every service the instant registration returned, so mDNS never actually advertised anything. Test `utils/mdns_test.go` self-calibrates and skips where multicast doesn't loop back (e.g. Qubes VMs). |
| Payload templating | `?tpl` + `--tpl-var KEY=VALUE` | `TemplateVars` → `TemplateVarsParsed` |
| TTL self-destruct | `TTL` duration | server shuts down after duration; TUI shows countdown |
| CLI (non-server) mode | `cli/` | `-c` |
| Config file | `config/` | `-C` |
| Cert generation / CA | `ca/` | self-signed, P12, Let's Encrypt |
| Self-update | `update/` | |
| Websocket hub | `ws/` | pushes live events to Web UI + TUI |
| Interactive terminal dashboard | `tui/` | `--tui`; see "TUI" below |

Full flag/field list is the source of truth in `options/options.go` (`type Options struct`).
Repeatable flags use `stringSliceFlag` (e.g. `--tpl-var`). goshs takes no positional
arguments: `checkLeftoverArgs` refuses to start on any, because the flag package silently
drops everything behind the first one (`-o -b user:pass` started without auth, #417).

### CHECKLIST: adding a new flag / protocol / server

A flag or protocol touches **many** places. Missing any of these ships a
half-wired feature. Use `tftpserver/` (commit that added TFTP) as the reference
example. Work through **all** of these:

**Core (Go):**
1. `options/options.go` — add struct field(s); register flag(s) in `Parse()`
   (give both short + `--long` aliases like the siblings); add a block to the
   `usage()` help text.
2. `config/config.go` — add the field to the `Config` struct (with `json:"…"`
   tag), map it in `LoadConfig` (`opts.X = cfg.X`), and add it to the
   `PrintExample()` default struct.
3. `example/goshs.json.example` — add the JSON key(s) with default value(s).
   (Verify with `go run . -P`.)
4. For a new server: create the `xserver/` package (`New…Server(opts, …)` +
   `Bind() error` + `Start()`). `Bind()` acquires the socket(s) and stores them on
   the struct; `Start()` serves them (and binds lazily if `Bind()` wasn't called).
   Launch it in `server.StartAll` as `if opts.X { if err := srv.Bind(); err != nil
   { return nil, err }; go srv.Start() }` so port conflicts are fatal *before* the
   `--tui` dashboard grabs the terminal (see the StartAll bind note above).
5. `sanity/checks.go` — if it's a noisy/listening server, disable it in the
   invisible-mode block (and update that block's log message).
6. `utils/utils.go` `RegisterZeroconfMDNS(...)` — add a param + a
   `zeroconf.Register` block for the new service, AND update the **call site** in
   `server.StartAll` (the arg list is long and positional).

**UI:**
7. `tui/tui.go` `statusSegments()` — add a segment so the TUI status line shows
   the server when enabled (the pattern: `if o.X { add("<emoji> name :port") }`).
   Note: capture protocols (DNS/SMB/LDAP/SMTP) also have dedicated **panes**;
   transfer protocols (FTP/TFTP) only appear in the status line.
8. Web UI (`assets/js/src/…`) — only if the feature is web-facing; run
   `make generate` afterwards.

**Completions (all three):**
9. `completion/goshs.bash`, `completion/goshs.fish`, `completion/_goshs` (zsh) —
   add the new flag(s) to each. (These have historically drifted; keep them in
   sync.)

**External repos (separate GitLab Pages — see Related repositories):**
10. `goshs-docs` — add/extend a page under `content/usage/<feature>/_index.md`
    and update the flag reference in `content/usage/_index.md`.
11. `goshs-landing` — update `hugo.toml` description, plus `layouts/index.html`
    (meta keywords, the FAQ/answer prose, and the `featureList`).

**Dependencies:** adding a Go module is fine — the COPR build has networking
enabled and `go mod download` works at build time (see Releases). Choose
hand-rolling vs. a dependency on normal engineering merits (footprint, quality,
maintenance), not packaging constraints.

---

## Web UI

- **Hand-edited source** lives in `assets/js/src/*.js` (ES modules) and
  `assets/css/src/main.scss`. Edit these, never the built artifacts.
- **Built artifacts** (do not hand-edit) are committed under
  `httpserver/static/js/main.min.js` and `httpserver/static/css/style.css`.
- **Build step:** `make generate` runs `esbuild assets/js/src/main.js --bundle --minify
  --outfile=httpserver/static/js/main.min.js`, compiles SCSS with `sass`, and copies
  `embedded/` → `httpserver/embedded/`. **You must run `make generate` after editing
  `assets/js/src/` or the SCSS, or the served UI won't reflect your changes.**
- **Embedding:** `httpserver/embed_static.go` (`//go:embed static`) and
  `embed_embedded.go` (`//go:embed embedded`) bake assets into the binary.
- **HTML:** `httpserver/static/templates/index.html` is the served page; it pulls in
  `main.min.js?static`, plus vendored libs (marked, purify, highlight, xterm + addons).
- **Server→JS data passing:** done via `<meta>` tags injected into the template
  (e.g. TTL countdown), read by JS at load. There is no JSON config endpoint for this.
- **Inline handlers** (`onclick="foo()"` in `index.html`) only work if `globals.js` assigns
  `foo` to `window`; otherwise esbuild drops the function and the button is dead (#420).
  Guarded by `TestIndexHandlersExposedInBundle`.
- JS modules of note: `catcher.js` (shells + generator), `collab.js` (collaborator),
  `share.js`, `chat.js`, `files.js`, `preview.js`, `ws.js`, `state.js`,
  `modals.js`, `context-menu.js`, `theme.js`, `cli.js`, `globals.js`, `main.js` (entry).

---

## TUI (`tui/`)

- Entry: `tui.Run(...)` → Bubble Tea model in `tui/tui.go`. 7-pane model with keybinding
  dispatch and tick-based refresh; consumes live events from the ws hub.
- Panes include EVENTS, SHELLS, CHAT (`paneChat`), and **GENERATOR** (`paneGenerator`).
- Colors use the Nord palette constants (`nord4`, `nord7`, …) — do not hardcode ANSI.
- **Password reveal popup:** the status bar shows the auth *user* but never the
  password. Pressing **`p`** (in any pane except GENERATOR, where `p` edits LPORT)
  opens a modal overlay showing the basic-auth credentials — masked with dots
  until **`u`** toggles the plaintext; **`y`/`c`** copy it; **esc/q** close. Handled
  by `handlePasswordKey` (intercepted at the top of `handleKey`, so it's fully
  modal — `q` dismisses the popup instead of quitting) and rendered by
  `passwordPopup()` via `lipgloss.Place` over the body region. Only offered when
  `opts.Password != ""`; a bcrypt-hashed secret is shown but flagged as
  unrecoverable. Useful when the password was generated inline at launch
  (`-b "user:$(xkcdpass …)"`) and is otherwise unknown to the operator.
- Generator pane: `tui/generator.go` + the `generator*` methods in `tui.go`
  (`handleGeneratorKey`, `generatorView`, `generatorList`, `generatorOutput`).
  Keys: ↑↓/jk select, g/G first/last, i LHOST, p LPORT, n cycle encoding,
  y/c copy, q quit. Layout is **stacked vertically** (list on top, output below)
  so the output rows span full width and stay cleanly mouse-selectable.
- Clipboard copy (y/c): `copyToClipboard` writes via **two complementary paths**,
  because neither works everywhere:
  - **Native tool (`nativeCopy`)** — shells out to `xclip`/`xsel` (X11),
    `wl-copy` (Wayland), `pbcopy` (macOS) or `clip` (Windows). On Linux/BSD it
    only runs when a local display is present (`$DISPLAY`/`$WAYLAND_DISPLAY`).
    This is the path that works **locally**: many local emulators
    (gnome-terminal, konsole, plain xterm) do **not** honour OSC 52, so the
    escape sequence alone copies nothing there. On X11/Wayland it fills **both**
    the CLIPBOARD selection (Ctrl+V) and the PRIMARY selection (middle-click /
    Shift+Insert) — two independent writer processes, so the OSC 52
    "two-sequences-break-each-other" caveat does **not** apply here. Best-effort,
    returns bool; a plain SSH session has no display so it no-ops.
  - **OSC 52** — `osc52Seq` builds a sequence for a given buffer; `copyToClipboard`
    stages **two** back-to-back in `m.clipSeq` — system clipboard (`c`) **and** X11
    PRIMARY (`p`) — so both Ctrl+V and middle-click / Shift+Insert paste work over
    SSH. `View()` appends the pair to the frame exactly once then clears it
    (race-free way to reach the terminal under Bubble Tea v1, which has no
    `SetClipboard`). This is the path that reaches the operator **over SSH**, where
    the terminal is remote. **Multiplexers:** under **screen** the sequence is
    wrapped in screen's DCS passthrough (`$TERM` prefix `screen`, and not also in
    tmux). Under **tmux** it is emitted **plain** (no `osc52.Tmux()` wrap): tmux's
    passthrough needs `allow-passthrough on` (off by default, security-gated),
    whereas the far more common `set-clipboard on` makes tmux natively intercept a
    plain OSC 52, set its buffer and relay it out — so `set-clipboard on` is the
    documented tmux requirement (its default `external` blocks in-pane apps).
    Verified on operator terminals: bare kitty over SSH, screen, and tmux with
    `set-clipboard on` all copy both selections; gnome-terminal (no OSC 52) no-ops.
    (Historical note: a prior session found dual `c`+`p` sequences "broke copying"
    and reverted to `c` only; on operator retest that was a false negative — kitty
    over SSH accepts both — so the second sequence is back. If a terminal regresses
    on the pair, that history is why.)
  Both fire on every copy; each is a no-op where it does not apply, so local and
  remote operation are both covered. OSC 52 support is still best-effort (iTerm2,
  kitty, WezTerm, foot, recent xterm); the render path is verified — a real
  bubbletea program (with a window size) does emit the bytes. Dependency:
  `github.com/aymanbagabas/go-osc52/v2`.
- Helpers: `trunc` (guards n<=0), `hardWrap` (safe for width>=1), `padRight`,
  `padLines`, `sepRow` (horizontal divider for the stacked generator).

---

## Generator (dual-maintained — keep in sync!)

The reverse-shell generator exists **twice** and the two copies must stay in lockstep:

- Web: `SHELL_DB` (object) + `updateGeneratorOutput()` in `assets/js/src/catcher.js`.
- TUI: `var shellDB` ([]shellEntry) + `generateCommand()` in `tui/generator.go`.

Both hold the **same 29 payloads in the same order**. Encoding pipeline is identical
and must produce byte-identical output:
- placeholders: `{IP}`/`{ip}` and `{PORT}`/`{port}` (both cases) substituted.
- `none` → raw; `url` → JS-`encodeURIComponent` semantics (unreserved `-_.!~*'()`,
  space→`%20`); `base64` → standard base64.
- Templates prefixed `PS_B64:` are **always** emitted as UTF-16LE → base64 wrapped in
  `powershell -e`, ignoring the encoding selector.

There is currently **no automated test guarding drift** between the two tables. If you
edit one, edit the other in the same change. Tests: `tui/generator_test.go` covers the
Go side's substitution/encoding/keys/view.

---

## Build / test / release

Makefile targets: `generate` (build assets, above), `check` (= `fmt-check` + `vet`),
`fmt`, `vet`, `security`, `run-unit`, `run-unit-no-network`, `run-integration`,
`run-tests`, `run`, `install`, `new-version`, `clean`.

- Standard Go build/test: `go build ./...`, `go test ./...`. The `tui` package has a
  full test suite (`go test ./tui/`).
- `run-unit-no-network` runs the unit tests with network access disabled — useful for
  confirming tests don't depend on outbound connectivity (the COPR build itself now
  has networking, see Releases).
- Code must be `gofmt`-clean and pass `go vet`.

### Releases & packaging
- **Release notes come from `CHANGELOG.md`.** Every user-visible change adds a line under
  `## [Unreleased]` in the same change. `make new-version VERSION=vX.Y.Z` runs
  `scripts/cut-changelog.sh` (turns Unreleased into `## [X.Y.Z] - <date>`; refuses an empty
  section, a duplicate or a malformed version before touching anything), commits, tags and
  pushes. `release.yml` passes `scripts/release-notes.sh <tag>` to goreleaser as
  `--release-notes` and fails before publishing when the section is missing
  (`docker-release.yml` and `snap.yml` run separately on the same tag and do not check).
- Packaging lives in `packaging/` (COPR specs) and `snap/`.
- **The COPR token expires every 180 days** (secrets `COPR_LOGIN` + `COPR_TOKEN`, both change).
  The `copr` job in `release.yml` then fails the run; renew the token and rerun only that job.
- **COPR builds have networking enabled and the debug build disabled.** The spec's
  `go mod download` step works at build time, so adding new Go dependencies is fine
  and no vendoring is needed. (This resolved earlier failures — empty
  `debugsourcefiles.list` with `CGO_ENABLED=0` on fedora-rawhide-aarch64, and
  `go mod download` blocked by network isolation — which are now historical.)

---

## Related repositories (documentation & landing page)

Both are static [Hugo](https://gohugo.io) sites deployed as **GitLab Pages**:

- **Docs:** http://gitlab.com/patrickhener/goshs-docs/ — user-facing documentation.
- **Landing:** http://gitlab.com/patrickhener/goshs-landing/ — project landing page.

When adding/changing a user-visible feature or flag, the docs repo likely needs a
matching update.

> **Docs Hugo version skew:** build/verify docs against the Hugo version **pinned in
> the docs repo's CI**, not whatever Hugo is installed locally (they have diverged
> before — CI was on Hugo 0.154.5, theme "relearn" bumped to 8.3.0). Check the CI
> config in the docs repo for the current pinned version before trusting a local build.

---

## Security-sensitive areas (be careful editing)

- **ACL / auth** in `httpserver/`: `.goshs` per-directory auth/block files,
  `aclSatisfied()` (response-safe ACL checks), `verifyCredentials` (brute-force
  lockout with reset-after-duration; the attempt is **reserved** — counted — in the
  same critical section as the lockout check, *before* the bcrypt compare, and the
  failure path re-reads the map instead of reusing the entry pointer. Splitting
  check and update let concurrent bursts bypass the lockout — **GHSA-8f9w-966j-qhq9**;
  tests in `httpserver/middleware_test.go`), `GetClientIP` (feeds both the IP
  whitelist and the lockout key; forwarded headers are read only when the TCP peer is
  a `--trusted-proxy-whitelist` entry, and XFF is walked **right-to-left**, skipping
  trusted hops, returning the first untrusted entry — the leftmost entry is
  client-controlled behind an appending proxy, which was **GHSA-6vcx-pgmj-8c8g**;
  unparseable hops fail closed to the last verified address; tests in
  `httpserver/whitelist_test.go`), `sanitizePath` (path traversal; deliberately
  does **not** double-URL-decode, to preserve literal `%`/`+` in filenames).
  **`-d /` (serve the filesystem root) is supported**, so root-containment checks
  must go through `utils.WithinRoot(root, abs)`. Never test for `root+separator`
  (that becomes `//` for root `/` and rejects every path). HTTP `sanitizePath`, SMB
  `safePath` and SFTP `sanitizePath` use it. Web paths come from
  `FileServer.webrootRelPath` (keeps the leading `/`), and `sanity.Sanitize` trims
  trailing separators only down to the root (`trimTrailingSeparators`). Previously
  `-d /` silently served the working directory instead.
- **The `.goshs` `block` list and the `.goshs` config-file guard match on a
  *filename*, so every on-disk name alias that resolves to the same file must be
  normalized before the compare, or the hide/deny is bypassed.** This is an
  incomplete-fix chain: trailing-slash (CVE-2026-66064) → case (`EqualFold`,
  GHSA-3x28-6v7h-gg87) → **Windows trailing-dot/space + 8.3 short name**
  (**GHSA-wh5w-m4vw-7mjm**). The single source of truth is `httpserver/acl_protocol.go`:
  `normalizeName` strips a trailing `/` marker then trailing dots/spaces (syntactic,
  runs on every OS — a denylist *widening*, fail-closed); `blockListed`/`isACLFileName`
  compare through it; and `canonicalBaseName` resolves an 8.3 short name to the real
  entry via `os.SameFile` (gated by `needsCanonical`, i.e. only when the base contains
  `~`, so normal downloads do no extra I/O). Call sites that have a real absolute path
  use the path-aware `blockListedPath`/`isACLFilePath` (sendFile uses `file.Name()`, not
  `stat.Name()` — the latter reflects the alias on Windows): `sendFile`, DELETE, bulk
  share token (`handler.go`), bulk download top-level selection (`updown.go`),
  `webdavEnforceACL`/`aclError` (`webdav_acl.go`), and `ProtocolACL.Allowed`
  (SFTP/FTP/TFTP/SMB). Listing/walk sites (`visible`, `aclFile.Readdir`, the bulk
  walker) see canonical names already, so they use the normalized `blockListed`/
  `isACLFileName` directly. The **create side** goes through the same helpers:
  `containsACLName` (multipart upload, mkdir, `ProtocolACL.Allowed`) compares each
  component via `isACLFileName`, `upload()` additionally runs the path-aware
  `containsACLAlias` (an 8.3 `GOSHS~1` part replaced the ACL; GHSA-859g-8q3v-xc47, declined
  as out of scope, fixed as a bug; `TestUpload_GoshsShortName_Blocked`), and the HTTP `put()`/`deleteFile()` `.goshs` guards use
  `isACLFilePath` — an exact-spelling compare there let an anonymous `PUT /.goshs.` (or a
  multipart `filename=.goshs.`) create/overwrite the real ACL on Windows,
  **GHSA-8v6q-gvgc-m3vq** (dup **GHSA-fqxq-xh82-pcgh**). Regression tests (symlink-reproduced
  on Linux): `httpserver/security_bypass_test.go`, `httpserver/rename_acl_test.go`. When
  adding a new block/`.goshs` check — read *or* write — route it through these helpers.
  The next alias, **NTFS stream syntax** (`name::$DATA` = the main stream, `name:stream`),
  is refused centrally: `sanitizePath` rejects any `:` in the request path when
  `rejectStreamNames` (= Windows) is set, so every HTTP/WebDAV route (all go through
  it) gets 400/not-found. On other OSes `:` stays a legal name character. Reported as
  GHSA-8cm9-r3wh-pf4x, **declined as an advisory** (out of scope per SECURITY.md) and fixed
  as a bug. SMB has its own ADS null-sink (below). Tests: `httpserver/ads_stream_test.go`.
- **The `.goshs` per-folder ACL must be enforced on *every* protocol that serves the
  webroot, not just HTTP.** HTTP uses `applyCustomAuth`/`aclSatisfied`; WebDAV uses
  `webdavEnforceACL`/`aclFile.Readdir`. Credential-less transfer protocols (SFTP)
  cannot present a folder's basic-auth, so they enforce via
  `httpserver.ProtocolACL` (`acl_protocol.go`), which **fails closed**: a non-empty
  `.goshs` `auth` is an unsatisfiable requirement → hard deny; block-listed names and
  the `.goshs` file itself are denied; `FilterListing` hides `.goshs`, blocked
  entries, and auth-protected subdirs. SFTP wires `Allowed()` into
  `readFile`/`writeFile`/`listFile`/`cmdFile` (incl. the Rename *destination*) in
  `sftpserver/helper.go`. A prior gap where SFTP consulted only `sanitizePath` and
  never the ACL was **GHSA-2m7f-jq4x-rcj7** (full read/write bypass of protected
  folders); regression-tested in `sftpserver/acl_test.go`. The same gap in TFTP, FTP
  and SMB was **GHSA-q8gg-q2wc-w52g** (incl. anonymous download of the `.goshs` bcrypt
  hash); now TFTP checks `Allowed()` in `handleRead`/`handleWrite`, FTP wraps its afero
  fs in the outermost `aclFs` (also implements ftpserverlib's `ReadDir` extension to
  filter listings), and SMB checks in `handleCreate` (every handle is born there),
  the rename destination in `handleSetInfo`, and filters `handleQueryDir` via
  `FilterDirEntries`. `Allowed()` also rejects any `.goshs` path *component*. SMB's
  ADS null-sink branch (names containing `:`, e.g. `Zone.Identifier`) must also go
  through `safePath` + `Allowed()` (on the pre-colon base) and store the *contained*
  path; null-sink handles are never deleted on CLOSE and refuse rename in SET_INFO —
  the raw-path shortcut allowed out-of-share deletion/move, **GHSA-4wmw-c376-phcm**
  (`smbserver/ads_nullsink_test.go`). Likewise `IPC$` pipe handles keep the
  client-supplied pipe name in `smbHandle.PipeName`, **never** `Path` (which stays
  empty), all SET_INFO on a pipe is refused, and CLOSE never deletes a pipe handle —
  storing the raw pipe name as `Path` gave unauthenticated arbitrary file deletion via
  disposition + CLOSE, **GHSA-p6c9-h3f7-xq9f** (`smbserver/ipc_pipe_test.go`). Tests:
  `{tftpserver,ftpserver,smbserver}/acl_test.go`. When adding a new read/transfer
  protocol, wire `ProtocolACL` or you reopen this class.
- **`findEffectiveACL` fails closed.** A `.goshs` that cannot be read/parsed (incl. a
  dangling symlink) yields `Auth: denyAllAuth` (unsatisfiable, no `:`) plus the error,
  because callers log the error and use the ACL anyway. `findSpecialFile` skips
  non-regular `.goshs` entries, and directories that do not exist are skipped so
  ancestors still govern. Previously a *directory* named `.goshs` (creatable via
  `?mkdir`) made the resolver return an empty ACL, dropping all inherited auth/block
  for the subtree — **GHSA-mhxc-hfx2-7w79**. `handleMkdir` now refuses any `.goshs`
  component (`containsACLName`, shared with the upload guard). Tests:
  `httpserver/goshs_dir_acl_test.go`. **Callers must apply the returned ACL even when
  `err != nil`** — never guard the check with `aclErr == nil`. `?bulk` (top-level
  selection *and* the walker) and the share-token mint did exactly that, so a malformed
  or dangling `.goshs` let anonymous clients zip the protected subtree —
  **GHSA-3q39-wmcx-q397** (`httpserver/failclosed_acl_test.go`).
- **Multipart `POST …/upload` evaluates the ACL per part, not just for the URL dir.**
  Folder uploads (#278) keep the raw `Content-Disposition` filename's sub-path, so a
  part can land in a descendant directory with its own `.goshs`; `prepareWrite` only
  checks `targetDir` and `findEffectiveACL` walks *upwards*, so that descendant ACL was
  never consulted — unauthenticated create/overwrite into protected subdirs,
  **GHSA-625w-3rc8-3c3h** (v2.1.7). `upload()` now runs `findEffectiveACL(filepath.Dir(
  finalPath))` + `aclSatisfied` for every nested part (cached per dir per request;
  denied parts are skipped). Tests: `httpserver/nested_upload_acl_test.go`.
- **Recursive deletes check the whole subtree, not just the addressed path.**
  `findEffectiveACL` only walks *up*, but `os.RemoveAll` deletes *down*, so DELETE of
  an unprotected ancestor destroyed nested auth-protected/block-listed subtrees (and
  `DELETE /` the webroot) — **GHSA-rf62-vgq5-ggq5**. `FileServer.subtreeRemovable`
  (`acl_protocol.go`) walks the subtree (no symlink follow), requires every dir's
  effective ACL to be satisfied, refuses any block-listed entry (incl. `name/`) and the
  webroot itself. Wired into HTTP `deleteFile` (which now also uses a dir's *own* ACL),
  WebDAV `RemoveAll`, FTP `aclFs.RemoveAll` and SFTP `Rmdir` (via
  `ProtocolACL.SubtreeAllowed`). SMB only uses non-recursive `os.Remove`. Tests:
  `httpserver/delete_acl_test.go`, `{ftpserver,sftpserver}/acl_test.go`. Any new
  recursive delete must go through it.
- **Renames check the moved subtree too.** Block entries (and inherited auth) are
  declared in an *ancestor* `.goshs`, so renaming the directory that holds a block-listed
  file out of that scope served it at the new path — **GHSA-95fx-g5c4-6f8f**.
  `FileServer.subtreeMovable` (`acl_protocol.go`) allows a directory rename only if
  `subtreeRemovable` (nothing protected below) **or** the new parent's effective ACL keeps
  the old parent's constraints (same `Auth` if set, block list ⊇), and never if the dir
  itself is block-listed (`name`/`name/`). A `.goshs` inside the subtree travels with it.
  Wired into WebDAV `Rename` (MOVE), FTP `aclFs.Rename`, SFTP `Rename` and SMB
  `FileRenameInformation` (via `ProtocolACL.RenameAllowed`). Tests:
  `httpserver/rename_acl_test.go`, `{ftpserver,sftpserver,smbserver}/acl_test.go`. Any new
  rename/move sink must go through it.
- **`"name/"` folder block entries must be honoured everywhere, not just the HTTP
  listing.** The bare-name compare (`blockListed`/`blockListedPath`) never matches a
  `"name/"` entry, so WebDAV PROPFIND, FTP/SFTP/SMB listings and the `?bulk` zip of a
  parent listed and served blocked folders — **GHSA-5v54-7vcp-2f4h**. Use
  `blockListedEntry(block, name, isDir)` in every listing filter (`ProtocolACL.visible`,
  `aclFile.Readdir`, `subtreeRemovable`) and `FileServer.dirBlockListed(abs)` (existing
  dir hidden by its parent's *effective* ACL; webroot never; unreadable ACL fails
  closed) at every open/list/select site: `ProtocolACL.Allowed`, `webdavEnforceACL`,
  `aclError`, `doDir` (formerly only the immediate parent's `.goshs`), bulk top-level
  selection, the bulk walker (`filepath.SkipDir`) and the share-token mint. As
  documented, files *inside* a blocked folder stay reachable by exact path on every
  protocol (HTTP parity). Tests: `httpserver/block_folder_test.go`.
  The converse also holds: a **bare** entry (`"secret"`) blocks a *directory* of that
  name too, not only a file, on every protocol. `blockListedEntry` matches the bare
  name for dirs and `dirBlockListed` accepts both spellings. The HTTP listing
  (`constructItems`) used to compare entries against the display name (`secret/`) via
  the removed `removeItem`, so bare-blocked folders stayed listed and browsable over
  HTTP only, and the GHSA-wh5w alias normalization was skipped (#389;
  `httpserver/listing_block_test.go`). `constructItems` now filters in its loop via
  `blockListedEntry`. Because block lists merge down from ancestors, a bare entry
  hides every same-named dir *below* it as well. Never reintroduce a display-name
  compare in a listing.
- **Bulk download** zip walker enforces per-file ACL and excludes `.goshs` during the
  recursive walk (regression-tested in `httpserver/bulk_acl_test.go`) — a prior bug let
  parent-dir bulk selection bypass nested `.goshs` auth/block.
- **Chat is cross-viewer stored content — every client-supplied field rendered via
  `innerHTML` must go through `esc()` (or DOMPurify for markdown bodies).** The
  reaction hover tooltip (`showReactionTip` in `chat.js`) concatenated the raw
  reaction key, a stored XSS from any (incl. anonymous) chat participant to every
  other viewer — **GHSA-hwm6-6mhm-83f5**. Fixed by `esc(emoji)` plus server-side
  `validReactionEmoji` (`ws/client.go`): ≤32 bytes, valid UTF-8, no control code
  points, and the only ASCII allowed is the keycap bases `0-9#*`. Tests:
  `ws/ws_test.go` (`TestDispatchReadPump_ReactRejectsMarkup`, `TestValidReactionEmoji`).
- **File names never reach a URL sink raw in the web UI.** `data-name` is decoded by
  `dataset`, so a file named `javascript:alert(1)` passed to `window.open`/`iframe.src`/
  `a.href` ran script on the goshs origin (no HTTP request → the untrusted-content CSP
  never applies) — **GHSA-9hw4-3ffw-wpp8**. The context menu builds every URL with
  `rowURL(data-value)` (`context-menu.js`: per-segment `encodeURIComponent`, leading `/`,
  slashes collapsed so `//host` can't go protocol-relative). Use it (or `encodePath`
  in `files.js`) for any new URL built from a file name.
- **`-b` may hold a bcrypt hash; every protocol must verify it as a hash.** HTTP/WebDAV
  (`verifyCredentials`), FTP (`AuthUser`) and SFTP (`SFTPServer.checkPassword`) all go
  through `utils.CheckPassword` (bcrypt for `$2a$`/`$2b$`/`$2y$`, constant-time compare
  otherwise). FTP/SFTP previously compared the literal string, so the *hash* logged in
  and the real password did not — **GHSA-qjjr-pc25-pj69**. NTLM (SMB) needs the plaintext,
  so `sanity.FurtherProcessing` refuses `-smb` with a hashed `-b`. Tests:
  `utils/password_test.go`, `{ftpserver,sftpserver}/auth_test.go`, `sanity/checks_test.go`.
  SFTP auth is mandatory, so an **empty** configured password must never authenticate:
  `sanity.Check` refuses `-ftp-sftp` with `-b 'user:'`, and `SFTPServer.checkPassword`
  returns false when `Password == ""` (defence in depth) — **GHSA-hhv7-wp66-4vfv**
  (incomplete fix of CVE-2026-62325). Test: `sftpserver/auth_test.go`.
- **SMB sessions are bound to the connection that authenticated them.** The SessionID
  in a request header is client-chosen; `handleTreeConnect` used to accept any
  server-wide session with `Authed` set, and IDs came from a sequential counter, so an
  unauthenticated connection could reuse another client's session (and LOGOFF it) —
  **GHSA-grm2-rp49-4ffc** (dup **GHSA-pw36-69cp-8hjp**). Now IDs come from `crypto/rand`
  (`createSession`), every `Authed = true` goes through `bindSessionLocked(cs, sess)`,
  TREE_CONNECT requires `sess.authedOn(cs)` (lookup only, never create), LOGOFF requires
  the session to be bound to/created by `cs`, response signing uses only bound sessions,
  and `releaseConnSessions` drops a session once its last connection closes. We speak
  SMB 2.x only (no multichannel binding), so every connection authenticates itself.
  Tests: `smbserver/session_hijack_test.go` (real go-smb2 login + raw second connection).
- **SMB `QUERY_DIRECTORY` patterns are attacker-controlled**: `wildcardMatch` must stay
  linear (iterative greedy, single-star backtracking). The former recursive matcher was
  exponential in the star count — unauthenticated CPU DoS, **GHSA-3vjf-pqxp-rwpc**. Tests
  in `smbserver/protocol_test.go` (exhaustive equivalence vs the old matcher + timing).
- **HTTP `PUT` and multipart `upload()` honour the `.goshs` block list** via
  `FileServer.writeBlockListed` (`blockListedPath` + `dirBlockListed`, checked per part
  for nested uploads). They only applied the ACL *auth*, so a hidden file could be
  overwritten/replaced while every other path pretended it did not exist —
  **GHSA-jghp-446c-v7gp**. Tests: `httpserver/write_block_acl_test.go`.
- **Served webroot files are untrusted content.** Any uploader (anonymous on open /
  `--upload-only` deployments) can plant `.html`/`.svg`, so `sendFile` and WebDAV
  GET/HEAD (`untrustedContentMiddleware`) send
  `Content-Security-Policy: sandbox allow-scripts allow-forms allow-popups …` — **never
  `allow-same-origin`** — via `applyUntrustedContentHeaders` (`httpserver/untrusted.go`).
  **Do not add `nosniff`**: the CSP already covers sniffed content, and nosniff makes
  browsers block `<script src>` payloads served extensionless / as `.txt` / polyglots.
  The document runs in an opaque origin: hosted PoC pages still execute, but calls back
  to goshs carry `Origin: null` and fail `checkCSRF` / the ws `OriginPatterns` check.
  PDFs are exempt (Chromium won't render a PDF in a sandboxed doc; preview iframe).
  Inline serving without this was stored XSS → origin takeover, **GHSA-7768-5mfg-ph68**.
  Tests: `httpserver/untrusted_test.go`. Keep `checkCSRF` rejecting `Origin: null`.
- **Global auth (`-b` / `-ca`) must cover every protocol that serves the webroot.**
  TFTP has no credential field and `-ca` (TLS client certs) only reaches the HTTP/WebDAV
  listeners, so with `-b` TFTP served/accepted writes anonymously, and with `-ca` alone
  FTP and SMB fell back to open (accept-anything) mode — **GHSA-826r-wj9m-pgcv**.
  `sanity.Check` now refuses `-tftp` with `-b`/`-ca`, and `-ftp` (plain)/`-smb` with
  `-ca` unless `-b` has a real password. Defence in depth: `GlobalAuth` on
  `TFTPServer` (deny every RRQ/WRQ), `FTPServer` and `SMBServer` (`authRequired()`;
  global auth with no protocol credentials refuses every login). Tests:
  `sanity/checks_test.go`, `{tftpserver,smbserver}/global_auth_test.go`,
  `ftpserver/auth_test.go`. A new credential-less protocol must refuse global auth too.
- **The `-ipw` IP whitelist must cover every protocol that serves the webroot.**
  `server.StartAll` builds one `*httpserver.Whitelist` and passes it to HTTP/WebDAV
  (`IPWhitelistMiddleware`), FTP (`ClientConnected`), SFTP, TFTP (`handleRequest`) and
  SMB (`SMBServer.allowedPeer`, checked in the `Start()` accept loop, which closes the
  connection before any SMB parsing). SMB never received it, so any host had full
  read/write over SMB while HTTP/FTP returned 403 — **GHSA-56r8-c6f2-jxhp**
  (`smbserver/whitelist_test.go`). This means under `-ipw` SMB hash capture works only
  from whitelisted hosts. A malformed `-ipw` is now a fatal startup error
  (`registerWhitelistWebhook` returns it): it used to warn and pass a `nil` whitelist,
  so HTTP/FTP panicked per request and a nil-tolerant check would fail open. The pure
  capture servers (DNS/LDAP/SMTP) do not serve the webroot and are deliberately not
  whitelisted. A new webroot-serving protocol must take `wl` too.
- **`-c` and `--catcher` require a real password**, not a non-empty `-b`:
  `sanity.hasBasicAuthPassword` (`-b ':'` / `'user:'` fail), and `config.LoadConfig`
  leaves `BasicAuth` empty when both config auth fields are empty (it used to join them
  into `":"`, which passed the guard and ran the command feature unauthenticated) —
  **GHSA-q8c9-w8wx-m36c**. Tests: `sanity/checks_test.go`, `config/config_test.go`.
- **The catcher web API is gated on `--catcher`, not just its UI panel.** `?catcher-api`
  (GET/POST/DELETE) and `?catcher-ws` go through `FileServer.denyCatcherDisabled`
  (`catcherWebEnabled()` = `Options.Catcher && !Invisible`; 404, or a dropped connection
  under `--invisible`). The TUI SHELLS pane shares the same `catcher.Manager` and works
  without `--catcher`, so the ungated routes let anonymous web clients hijack shells caught
  in the TUI and bind arbitrary listeners (incl. loopback) — **GHSA-4rm2-5fhf-r98h**.
  Tests: `httpserver/mode_gates_test.go`.
- **`--invisible` / `--silent` withhold *names*, so every route that reveals what is served
  must honour them.** `?ws` (the collaborator feed carries every fetched URL and captured
  hashes) drops the connection under `--invisible` (**GHSA-pvvr-rgjr-rv9r**) and is a 404
  under `--silent` (**GHSA-8g3f-7c79-j6xg**) — unless global auth (`-b`/`-ca`,
  `FileServer.hasGlobalAuth`) is set, because the documented `-I -c` use sends commands over
  `?ws` with credentials; `?bulk` (a recursive listing + contents) is a
  404 under `--silent` (**GHSA-8mj6-8x47-4hpj**); `?smtp` drops under `--invisible`
  (fingerprint; SMTP is off there anyway). `?embedded`/`?conpty` still serve exact-name
  payloads in invisible mode by design. Neither mode serves the web UI, so no legitimate
  client needs these. A new feed/listing-style route must check both flags. Tests:
  `httpserver/mode_gates_test.go`.
- **`?search` reveals names from the whole tree, so it must hide at least what the
  listing hides.** `FileServer.search`/`searchTree` (`httpserver/search.go`): the
  webroot's effective ACL is applied up front (401); `.goshs` and `.goshs-chat` are
  never returned; entries are filtered with `blockListedEntry` against the *parent's*
  effective ACL (blocked folders are `SkipDir`ed, not just hidden); an auth-protected
  directory may itself match (the parent listing shows it) but is only descended into
  when `aclSatisfied`; `filepath.WalkDir` never follows symlinks. Route gates in
  `earlyBreakParameters`: share token → 403, `--invisible` → dropped connection,
  `--silent` → 404, `--upload-only` → 403. The web UI renders every result field via
  `esc()`. Tests: `httpserver/search_test.go` (each guard mutation-checked).
- **`-hw`/`--hide-webroot` (#418) means no client-facing output carries a host path.**
  HTTP: page title/header/CLI prompt show `webroot`, `?goshs-info` masks every path field,
  `?json` drops symlink targets, webhooks go through `FileServer.displayPath`, and
  `handleError` replaces any message that `utils.MentionsPath` flags with the plain status
  text (so a blocked file still reads like a missing one). FTP and SFTP send `err.Error()`
  to the client, so `hidePathFs` / `hidePathHandler` (`{ftpserver,sftpserver}/hidepath.go`)
  wrap the whole driver and pass every error through `utils.HidePaths`; SFTP also starts in
  `/` instead of the real webroot. SMB's share root reports `\` as its name
  (`handleName`). TFTP replies are constant strings. Logs, the TUI and `-c` command output
  still show paths. A new route, info field or protocol must honour the flag. Tests:
  `httpserver/hide_webroot_test.go`, `{ftpserver,sftpserver,smbserver,utils}/hidepath_test.go`.
- **Chat routes honour the webroot's `.goshs` ACL.** `?chatUpload` goes through
  `prepareWrite(<webroot>/.goshs-chat)` (the resolver skips the not-yet-existing dir, so the
  webroot ACL governs) and `?chatDown` through `webrootACLSatisfied` — chat upload used to
  write into an auth-protected webroot anonymously, **GHSA-xf2q-x272-c5xc**. The `?ws`
  socket (collaborator feed, chat incl. clear commands) is gated the same way, checked
  *after* the `--invisible`/`--silent` gates so invisible mode never answers 401 — it
  upgraded anonymously when only a webroot `.goshs` (no `-b`) protected the server,
  **GHSA-4xq5-84mq-qmcg** (`httpserver/mode_gates_test.go`). `?goshs-info` (webroot, key/cert paths, ports)
  is gated the same way via `webrootACLSatisfied`, but only when it would answer (not
  under `--invisible`/`--silent`, so no 401 fingerprint) — **GHSA-w9p6-x355-rrcc**.
- **goshs never writes or serves its own secrets from the webroot.** Let's Encrypt (`-sl`)
  stores `key`/`cert` in `config.Dir()/letsencrypt/` (0700/0600) — it used to write them to
  the CWD, i.e. the default webroot, so anyone could download the TLS private key,
  **GHSA-wgcq-p53h-vqxm**. TUI exports (`E`/`e`) and saved attachments (`s`) go to
  `config.Dir()/exports/` (0700/0600; `tui.exportDir`, overridable via `exportDirFn` in
  tests) instead of the CWD, **GHSA-87hr-p7g9-523r**. Defence in depth:
  `sanity.FurtherProcessing` → `checkSecretsOutsideWebroot` refuses to start when
  `-sk`/`-sc`/`-p12`/`-o`/`-fhk` (SFTP host key, **GHSA-m7cv-3537-fq64**) resolve (`pathInside`: compares existing ancestors with `os.SameFile`, never by spelling, so symlinks and alternate-case paths on macOS/Windows are caught) inside the webroot while
  any webroot-serving server is on (`servesWebroot`: HTTP, WebDAV, FTP, TFTP, SMB) — same
  idea as the config-file-in-webroot check in `sanity.Check`. Tests:
  `sanity/webroot_secrets_test.go`, `tui/export_dir_test.go`.
- **Collaborator body capture is capped.** `emitCollabEvent` reads at most
  `maxCollabBody` (64 KiB) of a request body, adds `collabTruncatedMarker` past that,
  and runs on unauthenticated routes (`logOnly`, mkdir, error paths). Every event is
  kept in the hub's 1000-entry ring buffer, so an unbounded `io.ReadAll` was a heap
  DoS. Reported as GHSA-wmcq-72q4-p849, declined (DoS is out of scope) and fixed as a bug.
- The rogue protocol servers (SMB/LDAP/SMTP/DNS) capture credentials/NTLM by design;
  changes there have real security impact.
- **`--no-delete` / `--upload-only` mean "no destruction of existing content" across
  *every* write protocol** — treat overwrite (truncating open), in-place write,
  truncate/shrink, rename/move **and metadata changes (chmod/chown/chtimes)** as deletion-class operations and refuse them for
  pre-existing files. This invariant is enforced per-protocol and must stay in lockstep:
  HTTP/WebDAV (`updown.go`, `webdav_acl.go` — incl. the `LOCK` verb, which plants
  lock-null files), FTP (`noDeleteFs`), SFTP (`helper.go`), TFTP (`handleWrite`), and
  SMB. FTP's `noDeleteFs` backs **both** flags (`clientFs()` wraps it for
  `NoDelete || UploadOnly`; upload-only previously only blocked reads, so STOR/RNFR/
  DELE/SITE RMDIR destroyed drop-box content — **GHSA-c3p2-6762-cf9j**) and refuses
  *every* write open of an existing file except a pure `O_APPEND` (ftpserverlib opens
  `REST n` + `STOR` as `O_WRONLY|O_CREATE` without `O_TRUNC` and seeks, an in-place
  overwrite — **GHSA-qwpj-g46h-59wx**); new files get `O_EXCL`. SFTP `writeFile` takes
  `noClobber` (UploadOnlyHandler always true; DefaultHandler for either flag) and
  creates `O_EXCL`. Metadata: `noDeleteFs` also refuses `Chmod`/`Chown`/`Chtimes` (FTP
  `SITE CHMOD`/`MFMT`), and SFTP `cmdFile` refuses a `Setstat` carrying the permissions
  attribute under `NoDelete` (upload-only SFTP refuses all Filecmd) — `chmod 000 /` took
  the whole share down persistently, **GHSA-rqv7-6c67-mgjf**. Tests: `ftpserver/modeflags_test.go` (incl. a raw-protocol E2E
  REST+STOR), `sftpserver/handler_test.go`. SMB's `SET_INFO FileBasicInformation` (chtimes) also checks `protectExisting`
  (inside the "times present" branch, so all-zero no-op requests still succeed) —
  **GHSA-w845-8w5w-hgx5** (dup **GHSA-f5r2-q83m-jwx8**), incomplete fix of rqv7. SMB routes all four of its sinks — WRITE opcode (`handleWrite`), overwrite
  dispositions + `Truncate` (`handleCreate`/`handleSetInfo`), and `FileRenameInformation`
  — through `SMBServer.protectExisting(localPath)`, which returns true only when a flag
  is set **and** the path is not in `newlyCreatedPaths` (so the operator's own
  create→write→rename upload flow keeps working). The multipart `upload()` stages into
  a unique `os.CreateTemp` file (not the former fixed `<name>~`, which truncated and
  consumed a pre-existing `name~` — **GHSA-5q79-f559-j56x**) and, under the flags,
  finalizes with `finalizeNoClobber` (`os.Link`, `O_EXCL` copy fallback) so a target
  that appears after the pre-stream Stat is never replaced. When adding a new write path to any
  protocol, wire this guard or you reopen the GHSA-966r/275v/jx6h/ppvh/2q29/vw29 class.
  Regression tests: `smbserver/nodelete_test.go`, `tftpserver/tftpserver_test.go`,
  `httpserver/webdav_modeflags_test.go`, `httpserver/handler_test.go`.

---

## Conventions

- Match surrounding code style; keep comments at the density of the file you're in.
- Don't commit/push unless asked; if on `main`, branch first.
- `.ghfs/` is read-only GitHub issues (see `.claude/rules/ghfs.md`); never write to it.
- Persistent cross-session memory & past-work observations: see the user's memory store
  and the claude-mem tooling (the SessionStart context lists recent observation IDs).
