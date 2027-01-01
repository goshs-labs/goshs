# Changelog

What changed in each release of goshs. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

Add a line under **Unreleased** with every change a user would notice.
`make new-version` turns that section into the release's, and the release
workflow publishes it as the notes on GitHub. Notes for v2.1.9 and older are on
[GitHub Releases](https://github.com/goshs-labs/goshs/releases).

## [Unreleased]

## [2.2.0] - 2027-01-01

### Upgrade notes

- goshs refuses to start when arguments are left over, for example in `-o -b user:pass`, where `-o` takes `-b` as its file name. It used to ignore the rest and start without a password. Scripts that pass stray arguments need fixing (#417).
- goshs refuses to start when the config file is anywhere inside the webroot, not only directly in it (#387).
- `PUT` needs write access to the folder, not only to the file. When goshs does not run as root, a replaced file may end up owned by the goshs user (#414).

### Security

- **Script execution through a `javascript:` file name in the web UI (GHSA-9hw4-3ffw-wpp8, High)**: opening such a file from the context menu ran its name as script on the goshs origin. The menu now builds every URL from the encoded path.
- **Websocket open when only a webroot `.goshs` protects the server (GHSA-4xq5-84mq-qmcg, Medium)**: `?ws` let anonymous clients read the collaborator feed and write to or clear the chat. It now requires the `.goshs` credentials.
- **`?goshs-info` ignored the `.goshs` login (GHSA-w9p6-x355-rrcc, Medium)**: it showed the webroot, ports and key paths without credentials.
- **`?bulk` ignored a `.goshs` that could not be read (GHSA-3q39-wmcx-q397, Medium)**: a broken `.goshs` let anonymous clients download the protected folder as a zip. It now denies access, as does creating share links.
- **SFTP host key inside the webroot (GHSA-m7cv-3537-fq64, Low)**: goshs refuses to start when `-fhk` points into the webroot.
- **`-smtp-domain` was never applied (GHSA-p5mq-j48q-vhgg, Low)**: mail for other domains is now refused.

### Added

- `-hw` / `--hide-webroot` keeps the webroot path out of everything clients see: web UI, info endpoint, error pages, JSON listing, webhooks, FTP, SFTP and SMB (#418).
- Search across all folders from the web UI's search box, or with `/?search=<term>` (#377).
- `--print-completion` writes the completion script for bash, fish or zsh to stdout, so you can put it where you like (#402).

### Changed

- "Share link" is hidden in the context menu when no authentication is set, because sharing needs it (#421).
- The collaborator keeps at most 64 KiB of a request body and marks longer ones as truncated (#401).

### Fixed

- Web UI: deleting selected files and "select all" work again. "Select all" only picks the rows the filter shows, and refused deletes are reported (#420).
- Web UI: no more 404s from the catcher API when `--catcher` is off (#419).
- A `PUT` that fails or is aborted keeps the existing file instead of deleting it (#414).
- `-d /` serves the filesystem root instead of the working directory (#390).
- Bulk zip: correct entry names when serving `/` or when the webroot's path appears again further down (#411).
- `PUT` no longer answers 400 when the config file has a relative `directory` (#388).
- FTP with a self-signed certificate creates it once instead of on every `FEAT` and `AUTH`, which kept the CPU busy (#400).
- A crash when a websocket client disconnected while it was being sent earlier events (#375).
- Share link downloads no longer leave the file open (#398).
- `?embedded` answers 404 for a missing file instead of an empty 200 (#404).
- A failed `.goshs` login is answered once, not twice in the same response (#397, #399).
- `.goshs`: folders blocked by their bare name are hidden in the HTTP listing too (#389).
- `.goshs` on Windows: alternate names of a file (`name::$DATA`, `GOSHS~1`) no longer get around block lists or the protection of the `.goshs` file (#401, #403, #422).
- The check for secrets inside the webroot also catches paths spelled in a different case on macOS and Windows, and symlinked webroots (#413).
- Several SFTP servers in one process no longer share their authorized keys (#412).

### Dependencies

- Go modules: `coder/websocket` 1.8.17, `fclairamb/ftpserverlib` 0.35.1, `miekg/dns` 1.1.74, `spf13/afero` 1.16.1, `golang.org/x/crypto` 0.62.0, `golang.org/x/net` 0.65.0, `golang.org/x/term` 0.49.0, `golang.org/x/text` 0.45.0, `go-pkcs12` 0.8.0.
- Newer Go and Alpine base images for Docker.
