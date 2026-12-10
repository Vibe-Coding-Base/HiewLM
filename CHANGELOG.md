# Changelog

All notable changes to hiewLM. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.7.2] - 2026-12-10

### Fixed

- The triage popup no longer cuts long rows off at its right edge. A row wider
  than the popup (a PDB path, a hash, a long finding or IOC) now wraps onto
  further lines, with each continuation line under the value column, so it is
  read whole without Shift+←→ scrolling. The popup also grows to 140 columns on a
  wide terminal, and the key hints moved to the bottom border so the title stops
  being truncated too.

### Documentation

- The README explains how to update: hiewLM never reaches the network, so there
  is no built-in updater; download the new release, or reinstall both tools with
  one `cargo install --git` line.

## [0.7.1] - 2026-10-14

### Fixed

- The published Windows binary could be flagged by antivirus heuristics (e.g.
  Kaspersky "Trojan.PowerShell.Generic") because the embedded detection rules put
  a cluster of PowerShell download-cradle tokens - `-encodedcommand`,
  `downloadstring`, `frombase64string`, `new-object net.webclient` and friends -
  in `.rdata` as plaintext. A malware-analysis tool must carry these indicators,
  but it need not advertise them in cleartext: the rule tables and the XOR-search
  needles now ship deflated and are inflated at load, so the cluster is no longer
  a plaintext run a heuristic trips over. The same reason AV engines compress
  their own signature sets. Rule counts and overrides are unchanged.

## [0.7.0] - 2026-09-19

### Added

- **Image metadata.** JPEG, PNG and TIFF are now first-class in the document
  view: opening one shows its EXIF, XMP and PNG-text as a navigable structure
  and reads out who and what device made it, when, and — decoded to signed
  decimal degrees — where. GPS coordinates, an author or camera-owner name, and
  an embedded thumbnail that may still hold a pre-crop image are surfaced as
  findings. Nothing is decoded beyond the metadata; the pixels are never touched.
- **Identity metadata as findings.** Across documents and images, the fields
  that leak identity — author, last-saved-by, company, manager, template path,
  GPS — are raised in the Findings pane, and the triage screen carries a `META`
  and `GPS` badge so the view is discoverable. These add no threat score: a name
  is context, not a verdict.
- **Plugins menu** (`P`). A single place for the tools that run on the open
  file — YARA scan and the encoded-data recovery tools today — filtered to what
  the file supports, so it answers "what can I do with this file" rather than
  listing tools that would do nothing. Stack-string reconstruction appears for
  an executable and not for an image; more tools will land here.
- **Metadata scrub.** From the Plugins menu on a document or image, or
  `hiewlmc scrub <file>`, write a copy with the identity fingerprint removed:
  author, last-saved-by, company, manager, template path, GPS, owner, the camera
  make and model and the authoring software. The original is never modified — the
  clean copy is a new file, and the TUI previews exactly what will be removed
  before it writes. Timestamps and technical parameters are kept. Works on OOXML
  packages (repackaged) and JPEG/PNG/TIFF images (scrubbed in place in the copy).

### Changed

- Document panes now follow the file type: an image, PDF or archive no longer
  shows a Macros tab it can never fill. Macros is kept for OLE and OOXML, the
  formats that can carry VBA.
- The popups are redrawn: menus (Plugins, Block, Copy, Color) carry the selection
  on a highlight bar with aligned columns instead of a "►" typed into the text;
  the help is rebuilt with a consistent two-column layout; every popup gains a
  column of padding; and the middle-dot separator is replaced with a hyphen.
- The function bar groups the keys that need Shift after a `Shift:` label, so a
  capital `P` for Plugins reads as "hold Shift" without guessing — a terminal in
  raw mode cannot report Shift on its own to swap the bar as HIEW does.
- The documentation covers images, the Plugins menu and the scrub, and a GitHub
  wiki is generated from `docs/` and kept in sync automatically.

## [0.6.2] - 2026-09-07

### Changed

- The development-time design document (`docs/DESIGN.md`) is gone; the two guides
  that face outward — `USAGE.md` and `DEVELOPMENT.md` — are the documentation.
- The README now shows the running tool: triage, document findings, hex and
  disassembly, captured from the published binary.

### Fixed

- Packer identification matched product *names* anywhere in a file, so any file
  that merely mentions a packer read as packed. hiewLM triaging its own binary
  reported itself as ConfuserEx-obfuscated, then — after the first pass — as an
  NSIS installer, because its embedded `packers.txt` contains every marker
  string. Obfuscator markers now join packer and protector markers as
  identity-only (never a headline or score on their own), and a file matching
  four or more distinct product markers is treated as a name list — a signature
  database, an AV engine or hiewLM itself — rather than a sample packed by a
  dozen packers. Structural evidence (entry signatures, section names) is
  unaffected, and a genuine single-marker installer or runtime is still named.

## [0.6.1] - 2026-09-04

### Fixed

- Saving in the editor (`w`, `F9`) failed on Windows with "cannot replace": the
  buffer still had the sample memory-mapped while the temporary file was renamed
  over it. The same defect as the one fixed in the command-line tools in 0.6.0,
  in the last place that rewrites a file it holds open. Note that editing history
  no longer survives a save — the changes are in the file at that point, and
  replaying them over the saved bytes would apply them twice.
- The buffer stayed dirty after a successful save, so the editor never took its
  own "no changes to save" path.

## [0.6.0] - 2026-09-04

### Added

- **Triage screen** (`2`) and `hiewlmc triage`: one verdict from hashes
  (MD5/SHA-1/SHA-256/CRC32/ssdeep/imphash/rich/authentihash), packer and builder
  identification, structural anomalies, import capabilities, indicators and an
  entropy map. Text, JSON or Markdown output; a directory is ranked worst-first.
- **Document and archive analysis** as a fourth view mode: OLE2, OOXML, RTF, PDF
  and ZIP, with a navigable structure tree, decompressed VBA macro source, and
  the findings that decide whether a file is a lure. Also `hiewlmc office`.
- **YARA scanning** via yara-x (`--features yara`), feeding the triage verdict.
- **Encoded-data recovery**: single-byte key hunting (`Alt+X`), repeating-XOR key
  recovery (`Alt+K`), and a view lens (`L`) that decodes hex, text and
  disassembly without modifying the file.
- **Stack-string reconstruction** (`Alt+S`) and disassembly annotated with the
  imported API a call reaches and the string a data reference points at.
- **Notes that survive**: comments, bookmarks, slots and markers keyed by the
  sample's SHA-256, so they follow the file through renames and moves.
- **ELF and Mach-O structural checks** on a par with the PE ones.
- **Detection rules as data** — 359 API, 83 packer, 283 indicator and 210
  document rules in text files, overridable from the config directory.
  `hiewlmc rules` shows what is loaded.
- **Findings drill-down**: a document finding backed by many hits shows
  `[Enter: N matches]`, and opens the list with the text each one matched — the
  1874 URLs in a PDF, not just the count. Also `hiewlmc office --matches`.
- **About screen** (`V`): version, author, license, build features, loaded rule
  counts and the paths in use.
- Command palette (`:`), folder triage (`F`), open-another-file (`O`),
  system-clipboard copy over OSC 52 (`Y`), case-insensitive search, search
  history, list-all-matches, and a context-sensitive Fn-bar.

### Changed

- **The sample is read-only until unlocked** (`Ctrl+W` or `--rw`). Previously the
  read-only indicator was cosmetic and paste/delete modified the buffer while the
  status line still claimed "RO".
- PDF and ZIP moved out of the container plugin registry into the document
  analyser, which gives them a structure view instead of a flat member list.
  `--plugin pdf|zip` is still accepted so existing scripts do not break.
- Heavy dependencies (YARA, Rhai, wasmtime) are opt-in: `hiewlmc` is 8.8 MB
  instead of 15 MB by default, `--features full` for everything.
- Popups scroll sideways; long strings are no longer truncated at the panel edge.
- Build artifacts are named `os-arch` rather than `host`.
- Repository standardised: `assets/` for samples and templates, license texts
  present, lockfile committed, rustfmt-clean, CI on three platforms.

### Fixed

- `hiewlmc patch`, `asm` and `crypt` failed on Windows with os error 1224: each
  kept the sample memory-mapped across the write that rewrote the same file,
  and Windows will not truncate a file with a mapped section open.
- A folder pass read and hashed every file in full: the six largest files in a
  Downloads directory cost forty seconds between them, during which the UI had
  not started and keystrokes queued up — so `q` appeared to hang. Files over
  64 MB are now listed as `not scanned` instead of being hashed in full, the
  pass uses fewer bytes than a single-file report, and `hiewlm_fmt::detect_bytes`
  removed a redundant multi-megabyte read per file. 86 files: 40 s → 3.2 s.
- PDF analysis lowercased a copy of the whole file and then searched it once per
  rule; a 23 MB PDF took 2.5 s. One case-insensitive pass over the file for the
  whole rule table takes 250 ms.
- `q` inside a filterable popup types into the filter, which is correct but left
  no way to quit from the folder queue. `Ctrl+C` and `F10` now quit from
  anywhere — not `Ctrl+Q`, whose 0x11 is XON and never reaches the program.
- The terminal was only put into raw mode *after* the file was opened, so a
  Ctrl+C during a folder scan killed the process with SIGINT and left the
  alternate screen behind. The terminal is now owned from the first moment by a
  guard that restores it on every path out, including a panic, and a folder scan
  says what it is doing instead of showing a blank screen.
- PDF name markers matched inside longer names: `/AA` matched 278 times inside
  `/AAAAAA+ArialMT` in one real document, reporting auto-run actions that were
  not there. A name must now end at a delimiter.

- `N` (one Shift away from the `n` used while searching) overwrote bytes with
  NOPs; it now means "find previous" and NOP moved to `Alt+F2`.
- The block menu navigated only the first four of its eight entries.
- `Doc` mode was unreachable from the mode menu, whose list and wrap-around were
  still written for three modes.
- `m` was documented as the mode-menu alias but never mapped.
- Jumpable lists (strings, names, xrefs) had no filter and no paging — a 20,000
  entry list was navigable one line at a time.
- PE `TimeDateStamp` was read from the wrong COFF offset.
- `.bss` was reported as packer-filled without checking
  `IMAGE_SCN_CNT_UNINITIALIZED_DATA`.
- A product name appearing in a file was treated as evidence of a packer; hiewLM
  identified itself as Themida-protected from its own rule table.
- Ubiquitous CRT APIs were scored as strong signals, making every Rust and MSVC
  binary look armed.
