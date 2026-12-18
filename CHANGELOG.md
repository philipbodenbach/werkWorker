# Changelog

## [Unreleased]

- `werk.fetch_output` saves a job output into a new workspace file (64 MiB, create-only, subject to the host's permission policy); `ww data list --kind stray` and `ww data purge --kind stray` find `.werk-<uuid>.tmp` leftovers in the workspaces of stored sessions; this walk is opt-in (only for the explicit `stray` kind, may show a macOS privacy prompt for protected folders): plain `ww data list`, `ww data purge --kind all --all` and `ww uninstall` never enter a workspace. `werk.fetch_output` reads the real job record (`result.outputs[]`). It is SDK-only: the `ww` binary does not register native tools.
- B0: hard refusals (`.werkworker`, `.git` write, ww config, data and state directories) and step-up asks for the file tools; `werk.fetch_output` refuses both tiers. The protected-path table below supersedes the list of step-up names of this first round.
- macOS process-tree profile: it also reads and maps `/Library/Apple/System/Library/PrivateFrameworks` (only this folder, not the rest of `/Library/Apple/System/Library`), the target of several symlinks below `/System/Library` (for example MobileDevice). Without it, `xcrun` lookups made by `cc` or `git` in the tree failed with exit status 72 under Xcode 16 (tree profile 4).
- macOS approves hosts per session: a run gets its hosts from the `net.proxy` grants of the session's policy (for example the `--grants` file). `ww sandbox net allow`, `list` and `revoke` are not available on macOS (`workspace_identity_unavailable`, no durable folder identity); the CI end-to-end run (`scripts/macos-tree-e2e.py --network`) approves the rust hosts that way and proves that nothing is saved.
- Sandbox approvals are asked again: macOS single-process profile 10, the new macOS tree profile 4, Linux tree profile 4, and the Linux single-process (default) descriptor, which now carries `protected_paths` and the hash of the start gate (`unset PWD; exec "$@"`).
- One protected-path policy on macOS, Linux and Windows: werkWorker state (`.werkworker` at any depth and werkWorker's own folders), `.git`, the auto-run files (`.husky`, `.vscode`, `.github/workflows`, `.idea`, `.devcontainer`, `.pre-commit-config.yaml`, `.cargo/config.toml` and `.cargo/config`, `rust-toolchain.toml` and `rust-toolchain`, `.npmrc`, `.yarnrc.yml` and `.yarnrc`, `.pnpmfile.cjs`) and secrets (`.env*` except `.env.example`, `.env.sample` and `.env.template`, `*.pem`, `*.key`). File tools: state refused, `.git` write refused, auto-run writes and secret reads and writes only after "Allow once", and `files.search` never returns the content of a secret (`skipped_protected`). Commands: macOS prevents writes (and reads of state and secrets) with Seatbelt rules, Linux mounts existing objects read-only or masked and detects new ones after the run, Windows keeps its deny entries and now blocks the next start for table-named objects the sandbox made. Repository and auto-run names are exempt below `node_modules`, `site-packages` and `dist-packages`. Sandboxed commands cannot commit to an existing repository or install hooks in it. `git init` differs by platform: a new repository is refused on macOS, and found after the run on Linux and Windows (on Windows the new repository is also inert, because git refuses a repository the sandbox account owns). Use `cargo new --vcs none`, or clone or `git init` on the host. See [Protected paths](docs/security.md#protected-paths) and [per platform](docs/cross-platform-sandbox.md#protected-paths-on-each-platform).
- Post-run check on macOS and Linux: after every sandboxed run a second walk finds protected objects the run made or changed. Findings block the next sandboxed command in that workspace (`sandbox_review_required`) until `ww sandbox review` lists them and you accept each (`--accept-id <id>` for exactly one finding, which also drops a pending check, or `--accept <path>`). The check is pending until it can finish; at most 1,000 findings are kept per workspace. New error codes: `sandbox_review_required`, `sandbox_workspace_holds_ww_state`, `sandbox_scan_limit`, `sandbox_scan_unsafe`, `sandbox_review_store_unusable`.
- Payload environment on macOS and Linux: git settings only through environment variables (`GIT_CONFIG_COUNT` with an empty `credential.helper`, `core.hooksPath=/dev/null`, `core.fsmonitor=false` and `safe.directory`), plus `GIT_OPTIONAL_LOCKS=0` and `HUSKY=0`. The descriptor lists them.
- `ww data list --kind review-findings` lists the review store of macOS and Linux (workspaces, findings with ids, pending checks); `ww data purge` never clears a finding; `ww uninstall` removes the store after its dry run listed the open findings.
- Windows: the proxy token is redacted from the output of network runs too. Attach and every start are stricter: attach refuses a folder that holds a table-named object the sandbox owns or a link inside protected configuration, and a table-named object the sandbox made can only be deleted (`review_unresolved`). The attach refusal has the code `attach_sandbox_object` and ends with the way out: delete the object, or move it out of the folder. Attachments made by an older version must be detached and attached once. Never add a repository folder the sandbox made to `safe.directory`.
- Texts and review listings no longer put a name that the sandbox chose into a command. Commands in werkWorker texts use the literal `"<path>"`. A link text names the kind: a folder link means `rmdir "<path>"` in Command Prompt, a file link or a file with several names means `del "<path>"`, and never `rmdir /s`, `del` on a folder link or PowerShell `Remove-Item` on a link. The detach note for a leftover file made by the sandbox gives the way out (delete it, recreate it yourself) when the file has a table name, and keeps `takeown` without `/r` and `icacls /reset` on that file for any other file. Every finding in `ww sandbox review` has an id on every platform, and the listing leads with `ww sandbox review --accept-id <id>`. `--accept-id <id>` now works on Windows too (dropping a pending check stays macOS and Linux only). `--accept <path>` stays for scripts or a path you type; never paste a listed path into a command line. A finding whose name holds shell-active characters (`$`, backtick, `'`, `"`, `%`, `!`, `;`, `&`, `|`, `(`, `)`, `<`, `>` and the typographic quotes U+2018 to U+201E) gets a warning line. The old `ww data` hints name `--accept-id <id>`. On Windows the guide title of `attach_sandbox_object` is now "Attach refused: protected configuration needs attention".
- Hard links and the file tools (macOS and Linux): `files.read`, `files.read_image`, `files.edit` and `files.insert` refuse the content of a regular file with more than one name when it is requested under a free name (`protected_path`, "This file has several names (hard links) and may be a protected file, such as a secret, under another name; file tools do not return its content"). Inside `.git` and dependency trees such files are read, and so are files requested under a name that you approved once. `files.search` skips such a file and counts it in `skipped_protected`. Writes replace the file by rename and never show its old content. On Windows the file tools already refused every file with several names. If a sandboxed command made a secret file, delete it and create it yourself before you put secrets into it.
- werkWorker's own folders are protected for every value of `XDG_CONFIG_HOME`, `XDG_DATA_HOME` and `XDG_STATE_HOME`: unset, empty, relative or absolute.
- Windows: a secret file that you make after the attach (`.env*`, `*.pem`, `*.key`) is protected at the next start, also below dependency trees and inside protected folders (not inside a protected folder that the sandbox owns). The receipt names it. A file with several names, or one of another account, is noted as not protected. A folder that cannot be listed, or a scan that reaches its limit, gives a "NOT checked" note and never refuses the start. The journal has two new fields: `secret_patterns` (only for project `secret` lines) and `raw_env_secret` (only when true). Every journal that this version writes carries `owners_checked`, so a werkWorker from before that field cannot read it: detach with this version before a downgrade.
- Windows receipt order: findings first, then the table-name notes of the pre-run scan, then the repository notes, then the report-only notes, then the secret lines (at most 10, then one summary line).
- No hash or comparison of a protected file reaches the model. `verification.paths`, the entry checks of the browser (validation and `entry_sha256`) and `files.write` with `expected_hash` on a file with several names answer `protected_path` for werkWorker state, secrets and files with several names (outside `.git` and dependency trees). The working-state observation shows such a file as `unverified`. An existing file with several names can therefore no longer be replaced with `files.write`: remove the other name first.
- The browser's workspace server answers 403 for werkWorker state, secrets and files with several names (outside `.git` and dependency trees).
- Linux: the start gate also guards the default profile (`unset PWD; exec "$@"`), a program that does not exist exits 127, and a bubblewrap setup failure is reported as `sandbox_unavailable` with bubblewrap's message (at most 4 KiB).
- SDK source changes: `ToolContext.native_jobs` became `native_receipts`; `ToolResult` has the new public field `ww_receipt`, so struct literals need `ww_receipt: None`; new `WerkClient::output(id, limit)`.
- A native task call that the server definitely rejected now returns the server's error code instead of `outcome_unknown`.
- The A error codes (inference codes in `error.details.inference_code`) apply to the Werk transport only; other backends keep their raw error mapping.

## [0.3.3] - 2026-11-10

### Changes

- fix(): pipeline release (`bb16c1b76801`)

## [0.3.2] - 2026-11-10

### Changes

- fix(): pipeline release (`85b44e947a95`)
- fix(): pipeline release (`06039d330573`)
- fix(): pipeline release (`8f4abb594502`)
- fix(): pipeline release (`ced76dc1fd24`)

## [0.3.1] - 2026-11-09

### Changes

- fix(): pipeline release (`f899d38cac57`)
- fix(): pipeline release (`c322b56c8a9a`)

## [0.3.0] - 2026-11-07

### Changes

- feat(): subagent settings (`6018c67c8b38`)
- feat(): subagent settings (`5f69e135680d`)
- feat(): subagent settings (`4aad968ea0da`)
- feat(): subagent settings (`3f8de6d671e6`)
- feat(): subagent settings (`a6b52d8a370f`)
- fix(): backend installer (`886027000ec9`)
- feat(): subagent settings (`a285746cf498`)
- feat(): subagent settings (`9c3105a8af85`)
- feat(): subagent settings (`12cc332720ef`)
- feat(): subagent settings (`99094d55e7de`)
- feat(): subagent settings (`eec9787aff4b`)
- feat(): subagent settings (`6aa5a6f44d47`)
- feat(): subagent settings (`1404ab229c15`)
- feat(): subagent settings (`99c69c449b0e`)
- feat(): subagent settings (`cbf73a7f6d75`)
- feat(): subagent settings (`d8c7e0ec9c50`)
- feat(): browser agent (`186463bc5f04`)
- feat(): browser agent (`bbb515b5f40c`)
- feat(): browser agent (`3ad6b0a9bc30`)
- feat(): browser agent (`679002b9c6c4`)
- feat(): browser agent (`17baa6d9419c`)
- feat(): expand cli (`1f0a0c4dd3f5`)
- feat(): expand cli (`a86e97957d54`)
- feat(): expand cli (`13adb9387898`)
- feat(): expand cli (`4ef56b7f35a1`)
- feat(): expand cli (`1c4f5d78a6f4`)
- feat(): expand cli (`478fef38e1ed`)
- feat(): expand cli (`faefa4ca6fcd`)
- feat(): expand cli (`59fc059bd9ce`)
- feat(): expand cli (`352190a0103f`)
- feat(): expand cli (`409c15329998`)
- feat(): expand cli (`84b0f3417734`)
- feat(): expand cli (`a809051f4c6e`)
- feat(): expand cli (`ddc5f5bd9eac`)
- feat(): expand cli (`4fe310485770`)
- feat(): expand cli (`33ac129deccf`)
- feat(): expand cli (`3c8794af63f3`)
- feat(): expand cli (`2971037f4a39`)
- feat(): expand cli (`02ff56f3e0d9`)
- feat(): expand cli (`5c46e93ff66f`)
- feat(): expand cli (`d2dc974f7ca7`)
- feat(): add jspaint experiment (`883502b09221`)
- feat(): add jspaint experiment (`8706cce376bb`)
- feat(): expand cli (`4494141dead3`)
- fix(): pipeline release (`e155be441ab5`)
- fix(): pipeline release (`1f5fb88b4a1b`)

## [0.2.0] - 2026-10-26

- Persist validated rolling-context selections across turns and resumes; use
  local sizing to bound remote candidate counts while retaining complete-request
  admission under current Werk Protocol limits and reasoning settings.
- Detect ineffective compaction, stop unsuccessful repeated pruning, record
  planning cost/progress, and suppress duplicate TUI compaction notices when the
  working selection is merely reused.

- Add `/effort` and `/reasoning` chat controls with protocol-owned model tiers,
  effective defaults and availability. Session choices persist and apply to new
  parent/subagent requests while in-flight request settings remain stable. A small
  arrow-key slider offers only valid values above the input.
- Replan when steering arrives during context construction or before a model
  retry. Show separate queued/delivered notices and retain user corrections
  through compaction; task planning and verification must reflect updates.
- Preserve current coding file receipts after compaction, stop retaining stale
  directory listings as setup evidence, and explain existing-file edits without
  recommending unavailable write parameters. Repeated reads get bounded,
  persisted recovery decisions before a run-wide repetition failure.
- Deliver completed subagent reviews during parent work without waiting for
  running siblings or duplicating results at final synthesis.

- End runtime feedback turns explicitly for assistant-prefill backends, preventing
  output-limit notices from being returned as completed work. Empty/echoed replies
  now use bounded, resume-safe recovery instead of false completion.
- Keep generation recovery tied to the newest discarded attempt within the same
  bounded episode, including saved states that previously suppressed that notice.
- Evaluate rolling compaction cumulatively when an image-position change or
  retained evidence makes the first shortened candidate temporarily larger.
- Keep initial image turns ahead of adaptive context observations, allowing
  recovery from large failed writes without discarding their proposed content.
- Batch eligible history omissions before remote token counting, preserving full
  counting and admission for the selected request while reducing planning calls.
- Independent adaptive recovery for truncated tool receipts and discarded model
  generations, with bounded delivery and migration of legacy aid snapshots.
- Shorter bundled profile prompts and immutable scoped project context for new
  CLI sessions; missing rules defer tool proposals for a fresh model decision,
  while existing SDK embedded profiles and saved sessions retain their contract.
- F5 `/settings` editor for session profiles, access presets, individual tools
  and skills, with optional project defaults for new chats and separate
  host-owned workspace permissions. Session reconfiguration preserves history
  and rejects changes during active or interrupted work.
- TUI text selection with Ctrl-C/right-click copy, Ctrl-V/right-click paste,
  safe multiline bracketed paste, native terminal selection via F6, and
  independent mouse-wheel scrolling for conversation, request, sidebar,
  inspector and input panes.
- Compact chat layout by default, with inline magenta question/approval cards,
  keyboard-selectable answers, freeform replies and a persisted F4 `/view` menu
  switching between Compact and the existing Cockpit layout.
- Addressed approval/question cards, F2 permission inspection and
  clearer profile/access setup guidance; F3 opens selectable live subagent details.
- PTY regression for two child agents, addressed approvals/questions and retained
  tool results; slash commands remain available while an agent asks a question.
- Accept omitted empty capability operation lists from Werk during connection
  discovery, fixing the setup's `invalid_json` failure with Werk 1.9.1.
- Automatically load interactive connection defaults and optional local API keys
  from the selected workspace's `.werkworker/werk-config.json` and `secrets.json`.
- Interactive TUI server/authentication/model setup, masked key entry, persistent
  global settings, project save destination and `/setup` reconnection.
- Project instruction snapshots with werkWorker/AGENTS/CLAUDE priority, scoped
  directory chains, custom named profiles and separate tool/skill/test preferences.
- Session-only workspace access choices, display-only project permission requests,
  configurable TUI output reservation and clearer bare HTTP 401/403 errors.
- Real PTY setup regression in CI and documented configuration/security experiments.

- Parallel child agents with isolated conversations, scoped tools, nesting limits,
  shared request budgets, cancellation and durable parent/child records.
- Conservative inference admission from Werk deployment diagnostics or
  WerkProtocol observability, with a one-request fallback for unknown capacity.
- Operation leases for shared workspaces, TUI `/agents` and addressed child
  approvals/questions, SDK/RPC controls and `--execution-config`.
- Enforced provider context/output limits, automatic rolling compaction within
  long runs, bounded recovery from smaller server limits and nonretryable token truncation.
- Reproducible scheduler benchmark, raw results and subagent regression coverage.

- Initial async agent SDK, Werk adapter, durable sessions, scoped tools and Linux sandbox.
- Native platform packaging and installers for Linux, Windows and macOS.
- Interactive agent terminal with the werk top color palette and the short command `ww`.



[0.3.0]: https://github.com/philipbodenbach/werkWorker/compare/v0.2.0...v0.3.0

[0.3.1]: https://github.com/philipbodenbach/werkWorker/compare/v0.3.0...v0.3.1

[0.3.2]: https://github.com/philipbodenbach/werkWorker/compare/v0.3.1...v0.3.2

[Unreleased]: https://github.com/philipbodenbach/werkWorker/compare/v0.3.3...HEAD
[0.3.3]: https://github.com/philipbodenbach/werkWorker/compare/v0.3.2...v0.3.3
