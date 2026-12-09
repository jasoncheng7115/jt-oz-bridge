# Changelog

English · [繁體中文](CHANGELOG_zh-tw.md) · [日本語](CHANGELOG_ja.md)

Versions follow [Semantic Versioning](https://semver.org/). Before 1.0.0 a minor version may change configuration or behaviour; the notes say how to upgrade.

## 0.1.5

- `sudo /opt/jt-oz-bridge/install.py status` says in plain words whether the bridge is all right: the release in use and what `rollback` goes back to, the services and `/readyz`, whether OpenCode answers and Zulip is set up, whether approved plugins still match, what each project has turned on, how much work waits, what the last hour's journal codes mean and whether they are normal, and free disk. Every problem ends with the command to run next. It changes nothing, never prints a secret, address or email, exits 0 when all is well and 4 when something needs you, and `--json` gives one object for scripts.
- `sudo /opt/jt-oz-bridge/install.py settings` shows the configuration in plain words: Zulip channels and allowed people by ID, OpenCode servers and approved plugins, projects, runtime features, time zone, how long data is kept, and limits. It never shows an address, an email, a workspace path or a secret. At a terminal it changes the common settings by number; `--set KEY=VALUE` does it from a script and `--plan` only shows the change. It changes only the default language, the time zone, the three retention periods and the runtime features (any of them off; on only timed prompts and the Zulip writing instruction, which need no qualification of their own). Everything else is refused with where to go instead. A change is validated by the installed release, the previous file is kept as `config.toml.<time>` and Bridge restarts before the observer; if Bridge does not come back, the previous file is put back.
- The install guide is also a page on the project site, in English, Traditional Chinese and Japanese: the checklist before you start, numbered steps with copyable commands and what each one prints, connecting Zulip, adding a project, approving a changed plugin, `topics` and `access`, upgrade and rollback, offline hosts and troubleshooting.
- `install.py` speaks English, Traditional Chinese or Japanese: `--lang en|zh-TW|ja`, else `JTOZ_LANG` or the locale (`LC_ALL`, `LC_MESSAGES`, `LANG`). Steps, questions, refusals, `status` and `settings` are translated, including what each journal code means; commands, keys, IDs and code names stay as they are, a plugin's file is shown byte for byte, and `status --json` stays English.
- The bridge keeps Zulip IDs only; `install.py status` and `settings` now show the names behind them, and the new `install.py topics` and `access` show the observer's lists with names (never directories or addresses). The names are asked read-only from the configured Zulip server with the bot's key: a person's full name and a channel's name, never an email, cleaned of control and direction characters. If Zulip does not answer within a few seconds, IDs are shown with one note; `--no-names` does not ask.
- `sudo /opt/jt-oz-bridge/install.py approve-plugin` brings the bridge back after an OpenCode plugin changed.
  - It shows in full each approved plugin whose file no longer has the approved bytes, and each new plugin file beside it, with a diff against the copy kept from the last approval.
  - It approves a plugin only when you type the start of its new sha256 at a terminal. Then it writes the new hash, validates the configuration, keeps the previous one and restarts the bridge (the observer after `/readyz`). If the bridge does not come back, the previous configuration is put back.
  - `--plan` only shows. It never touches OpenCode or the plugin file, and the bridge still refuses any plugin bytes nobody approved.
- When an approved plugin changed, the bridge's log and the stop notice in Zulip name the plugin file and say to read it, then run `approve-plugin`.
- Adding a project, or turning more on for one, is one command: `sudo ./install.py project <id>` runs the release's own onboarding (and, with `--new-conversations`, `--subagents` or `--compact`, the certification tools) in their documented order, merges every result into one runtime manifest, checks it with the release's own loader and switches in one short window, putting the previous files back if anything fails. `--plan` shows every step first. A step that creates a permanent conversation or sends operator prompts stops after its GET-only plan and prints the exact flags that give the go-ahead; finished steps are kept, so the next run continues. It refuses a bridge without a runtime manifest, and it never compacts, restarts OpenCode or opens its database.
- Two new read-only commands on the OpenCode host. `jt-oz-bridge topics` lists the Zulip channels and topics with the conversation each one is bound to, its project, state, pause, pending work and last activity (`--channel`, `--project`, `--all`). `jt-oz-bridge access` lists who may use the bridge: the allowed people and channels, each person's roles per project, and per project whether new conversations, subagents, `!compact`, file returns and schedules are on and what the bridge may ask OpenCode to do. Both read only the bridge's own records and reviewed files, show IDs rather than names, never print an email, and need the observer restarted with the new release.
- Fixed: an attachment sent from Zulip could be refused as `original_message_upload_association_not_current` when the host's uptime was within five seconds below a power of two (1024 s, 2048 s, …), because rounding made an honest five-second check read a hair over five seconds. The five-second limit itself is unchanged.

## 0.1.4

- A new conversation started from a topic's menu (or by `!new` without a title) is named after the topic, so the reply and later menus show that name instead of an ID such as `ses_jtoz_…`. A conversation that still has no title is shown as "untitled".
- Installing asks less of you. A first install writes a configuration of a few lines (the key file only) instead of the 172-line example; every other setting keeps its default, and `config.example.toml` still lists them all. At the end, at a terminal, it asks whether to connect Zulip now.
- `sudo /opt/jt-oz-bridge/install.py zulip` asks for the Zulip address, the bot's email and the channel (default `jt-oz-bridge`) when they are not given as `--url`, `--bot-email` and `--channel`, and adds the `[[zulip_realms]]` table when the configuration has none.
- `ops/server/onboard_root.py` looks up the service accounts (the user OpenCode's unit runs as, and `jtoz`) and the bridge's database, instead of assuming fixed user IDs and a fixed path.
- `!compact` can be turned on for a project: the runtime manifest's new `compaction_projects` names it together with a sealed observation of one compaction on a disposable session. Every Root of the project can then compact from chat (preview, then `!ok`), chat-created ones included, and existing policy files and conversations are left as they were.
- The 💡 notice about a long conversation suggests `!compact` (then `!ok`) first where the conversation can be compacted from chat, and a new conversation only as the other choice.
- When reading a conversation's session tree runs past its 5-second limit, the bridge reads it again later instead of exiting and being restarted by systemd.

## 0.1.3

- One command installs or upgrades the bridge. Each release gets an install bundle, `jt-oz-bridge-<version>.tar.gz`, and `sudo ./install.py` in it does a first install (service user, directories, Python, the hash-locked venv and its SBOM check, a configuration with every integration off, the key, the database and the unit, up to `/readyz`). On an installed bridge the same command upgrades it: it waits for messages still being sent to Zulip, backs up, migrates, switches and watches the service, and switches back by itself if anything fails before the schema changes. `--plan` shows what it would do, `stage` installs a release beside the running one, `rollback` undoes the last upgrade, and `download` makes the bundle work offline. It never touches OpenCode or an existing unit file.
- Connecting Zulip is one command too: `sudo /opt/jt-oz-bridge/install.py zulip --url … --bot-email … --channel …` asks for the bot's API key without showing it, checks with GET requests only that the bot has no administrator rights and that the channel is private and has the bot in it, and writes the channel ID and the user IDs of the people in it into the configuration once the installed release has validated it. Nobody has to look up IDs any more.

## 0.1.2

- `!export` works again for real conversations. Its safety check refused any finished step with token counts, the time OpenCode started streaming, a tool's start time or a code-mode step's tool names, so every export of a session with a finished reply was refused.
- A turn's reply says what changed and how long the conversation is. It ends with one line naming the files the turn's steps changed (`Changed 3 files: a.py, b.py, c.py`, at most five names, then "… and N more", and a pointer to `!diff` where it works); paths come only from OpenCode's list of changed files, a secret such as `.env` is counted but not named, and a turn that changed nothing gets no line. Once a reply's step read 60,000 tokens or more it also ends with `Context: about 120k tokens`. In the progress message, a command that ended with a non-zero exit code says so (`🔧 bash (exit 1)`).
- The topic says why OpenCode is slow or failed instead of "model thinking" or a bare "Run failed.". While OpenCode retries a failed model call, the "still working" line and `!status` say so with the attempt and the reason (for example too many requests); a failed run or compaction names the cause (authentication, rate limit, timeout, service error, conversation too long, or the error type) without the error's own message; and compaction gets its own 🗜️ lines ("The conversation is long; OpenCode is compacting it", "Conversation compacted") instead of "Setting changed".
- After a restart, messages Bridge missed more than a day ago are no longer reported in the topic again. A restart on 11-25 told a topic about two messages missed in an outage eleven days earlier.
- `!status` sent while a tool runs answers again. When the OpenCode server could not confirm its live state, the fallback asked the same check again and the reply was "This request has expired or is no longer valid". It now says the live state could not be confirmed, names a tool that is still running, and lists the waiting messages.
- A message sent while OpenCode is working joins the running turn again. The Zulip formatting wrapper around the dispatcher dropped the steer flag, so every such message failed before it was sent and was reported as not sent.
- The project site gets colour while staying light: a tinted hero, alternating section bands, numbered cards with coloured edges, green and red fit lists, and a diagram coloured by role (Zulip, the bridge, OpenCode, storage).
- The project site puts the self-hosted, on-premises setup first: a hero that says so, a new section showing the chain from Zulip on your phone through your own Zulip, the bridge and OpenCode to a local model with MCP, and a diagram that marks everything inside your server room. The wording follows the talk that introduced jt-oz-bridge.
- The project site's language choice is one button with a menu instead of three buttons side by side; it closes on a click elsewhere or Esc.

## 0.1.1

- The public CI gate reads the one published commit author from the repository variable `JTOZ_PUBLIC_IDENTITY` (or `--identity`). Without it the gate refused that author's address, so 0.1.0 was tagged but never released.
- The Traditional Chinese and Japanese README tables show the offline install in bold instead of literal asterisks; a test now renders every project document and refuses emphasis markers left as text.
- The project site is rewritten in plain words around a sample topic, with when the bridge fits and when it does not; the home page opens in the visitor's language. It stays light whatever the system theme.
- CI lists each failed test as an annotation on the run page, which anyone can read, since the job log needs admin rights. Each annotation carries the end of the traceback.
- `jt-oz-bridge sessions` and the other local inspection commands report a peer the observer does not allow as `unauthorized` (exit 4) every time. The observer closed such a connection before reading the request, so a client that wrote a moment later saw a failed write and reported the observer as unavailable (exit 2).

## 0.1.0

First public preview. It is not a finished production release: see the status note in the [README](README.md).

- Chat with an existing OpenCode session from a Zulip topic: the same session you use at your desk, never a copy or a fork.
- Progress while the agent works, edited in place, and a note when a reply waits on a tool or on the model.
- Messages sent while the agent is busy join the running turn, or wait for their own turn when they cannot.
- Permission requests and questions answered from the phone with a short command, or a button on the desktop.
- Start a new conversation from chat, choose the model from OpenCode's own catalog, and schedule prompts.
- File transfer in both directions in projects that enable it; HTML is offered as a download only.
- Automatic recovery after a restart of the bridge, OpenCode or the host, with one notice in the status topic when something needs an administrator.
- Upgrade checks before an OpenCode or Zulip upgrade, and a daily notice of new releases.
- Python 3.13, SQLite by default, CycloneDX SBOM for each release, GPL-3.0-only.
