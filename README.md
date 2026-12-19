![ADB Debloat Wizard](.github/assets/banner.jpg)

# ADB Debloat Wizard

Review the apps that came with your Android phone, see what they do, and decide which ones to keep, restrict, or disable. The wizard runs in a terminal on your computer and uses Android Debug Bridge (ADB) to communicate with your phone over USB. No root access is required.

**New here?** You can open the dashboard without connecting a phone or setting up AI. For your first audit, use preview mode and stop after reading the report.

[Quick start](#quick-start) · [First audit](#first-audit) · [Read the report](#read-the-report) · [Privacy](#privacy) · [Recovery](#recovery) · [Troubleshooting](#troubleshooting)

## Quick start

### 1. Get the wizard

You'll need [uv](https://docs.astral.sh/uv/getting-started/installation/) to run the wizard and manage its dependencies. The project requires Python 3.12 or newer. The first run may download Python and packages.

**Without Git** — [Download the ZIP](https://github.com/krj29b/adb-debloat-wizard/archive/refs/heads/main.zip), extract it, and open PowerShell on Windows or Terminal on macOS or Linux in the folder containing `wizard.py`.

**With Git** — Open a terminal and run these commands.

```sh
git clone https://github.com/krj29b/adb-debloat-wizard.git
cd adb-debloat-wizard
```

Run the remaining commands from that same folder.

### 2. Check your setup

```sh
uv run wizard.py doctor
```

You'll see a list of checks for your computer and configuration. This command doesn't contact your AI provider or change your phone.

| Result | What to do |
| --- | --- |
| OK | The check passed. |
| WARN | Read the message. For example, missing ADB can wait until you connect a phone. |
| ERROR | Follow the diagnostic message, then run the check again. |

### 3. Open the dashboard

```sh
uv run wizard.py tui
```

The dashboard opens inside your terminal. An empty history is normal on your first visit. Press **S** to explore session settings, including language and theme.

The interface and reports support English, Polish, German, French, Italian, and Spanish. To start in Polish, for example, run `uv run wizard.py tui --lang pl`.

## First audit

An audit collects information about apps and settings, then asks an AI provider to explain the findings. You can review the results without changing your phone.

### Connect your phone

1. Install [Android SDK Platform-Tools](https://developer.android.com/tools/releases/platform-tools) on your computer. Make sure your terminal can find `adb` by running `adb version`.
2. On your phone, follow [Android's USB debugging guide](https://developer.android.com/studio/debug/dev-options#Enable-debugging). Connect the unlocked phone with a USB data cable.
3. Approve the debugging prompt only if you recognize and trust the computer.
4. Run the following command.

```sh
adb devices
```

Look for your phone's serial number followed by `device`. If you see `unauthorized` or an empty list, see [Troubleshooting](#troubleshooting). The wizard's `doctor` check finds the ADB program. This separate step checks the connection.

### Choose how to analyze your data

Pick one option. You can skip this step if you only want to browse saved reports.

| If you already have… | Choose… | Check before continuing |
| --- | --- | --- |
| A signed-in AI command-line tool | Codex, Claude, Agy, or OpenCode | The tool works in the terminal where you run the wizard. |
| An API key | OpenAI, Anthropic, or Gemini | Set the matching environment variable listed below. Provider charges may apply. |
| A local model running in Ollama | Ollama | The configured endpoint runs on your computer and the selected model is available. |

For API access, use `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, or `GEMINI_API_KEY`. Keep keys out of Git, screenshots, and issue reports. See the [configuration guides](docs/) for provider and model settings.

### Preview your first report

```sh
uv run wizard.py tui --live
```

1. Choose your phone. Press **S** on the audit screen if you need to change the AI provider.
2. Check the destination, data categories, and size of the proposed submission. App names and running services can reveal personal information.
3. Choose **Cancel** to stop before sharing the data. Choose **Send for analysis** only if you're comfortable with the destination and contents.
4. After analysis, open **Review packages**. You can inspect the suggestions without applying them. The wizard saves a readable Markdown report and a JSON file under `audits/`.

**You can stop here.** This dashboard command keeps package changes in preview mode. Sending information for analysis and changing the phone are separate decisions.

<details>
<summary>Prefer plain terminal output? Run a preview without the dashboard</summary>

```sh
uv run wizard.py audit --dry-run
```

Review the provider prompt before approving analysis. After a successful run, open the printed path ending in `audit_result.md`. The JSON version is intended for other tools.

</details>

## Read the report

Android identifies apps by package names. A name like `com.example.weather` is an identifier, and the same app may appear separately in your personal and work profiles.

| Report label | How to interpret it |
| --- | --- |
| `safe_to_disable` | The AI rated this candidate low risk. Check whether you rely on the app or any features it supports. |
| `move_to_shelter` | Consider whether this app belongs in a separate work profile. The suggestion alone doesn't move it. |
| `manual_review` | Leave the app unchanged until you understand its purpose. |

For example, you might rarely open a weather app but rely on its home-screen widget. If you want the widget, keep the app. A low-risk label can't account for every way you use your phone.

The wizard checks suggestions against the packages it found in each profile and filters known critical or inactive packages. AI recommendations can still be wrong.

## Privacy

**Preview mode prevents device changes. It can still involve a cloud provider.** Check the destination before approving analysis.

| Option | What it controls |
| --- | --- |
| `--dry-run` | Prevents device changes during a command-line audit. Analysis can still run and save reports. |
| `--skip-dump PATH` | Reads an existing collection of device data. The provider may still use the network. |
| `--agent ollama` | Uses the configured Ollama endpoint. Verify the endpoint and model are local if you want local processing. |
| `--exclude-category` and `--redact` | Omit selected categories or mask selected fields before analysis. |

Keep device data, reports, recovery files, history databases, and `installation.key` private. Review the [privacy notice](PRIVACY.md) before sharing logs or using a cloud service.

## Changes and recovery

Back up important data first. Disabling an app can affect other features. Change one thing at a time and test the features you depend on.

- **Package review** — In the dashboard, press **Space** to select a candidate and **C** to inspect the proposed actions by profile. Applying package changes requires starting the live dashboard with `--allow-writes` and confirming the selection.
- **Command-line audits** — Use `audit --dry-run` for preview. A live `audit` without that flag can offer changes after analysis.
- **Privacy settings** — `uv run wizard.py tui --harden` opens a separate settings review without AI. Read each proposed setting before confirming.

### Recovery

The wizard records supported changes in `audits/recovery/rollback_*.json`. Keep the file for your session even if you don't use audit history. Recovery uses this file independently of the history database.

1. Reconnect the same phone and verify it appears in `adb devices`.
2. Locate the recovery file for the session you want to undo.
3. Run `uv run wizard.py rollback --help` for the file argument and use `--dry-run` to preview recovery first.
4. Check the target and proposed changes. If the current state conflicts with the record, review the [recovery documentation](docs/) before proceeding.

Recovery covers recorded operations. It cannot replace a full backup or retract data already sent to a provider.

## Troubleshooting

<details>
<summary>My terminal can't find uv or wizard.py</summary>

Run `uv --version`. If that fails, check the [uv installation instructions](https://docs.astral.sh/uv/getting-started/installation/) and reopen your terminal. If the error mentions `wizard.py`, open the extracted project folder that contains that file.

</details>

<details>
<summary>ADB shows no phone or says unauthorized</summary>

Unlock your phone and look for the debugging prompt. If the list is empty, check USB debugging, try a data-capable cable, and select File Transfer if prompted. Run `adb devices` again. On Windows, check whether you need a [manufacturer USB driver](https://developer.android.com/studio/run/oem-usb).

</details>

<details>
<summary>My AI provider isn't working</summary>

Check the selected provider in session settings. For a command-line tool, verify that you're signed in. For an API, check that the key is available in this terminal. For Ollama, check the service and model. Run `uv run wizard.py doctor` to identify configuration problems. A passing local check doesn't verify remote access.

</details>

<details>
<summary>Where are my reports? Why is history empty?</summary>

Look under `audits/` for `audit_result.md`. Saved reports and history entries are separate. To request a history entry for a live dashboard audit, run `uv run wizard.py tui --live --history`. To list devices with recorded history, run `uv run wizard.py devices`.

</details>

## More commands and documentation

| Goal | Command or guide |
| --- | --- |
| See all commands | `uv run wizard.py --help` |
| Explore audit options | `uv run wizard.py audit --help` |
| Review previously collected data | `uv run wizard.py tui --skip-dump ./android_audit` |
| Compare the last two saved audits | `uv run wizard.py diff --device DEVICE_ID --last` |
| Explore configuration, recovery, and advanced options | [Documentation](docs/) |
| Report a security issue privately | [Security policy](SECURITY.md) |
| See what's changed | [Changelog](CHANGELOG.md) |

Replace `DEVICE_ID` with an ID from `uv run wizard.py devices`. For previously collected data, replace `./android_audit` with your own dump directory.

## Contributing

Read the [architecture overview](docs/architecture.md) and [contributor notes](AGENTS.md). Run the project checks before submitting changes.

```sh
uv sync
uv run python scripts/quality_gate.py
```

## License

[MIT](LICENSE)
