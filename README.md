<p align="center">
  <img src="assets/banner.png" alt="Home Network Security Check: audit-first security check for a Windows PC on a home network" width="100%">
</p>

# Home Network Security Check

An audit-first security check for a Windows PC on a home or small-office network.
Seven steps, about 45 minutes, no paid tools.

<p align="center">
  <a href="Home-Network-Security-Roadmap.pdf"><img src="assets/roadmap-overview.png" alt="The four pages of the Home Network Security Roadmap" width="100%"></a>
</p>

- **`Home-Network-Security-Roadmap.pdf`**: the roadmap for people. Read it, follow it, print the checklist on the last page.
- **`SKILL.md`**: the same procedure written for an AI assistant.
- **`scripts/`**: PowerShell scripts that collect the state of the PC. Read them before you run them; they are short.

## A look inside

Every step is tagged CHECK (read-only), CHANGE (reversible) or DECISION, so you always know whether something is about to be modified.

<p align="center">
  <img src="assets/step-3-read-the-results.png" alt="Step 3: a table of what healthy looks like and when to act" width="49%">
  <img src="assets/step-4-firewall-rules.png" alt="Step 4: disabling stale inbound firewall rules, with the undo command" width="49%">
</p>

The last page is a checklist you can print and keep next to the router.

<p align="center">
  <img src="assets/checklist.png" alt="One-page checklist for the PC, the router, accounts and verification" width="70%">
</p>

## Use it without any AI

Open the PDF and follow the steps. To collect the state of your PC, double-click `scripts\run-audit.bat` and read `scripts\report.txt`.

## Use it with an AI assistant

**Claude:** add this folder as a skill, then ask "check my network security".

**Any other assistant (ChatGPT, Gemini, Copilot, a local model):**

1. Paste the contents of `SKILL.md` as the first message.
2. Run `scripts\run-audit.bat`.
3. Paste `scripts\report.txt` into the chat and ask for the review.

**A coding agent with a terminal on your PC:** point it at this folder and ask it to follow `SKILL.md`.

## What the scripts do

| Script | Changes anything? | Needs administrator |
|---|---|---|
| `run-audit.bat` / `audit.ps1` | No | No |
| `scan-secrets.ps1 -Path <folder>` | No | No |
| `check-disk.bat` / `check-disk.ps1` | No | Yes: right-click, Run as administrator |
| `disable-rules.ps1 -Patterns "..."` | Yes: disables matching inbound firewall rules after you confirm | Yes |
| `revert-rules.ps1` | Yes: re-enables what `disable-rules.ps1` disabled | Yes |

`disable-rules.ps1` has three guards: it rejects a pattern with fewer than 3 literal characters (so `*` alone is refused), it never disables Core Networking rules, and it refuses more than 15 rules in one run unless you add `-Force`.

Run the `.ps1` scripts with their full path, or `cd` into `scripts` first:

```
cd <this folder>\scripts
powershell -ExecutionPolicy Bypass -File .\scan-secrets.ps1 -Path C:\Projects
```

## Privacy

The audit report replaces your Windows user name, PC name and other local account names with `<user>`, `<pc>` and `<account-N>`.
It still contains local IP addresses and installed program names. To mask private IP addresses too, run `audit.ps1 -RedactIPs`.
Read a report before pasting it into a hosted AI, and remove anything you do not want to share.
`scan-secrets.ps1` prints file paths and the kind of secret, never the secret.
It recognises GitHub, Anthropic, OpenAI, Stripe, AWS, Google and Slack token formats, private key headers, and credentials inside a git remote URL. It does not read git history or find passwords written in free text.

## Status

Tested on Windows 11 Home with Windows PowerShell 5.1. Use at your own risk: this is a checklist, not a guarantee,
and not a substitute for a professional assessment where regulated data is involved.

Made by [ElChefZ](https://github.com/ElChefZ).
