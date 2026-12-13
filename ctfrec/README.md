# ctfrec

A small CTF session recorder with a live viewer for the terminal.

Open as many terminal windows as you like while solving a challenge. `ctfrec` writes
everything you run into **one clean text file per challenge**, color-codes it in a live
viewer, and picks out flags automatically. Pure Python standard library, no dependencies.

```
ctfrec -vr platform/challenge-name
```

## Features

- **Multi-terminal:** every new terminal window joins the active recording automatically.
- **Clean transcripts:** only `$ command` + its output is kept (zsh). No prompt redraws,
  tab-completion noise or autosuggestions.
- **Live viewer:** colored, searchable, follows new output, pause / continue / stop from inside.
- **Flag catcher:** `*ctf{...}`, `*flag{...}`, `htb{...}`, `thm{...}` and your own prefixes
  are saved once as `[FLAG] ...` in the transcript.
- **Readable `nano` and `less`:** `nano` logs a short diff of what changed instead of the screen;
  `less` logs the file name, searches and a navigation summary.
- **Secret redaction:** common API keys, tokens, `*_PASSWORD=...` values and private keys are masked.
- **Root terminal support:** the root terminal records into the normal user's log folder.
- **Works with any terminal emulator** (XFCE Terminal, QTerminal, GNOME Terminal, ...).

## Requirements

- Linux (uses PTYs, `fcntl`, `termios`) and Python 3.8+
- zsh is recommended (default on Kali). bash and fish also work, but their transcripts
  also contain the prompt lines because only zsh can send the command markers.

## Install

```bash
git clone https://github.com/<your-user>/ctfrec.git
cd ctfrec
python3 ctfrec.py install
```

This copies `ctfrec` to `~/.local/bin`, adds it to your `PATH` if needed and adds a small
auto-join block at the top of `~/.zshrc` (and `~/.bashrc` if it exists). Open a new terminal window afterwards.

### Kali / XFCE: Terminal Emulator and Root Terminal Emulator

The normal **Terminal Emulator** is covered by `ctfrec install`. For the
**Root Terminal Emulator**, run once:

```bash
ctfrec setup-shell --root
```

(asks for your sudo password and adds the same block to `/root/.zshrc`). Root terminals
find your user's recording through the path baked into that block, and files created by
root are handed back to your user.

To undo everything: `ctfrec undo-shell --root`, then delete `~/.local/bin/ctfrec`.

## Usage

```bash
ctfrec -vr platform/name         # new recording + live viewer  (platform/challenge)
ctfrec -vc platform/name        # continue that challenge's recording + viewer
ctfrec -v                       # open the viewer of the active recording
ctfrec -p                       # pause capture in all terminals
ctfrec -c                       # continue
ctfrec -s                       # stop (open shells stay usable)
ctfrec -m platform/name         # only create the folder
ctfrec flags                    # list flags caught in the active session
ctfrec where                    # print the active session folder
```

Only terminals opened **after** `ctfrec -r` join the recording. Existing windows are not captured.

Viewer keys: `p` pause, `c` continue, `s` stop, `q` hide viewer, `/` search, `n` next match,
arrows / mouse wheel scroll, `F` follow the end.

## Where files go

```
~/CTF-Logs/
  INDEX.txt                      one line per recording started
  platform/
    challenge-name/
      README.md                  write-up template
      challenge-name.txt         the transcript
```

State lives in `~/.local/state/ctfrec/`.

## Configuration

| What | How |
|------|-----|
| Extra flag prefixes | one per line in `~/.config/ctfrec/flag-prefixes.txt` or `CTFREC_FLAG_PREFIXES=a,b` |
| Extra redaction regexes | one per line in `~/.config/ctfrec/redact.txt` |
| Disable redaction | `CTFREC_NO_REDACT=1` |
| Raw byte log (includes secrets!) | `CTFREC_RAW=1` |
| Colored banner | `--banner` or `CTFREC_SHOW_BANNER=1` |

## Privacy and safety

- Transcripts contain whatever you type and see. Redaction is best-effort, so review a
  transcript before sharing it publicly.
- `nano` diffs skip files with sensitive-looking names (`.env`, `id_rsa`, ...).
- Only use ctfrec on your own machines and challenges you are allowed to attempt.

## License

MIT, see [LICENSE](LICENSE).
