# Rules for this repository

- Changes are pushed directly to `main`.
- Every change of the application gets a new version: raise `sslproxyadmin/__init__.py`, describe it in English and Czech in `tools/changes.json`,
  build the signed package with `tools/release.py build --key FILE` and commit `release/` together with the change.
- The private release key is kept by the owner. Ask for it, keep it outside the repository, never commit, log or publish it.
- The repository is public. Names, addresses, certificates and configuration of the owner's server must not get into it, not even in tests.
  Tests and screenshots use `example.com` and addresses reserved for documentation.
- Signatures are checked only for updates from the web. `install.sh` must never check them.
- `install.sh` without parameters asks and installs everything, also on a clean AlmaLinux 9. `--yes` takes answers from the environment, `--upgrade` upgrades.
- The newest version in the command line example of README.md has to match the release.
- Dark is the default appearance of the web interface.
- Before a release of a changed web interface `tests/pages.js` has to open every page and tab on a test server without a problem.
- Settings in the main menu hold everything about the application; the gear next to the name only what belongs to the signed-in user.
- Released packages are never changed; `python3 tools/release.py check` must pass before a push.
- The code runs with the system Python 3.9 and its standard library only. No pip packages, no build of the JavaScript.
- Files in `/etc/nginx` are the only source of truth. Edits by hand must keep working: change files only through `ngx.py` and `model.py`, which keep everything else as it is.
- The web process has no rights. Everything that needs root is a separate operation in `agent.py` with its own checks. Never add an operation that runs a command or writes a path given by the web.
- A change that could cut the owner off (firewall, network) goes back by itself unless it is confirmed.
- English is the primary language of everything: code, comments, documentation, command line output, commits. Czech is only a translation shown in the
  web interface (`static/js/cs.js`) and the `cs` notes in `tools/changes.json`. `tools/check_i18n.py` finds missing translations.
