# Refulgo eSign

> ## Refulgo eSign is a standalone, free and unmonetized open-source community project: there are no paid tiers, no commercial support and no warranties (see [LICENSE](LICENSE)). Security fixes are best-effort, for the latest release only (see [SECURITY.md](SECURITY.md)).

A macOS PDF viewer that checks digital signatures the way Adobe Acrobat does, and signs PDFs (PAdES, with a token, the Keychain or a `.p12` file). Built with Wails v3: a Go backend and a React/TypeScript frontend.

- What it does: [docs/FEATURES.md](docs/FEATURES.md)
- How it is built: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Commands and conventions: [CLAUDE.md](CLAUDE.md)
- Making a release: [docs/RELEASE.md](docs/RELEASE.md)

## Development

```sh
wails3 dev                       # run with hot reload
wails3 build                     # production build in bin/
go test ./internal/...           # Go tests
cd frontend && npm run build     # frontend type-check and build
```

## Data the app creates

Refulgo eSign never changes the PDFs you open. A signed copy is a new file, saved where you choose. Apart from those copies, the app writes only the following. A development build (`wails3 dev`) writes to the same places as an installed app.

| Where                                                                                                                      | What                                                                                                                                                   |
| -------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `~/Library/Application Support/Refulgo eSign/settings.json`                                                                | Settings: verification options, signing defaults, timestamp server URL, the paths of the `.p12` files you added (the files themselves are not copied). |
| `~/Library/Application Support/Refulgo eSign/private/recent.json`                                                          | The recent files list on the Home screen. Encrypted, not backed up (see below).                                                                        |
| `~/Library/Application Support/Refulgo eSign/private/thumbs/`                                                              | Thumbnails of recent files (none for files with an open password). Encrypted, not backed up.                                                           |
| `~/Library/Application Support/Refulgo eSign/signature.json`                                                               | Your handwritten signature, if you drew one.                                                                                                           |
| `~/Library/Application Support/Refulgo eSign/initials.json`                                                                | Your handwritten initials, if you drew them.                                                                                                           |
| `~/Library/Application Support/Refulgo eSign/private/history.json`                                                         | The signing history (Settings › Signing history): when, which files and which certificate; no document content. Encrypted, not backed up.              |
| `~/Library/Application Support/Refulgo eSign/update-check.json`                                                            | When the app last checked for updates, and a version you chose to skip.                                                                                |
| `~/Library/Application Support/Refulgo eSign/trust/`                                                                       | Certificates you chose to trust ("Trust this certificate", or imported in Settings).                                                                   |
| `~/Library/Application Support/Refulgo eSign/eutl/snapshot.json`                                                           | The cached EU trusted lists, refreshed every 24 hours.                                                                                                 |
| `~/Library/Logs/Refulgo eSign/refulgo-esign.log` (and `.1` to `.4`)                                                        | The log: error codes, steps and file names. It never holds PINs, passwords or document content.                                                        |
| Keychain item **Refulgo eSign TSA**                                                                                        | The timestamp server password, only if you entered one.                                                                                                |
| Keychain item **Refulgo eSign Data Key**                                                                                   | The key that encrypts the recent files list, its thumbnails and the signing history.                                                                   |
| `~/Library/WebKit/eu.refulgo.esign/`, `~/Library/Caches/eu.refulgo.esign/`, `~/Library/Preferences/eu.refulgo.esign.plist` | Data that macOS and the webview keep for the app: the light/dark theme choice, the window state, caches.                                               |

The recent files list, the thumbnails and the signing history say which documents you worked on, so they are encrypted (AES-256-GCM) with a key the app keeps in your keychain, in a folder (`private/`) excluded from Time Machine. Other apps cannot read them without asking macOS for the key. If the keychain refuses the key (you click Deny), the app shows no recent files or history for that session and writes none.

PINs, `.p12` passwords and the passwords of protected PDFs are never written anywhere. A document's password is kept in memory while the document is open.

## Removing the data

The easiest way: **Settings › Data › Erase all data and quit**. It removes everything in the table above, including the Keychain items, once the app has exited. Then drag the app to the Trash.

To do it by hand, quit the app first. To reset only the settings, delete `settings.json`. To remove everything:

```sh
rm -rf ~/Library/"Application Support/Refulgo eSign" ~/Library/Logs/"Refulgo eSign"
rm -rf ~/Library/WebKit/eu.refulgo.esign ~/Library/Caches/eu.refulgo.esign
defaults delete eu.refulgo.esign 2>/dev/null; rm -f ~/Library/Preferences/eu.refulgo.esign.plist
security delete-generic-password -s "Refulgo eSign TSA" 2>/dev/null
security delete-generic-password -s "Refulgo eSign Data Key" 2>/dev/null
```

### Build output in the repository

These folders are generated, gitignored and safe to delete. The next build recreates them.

| Folder                   | What                                                                                                           |
| ------------------------ | -------------------------------------------------------------------------------------------------------------- |
| `bin/`                   | Built binaries, `.app` bundles and DMGs.                                                                       |
| `frontend/dist/`         | The built frontend, embedded in the Go binary. `go build` needs it, so run a frontend build after deleting it. |
| `frontend/node_modules/` | npm packages (`npm install` restores them).                                                                    |
| `.task/`                 | Task's cache of what is up to date.                                                                            |

Go's build and module caches (`go env GOCACHE GOMODCACHE`) are shared by all Go projects on the machine. `go clean -cache` empties the build cache.

## License

The source code is licensed under the [Apache License 2.0](LICENSE) (see also [NOTICE](NOTICE)). The license covers the code only, not the Refulgo eSign name, logo or app icon: modified versions must use their own (see [BRAND.md](BRAND.md)). The licenses of the third-party software the app includes are in [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt).

What the app sends over the network and keeps on your Mac: [PRIVACY.md](PRIVACY.md). To report a security problem privately: [SECURITY.md](SECURITY.md).
