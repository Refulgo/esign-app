# Privacy

Refulgo eSign is a desktop app. It has no account, no analytics, no telemetry and no server of its own. This page lists everything it sends over the network and everything it keeps on your Mac.

## Your documents stay on your Mac

PDFs are opened, verified, signed, filled in, annotated, organized and recognized (text recognition uses Apple's on-device Vision) entirely on your Mac. No document, page, form value, signature drawing or password is ever uploaded. Signed and edited copies are new files, saved where you choose.

## What goes over the network, and why

Each of these is a plain HTTPS (or, for some certificate authorities, HTTP) request to a third party, who sees your IP address as with any web request.

| Request | Sent to | What it carries | When |
|---|---|---|---|
| EU trusted lists | The European Commission (`ec.europa.eu`) and the national trusted list operators it points to | Nothing about you or your documents | At launch when the lists are over 24 hours old, then when they are due; Settings › Trusted certificates › Update now |
| Revocation checks (OCSP, CRL) | The certificate authorities named in a signature's certificates | The certificate's serial number and issuer (OCSP), or nothing (CRL downloads) | When verifying a signature whose status is not embedded in the document, if "Check revocation online" is on (it is by default); when signing with "Add validation data (LTV)" on (by default) |
| Timestamps | The timestamp server you set in Settings › Signing | A hash (of the signature, or of the document for a document timestamp), never the content; your server login if you set one | When you sign or add a document timestamp, only if a server is set |
| Update check | GitHub (the latest release of this repository) | Only `User-Agent: Refulgo-eSign/<version>` | Once a day, and from Help › Check for Updates…; off with Settings › Updates |
| Update download | GitHub | Nothing more | Only when you click Download |

These parties have their own privacy policies; a certificate authority answering a revocation check can tell that someone checked that certificate.

The app makes no other requests. Links you click (such as "Source code") open in your browser.

## What stays on your Mac

- Settings, the recent files list and its thumbnails, your handwritten signature and initials, the signing history, the cached trusted lists and certificates you chose to trust, in `~/Library/Application Support/Refulgo eSign`. The recent files, thumbnails and signing history are encrypted with a key kept in your keychain and left out of Time Machine.
- A diagnostic log, `~/Library/Logs/Refulgo eSign/refulgo-esign.log`, with steps, error codes and file names only: never document content, passwords, PINs or signer names. It never leaves your Mac unless you send it yourself (Help › Reveal Logs in Finder).
- Passwords: the timestamp server password is a keychain item. Document and `.p12` passwords stay in memory only, and token PINs are asked by macOS.

The full list of files, and how to remove them, is in [README.md](README.md#data-the-app-creates). **Settings › Data › Erase all data and quit** removes all of it.

## Questions

Open an issue on the repository, or for anything sensitive use the private channel described in [SECURITY.md](SECURITY.md).
