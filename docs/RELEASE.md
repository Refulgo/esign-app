# Releasing Refulgo eSign

## Before a release

1. Set the version in `build/config.yml` (`info.version`), then run `wails3 task common:update:build-assets`. That task rewrites `build/darwin/Info.plist` and the other platform files from the config. Check the diff: only version numbers should change, and the PDF file association must stay.
2. Refresh the pinned EU list signers: `go run ./internal/eutl/cmd/pin`. Compare the new certificates with the ones published in the Official Journal before committing them.
3. Run the checks:
   - `go test ./internal/...` and `go test -tags production ./internal/...`
   - `go vet ./...`
   - `cd frontend && npm run build`
   - With a local corpus in `testdata/corpus` (gitignored): `TestCorpus` compares every signature with Acrobat's verdicts.
4. Run the manual pass:
   - Open a few signed PDFs from Finder.
   - Sign with the token and with a `.p12`, including a certification with a box for a second signer, a rotated page, a drawn signature with Romanian diacritics, and a batch.
   - Turn the network off and reopen a signed copy: it should still show LTV.
5. Confirm that the built frontend does not include PDF.js scripting: `grep -l pdf.sandbox frontend/dist/assets/*` should print nothing.
6. Third-party notices: `task notices` (`task ship` runs it) rewrites `THIRD_PARTY_NOTICES.txt` and the frontend's copy from the release build's Go modules and the bundled npm packages (run `npm install` in `frontend/` first). Commit them when dependencies changed: `TestNoticesCurrent` fails on a Go module missing from them. The app shows them in Settings › About, and the bundle carries them with `LICENSE` and `NOTICE` in `Contents/Resources`.
7. `product.SourceURL` (`internal/product/product.go`) names the public repository: Settings › About and Help › Source Code link to it, and stay hidden while it is empty.

## Ad-hoc build (for testing)

```sh
wails3 task ship:adhoc   # bin/Refulgo eSign.app and bin/Refulgo eSign.dmg, ad-hoc signed
wails3 task package      # the .app only (also wails3 package)
codesign --verify --deep --strict "bin/Refulgo eSign.app"
```

An ad-hoc signed app runs on the Mac that built it. On other Macs, Gatekeeper blocks the first launch: right-click the app, choose Open, then confirm. Distribute the notarized build below instead.

Packaging adds the PDF document type's UTI and rank and Finder's Services menu items to the bundle's Info.plist (`build/darwin/plist-extras.sh`; check with `plutil -p "bin/Refulgo eSign.app/Contents/Info.plist"`). macOS registers the Services items when the app is first launched from where it is installed; if "Sign with Refulgo eSign" does not show in Finder's Services menu, run `/System/Library/CoreServices/pbs -update` (or log out and in). If `wails3 task common:update:build-assets` rewrote `build/darwin/Taskfile.yml`, add the `plist-extras.sh` steps back to `create:app:bundle` and `run`.

## Developer ID build (release)

`task ship` signs the app and the DMG with the Developer ID certificate and notarizes them (`task package` stays ad-hoc). It reads `SIGN_IDENTITY` (the certificate's name, as `security find-identity -v -p codesigning` lists it) and `NOTARY_PROFILE` (the notary profile's name) from `.env` at the root of the repository: copy `.env.example` to `.env` (gitignored) and fill them in. Either can also be passed as a variable (`wails3 task ship NOTARY_PROFILE=…`). `ship` stops before building when either is missing.

One-time setup on each Mac that releases:

1. Install the **Developer ID Application** certificate (with its private key) in the login keychain. `security find-identity -v -p codesigning` should list it.
2. In App Store Connect (Users and Access › Integrations › App Store Connect API › Team Keys), create a key with the Developer role and download its `.p8` (it can be downloaded only once; keep it, its Key ID and the Issuer ID in a password manager). Store it as the notary profile:

   ```sh
   xcrun notarytool store-credentials <profile-name> \
     --key AuthKey_XXXXXXXXXX.p8 --key-id XXXXXXXXXX --issuer <issuer-id>
   ```

   The key is copied into the keychain: the `.p8` file can then be deleted. Put `<profile-name>` in `.env` as `NOTARY_PROFILE`. `xcrun notarytool history --keychain-profile <profile-name>` checks it. To remove the profile: `security delete-generic-password -s com.apple.gke.notary.tool -a com.apple.gke.notary.tool.saved-creds.<profile-name>`.

Each release:

```sh
wails3 task ship                       # bin/Refulgo eSign.app and bin/Refulgo eSign.dmg
wails3 task darwin:package:release:app # the .app only
```

`darwin:package:release:app`:
1. checks the certificate and the notary profile before building;
2. builds a universal binary (Apple silicon and Intel);
3. signs the app with the hardened runtime and `build/darwin/entitlements.plist` (empty: no JIT, no library-validation exception);
4. notarizes the app, staples the ticket and runs `spctl` on it.

`ship` (`darwin:package:release`) runs it, then builds the DMG from the stapled app, signs it, notarizes and staples it (with `codesign` and `notarytool` directly: `wails3 tool sign` ignores `--notarize` for a `.dmg`), and runs `spctl` on it.

Notarization usually takes a few minutes per submission. `wails3 task notary:history` lists the submissions and their status. If one is refused, `xcrun notarytool log <submission-id> --keychain-profile <profile-name>` says why.

Check the result:

```sh
spctl -a -vv "bin/Refulgo eSign.app"    # "source=Notarized Developer ID"
```

## Publishing an update

The app reads a release feed, `updates.json`, once a day (Settings › Updates, Help › Check for Updates…). The feed's address is `product.UpdateFeedURL` in `internal/product/product.go`: `https://github.com/Refulgo/esign-app/releases/latest/download/updates.json`, the `updates.json` asset of the latest GitHub release. Releases are hosted on GitHub, so no server of ours sees the checks (GitHub's own logging applies). Until a release carries the asset, the address answers 404, which the app takes as no update. After `wails3 task ship`:

```sh
wails3 task feed DOWNLOAD_URL="https://github.com/Refulgo/esign-app/releases/download/v1.6.0/Refulgo-eSign-1.6.0.dmg" NOTES="What changed, in plain text."
```

This writes `bin/updates.json` with the version from `build/config.yml`, the DMG's SHA-256 and size, the installed app's size (`appSize`, the files of `bin/Refulgo eSign.app`), `minimumSystem` 13.0 and the release time. Then:

1. Copy the DMG under the name in `DOWNLOAD_URL`, which is the name the app saves it under in Downloads (no spaces): `cp "bin/Refulgo eSign.dmg" bin/Refulgo-eSign-1.6.0.dmg`.
2. Create the GitHub release as a draft (tag `v1.6.0`, not a pre-release: `latest` skips those) with both files, then publish it. Until it is published, the feed address keeps serving the previous release's feed.

   ```sh
   gh release create v1.6.0 --draft --title 1.6.0 --notes "…" bin/Refulgo-eSign-1.6.0.dmg bin/updates.json
   gh release edit v1.6.0 --draft=false
   ```

Before an update is offered, the app checks the following:
- The feed and the DMG come over https.
- The DMG's size and SHA-256 match the feed.
- The DMG is signed with a Developer ID certificate of the same team as the running app (`macos.VerifySigned`). An ad-hoc or dev build checks the checksum only and says so.

The user opens the disk image and drags the new version into Applications; the app does not replace itself. The request carries only `User-Agent: Refulgo-eSign/<version>`.

## After a release

- Logs are in `~/Library/Logs/Refulgo eSign/refulgo-esign.log` (Help › Reveal Logs in Finder). Ask for this file with bug reports. It holds codes and file names, never PINs, passwords or document content.
- Open items: the certSIGN timestamp server URL (signing without one uses the computer's clock), and checking a token-signed copy in Acrobat.
