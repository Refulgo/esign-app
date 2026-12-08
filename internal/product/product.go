// Package product names the app. Its data folders, keychain items and
// window are all named from here, so a rename is one change (with
// build/config.yml, which names the bundle).
package product

const (
	// Name is the app's name, and the name of its folders in
	// ~/Library/Application Support and ~/Library/Logs.
	Name = "Refulgo eSign"
	// BundleID is productIdentifier in build/config.yml: macOS and the
	// webview keep the app's preferences, caches and storage under it.
	BundleID = "eu.refulgo.esign"
)

// Version is the app's version: keep it equal to info.version in
// build/config.yml (it names the app in verification reports).
const Version = "1.1.0"

// UpdateFeedURL is the release feed (updates.json, see internal/update and
// docs/RELEASE.md), over https: an asset of the latest GitHub release, so no
// server of our own sees the checks. Empty turns update checks off. A build
// can point it elsewhere (a test feed):
//
//	-ldflags "-X github.com/Refulgo/esign-app/internal/product.UpdateFeedURL=https://…/updates.json"
var UpdateFeedURL = "https://github.com/Refulgo/esign-app/releases/latest/download/updates.json"

// SourceURL is the address of the source code repository, shown in
// Settings › About and Help › Source Code. Empty hides the links: set it to
// the public GitHub repository (https only), here or at build time:
//
//	-ldflags "-X github.com/Refulgo/esign-app/internal/product.SourceURL=https://github.com/…"
var SourceURL = "https://github.com/Refulgo/esign-app"

// License is the SPDX identifier of the license of Refulgo eSign's source
// code (LICENSE). The name, logo and icon are not covered: BRAND.md.
const License = "Apache-2.0"
