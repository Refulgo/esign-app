#!/bin/sh
# Adds to an app bundle's Info.plist what build/config.yml cannot express
# (`wails3 task common:update:build-assets` rewrites Info.plist from it):
# - the PDF document type by its UTI (com.adobe.pdf) with the Default
#   rank, so Refulgo eSign can be made the default app for PDF documents,
#   and its icon (pdf-icon.icns, copied into Resources; pdf-icon.sh makes it),
#   which Finder shows for PDF files while the app is their default;
# - the Services menu items Finder shows for PDF files (NSServices),
#   answered by internal/macos (signDocuments:, verifyDocuments:);
# - macOS 13 as the minimum system (the template writes 12.0.0, but the Go
#   runtime, Go 1.27, needs 13).
# Usage: plist-extras.sh path/to/Info.plist
set -eu
plist="$1"
# The document type with the pdf extension (build/config.yml's fileAssociations).
i=0
until plutil -extract "CFBundleDocumentTypes.$i.CFBundleTypeExtensions" json -o - "$plist" 2>/dev/null | grep -q '"pdf"'; do
	plutil -extract "CFBundleDocumentTypes.$i" json -o /dev/null "$plist" 2>/dev/null || { echo "$plist has no PDF document type" >&2; exit 1; }
	i=$((i + 1))
done
plutil -replace "CFBundleDocumentTypes.$i.LSItemContentTypes" -json '["com.adobe.pdf"]' "$plist"
plutil -replace "CFBundleDocumentTypes.$i.LSHandlerRank" -string Default "$plist"
plutil -replace "CFBundleDocumentTypes.$i.CFBundleTypeIconFile" -string pdf-icon "$plist"
plutil -replace NSServices -json '[
  {"NSMenuItem": {"default": "Sign with Refulgo eSign"}, "NSMessage": "signDocuments", "NSPortName": "Refulgo eSign", "NSSendFileTypes": ["com.adobe.pdf"], "NSRequiredContext": {}},
  {"NSMenuItem": {"default": "Verify Signatures with Refulgo eSign"}, "NSMessage": "verifyDocuments", "NSPortName": "Refulgo eSign", "NSSendFileTypes": ["com.adobe.pdf"], "NSRequiredContext": {}}
]' "$plist"
plutil -replace LSMinimumSystemVersion -string 13.0.0 "$plist"
plutil -lint "$plist" >/dev/null
