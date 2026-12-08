package main

import (
	"embed"
	"log"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/Refulgo/esign-app/internal/appstate"
	"github.com/Refulgo/esign-app/internal/docs"
	"github.com/Refulgo/esign-app/internal/history"
	"github.com/Refulgo/esign-app/internal/logging"
	"github.com/Refulgo/esign-app/internal/macos"
	"github.com/Refulgo/esign-app/internal/product"
	"github.com/Refulgo/esign-app/internal/revocation"
	"github.com/Refulgo/esign-app/internal/services"
	"github.com/Refulgo/esign-app/internal/sign/keychain"
	"github.com/Refulgo/esign-app/internal/trust"
	"github.com/Refulgo/esign-app/internal/vault"
	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
)

// The built frontend (frontend/dist) is embedded into the binary.
//
//go:embed all:frontend/dist
var assets embed.FS

func main() {
	// The log file first, so start-up failures are in it too.
	logDir, err := logging.Dir()
	if err != nil {
		log.Fatal(err)
	}
	logs, err := logging.Setup(logDir)
	if err != nil {
		log.Fatal(err)
	}
	defer logs.Close()

	// Recent files, their thumbnails and the signing history are sealed
	// with a key kept in the keychain (asked on first use), in a folder
	// kept out of backups.
	private := vault.New(keychain.DataKey)
	state, err := appstate.Open("", private)
	if err != nil {
		log.Fatal(err)
	}
	if err := macos.ExcludeFromBackup(state.PrivateDir()); err != nil {
		slog.Warn("exclude-from-backup", "err", err)
	}
	registry := docs.NewRegistry()
	queue := &services.OpenQueue{}
	anchors, err := trust.Open(filepath.Join(state.Dir(), "trust"))
	if err != nil {
		log.Fatal(err)
	}
	fetcher := &revocation.Fetcher{}
	validation := &services.ValidationService{Docs: registry, Trust: anchors, State: state, Fetcher: fetcher}
	documents := &services.DocumentService{Docs: registry, State: state, Queue: queue, Validation: validation}
	annotations := &services.AnnotationService{Docs: registry, State: state, Documents: documents}
	forms := &services.FormService{Docs: registry, Documents: documents}
	documents.Forms = forms
	signingHistory := history.Open(state.PrivateDir(), private)

	app := application.New(application.Options{
		Name:        product.Name,
		Description: "PDF Viewer and Signer",
		Logger:      logs.Logger(slog.LevelWarn), // not every asset request
		Services: []application.Service{
			application.NewService(documents),
			application.NewService(&services.SigningService{Docs: registry, Trust: anchors, State: state, Fetcher: fetcher, Documents: documents, History: signingHistory}),
			application.NewService(&services.HistoryService{History: signingHistory, Queue: queue}),
			application.NewService(&services.SettingsService{State: state}),
			application.NewService(annotations),
			application.NewService(forms),
			application.NewService(&services.PagesService{Docs: registry, Documents: documents}),
			application.NewService(&services.OCRService{Docs: registry, State: state, Documents: documents}),
			application.NewService(&services.CompressService{Docs: registry, Documents: documents}),
			application.NewService(validation),
			application.NewService(&services.TrustService{Store: anchors, Validation: validation, CachePath: filepath.Join(state.Dir(), "eutl", "snapshot.json")}),
			application.NewService(&services.UpdateService{State: state}),
		},
		Assets: application.AssetOptions{
			Handler: application.AssetFileServerFS(assets),
			// /doc/{id} serves open documents, /thumb/{key}.png recent-file previews.
			Middleware: func(next http.Handler) http.Handler {
				return registry.Middleware(state.ThumbMiddleware(next))
			},
		},
		Mac: application.MacOptions{
			ApplicationShouldTerminateAfterLastWindowClosed: true,
		},
		// Unsaved annotation changes are confirmed in the window first.
		ShouldQuit: annotations.ShouldQuit,
	})

	// Finder double-click / "Open With" (needs the pdf file association).
	app.Event.OnApplicationEvent(events.Common.ApplicationOpenedWithFile, func(e *application.ApplicationEvent) {
		queue.Request("", e.Context().Filename())
	})
	// Finder's Services menu: "Sign with Refulgo eSign", "Verify Signatures
	// with Refulgo eSign" (NSServices in Info.plist); set before launching
	// ends, as a request that launches the app arrives right after.
	macos.RegisterServices(func(intent string, paths []string) { queue.Request(intent, paths...) })

	window := app.Window.NewWithOptions(application.WebviewWindowOptions{
		Title:          product.Name,
		Width:          1280,
		Height:         820,
		MinWidth:       900,
		MinHeight:      600,
		EnableFileDrop: true,
		Mac: application.MacWindow{
			InvisibleTitleBarHeight: 48,
			Backdrop:                application.MacBackdropNormal,
			TitleBar:                application.MacTitleBarHiddenInset,
		},
		BackgroundColour: application.NewRGB(11, 11, 12),
		URL:              "/",
	})
	// Closing the window quits: not while annotation changes are unsaved.
	window.RegisterHook(events.Common.WindowClosing, func(e *application.WindowEvent) {
		if !annotations.ShouldQuit() {
			e.Cancel()
		}
	})
	window.OnWindowEvent(events.Common.WindowFilesDropped, func(e *application.WindowEvent) {
		queue.Request("", e.Context().DroppedFiles()...)
	})

	app.Menu.Set(appMenu(app))

	// `Refulgo eSign [--sign | --verify] file.pdf …` from a terminal.
	intent, files := "", []string{}
	for _, arg := range os.Args[1:] {
		switch {
		case arg == "--sign":
			intent = services.IntentSign
		case arg == "--verify":
			intent = services.IntentVerify
		case !strings.HasPrefix(arg, "-"):
			files = append(files, arg)
		}
	}
	queue.Request(intent, files...)

	if err := app.Run(); err != nil {
		log.Fatal(err)
	}
}

// appMenu is the macOS menu bar. File commands are forwarded to the frontend,
// which owns the tabs.
func appMenu(app *application.App) *application.Menu {
	command := func(name string) func(*application.Context) {
		return func(*application.Context) { app.Event.Emit(services.EventMenuCommand, name) }
	}
	menu := application.NewMenu()
	menu.AddRole(application.AppMenu)
	file := menu.AddSubmenu("File")
	file.Add("Open…").SetAccelerator("CmdOrCtrl+O").OnClick(command("open"))
	file.AddSeparator()
	file.Add("Close Tab").SetAccelerator("CmdOrCtrl+W").OnClick(command("close-tab"))
	file.Add("Save").SetAccelerator("CmdOrCtrl+S").OnClick(command("save"))
	file.Add("Save a Copy…").SetAccelerator("CmdOrCtrl+Shift+S").OnClick(command("save-copy"))
	file.Add("Export Verification Report…").OnClick(command("export-report"))
	file.Add("Add Verification Information…").OnClick(command("add-ltv"))
	file.AddSeparator()
	file.Add("Sign Several Documents…").OnClick(command("sign-several"))
	file.AddSeparator()
	file.Add("Organize Pages…").OnClick(command("organize"))
	file.Add("Merge Documents…").OnClick(command("merge"))
	file.Add("Split Document…").OnClick(command("split"))
	file.Add("Recognize Text…").OnClick(command("ocr"))
	file.Add("Compress…").OnClick(command("compress"))
	file.AddSeparator()
	file.Add("Protect with Password…").OnClick(command("protect"))
	file.Add("Save Copy Without Signatures…").OnClick(command("unsign"))
	file.AddSeparator()
	file.Add("Print…").SetAccelerator("CmdOrCtrl+P").OnClick(command("print"))
	menu.AddRole(application.EditMenu)
	menu.AddRole(application.WindowMenu)
	help := menu.AddSubmenu("Help")
	help.Add("Check for Updates…").OnClick(command("check-updates"))
	help.Add("Open-Source Licenses…").OnClick(command("licenses"))
	if product.SourceURL != "" {
		help.Add("Source Code").OnClick(func(*application.Context) { app.Browser.OpenURL(product.SourceURL) })
	}
	help.AddSeparator()
	help.Add("Reveal Logs in Finder").OnClick(func(*application.Context) {
		if path, err := logging.Path(); err == nil {
			app.Env.OpenFileManager(path, true)
		}
	})
	return menu
}
