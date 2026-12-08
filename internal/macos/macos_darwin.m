// The AppKit side of package macos (compiled with ARC: see macos_darwin.go).
#import <Cocoa/Cocoa.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import <ImageIO/ImageIO.h>
#include "macos_darwin.h"
#include "_cgo_export.h"

// rds_default_pdf_app returns "bundle id\npath" of the app that opens PDF
// documents (malloc'd), or NULL.
char *rds_default_pdf_app(void) {
	@autoreleasepool {
		NSURL *app = [[NSWorkspace sharedWorkspace] URLForApplicationToOpenContentType:UTTypePDF];
		if (app == nil) return NULL;
		NSString *bid = [NSBundle bundleWithURL:app].bundleIdentifier ?: @"";
		return strdup([[NSString stringWithFormat:@"%@\n%@", bid, app.path] UTF8String]);
	}
}

// rds_set_default_pdf_app makes the app with bundleID (this app's own
// bundle when bundleID is its own and it runs from one) open PDF documents; macOS asks
// the user to confirm. Blocks until it is decided: not on the main
// thread. Returns 0 when changed, 1 when the app is not found, 2 on an
// error, 3 when the user kept the current app.
int rds_set_default_pdf_app(const char *bundleID) {
	@autoreleasepool {
		NSString *bid = [NSString stringWithUTF8String:bundleID];
		NSURL *app = nil;
		NSBundle *main = [NSBundle mainBundle];
		if ([main.bundleIdentifier isEqualToString:bid] && [main.bundlePath hasSuffix:@".app"]) {
			app = main.bundleURL;
		} else {
			app = [[NSWorkspace sharedWorkspace] URLForApplicationWithBundleIdentifier:bid];
		}
		if (app == nil) return 1;
		dispatch_semaphore_t done = dispatch_semaphore_create(0);
		__block int rc = 0;
		[[NSWorkspace sharedWorkspace] setDefaultApplicationAtURL:app toOpenContentType:UTTypePDF completionHandler:^(NSError *err) {
			if (err != nil) {
				rc = ([err.domain isEqualToString:NSCocoaErrorDomain] && err.code == NSUserCancelledError) ? 3 : 2;
			}
			dispatch_semaphore_signal(done);
		}];
		dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
		return rc;
	}
}

static NSView *contentView(void) {
	NSWindow *w = [NSApp keyWindow];
	if (w == nil) w = [NSApp mainWindow];
	return w.contentView;
}

// The picker shown: kept while it is open.
static NSSharingServicePicker *picker;

// rds_share shows the share menu for the file at path below the rectangle
// x, y, w, h of the window's content (from its top-left corner, as the
// web page measures it). Main thread. Returns 0, or 1 without a window.
int rds_share(const char *path, double x, double y, double w, double h) {
	NSView *view = contentView();
	if (view == nil) return 1;
	NSURL *url = [NSURL fileURLWithPath:[NSString stringWithUTF8String:path]];
	picker = [[NSSharingServicePicker alloc] initWithItems:@[url]];
	NSRect r = NSMakeRect(x, view.isFlipped ? y : view.bounds.size.height - y - h, w, h);
	[picker showRelativeToRect:r ofView:view preferredEdge:view.isFlipped ? NSRectEdgeMaxY : NSRectEdgeMinY];
	return 0;
}

// rds_email starts a Mail message with the file at path attached. Main
// thread. Returns 0, or 1 when no mail service can send it.
int rds_email(const char *path) {
	NSArray *items = @[[NSURL fileURLWithPath:[NSString stringWithUTF8String:path]]];
	NSSharingService *mail = [NSSharingService sharingServiceNamed:NSSharingServiceNameComposeEmail];
	if (mail == nil || ![mail canPerformWithItems:items]) return 1;
	[mail performWithItems:items];
	return 0;
}

// RDSServices answers the Services menu items Info.plist declares
// (NSServices): the PDF files chosen in Finder go to Go with the item's
// intent.
@interface RDSServices : NSObject
@end

@implementation RDSServices
- (void)handle:(NSPasteboard *)pboard intent:(const char *)intent error:(NSString **)error {
	NSArray<NSURL *> *urls = [pboard readObjectsForClasses:@[[NSURL class]] options:@{NSPasteboardURLReadingFileURLsOnlyKey : @YES}];
	if (urls.count == 0) {
		if (error != NULL) *error = @"No PDF documents were given.";
		return;
	}
	// macOS does not bring a Services provider forward by itself.
	if (@available(macOS 14.0, *)) {
		[NSApp activate];
	} else {
		[NSApp activateIgnoringOtherApps:YES];
	}
	NSWindow *w = NSApp.mainWindow ?: NSApp.windows.firstObject;
	if (w.isMiniaturized) [w deminiaturize:nil];
	[w makeKeyAndOrderFront:nil];
	char **paths = calloc(urls.count, sizeof(char *));
	for (NSUInteger i = 0; i < urls.count; i++) paths[i] = (char *)urls[i].path.UTF8String;
	goServiceRequest((char *)intent, paths, (int)urls.count);
	free(paths);
}
- (void)signDocuments:(NSPasteboard *)pboard userData:(NSString *)userData error:(NSString **)error {
	[self handle:pboard intent:"sign" error:error];
}
- (void)verifyDocuments:(NSPasteboard *)pboard userData:(NSString *)userData error:(NSString **)error {
	[self handle:pboard intent:"verify" error:error];
}
@end

static RDSServices *provider;

// rds_register_services makes this app answer its Services menu items,
// from the moment it launches: the provider is set as launching ends, as
// AppKit delivers a Services request that launched the app right after.
// Call it before the application runs.
void rds_register_services(void) {
	[[NSNotificationCenter defaultCenter] addObserverForName:NSApplicationWillFinishLaunchingNotification object:nil queue:nil usingBlock:^(NSNotification *note) {
		provider = [RDSServices new];
		[NSApp setServicesProvider:provider];
	}];
}

// The longest side, in pixels, of a picture handed to Go.
static const CGFloat sketchMaxSide = 1500;

// imageTypes are the picture types a sketch or photo may come back as.
static NSSet<NSPasteboardType> *imageTypes(void) {
	static NSSet *types;
	static dispatch_once_t once;
	dispatch_once(&once, ^{
		types = [NSSet setWithArray:[NSImage imageTypes]];
	});
	return types;
}

// registerSketchTypes adds the picture types to the types the app takes
// back from services. AppKit keeps one registration, which the webview
// makes again with its own text types (replacing any earlier one), so it
// is made just before the menu shows, with the webview's text types kept.
static void registerSketchTypes(void) {
	NSArray *text = @[ NSPasteboardTypeString, NSPasteboardTypeRTF, NSPasteboardTypeRTFD, @"com.apple.webarchive", @"NSStringPboardType", @"NeXT Rich Text Format v1.0 pasteboard type" ];
	[NSApp registerServicesMenuSendTypes:text returnTypes:[text arrayByAddingObjectsFromArray:[NSImage imageTypes]]];
}

// setMainMenu sets the main menu again, which is when AppKit fills in the
// Continuity Camera item of its Edit menu.
static void setMainMenu(NSMenu *bar) {
	NSApp.mainMenu = nil;
	NSApp.mainMenu = bar;
}

// RDSSketchView is the requestor Continuity Camera hands its picture to:
// an invisible view made first responder while the menu is open (AppKit
// offers "Add Sketch" only to a requestor of pictures in the responder
// chain), kept until the picture comes.
@interface RDSSketchView : NSView <NSMenuDelegate>
@property(weak) NSResponder *previous; // the first responder before it
// The stand-in Edit menu, only retained: the device's capture belongs to
// its item, kept until the picture comes (a locked phone starts it only
// once unlocked).
@property(strong) NSMenu *standIn;
@end

static RDSSketchView *sketchView;

// sketchResign gives the focus back to the first responder before v.
static void sketchResign(RDSSketchView *v) {
	if (v.previous != nil && v.window.firstResponder == v) [v.window makeFirstResponder:v.previous];
}

// sketchDone gives up the requestor: the focus back, the view removed.
static void sketchDone(RDSSketchView *v) {
	sketchResign(v);
	[v removeFromSuperview];
	if (sketchView == v) sketchView = nil;
}

// sketchGray draws a picture (cg, else img) over white into grey bytes, its
// longest side at most sketchMaxSide pixels, and hands them to Go.
static void sketchGray(CGImageRef cg, NSImage *img) {
	CGFloat pw = cg ? CGImageGetWidth(cg) : img.size.width, ph = cg ? CGImageGetHeight(cg) : img.size.height;
	if (pw < 1 || ph < 1) {
		goSketchResult(NULL, 0, 0, 2);
		return;
	}
	CGFloat k = MIN(1, sketchMaxSide / MAX(pw, ph));
	if (MAX(pw, ph) < 600) k = 600 / MAX(pw, ph); // a vector picture: enough pixels to trace
	size_t w = MAX(1, (size_t)lround(pw * k)), h = MAX(1, (size_t)lround(ph * k));
	unsigned char *buf = malloc(w * h);
	memset(buf, 0xff, w * h); // white paper
	CGColorSpaceRef gray = CGColorSpaceCreateDeviceGray();
	CGContextRef ctx = CGBitmapContextCreate(buf, w, h, 8, w, gray, (CGBitmapInfo)kCGImageAlphaNone);
	CGColorSpaceRelease(gray);
	if (ctx == NULL) {
		free(buf);
		goSketchResult(NULL, 0, 0, 2);
		return;
	}
	CGContextSetInterpolationQuality(ctx, kCGInterpolationHigh);
	if (cg != NULL) {
		CGContextDrawImage(ctx, CGRectMake(0, 0, w, h), cg);
	} else {
		NSGraphicsContext *g = [NSGraphicsContext graphicsContextWithCGContext:ctx flipped:NO];
		[NSGraphicsContext saveGraphicsState];
		NSGraphicsContext.currentContext = g;
		[img drawInRect:NSMakeRect(0, 0, w, h)];
		[NSGraphicsContext restoreGraphicsState];
	}
	CGContextRelease(ctx);
	// A bitmap context's rows run from the top: as Go wants them.
	goSketchResult(buf, (int)w, (int)h, 0);
	free(buf);
}

@implementation RDSSketchView
- (BOOL)acceptsFirstResponder {
	return YES;
}
- (NSView *)hitTest:(NSPoint)point {
	return nil; // clicks go to the page under it
}
// menuNeedsUpdate keeps only the Continuity Camera item in the stand-in
// Edit menu.
- (void)menuNeedsUpdate:(NSMenu *)menu {
	for (NSMenuItem *i in [menu.itemArray copy]) {
		if (![i.identifier isEqualToString:NSMenuItemImportFromDeviceIdentifier]) [menu removeItem:i];
	}
}
- (id)validRequestorForSendType:(NSPasteboardType)sendType returnType:(NSPasteboardType)returnType {
	if (sendType == nil && [imageTypes() containsObject:returnType]) return self;
	return [super validRequestorForSendType:sendType returnType:returnType];
}
- (BOOL)readSelectionFromPasteboard:(NSPasteboard *)pboard {
	BOOL ok = NO;
	// A photo is decoded straight at the size handed to Go (a 12 MP photo
	// would take ~48 MB at full size); a vector sketch (PDF) is drawn.
	NSString *bitmap = [pboard availableTypeFromArray:@[ NSPasteboardTypePNG, @"public.jpeg", @"public.heic", NSPasteboardTypeTIFF ]];
	NSData *data = bitmap && ![pboard availableTypeFromArray:@[ NSPasteboardTypePDF ]] ? [pboard dataForType:bitmap] : nil;
	CGImageSourceRef src = data ? CGImageSourceCreateWithData((__bridge CFDataRef)data, NULL) : NULL;
	if (src != NULL) {
		NSDictionary *opts = @{
			(id)kCGImageSourceCreateThumbnailFromImageAlways : @YES,
			(id)kCGImageSourceCreateThumbnailWithTransform : @YES,
			(id)kCGImageSourceThumbnailMaxPixelSize : @(sketchMaxSide),
		};
		CGImageRef cg = CGImageSourceCreateThumbnailAtIndex(src, 0, (__bridge CFDictionaryRef)opts);
		CFRelease(src);
		if (cg != NULL) {
			sketchGray(cg, nil);
			CGImageRelease(cg);
			ok = YES;
		}
	}
	if (!ok) {
		NSImage *img = [[NSImage alloc] initWithPasteboard:pboard];
		if (img != nil) {
			sketchGray([img CGImageForProposedRect:NULL context:nil hints:nil], img);
			ok = YES;
		}
	}
	if (!ok) goSketchResult(NULL, 0, 0, 2);
	sketchDone(self);
	return ok;
}
@end

// rds_sketch_menu shows the Continuity Camera menu below the rectangle x,
// y, w, h of the window's content; the picture comes later through
// goSketchResult (code 0), or code 1 when the menu closes with nothing
// chosen. Main thread. Returns 0, 1 without a window, 2 when the
// requestor cannot become first responder.
int rds_sketch_menu(double x, double y, double w, double h) {
	NSView *content = contentView();
	if (content == nil) return 1;
	if (sketchView != nil) sketchDone(sketchView);
	NSRect r = NSMakeRect(x, content.isFlipped ? y : content.bounds.size.height - y - h, w, h);
	// The requestor covers the button; the menu pops up from it.
	RDSSketchView *v = [[RDSSketchView alloc] initWithFrame:r];
	[content addSubview:v];
	v.previous = content.window.firstResponder;
	if (![content.window makeFirstResponder:v]) {
		[v removeFromSuperview];
		return 2;
	}
	sketchView = v;
	// After the webview resigned (it registers its own types again).
	registerSketchTypes();

	// AppKit fills in the Continuity Camera item (devices, Take Photo, Add
	// Sketch…) only in the main menu's Edit menu, as the main menu is set:
	// a menu titled Edit holding only the item stands in for the app's
	// Edit menu while it shows, and the main menu is set again around it.
	NSMenu *bar = NSApp.mainMenu;
	NSMenuItem *editItem = nil;
	for (NSMenuItem *i in bar.itemArray) {
		if ([i.submenu.title isEqualToString:@"Edit"]) {
			editItem = i;
			break;
		}
	}
	BOOL added = editItem == nil;
	if (added) {
		editItem = [[NSMenuItem alloc] initWithTitle:@"Edit" action:nil keyEquivalent:@""];
		editItem.hidden = YES;
		[bar addItem:editItem];
	}
	NSMenu *edit = editItem.submenu;
	NSMenu *menu = [[NSMenu alloc] initWithTitle:@"Edit"];
	NSMenuItem *item = [[NSMenuItem alloc] initWithTitle:@"Import from iPhone or iPad" action:nil keyEquivalent:@""];
	item.identifier = NSMenuItemImportFromDeviceIdentifier;
	[menu addItem:item];
	menu.delegate = v; // drops what AppKit adds to Edit menus (AutoFill, Dictation…)
	v.standIn = menu;
	editItem.submenu = menu;
	setMainMenu(bar);

	__block BOOL chosen = NO; // a device item was chosen
	id obs = [[NSNotificationCenter defaultCenter] addObserverForName:NSMenuDidSendActionNotification object:nil queue:nil usingBlock:^(NSNotification *note) {
		chosen = YES;
	}];
	[menu popUpMenuPositioningItem:nil atLocation:NSMakePoint(0, v.isFlipped ? NSHeight(r) : 0) inView:v];
	[[NSNotificationCenter defaultCenter] removeObserver:obs];

	editItem.submenu = edit;
	if (added) [bar removeItem:editItem];
	setMainMenu(bar);
	if (!chosen && sketchView == v) {
		// Nothing seen chosen: the page stops waiting, but the requestor stays
		// (without the focus) in case a device answers later, as a locked
		// phone does once unlocked.
		sketchResign(v);
		goSketchResult(NULL, 0, 0, 1);
	}
	return 0;
}

// rds_exclude_from_backup keeps the file or folder at path out of backups
// (Time Machine); 0 when done.
int rds_exclude_from_backup(const char *path) {
	@autoreleasepool {
		NSURL *url = [NSURL fileURLWithPath:[NSString stringWithUTF8String:path]];
		return [url setResourceValue:@YES forKey:NSURLIsExcludedFromBackupKey error:nil] ? 0 : 1;
	}
}
