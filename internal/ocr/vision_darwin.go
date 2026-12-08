package ocr

/*
#cgo CFLAGS: -x objective-c -fobjc-arc
#cgo LDFLAGS: -framework Foundation -framework CoreGraphics -framework Vision
#import <Foundation/Foundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <Vision/Vision.h>
#include <stdlib.h>

// maxSide bounds the rendered image's longer side, in pixels.
static const double maxSide = 6000;

static char *jsonOut(id obj) {
	NSData *d = [NSJSONSerialization dataWithJSONObject:obj options:0 error:nil];
	if (d == nil) return NULL;
	char *out = malloc(d.length + 1);
	memcpy(out, d.bytes, d.length);
	out[d.length] = 0;
	return out;
}

static NSArray *rectArray(CGRect r) {
	return @[@(r.origin.x), @(r.origin.y), @(r.size.width), @(r.size.height)];
}

// textTurn finds how far the image must turn clockwise (0 to 3 quarters)
// for the text Vision found in it to read upright: a scan placed sideways
// or upside down on its page. Vision reads such text, its quads along the
// lines; their direction says which way the text runs, most text (letters
// and digits, weighed by confidence) deciding.
static int textTurn(NSArray<VNRecognizedTextObservation *> *results, size_t w, size_t h) {
	NSCharacterSet *alnum = [NSCharacterSet alphanumericCharacterSet];
	double weight[4] = {0};
	for (VNRecognizedTextObservation *obs in results) {
		VNRecognizedText *top = [[obs topCandidates:1] firstObject];
		if (top == nil) continue;
		NSUInteger n = 0;
		for (NSUInteger i = 0; i < top.string.length; i++) {
			if ([alnum characterIsMember:[top.string characterAtIndex:i]]) n++;
		}
		// Along the line's base, in pixels (origin bottom left).
		double dx = (obs.bottomRight.x - obs.bottomLeft.x) * w, dy = (obs.bottomRight.y - obs.bottomLeft.y) * h;
		if (n < 2 || hypot(dx, dy) < 1) continue;
		int dir;
		if (fabs(dx) >= fabs(dy)) dir = dx > 0 ? 0 : 2; // reads right, or left (upside down)
		else dir = dy > 0 ? 1 : 3;                      // reads up: a quarter clockwise reads right
		weight[dir] += top.confidence * n;
	}
	int best = 0;
	for (int i = 1; i < 4; i++) {
		if (weight[i] > weight[best]) best = i;
	}
	return best;
}

// turnedBox is quad o's bounds (normalized, origin bottom left) in the
// image turned clockwise by turn quarters.
static NSArray *turnedBox(VNRectangleObservation *o, int turn) {
	if (turn == 0) return rectArray(o.boundingBox);
	CGPoint pts[4] = {o.topLeft, o.topRight, o.bottomLeft, o.bottomRight};
	double x0 = 1, y0 = 1, x1 = 0, y1 = 0;
	for (int i = 0; i < 4; i++) {
		double x = pts[i].x, y = pts[i].y;
		switch (turn) {
		case 1: x = pts[i].y; y = 1 - pts[i].x; break;
		case 2: x = 1 - pts[i].x; y = 1 - pts[i].y; break;
		case 3: x = 1 - pts[i].y; y = pts[i].x; break;
		}
		x0 = fmin(x0, x); y0 = fmin(y0, y); x1 = fmax(x1, x); y1 = fmax(y1, y);
	}
	return @[@(x0), @(y0), @(x1 - x0), @(y1 - y0)];
}

// recognizePage renders page (from 1) of the PDF in data at dpi, upright
// as displayed, and recognizes its text, placed in the view it reads
// upright in (turned further when the scan is sideways or upside down:
// textTurn). It returns JSON
// {"box":[x,y,w,h],"rot":deg,"lines":[{"t":…,"b":[…],"w":[{"t":…,"b":[…]}]}]}
// with boxes normalized to the view read (origin bottom left), turned rot
// degrees clockwise from the page's user space, or {"error":…}. The
// caller frees the result.
static char *recognizePage(const void *data, long length, int pageNum, double dpi, const char *langs, const char *password) {
	@autoreleasepool {
		CGDataProviderRef provider = CGDataProviderCreateWithData(NULL, data, length, NULL);
		CGPDFDocumentRef doc = CGPDFDocumentCreateWithProvider(provider);
		CGDataProviderRelease(provider);
		if (doc == NULL) return jsonOut(@{@"error": @"the document could not be read"});
		// An encrypted document opens with its open password (or none).
		if (!CGPDFDocumentIsUnlocked(doc) && (password[0] == 0 || !CGPDFDocumentUnlockWithPassword(doc, password))) {
			CGPDFDocumentRelease(doc);
			return jsonOut(@{@"error": @"locked"});
		}
		CGPDFPageRef page = CGPDFDocumentGetPage(doc, pageNum);
		if (page == NULL) {
			CGPDFDocumentRelease(doc);
			return jsonOut(@{@"error": @"no such page"});
		}
		CGRect box = CGPDFPageGetBoxRect(page, kCGPDFCropBox);
		int rot = ((CGPDFPageGetRotationAngle(page) % 360) + 360) % 360;
		double dw = box.size.width, dh = box.size.height;
		if (rot == 90 || rot == 270) { double t = dw; dw = dh; dh = t; }
		double scale = dpi / 72.0;
		if (fmax(dw, dh) * scale > maxSide) scale = maxSide / fmax(dw, dh);
		size_t pw = (size_t)ceil(dw * scale), ph = (size_t)ceil(dh * scale);
		if (pw == 0 || ph == 0) {
			CGPDFDocumentRelease(doc);
			return jsonOut(@{@"error": @"empty page"});
		}
		CGColorSpaceRef gray = CGColorSpaceCreateDeviceGray();
		CGContextRef ctx = CGBitmapContextCreate(NULL, pw, ph, 8, 0, gray, (CGBitmapInfo)kCGImageAlphaNone);
		CGColorSpaceRelease(gray);
		if (ctx == NULL) {
			CGPDFDocumentRelease(doc);
			return jsonOut(@{@"error": @"out of memory"});
		}
		CGContextSetGrayFillColor(ctx, 1, 1);
		CGContextFillRect(ctx, CGRectMake(0, 0, pw, ph));
		CGContextSetInterpolationQuality(ctx, kCGInterpolationHigh);
		CGContextScaleCTM(ctx, scale, scale);
		// User space to the page as displayed (turned clockwise by rot).
		double x0 = box.origin.x, y0 = box.origin.y, bw = box.size.width, bh = box.size.height;
		CGAffineTransform m;
		switch (rot) {
		case 90: m = CGAffineTransformMake(0, -1, 1, 0, -y0, bw + x0); break;
		case 180: m = CGAffineTransformMake(-1, 0, 0, -1, x0 + bw, y0 + bh); break;
		case 270: m = CGAffineTransformMake(0, 1, -1, 0, y0 + bh, -x0); break;
		default: m = CGAffineTransformMake(1, 0, 0, 1, -x0, -y0);
		}
		CGContextConcatCTM(ctx, m);
		CGContextClipToRect(ctx, box);
		CGContextDrawPDFPage(ctx, page);
		CGImageRef image = CGBitmapContextCreateImage(ctx);
		CGContextRelease(ctx);
		CGPDFDocumentRelease(doc);
		if (image == NULL) return jsonOut(@{@"error": @"the page could not be drawn"});

		VNRecognizeTextRequest *req = [[VNRecognizeTextRequest alloc] init];
		req.recognitionLevel = VNRequestTextRecognitionLevelAccurate;
		req.usesLanguageCorrection = YES;
		NSString *ls = [NSString stringWithUTF8String:langs];
		if (ls.length > 0) {
			req.recognitionLanguages = [ls componentsSeparatedByString:@","];
		} else if (@available(macOS 13.0, *)) {
			req.automaticallyDetectsLanguage = YES;
		}
		VNImageRequestHandler *handler = [[VNImageRequestHandler alloc] initWithCGImage:image options:@{}];
		NSError *err = nil;
		BOOL ok = [handler performRequests:@[req] error:&err];
		// A sideways scan: its boxes are given in the view it reads upright
		// in, along its lines.
		int turn = ok ? textTurn(req.results, pw, ph) : 0;
		CGImageRelease(image);
		if (!ok) return jsonOut(@{@"error": err ? err.localizedDescription : @"text recognition failed"});

		NSCharacterSet *space = [NSCharacterSet whitespaceAndNewlineCharacterSet];
		NSMutableArray *lines = [NSMutableArray array];
		for (VNRecognizedTextObservation *obs in req.results) {
			VNRecognizedText *top = [[obs topCandidates:1] firstObject];
			if (top == nil || top.string.length == 0) continue;
			NSString *s = top.string;
			NSMutableArray *words = [NSMutableArray array];
			NSUInteger i = 0, n = s.length;
			while (i < n) {
				while (i < n && [space characterIsMember:[s characterAtIndex:i]]) i++;
				NSUInteger start = i;
				while (i < n && ![space characterIsMember:[s characterAtIndex:i]]) i++;
				if (i == start) break;
				NSRange r = [s rangeOfComposedCharacterSequencesForRange:NSMakeRange(start, i - start)];
				VNRectangleObservation *wb = [top boundingBoxForRange:r error:nil];
				if (wb == nil) continue;
				[words addObject:@{@"t": [s substringWithRange:r], @"b": turnedBox(wb, turn)}];
			}
			[lines addObject:@{@"t": s, @"b": turnedBox(obs, turn), @"w": words}];
		}
		return jsonOut(@{@"box": rectArray(box), @"rot": @((rot + turn * 90) % 360), @"lines": lines});
	}
}

// languages returns the recognition languages Vision supports, as JSON.
static char *languages(void) {
	@autoreleasepool {
		VNRecognizeTextRequest *req = [[VNRecognizeTextRequest alloc] init];
		req.recognitionLevel = VNRequestTextRecognitionLevelAccurate;
		NSArray *langs = [req supportedRecognitionLanguagesAndReturnError:nil];
		return jsonOut(langs ? langs : @[]);
	}
}
*/
import "C"

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"unsafe"
)

// Available reports whether text recognition works on this system.
const Available = true

// Vision is a document held for recognition with Apple's Vision. Pages
// may be recognized concurrently.
type Vision struct {
	data unsafe.Pointer
	n    int
	// passwords to unlock an encrypted document with; once one works, only
	// it.
	mu        sync.Mutex
	passwords []string
}

// NewVision copies the PDF in data for recognition; Close frees it.
// passwords are tried to unlock it when it has an open password.
func NewVision(data []byte, passwords ...string) *Vision {
	return &Vision{data: C.CBytes(data), n: len(data), passwords: append([]string{""}, passwords...)}
}

// Close frees the document.
func (v *Vision) Close() {
	if v.data != nil {
		C.free(v.data)
		v.data = nil
	}
}

// Page recognizes the text of page (from 0) rendered at dpi, in langs
// (Vision's language codes; none for its default).
func (v *Vision) Page(page int, dpi float64, langs []string) (Page, error) {
	cl := C.CString(strings.Join(langs, ","))
	defer C.free(unsafe.Pointer(cl))
	v.mu.Lock()
	pws := slices.Clone(v.passwords)
	v.mu.Unlock()
	for i, pw := range pws {
		cp := C.CString(pw)
		out := C.recognizePage(v.data, C.long(v.n), C.int(page+1), C.double(dpi), cl, cp)
		clear(unsafe.Slice((*byte)(unsafe.Pointer(cp)), len(pw)))
		C.free(unsafe.Pointer(cp))
		if out == nil {
			return Page{}, errors.New("text recognition failed")
		}
		var vp visionPage
		err := json.Unmarshal([]byte(C.GoString(out)), &vp)
		C.free(unsafe.Pointer(out))
		if err != nil {
			return Page{}, err
		}
		if vp.Error == "locked" {
			continue
		}
		if vp.Error != "" {
			return Page{}, errors.New(vp.Error)
		}
		if i > 0 {
			v.mu.Lock()
			v.passwords = []string{pw}
			v.mu.Unlock()
		}
		return vp.page(), nil
	}
	return Page{}, errors.New("the document is protected with a password")
}

// Languages are the recognition languages Vision supports (such as
// "en-US", "fr-FR").
func Languages() []string {
	out := C.languages()
	if out == nil {
		return nil
	}
	defer C.free(unsafe.Pointer(out))
	var langs []string
	json.Unmarshal([]byte(C.GoString(out)), &langs)
	return langs
}
