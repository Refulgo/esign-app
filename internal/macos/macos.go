package macos

import "errors"

// Rect is a rectangle of the window's content, in points from its
// top-left corner.
type Rect struct {
	X float64 `json:"x"`
	Y float64 `json:"y"`
	W float64 `json:"w"`
	H float64 `json:"h"`
}

// PreviewBundleID is Preview's, the app macOS opens PDF documents with
// unless another is chosen.
const PreviewBundleID = "com.apple.Preview"

var (
	// ErrKept is returned when the user keeps the current default app.
	ErrKept = errors.New("the default app for PDF documents was not changed")
	// ErrAppNotFound is returned when the app to make the default is not
	// installed.
	ErrAppNotFound = errors.New("the app was not found")
	// ErrNoMail is returned when no mail account can send the file.
	ErrNoMail = errors.New("no mail app is set up to send the file: set up an account in Mail")
	// ErrSketchCancelled is given when the Continuity menu closes with
	// nothing chosen.
	ErrSketchCancelled = errors.New("no device was chosen")
	// errSketchUnreadable is given when the device sends something that is
	// not a picture.
	errSketchUnreadable = errors.New("the device did not send a picture")
)

// Sketch is a picture a device sent: Width × Height grey bytes, row by
// row from the top, drawn over white.
type Sketch struct {
	Gray          []byte
	Width, Height int
}
