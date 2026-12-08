// Draws build/darwin/dmg-background.png, the DMG window's background (no
// Wails branding): run `swift build/darwin/dmg-background.swift
// build/darwin/dmg-background.png && sips -s dpiWidth 144 -s dpiHeight 144
// build/darwin/dmg-background.png` after changing it. The arrow sits between
// the icons `wails3 tool package --format dmg` places at 28% and 72% of the
// window's width, at half its height less 26.
import AppKit

// The DMG window's background: 540×380 points, drawn at 2×.
let w: CGFloat = 540, h: CGFloat = 380, scale: CGFloat = 2
let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(w * scale), pixelsHigh: Int(h * scale), bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
rep.size = NSSize(width: w, height: h)
NSGraphicsContext.saveGraphicsState()
// Flipped, so y runs down as Finder places the icons (text stays upright).
let cg = NSGraphicsContext(bitmapImageRep: rep)!.cgContext
cg.translateBy(x: 0, y: h); cg.scaleBy(x: 1, y: -1)
NSGraphicsContext.current = NSGraphicsContext(cgContext: cg, flipped: true)

func rgb(_ hex: UInt32, _ a: CGFloat = 1) -> NSColor {
    NSColor(srgbRed: CGFloat((hex >> 16) & 0xff) / 255, green: CGFloat((hex >> 8) & 0xff) / 255, blue: CGFloat(hex & 0xff) / 255, alpha: a)
}
// Soft light background, as the app icon's tile.
NSGradient(starting: rgb(0xfdfdfe), ending: rgb(0xf1f1f4))!.draw(in: NSRect(x: 0, y: 0, width: w, height: h), angle: 90)
// A faint accent glow at the top.
NSGradient(colors: [rgb(0x7c83ff, 0.10), rgb(0x7c83ff, 0)])!.draw(fromCenter: NSPoint(x: w / 2, y: -40), radius: 0, toCenter: NSPoint(x: w / 2, y: -40), radius: 260, options: [])

// The arrow between the app (x 151) and Applications (x 389), at the icons' centre (y 164).
let y: CGFloat = 164, x0: CGFloat = 222, x1: CGFloat = 318
let arrow = NSBezierPath()
arrow.move(to: NSPoint(x: x0, y: y)); arrow.line(to: NSPoint(x: x1 - 4, y: y))
arrow.lineWidth = 3; arrow.lineCapStyle = .round
rgb(0x7c83ff).setStroke(); arrow.stroke()
let head = NSBezierPath()
head.move(to: NSPoint(x: x1 - 14, y: y - 10)); head.line(to: NSPoint(x: x1, y: y)); head.line(to: NSPoint(x: x1 - 14, y: y + 10))
head.lineWidth = 3; head.lineCapStyle = .round; head.lineJoinStyle = .round
head.stroke()

// The hint below the icons' labels.
let para = NSMutableParagraphStyle(); para.alignment = .center
let text = NSAttributedString(string: "Drag Refulgo eSign to Applications to install it", attributes: [
    .font: NSFont.systemFont(ofSize: 13, weight: .medium), .foregroundColor: rgb(0x52525b), .paragraphStyle: para,
])
text.draw(in: NSRect(x: 0, y: 290, width: w, height: 20))

NSGraphicsContext.restoreGraphicsState()
try! rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: CommandLine.arguments[1]))
