// Draws build/darwin/pdf-icon.png, the icon Finder shows for PDF documents
// while Refulgo eSign is their default app: a page with a folded corner, the
// app's shield and a "PDF" label. Run `sh build/darwin/pdf-icon.sh` after
// changing it; it also makes build/darwin/pdf-icon.icns, which the bundle
// carries and plist-extras.sh names as the PDF document type's icon.
import AppKit

let size: CGFloat = 1024

func rgb(_ hex: UInt32, _ a: CGFloat = 1) -> NSColor {
    NSColor(srgbRed: CGFloat((hex >> 16) & 0xff) / 255, green: CGFloat((hex >> 8) & 0xff) / 255, blue: CGFloat(hex & 0xff) / 255, alpha: a)
}

let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(size), pixelsHigh: Int(size), bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
NSGraphicsContext.saveGraphicsState()
let cg = NSGraphicsContext(bitmapImageRep: rep)!.cgContext
// y runs down.
cg.translateBy(x: 0, y: size)
cg.scaleBy(x: 1, y: -1)
NSGraphicsContext.current = NSGraphicsContext(cgContext: cg, flipped: true)

// The page, in the proportions of the system's document icons.
let page = NSRect(x: 182, y: 64, width: 660, height: 896)
let fold: CGFloat = 190, radius: CGFloat = 36
let outline = NSBezierPath()
outline.move(to: NSPoint(x: page.minX + radius, y: page.minY))
outline.line(to: NSPoint(x: page.maxX - fold, y: page.minY))
outline.line(to: NSPoint(x: page.maxX, y: page.minY + fold))
outline.line(to: NSPoint(x: page.maxX, y: page.maxY - radius))
outline.appendArc(withCenter: NSPoint(x: page.maxX - radius, y: page.maxY - radius), radius: radius, startAngle: 0, endAngle: 90)
outline.line(to: NSPoint(x: page.minX + radius, y: page.maxY))
outline.appendArc(withCenter: NSPoint(x: page.minX + radius, y: page.maxY - radius), radius: radius, startAngle: 90, endAngle: 180)
outline.line(to: NSPoint(x: page.minX, y: page.minY + radius))
outline.appendArc(withCenter: NSPoint(x: page.minX + radius, y: page.minY + radius), radius: radius, startAngle: 180, endAngle: 270)
outline.close()

let shadow = NSShadow()
shadow.shadowColor = rgb(0x000000, 0.28)
shadow.shadowBlurRadius = 22
shadow.shadowOffset = NSSize(width: 0, height: 8)
NSGraphicsContext.saveGraphicsState()
shadow.set()
rgb(0xffffff).setFill()
outline.fill()
NSGraphicsContext.restoreGraphicsState()
NSGradient(colors: [rgb(0xffffff), rgb(0xf4f4f7)])!.draw(in: outline, angle: 90)
rgb(0x000000, 0.12).setStroke()
outline.lineWidth = 3
outline.stroke()

// The folded corner.
let corner = NSBezierPath()
corner.move(to: NSPoint(x: page.maxX - fold, y: page.minY))
corner.line(to: NSPoint(x: page.maxX - fold, y: page.minY + fold - 28))
corner.appendArc(withCenter: NSPoint(x: page.maxX - fold + 28, y: page.minY + fold - 28), radius: 28, startAngle: 180, endAngle: 90, clockwise: true)
corner.line(to: NSPoint(x: page.maxX, y: page.minY + fold))
corner.close()
NSGraphicsContext.saveGraphicsState()
let cornerShadow = NSShadow()
cornerShadow.shadowColor = rgb(0x000000, 0.18)
cornerShadow.shadowBlurRadius = 14
cornerShadow.shadowOffset = NSSize(width: -4, height: 6)
cornerShadow.set()
NSGradient(colors: [rgb(0xe9e9ee), rgb(0xd6d7de)])!.draw(in: corner, angle: -45)
NSGraphicsContext.restoreGraphicsState()
rgb(0x000000, 0.12).setStroke()
corner.lineWidth = 3
corner.stroke()

// The app's shield (build/appicon.png), above the label.
let s: CGFloat = 0.78, cx = size / 2, top: CGFloat = 290
func p(_ x: CGFloat, _ y: CGFloat) -> NSPoint { NSPoint(x: cx + (x - 512) * s, y: top + (y - 255) * s) }
let shield = NSBezierPath()
shield.move(to: p(512, 255))
shield.line(to: p(722, 325))
shield.line(to: p(722, 505))
shield.curve(to: p(512, 768), controlPoint1: p(722, 640), controlPoint2: p(620, 720))
shield.curve(to: p(302, 505), controlPoint1: p(404, 720), controlPoint2: p(302, 640))
shield.line(to: p(302, 325))
shield.close()
NSGradient(starting: rgb(0x959bff), ending: rgb(0x7c83ff))!.draw(in: shield, angle: 0)
// Its lines, cut out in the page's colour.
NSGraphicsContext.saveGraphicsState()
shield.addClip()
for (y, end) in [(385.0, 488.0), (471.0, 430.0), (557.0, 488.0), (644.0, 452.0)] as [(CGFloat, CGFloat)] {
    let a = p(280, y), b = p(end, y + 38)
    rgb(0xfafafc).setFill()
    NSBezierPath(roundedRect: NSRect(x: a.x, y: a.y, width: b.x - a.x, height: b.y - a.y), xRadius: 19 * s, yRadius: 19 * s).fill()
}
NSGraphicsContext.restoreGraphicsState()

// The label.
let label = NSAttributedString(string: "PDF", attributes: [
    .font: NSFont.systemFont(ofSize: 150, weight: .bold),
    .foregroundColor: rgb(0x6b6f80),
    .kern: 4,
])
let ls = label.size()
label.draw(at: NSPoint(x: cx - ls.width / 2, y: 735))

NSGraphicsContext.restoreGraphicsState()
try! rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: CommandLine.arguments[1]))
