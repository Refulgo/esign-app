// Draws build/darwin/dmg-icon.png, the .dmg file's icon: an aluminium drive
// with the app's shield on it (as the Wails template's drive, without its
// branding). Run `sh build/darwin/dmg-icon.sh` after changing it; it also
// makes build/darwin/dmg-icon.icns.
import AppKit
import CoreImage

let size: CGFloat = 1024

func rgb(_ hex: UInt32, _ a: CGFloat = 1) -> NSColor {
    NSColor(srgbRed: CGFloat((hex >> 16) & 0xff) / 255, green: CGFloat((hex >> 8) & 0xff) / 255, blue: CGFloat(hex & 0xff) / 255, alpha: a)
}

/// Draws into a new bitmap with y running down.
func bitmap(_ w: CGFloat, _ h: CGFloat, _ draw: () -> Void) -> NSBitmapImageRep {
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(w), pixelsHigh: Int(h), bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.saveGraphicsState()
    let cg = NSGraphicsContext(bitmapImageRep: rep)!.cgContext
    cg.translateBy(x: 0, y: h)
    cg.scaleBy(x: 1, y: -1)
    NSGraphicsContext.current = NSGraphicsContext(cgContext: cg, flipped: true)
    draw()
    NSGraphicsContext.restoreGraphicsState()
    return rep
}

// The top face, drawn flat, then put in perspective.
let faceW: CGFloat = 1000, faceH: CGFloat = 760
let face = bitmap(faceW, faceH) {
    let r = NSRect(x: 0, y: 0, width: faceW, height: faceH)
    let tile = NSBezierPath(roundedRect: r, xRadius: 110, yRadius: 110)
    NSGradient(colors: [rgb(0xf4f4f6), rgb(0xd9dadf), rgb(0xc6c7cd)], atLocations: [0, 0.6, 1], colorSpace: .sRGB)!.draw(in: tile, angle: -90)
    // A soft sheen across the metal.
    NSGraphicsContext.current!.saveGraphicsState()
    tile.addClip()
    NSGradient(colors: [rgb(0xffffff, 0), rgb(0xffffff, 0.35), rgb(0xffffff, 0)])!.draw(in: r, angle: -35)
    NSGraphicsContext.current!.restoreGraphicsState()

    // The app's shield (build/appicon.png), centred.
    let s: CGFloat = 1.05, cx = faceW / 2, top: CGFloat = 125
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
    // Its lines: cut out of the shield's left side, in the metal's colour.
    NSGraphicsContext.current!.saveGraphicsState()
    shield.addClip()
    for (y, end) in [(385.0, 488.0), (471.0, 430.0), (557.0, 488.0), (644.0, 452.0)] as [(CGFloat, CGFloat)] {
        let a = p(280, y), b = p(end, y + 38)
        let bar = NSBezierPath(roundedRect: NSRect(x: a.x, y: a.y, width: b.x - a.x, height: b.y - a.y), xRadius: 19 * s, yRadius: 19 * s)
        rgb(0xe2e3e7).setFill()
        bar.fill()
    }
    NSGraphicsContext.current!.restoreGraphicsState()
}

// Top face corners on the icon (y down): narrower at the back.
let backY: CGFloat = 150, frontY: CGFloat = 690
let back = (l: CGFloat(205), r: CGFloat(819)), front = (l: CGFloat(80), r: CGFloat(944))
let ciFace = CIImage(bitmapImageRep: face)!
let persp = CIFilter(name: "CIPerspectiveTransform")!
persp.setValue(ciFace, forKey: kCIInputImageKey)
// Core Image's y runs up.
persp.setValue(CIVector(x: back.l, y: size - backY), forKey: "inputTopLeft")
persp.setValue(CIVector(x: back.r, y: size - backY), forKey: "inputTopRight")
persp.setValue(CIVector(x: front.l, y: size - frontY), forKey: "inputBottomLeft")
persp.setValue(CIVector(x: front.r, y: size - frontY), forKey: "inputBottomRight")
let ctx = CIContext()
let warped = ctx.createCGImage(persp.outputImage!, from: CGRect(x: 0, y: 0, width: size, height: size))!

let icon = bitmap(size, size) {
    // The front of the drive, below the top face.
    let body = NSRect(x: front.l, y: frontY - 70, width: front.r - front.l, height: 230)
    let bodyPath = NSBezierPath(roundedRect: body, xRadius: 60, yRadius: 60)
    let shadow = NSShadow()
    shadow.shadowColor = rgb(0x000000, 0.35)
    shadow.shadowBlurRadius = 40
    shadow.shadowOffset = NSSize(width: 0, height: -18)
    NSGraphicsContext.current!.saveGraphicsState()
    shadow.set()
    rgb(0xa9aab0).setFill()
    bodyPath.fill()
    NSGraphicsContext.current!.restoreGraphicsState()
    NSGradient(colors: [rgb(0xe9e9ec), rgb(0xb4b5bb), rgb(0x8e8f96)], atLocations: [0, 0.45, 1], colorSpace: .sRGB)!.draw(in: bodyPath, angle: -90)

    // The top face over it.
    NSGraphicsContext.current!.cgContext.saveGState()
    NSGraphicsContext.current!.cgContext.translateBy(x: 0, y: size)
    NSGraphicsContext.current!.cgContext.scaleBy(x: 1, y: -1)
    NSGraphicsContext.current!.cgContext.draw(warped, in: CGRect(x: 0, y: 0, width: size, height: size))
    NSGraphicsContext.current!.cgContext.restoreGState()

    // A recessed panel with vents, and a light, on the front.
    let panel = NSRect(x: front.l + 70, y: frontY + 45, width: front.r - front.l - 140, height: 80)
    let panelPath = NSBezierPath(roundedRect: panel, xRadius: 22, yRadius: 22)
    NSGradient(colors: [rgb(0x6f7077), rgb(0x9d9ea4)])!.draw(in: panelPath, angle: -90)
    rgb(0x2c2d31).setFill()
    for i in 0..<8 {
        NSBezierPath(roundedRect: NSRect(x: panel.minX + 30 + CGFloat(i) * 36, y: panel.minY + 18, width: 20, height: 44), xRadius: 5, yRadius: 5).fill()
    }
    let light = NSRect(x: panel.maxX - 52, y: panel.midY - 9, width: 18, height: 18)
    let glow = NSShadow()
    glow.shadowColor = rgb(0x7c83ff, 0.9)
    glow.shadowBlurRadius = 14
    NSGraphicsContext.current!.saveGraphicsState()
    glow.set()
    rgb(0x959bff).setFill()
    NSBezierPath(ovalIn: light).fill()
    NSGraphicsContext.current!.restoreGraphicsState()
}
try! icon.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: CommandLine.arguments[1]))
