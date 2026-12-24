package conversion

import (
	"encoding/binary"
	"image"
	"image/color"
)

// wmfBitmap extracts the picture from a WMF that only paints one uncompressed
// bitmap over its whole window, as Windows writes for a pasted screenshot. Any
// other drawing returns false. The image reads its pixels from data.
func wmfBitmap(data []byte) (image.Image, bool) {
	le := binary.LittleEndian
	if len(data) >= 22 && le.Uint32(data) == 0x9ac6cdd7 { // placeable header
		data = data[22:]
	}
	if len(data) < 18 || (le.Uint16(data) != 1 && le.Uint16(data) != 2) || le.Uint16(data[2:]) != 9 {
		return nil, false
	}
	data = data[18:]
	var winX, winY, winW, winH int16
	var img image.Image
	for len(data) >= 6 {
		size, function := uint64(le.Uint32(data))*2, le.Uint16(data[4:])
		if size < 6 || size > uint64(len(data)) {
			return nil, false
		}
		args := data[6:size]
		data = data[size:]
		// Parameters are stored in reverse order: y before x, height before width.
		arg := func(i int) int16 { return int16(le.Uint16(args[2*i:])) }
		switch function {
		case 0x0000: // EOF
			return img, img != nil
		case 0x020b, 0x020c: // SetWindowOrg, SetWindowExt
			if len(args) < 4 || img != nil {
				return nil, false
			}
			if function == 0x020b {
				winY, winX = arg(0), arg(1)
			} else {
				winH, winW = arg(0), arg(1)
			}
		case 0x0103, 0x0107: // SetMapMode, SetStretchBltMode
		case 0x0f43: // StretchDIBits
			// rop (2), usage, srcH, srcW, srcY, srcX, dstH, dstW, dstY, dstX
			if img != nil || len(args) < 22 || le.Uint32(args) != 0x00cc0020 || arg(2) != 0 ||
				arg(5) != 0 || arg(6) != 0 || winW <= 0 || winH <= 0 ||
				arg(7) != winH || arg(8) != winW || arg(9) != winY || arg(10) != winX {
				return nil, false
			}
			d, ok := parseDIB(args[22:])
			if !ok || int(arg(3)) != d.h || int(arg(4)) != d.w {
				return nil, false
			}
			img = d.image()
		default:
			return nil, false
		}
	}
	return nil, false
}

// dib is an uncompressed 8, 24 or 32-bit device-independent bitmap.
type dib struct {
	w, h, stride, step int
	topDown            bool
	pix                []byte
	palette            color.Palette
}

func parseDIB(b []byte) (dib, bool) {
	le := binary.LittleEndian
	if len(b) < 40 {
		return dib{}, false
	}
	header, bits := uint64(le.Uint32(b)), int(le.Uint16(b[14:]))
	w, h := int64(int32(le.Uint32(b[4:]))), int64(int32(le.Uint32(b[8:])))
	d := dib{topDown: h < 0, step: bits / 8}
	h = max(h, -h)
	if header < 40 || header > uint64(len(b)) || w <= 0 || h == 0 || w > 1<<15 || h > 1<<15 ||
		le.Uint16(b[12:]) != 1 || le.Uint32(b[16:]) != 0 || (bits != 8 && bits != 24 && bits != 32) {
		return dib{}, false
	}
	colors := uint64(le.Uint32(b[32:]))
	b = b[header:]
	if bits == 8 && colors == 0 {
		colors = 256
	}
	if colors > 256 || colors*4 > uint64(len(b)) {
		return dib{}, false
	}
	if bits == 8 {
		// Pad to 256 entries so that every pixel value is a valid index.
		d.palette = make(color.Palette, 256)
		for i := range d.palette {
			d.palette[i] = color.RGBA{A: 255}
			if i < int(colors) {
				d.palette[i] = color.RGBA{b[4*i+2], b[4*i+1], b[4*i], 255}
			}
		}
	}
	d.w, d.h, d.pix = int(w), int(h), b[colors*4:]
	d.stride = (d.w*bits + 31) / 32 * 4
	return d, d.stride*d.h <= len(d.pix)
}

func (d dib) image() image.Image {
	if d.palette != nil {
		return palettedDIB{d}
	}
	return d
}

func (d dib) offset(x, y int) int {
	if !d.topDown {
		y = d.h - 1 - y
	}
	return y*d.stride + x*d.step
}

func (d dib) ColorModel() color.Model { return color.RGBAModel }
func (d dib) Bounds() image.Rectangle { return image.Rect(0, 0, d.w, d.h) }
func (d dib) Opaque() bool            { return true }
func (d dib) At(x, y int) color.Color {
	p := d.pix[d.offset(x, y):]
	return color.RGBA{p[2], p[1], p[0], 255}
}

type palettedDIB struct{ dib }

func (d palettedDIB) ColorModel() color.Model     { return d.palette }
func (d palettedDIB) At(x, y int) color.Color     { return d.palette[d.ColorIndexAt(x, y)] }
func (d palettedDIB) ColorIndexAt(x, y int) uint8 { return d.pix[d.offset(x, y)] }
