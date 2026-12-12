package instanceweb

import (
	"bytes"
	"encoding/binary"
	"errors"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"math"

	"golang.org/x/image/draw"
	"golang.org/x/image/webp"
)

// Avatar normalisation (profiles.encode_avatar). Python re-encodes with
// Pillow: verify a static JPEG/PNG/WebP of at most 16M pixels, apply the
// EXIF orientation, flatten onto white, centre-crop and Lanczos-resize to
// 256x256 and save a metadata-free PNG. This port keeps the same
// acceptance rules and output shape (256x256 opaque RGB PNG, no
// metadata), but its pixels are not byte-identical to Pillow's.

const acctMaxAvatarBytes = 2 * 1024 * 1024

var errAcctBadImage = errors.New("bad image")

func acctAvatarError() error { return userErr("请上传有效的静态 JPG、PNG 或 WebP 图片") }

// acctEncodeAvatar mirrors profiles.encode_avatar.
func acctEncodeAvatar(data []byte) ([]byte, error) {
	if len(data) == 0 || len(data) > acctMaxAvatarBytes {
		return nil, userErr("头像文件最大 2 MB")
	}
	out, err := acctNormalizeImage(data)
	if err != nil {
		return nil, acctAvatarError()
	}
	return out, nil
}

func acctNormalizeImage(data []byte) ([]byte, error) {
	var (
		decode func([]byte) (image.Image, error)
		config func([]byte) (image.Config, error)
		exif   []byte
	)
	switch {
	case bytes.HasPrefix(data, []byte("\x89PNG\r\n\x1a\n")):
		animated, ex, err := acctPNGInfo(data)
		if err != nil || animated {
			return nil, errAcctBadImage
		}
		exif = ex
		decode = func(b []byte) (image.Image, error) { return png.Decode(bytes.NewReader(b)) }
		config = func(b []byte) (image.Config, error) { return png.DecodeConfig(bytes.NewReader(b)) }
	case bytes.HasPrefix(data, []byte{0xFF, 0xD8, 0xFF}):
		ex, multi := acctJPEGInfo(data)
		if multi {
			return nil, errAcctBadImage // Pillow opens these as MPO
		}
		exif = ex
		decode = func(b []byte) (image.Image, error) { return jpeg.Decode(bytes.NewReader(b)) }
		config = func(b []byte) (image.Config, error) { return jpeg.DecodeConfig(bytes.NewReader(b)) }
	case len(data) >= 12 && string(data[:4]) == "RIFF" && string(data[8:12]) == "WEBP":
		animated, ex := acctWebPInfo(data)
		if animated {
			return nil, errAcctBadImage
		}
		exif = ex
		decode = func(b []byte) (image.Image, error) { return webp.Decode(bytes.NewReader(b)) }
		config = func(b []byte) (image.Config, error) { return webp.DecodeConfig(bytes.NewReader(b)) }
	default:
		return nil, errAcctBadImage
	}
	cfg, err := config(data)
	if err != nil {
		return nil, err
	}
	if cfg.Width < 1 || cfg.Height < 1 || int64(cfg.Width)*int64(cfg.Height) > 16_000_000 {
		return nil, errAcctBadImage
	}
	img, err := decode(data)
	if err != nil {
		return nil, err
	}
	img = acctOrient(img, acctEXIFOrientation(exif))
	b := img.Bounds()
	flat := image.NewRGBA(image.Rect(0, 0, b.Dx(), b.Dy()))
	for y := 0; y < b.Dy(); y++ {
		for x := 0; x < b.Dx(); x++ {
			c := color.NRGBAModel.Convert(img.At(b.Min.X+x, b.Min.Y+y)).(color.NRGBA)
			al := uint32(c.A)
			blend := func(v uint8) uint8 { return uint8((uint32(v)*al + 255*(255-al) + 127) / 255) }
			flat.SetRGBA(x, y, color.RGBA{blend(c.R), blend(c.G), blend(c.B), 255})
		}
	}
	// ImageOps.fit: centred square crop of the shorter side, then resize.
	w, h := float64(b.Dx()), float64(b.Dy())
	side := math.Min(w, h)
	x0, y0 := (w-side)/2, (h-side)/2
	src := image.Rect(int(math.Round(x0)), int(math.Round(y0)), int(math.Round(x0+side)), int(math.Round(y0+side)))
	dst := image.NewRGBA(image.Rect(0, 0, 256, 256))
	acctLanczos.Scale(dst, dst.Bounds(), flat, src, draw.Src, nil)
	for i := 3; i < len(dst.Pix); i += 4 {
		dst.Pix[i] = 255
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, dst); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// acctLanczos is a Lanczos-3 kernel (Image.Resampling.LANCZOS).
var acctLanczos = &draw.Kernel{Support: 3, At: func(t float64) float64 {
	if t < 0 {
		t = -t
	}
	if t == 0 {
		return 1
	}
	if t >= 3 {
		return 0
	}
	x := math.Pi * t
	return 3 * math.Sin(x) * math.Sin(x/3) / (x * x)
}}

// acctPNGInfo reports an APNG with more than one frame (Pillow
// is_animated) and returns an eXIf chunk.
func acctPNGInfo(data []byte) (bool, []byte, error) {
	p := 8
	var exif []byte
	for p+8 <= len(data) {
		n := int(binary.BigEndian.Uint32(data[p:]))
		typ := string(data[p+4 : p+8])
		if n < 0 || p+12+n > len(data) {
			return false, nil, errAcctBadImage
		}
		body := data[p+8 : p+8+n]
		switch typ {
		case "acTL":
			if n >= 4 && binary.BigEndian.Uint32(body) > 1 {
				return true, nil, nil
			}
		case "eXIf":
			exif = body
		case "IEND":
			return false, exif, nil
		}
		p += 12 + n
	}
	return false, exif, nil
}

// acctJPEGInfo returns the APP1 Exif payload and whether an MPF (multi
// picture) segment announces more than one image.
func acctJPEGInfo(data []byte) ([]byte, bool) {
	var exif []byte
	p := 2
	for p+4 <= len(data) && data[p] == 0xFF {
		marker := data[p+1]
		if marker == 0xDA || marker == 0xD9 {
			break
		}
		if marker == 0x01 || (marker >= 0xD0 && marker <= 0xD7) {
			p += 2
			continue
		}
		n := int(binary.BigEndian.Uint16(data[p+2:]))
		if n < 2 || p+2+n > len(data) {
			break
		}
		seg := data[p+4 : p+2+n]
		switch {
		case marker == 0xE1 && bytes.HasPrefix(seg, []byte("Exif\x00\x00")) && exif == nil:
			exif = seg[6:]
		case marker == 0xE2 && bytes.HasPrefix(seg, []byte("MPF\x00")):
			if v, ok := acctTIFFTag(seg[4:], 0xB001); ok && v > 1 {
				return exif, true
			}
		}
		p += 2 + n
	}
	return exif, false
}

// acctWebPInfo reports animation (more than one ANMF frame) and the EXIF chunk.
func acctWebPInfo(data []byte) (bool, []byte) {
	var exif []byte
	frames := 0
	for p := 12; p+8 <= len(data); {
		typ := string(data[p : p+4])
		n := int(binary.LittleEndian.Uint32(data[p+4:]))
		if n < 0 || p+8+n > len(data) {
			break
		}
		switch typ {
		case "ANMF":
			frames++
		case "EXIF":
			exif = data[p+8 : p+8+n]
			if bytes.HasPrefix(exif, []byte("Exif\x00\x00")) {
				exif = exif[6:]
			}
		}
		p += 8 + n + n%2
	}
	return frames > 1, exif
}

// acctTIFFTag reads one SHORT/LONG tag from IFD0 of a TIFF structure.
func acctTIFFTag(t []byte, tag uint16) (uint32, bool) {
	if len(t) < 8 {
		return 0, false
	}
	var bo binary.ByteOrder
	switch string(t[:2]) {
	case "II":
		bo = binary.LittleEndian
	case "MM":
		bo = binary.BigEndian
	default:
		return 0, false
	}
	off := int(bo.Uint32(t[4:]))
	if off < 0 || off+2 > len(t) {
		return 0, false
	}
	count := int(bo.Uint16(t[off:]))
	for i := 0; i < count; i++ {
		e := off + 2 + 12*i
		if e+12 > len(t) {
			return 0, false
		}
		if bo.Uint16(t[e:]) != tag {
			continue
		}
		switch bo.Uint16(t[e+2:]) {
		case 3:
			return uint32(bo.Uint16(t[e+8:])), true
		case 4:
			return bo.Uint32(t[e+8:]), true
		}
		return 0, false
	}
	return 0, false
}

func acctEXIFOrientation(exif []byte) int {
	if v, ok := acctTIFFTag(exif, 0x0112); ok && v >= 1 && v <= 8 {
		return int(v)
	}
	return 1
}

// acctOrient applies ImageOps.exif_transpose's method for orientation o.
func acctOrient(img image.Image, o int) image.Image {
	if o <= 1 {
		return img
	}
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	dw, dh := w, h
	if o >= 5 {
		dw, dh = h, w
	}
	dst := image.NewNRGBA(image.Rect(0, 0, dw, dh))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			var dx, dy int
			switch o {
			case 2: // FLIP_LEFT_RIGHT
				dx, dy = w-1-x, y
			case 3: // ROTATE_180
				dx, dy = w-1-x, h-1-y
			case 4: // FLIP_TOP_BOTTOM
				dx, dy = x, h-1-y
			case 5: // TRANSPOSE
				dx, dy = y, x
			case 6: // ROTATE_270 (90 degrees clockwise)
				dx, dy = h-1-y, x
			case 7: // TRANSVERSE
				dx, dy = h-1-y, w-1-x
			case 8: // ROTATE_90 (90 degrees counter-clockwise)
				dx, dy = y, w-1-x
			}
			dst.Set(dx, dy, img.At(b.Min.X+x, b.Min.Y+y))
		}
	}
	return dst
}
