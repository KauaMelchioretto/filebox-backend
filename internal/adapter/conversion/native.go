package conversion

import (
	"bytes"
	"image"
	"image/draw"
	"image/jpeg"
	"image/png"
	"io"
	"strings"
	"unicode/utf8"

	htmlmd "github.com/JohannesKaufmann/html-to-markdown/v2"
	"github.com/yuin/goldmark"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

func convertNative(source string, data []byte, dst io.Writer) error {
	if source == "png" || source == "jpeg" {
		return convertImage(source, data, dst)
	}
	if source == "docx" {
		return prepareDOCX(data, dst)
	}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if !utf8.Valid(data) || bytes.IndexFunc(data, func(r rune) bool {
		return r < 32 && r != '\t' && r != '\r' && r != '\n'
	}) >= 0 {
		return domain.ErrInvalidInput
	}
	switch source {
	case "csv":
		return spreadsheet(data, dst)
	case "txt":
		// Escape Markdown punctuation so plain text stays literal when rendered.
		text := strings.ReplaceAll(strings.ReplaceAll(string(data), "\r\n", "\n"), "\r", "\n")
		var md strings.Builder
		for _, r := range text {
			if r == '\n' {
				md.WriteString("  ")
			}
			if strings.ContainsRune("\\`*_{}[]<>()#+-.!|~&", r) {
				md.WriteByte('\\')
			}
			md.WriteRune(r)
		}
		_, err := io.WriteString(dst, md.String())
		return err
	case "md":
		if _, err := io.WriteString(dst, "<!doctype html>\n<html><head><meta charset=\"utf-8\"><title>Filebox</title></head><body>\n"); err != nil {
			return err
		}
		if err := goldmark.Convert(data, dst); err != nil {
			return err
		}
		_, err := io.WriteString(dst, "</body></html>\n")
		return err
	case "html":
		md, err := htmlmd.ConvertReader(bytes.NewReader(data))
		if err != nil {
			return domain.ErrInvalidInput
		}
		_, err = dst.Write(md)
		return err
	default:
		return domain.ErrUnsupportedConversion
	}
}

func convertImage(source string, data []byte, dst io.Writer) error {
	config, decode := jpeg.DecodeConfig, jpeg.Decode
	if source == "png" {
		config, decode = png.DecodeConfig, png.Decode
	}
	cfg, err := config(bytes.NewReader(data))
	if err != nil || cfg.Width <= 0 || cfg.Height <= 0 {
		return domain.ErrInvalidInput
	}
	if cfg.Width > 8192 || cfg.Height > 8192 || cfg.Width*cfg.Height > 4_000_000 {
		return domain.ErrPayloadTooLarge
	}
	img, err := decode(bytes.NewReader(data))
	if err != nil {
		return domain.ErrInvalidInput
	}
	if source == "jpeg" {
		enc := png.Encoder{CompressionLevel: png.BestSpeed}
		return enc.Encode(dst, img)
	}
	flat := image.NewRGBA(img.Bounds())
	draw.Draw(flat, flat.Bounds(), image.White, image.Point{}, draw.Src)
	draw.Draw(flat, flat.Bounds(), img, image.Point{}, draw.Over)
	return jpeg.Encode(dst, flat, &jpeg.Options{Quality: 90})
}
