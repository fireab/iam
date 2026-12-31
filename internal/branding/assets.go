package branding

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/platform/db/dbgen"
)

// MaxAssetSize bounds an image, both as uploaded and as stored.
const MaxAssetSize = 256 << 10

// MaxSide bounds an image's width and height: a small file can hold a huge
// image that takes gigabytes to decode.
const MaxSide = 2048

// Errors of Upload.
var (
	// ErrNotImage: the bytes are not a whole image of the stated type.
	ErrNotImage = errors.New("branding: not an image of the stated type")
	// ErrTooLarge: more than MaxAssetSize, as uploaded or once re-encoded.
	ErrTooLarge = errors.New("branding: the image is too large")
	// ErrTooManyPixels: wider or higher than MaxSide.
	ErrTooManyPixels = fmt.Errorf("branding: the image is wider or higher than %d pixels", MaxSide)
)

// ErrAssetNotFound means that the Tenant has no such image.
var ErrAssetNotFound = errors.New("branding: no such image")

const assetPrefix = "ast_"

// Asset is an uploaded image.
type Asset struct {
	ID          uuid.UUID
	ContentType string
	Size        int
	CreatedAt   time.Time
}

// Ref is the asset's ID as it is written in a Tenant Policy.
func (a Asset) Ref() string { return assetPrefix + a.ID.String() }

// format reads and writes one image type. Only these are taken: an SVG can
// hold scripts.
type format struct {
	config func([]byte) (image.Config, error)
	recode func([]byte) ([]byte, error)
}

var formats = map[string]format{
	"image/png": {
		config: func(b []byte) (image.Config, error) { return png.DecodeConfig(bytes.NewReader(b)) },
		recode: func(b []byte) ([]byte, error) {
			img, err := png.Decode(bytes.NewReader(b))
			if err != nil {
				return nil, err
			}
			var out bytes.Buffer
			err = (&png.Encoder{CompressionLevel: png.BestCompression}).Encode(&out, img)
			return out.Bytes(), err
		},
	},
	"image/jpeg": {
		config: func(b []byte) (image.Config, error) { return jpeg.DecodeConfig(bytes.NewReader(b)) },
		recode: func(b []byte) ([]byte, error) {
			img, err := jpeg.Decode(bytes.NewReader(b))
			if err != nil {
				return nil, err
			}
			var out bytes.Buffer
			err = jpeg.Encode(&out, img, &jpeg.Options{Quality: 90})
			return out.Bytes(), err
		},
	},
}

// Recode decodes the image and encodes it again, so that nothing but its
// pixels is kept: no metadata, and nothing hidden behind it.
func Recode(contentType string, raw []byte) ([]byte, error) {
	if len(raw) > MaxAssetSize {
		return nil, ErrTooLarge
	}
	f, ok := formats[contentType]
	if !ok {
		return nil, ErrNotImage
	}
	cfg, err := f.config(raw)
	if err != nil || cfg.Width < 1 || cfg.Height < 1 {
		return nil, ErrNotImage
	}
	if cfg.Width > MaxSide || cfg.Height > MaxSide {
		return nil, ErrTooManyPixels
	}
	out, err := f.recode(raw)
	if err != nil {
		return nil, ErrNotImage
	}
	if len(out) > MaxAssetSize {
		return nil, ErrTooLarge
	}
	return out, nil
}

// Upload stores an image that Recode returned for the Tenant and audits it.
func Upload(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, contentType string, recoded []byte, by audit.Actor) (Asset, error) {
	a := Asset{ID: uuid.Must(uuid.NewV7()), ContentType: contentType, Size: len(recoded)}
	at, err := dbgen.New(tx).InsertAsset(ctx, dbgen.InsertAssetParams{ID: a.ID, TenantID: tenantID, ContentType: contentType, Bytes: recoded})
	if err != nil {
		return Asset{}, fmt.Errorf("branding: insert asset: %w", err)
	}
	a.CreatedAt = at.Time
	if _, err := audit.AppendBy(ctx, tx, by, audit.Event{
		TenantID: &tenantID, Action: "asset.uploaded", TargetType: "asset", TargetID: &a.ID, Result: audit.Success,
		Details: map[string]any{"content_type": contentType, "size": a.Size},
	}); err != nil {
		return Asset{}, fmt.Errorf("branding: %w", err)
	}
	return a, nil
}

func parseRef(ref string) (uuid.UUID, bool) {
	raw, ok := strings.CutPrefix(ref, assetPrefix)
	id, err := uuid.Parse(raw)
	return id, ok && err == nil && id.String() == raw
}

// Image returns the image ref (ast_...) of the Tenant, or ErrAssetNotFound.
func Image(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, ref string) (contentType string, raw []byte, err error) {
	id, ok := parseRef(ref)
	if !ok {
		return "", nil, ErrAssetNotFound
	}
	a, err := dbgen.New(tx).GetAsset(ctx, dbgen.GetAssetParams{ID: id, TenantID: tenantID})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil, ErrAssetNotFound
	}
	if err != nil {
		return "", nil, fmt.Errorf("branding: get asset: %w", err)
	}
	return a.ContentType, a.Bytes, nil
}

// AssetExists reports whether ref (ast_...) is an image of the Tenant.
func AssetExists(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, ref string) (bool, error) {
	id, ok := parseRef(ref)
	if !ok {
		return false, nil
	}
	found, err := dbgen.New(tx).AssetExists(ctx, dbgen.AssetExistsParams{ID: id, TenantID: tenantID})
	if err != nil {
		return false, fmt.Errorf("branding: look for asset: %w", err)
	}
	return found, nil
}
