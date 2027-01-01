// Package datascan looks for personal data and secrets in a sample of the
// objects of one store. It keeps what kind was found and where, never a value.
package datascan

import (
	"context"
	"path"
	"strings"

	"github.com/Vasant18/Kestrel/internal/classify"
	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	MaxObjects = 50        // read of one store
	MaxListed  = 10_000    // names to list of one store; the sample is spread over them
	SampleSize = 256 << 10 // of one object
	maxObject  = 5 << 30   // larger objects are not text
	maxName    = 256
)

// Object is one entry of a listing.
type Object struct {
	Name string
	Size int64
	Type string // media type, "" when the listing does not give it
}

// Read returns the first bytes of an object, at most n.
type Read func(ctx context.Context, name string, n int) ([]byte, error)

// Found is one class of data in a store.
type Found struct {
	Class   string
	Objects int    // sampled objects that hold it
	Hits    int    // distinct values, summed over the objects
	Example string // name of the first object
}

// Result is what a sample showed. An empty Found says that the sample held
// nothing, not that the store does.
type Result struct {
	Found   []Found
	Sampled int   // objects that were read and are text
	Skipped int   // objects in the listing that are compressed, binary or too large
	Failed  int   // objects that could not be read
	Err     error // why, for the first of them
}

// Sample reads the start of at most MaxObjects objects, spread over the listing.
func Sample(ctx context.Context, listed []Object, read Read) Result {
	var r Result
	var usable []Object
	for _, o := range listed {
		switch {
		case o.Size == 0 || strings.HasSuffix(o.Name, "/"):
		case o.Size > maxObject || !textLike(o):
			r.Skipped++
		default:
			usable = append(usable, o)
		}
	}
	found := map[string]int{} // class to index in r.Found
	for _, o := range spread(usable, MaxObjects) {
		data, err := read(ctx, o.Name, SampleSize)
		if err != nil {
			r.Failed++
			if r.Err == nil {
				r.Err = err
			}
			if ctx.Err() != nil {
				return r
			}
			continue
		}
		sample := data[:min(len(data), SampleSize)]
		if !classify.Readable(sample) {
			r.Skipped++
			clear(data)
			continue
		}
		r.Sampled++
		for _, hit := range classify.Sample(sample) {
			i, ok := found[hit.Class]
			if !ok {
				i = len(r.Found)
				found[hit.Class] = i
				r.Found = append(r.Found, Found{Class: hit.Class, Example: model.Short(o.Name, maxName)})
			}
			r.Found[i].Objects++
			r.Found[i].Hits += hit.Count
		}
		clear(data)
	}
	return r
}

// spread picks n of the objects at even distances.
func spread(objects []Object, n int) []Object {
	if len(objects) <= n {
		return objects
	}
	out := make([]Object, n)
	for i := range out {
		out[i] = objects[i*len(objects)/n]
	}
	return out
}

// Add records the result on a store that is already in the builder. A store with
// an object that could not be read has not been scanned, and neither has one
// that holds only objects this package does not read.
func (r Result) Add(b *model.Builder, store string) {
	status := model.CVEScanOK
	switch {
	case r.Failed > 0:
		status = model.CVEScanFailed
	case r.Sampled == 0 && r.Skipped > 0:
		status = model.CVEScanSkipped
	}
	b.Set(store, model.PropDataScan, status)
	for _, f := range r.Found {
		id := model.DataClassNodeID(f.Class)
		b.Add(model.Node{ID: id, Type: model.NodeDataClass, Label: f.Class,
			Properties: map[string]any{model.PropSeverity: classify.ClassSeverity[f.Class]}})
		b.Link(store, model.EdgeHoldsData, id, map[string]any{
			model.PropCount: f.Hits, model.PropObjects: f.Objects, model.PropExample: f.Example,
		})
	}
}

var textEndings = words(`csv tsv psv txt text json jsonl ndjson geojson xml html htm yaml yml toml ini conf cfg
	cnf config properties env log out sql dump md rst eml mbox vcf ics pem key crt cer pub ppk tf tfvars tfstate
	sh bash ps1 bat py js ts rb go java php pl cs c h cpp ipynb dat data lst list bak old hl7 edi`)

func words(s string) map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.Fields(s) {
		out[w] = true
	}
	return out
}

// textLike judges by the name, then by the media type. A name without an ending
// says nothing, so such an object is read and judged by its content.
func textLike(o Object) bool {
	ending := strings.ToLower(strings.TrimPrefix(path.Ext(o.Name), "."))
	if textEndings[ending] {
		return true
	}
	media, _, _ := strings.Cut(strings.ToLower(o.Type), ";")
	media = strings.TrimSpace(media)
	switch {
	case strings.HasPrefix(media, "text/"), strings.HasSuffix(media, "json"), strings.HasSuffix(media, "xml"),
		strings.HasSuffix(media, "yaml"), media == "application/sql", media == "application/x-pem-file":
		return true
	case media != "" && media != "application/octet-stream" && media != "binary/octet-stream":
		return false
	}
	// Endings such as ".2026-01-01" or ".part-0001" are not types.
	return ending == "" || strings.ContainsAny(ending, "-0123456789") && !binaryEndings[ending]
}

var binaryEndings = words(`gz bz2 7z mp3 mp4 m4a m4v lz4 h264 h265 h5 hdf5 woff2 jp2 s3db sqlite3 db3 p12 p7b p7s 3gp`)
