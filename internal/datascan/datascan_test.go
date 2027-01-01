package datascan

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/classify"
	"github.com/Vasant18/Kestrel/internal/model"
)

func reader(objects map[string]string) (Read, *[]string) {
	var asked []string
	return func(_ context.Context, name string, n int) ([]byte, error) {
		asked = append(asked, name)
		data, ok := objects[name]
		if !ok {
			return nil, errors.New("denied")
		}
		return []byte(data), nil
	}, &asked
}

func listing(names ...string) []Object {
	var out []Object
	for _, n := range names {
		out = append(out, Object{Name: n, Size: 10})
	}
	return out
}

const cards = "4539578763621486\n5425233430109903\n374245455400126\n"

func TestFoundDataGoesOnTheStore(t *testing.T) {
	read, _ := reader(map[string]string{"a/pay.csv": cards, "b.csv": cards, "notes.txt": "nothing"})
	r := Sample(t.Context(), listing("a/pay.csv", "b.csv", "notes.txt"), read)
	if r.Sampled != 3 || r.Failed != 0 || len(r.Found) != 1 {
		t.Fatalf("result = %+v", r)
	}
	if f := r.Found[0]; f.Class != classify.PaymentCard || f.Objects != 2 || f.Hits != 6 || f.Example != "a/pay.csv" {
		t.Errorf("found = %+v", f)
	}
	b := model.NewBuilder()
	b.Add(model.Node{ID: "store", Type: model.NodeBucket})
	r.Add(b, "store")
	store, _ := b.Node("store")
	class, ok := b.Node(model.DataClassNodeID(classify.PaymentCard))
	if store.Properties[model.PropDataScan] != model.CVEScanOK || !ok || class.Properties[model.PropSeverity] != "CRITICAL" {
		t.Errorf("store %+v, class %+v", store, class)
	}
	if len(b.Edges()) != 1 || b.Edges()[0].Type != model.EdgeHoldsData || model.CheckProperties(b.Edges()[0].Properties) != nil {
		t.Errorf("edges = %+v", b.Edges())
	}
	if text := fmt.Sprint(b.Nodes(), b.Edges(), r); strings.Contains(text, "4539578763621486") {
		t.Error("a value was kept")
	}
}

func TestAnObjectThatCouldNotBeRead(t *testing.T) {
	read, _ := reader(map[string]string{"b.csv": cards})
	r := Sample(t.Context(), listing("a.csv", "b.csv"), read)
	if r.Failed != 1 || r.Err == nil || len(r.Found) != 1 {
		t.Fatalf("result = %+v", r)
	}
	b := model.NewBuilder()
	b.Add(model.Node{ID: "store"})
	r.Add(b, "store")
	if n, _ := b.Node("store"); n.Properties[model.PropDataScan] != model.CVEScanFailed {
		t.Errorf("data_scan = %v", n.Properties[model.PropDataScan])
	}
}

func TestTheSampleIsSpreadAndBounded(t *testing.T) {
	var names []string
	objects := map[string]string{}
	for i := range 5000 {
		n := fmt.Sprintf("%04d.csv", i)
		names = append(names, n)
		objects[n] = "x"
	}
	read, asked := reader(objects)
	Sample(t.Context(), listing(names...), read)
	if len(*asked) != MaxObjects || (*asked)[0] != "0000.csv" || (*asked)[MaxObjects-1] != "4900.csv" {
		t.Errorf("read %d objects: %v", len(*asked), *asked)
	}
}

func TestWhatIsRead(t *testing.T) {
	for _, tt := range []struct {
		object Object
		want   bool
	}{
		{Object{"a.csv", 1, ""}, true},
		{Object{"A.JSON", 1, ""}, true},
		{Object{".env", 1, ""}, true},
		{Object{"id_rsa", 1, ""}, true},
		{Object{"log.2026-01-01", 1, ""}, true},
		{Object{"export.part-0001", 1, "binary/octet-stream"}, true},
		{Object{"x.bin", 1, "text/plain; charset=utf-8"}, true},
		{Object{"x.v", 1, "application/problem+json"}, true},
		{Object{"x.v", 1, "application/octet-stream"}, false},
		{Object{"x", 1, "application/octet-stream"}, true},
		{Object{"x", 1, "image/png"}, false},
		{Object{"a.csv.gz", 1, ""}, false},
		{Object{"a.zip", 1, ""}, false},
		{Object{"a.parquet", 1, ""}, false},
		{Object{"film.mp4", 1, ""}, false},
		{Object{"a.csv", 0, ""}, false},
		{Object{"folder/", 1, ""}, false},
		{Object{"a.csv", maxObject, ""}, true},
		{Object{"a.csv", maxObject + 1, ""}, false},
	} {
		read, asked := reader(map[string]string{tt.object.Name: "x"})
		Sample(t.Context(), []Object{tt.object}, read)
		if (len(*asked) == 1) != tt.want {
			t.Errorf("%+v: read = %v, want %v", tt.object, len(*asked) == 1, tt.want)
		}
	}
}

func TestBinaryContentIsNotSearchedAndIsCleared(t *testing.T) {
	data := []byte("x\x00" + cards)
	text := []byte(cards)
	r := Sample(t.Context(), listing("a", "b"), func(_ context.Context, name string, _ int) ([]byte, error) {
		if name == "a" {
			return data, nil
		}
		return text, nil
	})
	if r.Skipped != 1 || r.Sampled != 1 {
		t.Errorf("result = %+v", r)
	}
	if strings.ContainsAny(string(data)+string(text), "0123456789") {
		t.Error("a sample was not cleared")
	}
}

// A server that ignores the range must not make the sample larger.
func TestTooMuchIsCutOff(t *testing.T) {
	r := Sample(t.Context(), listing("a.csv"), func(_ context.Context, _ string, n int) ([]byte, error) {
		if n != SampleSize {
			t.Errorf("asked for %d bytes", n)
		}
		return []byte(strings.Repeat("x\n", SampleSize) + cards), nil
	})
	if len(r.Found) != 0 {
		t.Errorf("found = %+v", r.Found)
	}
}

func TestACancelledScanStops(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	n := 0
	r := Sample(ctx, listing("a.csv", "b.csv", "c.csv"), func(ctx context.Context, _ string, _ int) ([]byte, error) {
		n++
		cancel()
		return nil, ctx.Err()
	})
	if n != 1 || r.Failed != 1 {
		t.Errorf("read %d, result %+v", n, r)
	}
}

// "Nothing found" must not be said of a store where nothing was looked at.
func TestAStoreOfUnreadableKindsWasNotScanned(t *testing.T) {
	for _, tt := range []struct {
		listed []Object
		want   string
	}{
		{listing("a.parquet", "b.zip"), model.CVEScanSkipped},
		{listing("binary"), model.CVEScanSkipped},
		{listing("a.parquet", "notes.txt"), model.CVEScanOK},
		{listing("a.parquet", "gone.txt"), model.CVEScanFailed},
		{nil, model.CVEScanOK},
	} {
		read, _ := reader(map[string]string{"binary": "\x00\x01", "notes.txt": "nothing"})
		b := model.NewBuilder()
		b.Add(model.Node{ID: "store"})
		Sample(t.Context(), tt.listed, read).Add(b, "store")
		if n, _ := b.Node("store"); n.Properties[model.PropDataScan] != tt.want {
			t.Errorf("%v: data_scan = %v, want %s", tt.listed, n.Properties[model.PropDataScan], tt.want)
		}
	}
}

func TestTheFirstErrorAndAShortNameAreKept(t *testing.T) {
	long := strings.Repeat("n", 5000) + ".csv"
	r := Sample(t.Context(), listing("a.csv", "b.csv", long), func(_ context.Context, name string, _ int) ([]byte, error) {
		if name == long {
			return []byte(cards), nil
		}
		return nil, errors.New(name)
	})
	if r.Failed != 2 || r.Err == nil || r.Err.Error() != "a.csv" {
		t.Errorf("result = %+v", r)
	}
	if len(r.Found) != 1 || len(r.Found[0].Example) > maxName+3 {
		t.Errorf("found = %+v", r.Found)
	}
}
