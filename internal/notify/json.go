package notify

import (
	"context"
	"io"

	"github.com/Vasant18/Kestrel/internal/model"
)

// JSON writes findings as one document and each alert as one line.
type JSON struct {
	W        io.Writer
	Warnings []string
	// Complete must be set when everything could be judged.
	Complete bool
}

func (j *JSON) SendFindings(_ context.Context, findings []model.Finding) error {
	data, err := encode(newFindingsDocument(findings, j.Warnings, j.Complete), true)
	if err != nil {
		return err
	}
	_, err = j.W.Write(append(data, '\n'))
	return err
}

func (j *JSON) SendAlert(_ context.Context, alert model.EnrichedAlert) error {
	data, err := encode(alert, false)
	if err != nil {
		return err
	}
	_, err = j.W.Write(append(data, '\n'))
	return err
}
