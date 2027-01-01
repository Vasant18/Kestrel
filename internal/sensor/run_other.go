//go:build !linux

package sensor

import (
	"context"
	"errors"
)

// Run needs Linux. A mistake in the options is named first, as it is there.
func Run(_ context.Context, o Options) error {
	if err := o.check(); err != nil {
		return err
	}
	return errors.New("watch needs Linux: the kernel sensor does not run on this system")
}
