// Package collector reads Docker, this machine, images and code.
package collector

import "github.com/Vasant18/Kestrel/internal/model"

func short(s string, max int) string { return model.Short(s, max) }
