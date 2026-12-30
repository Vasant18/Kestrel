// Package web holds the dashboard page.
package web

import _ "embed"

// Index is the whole dashboard: one file that makes no outside requests.
//
//go:embed index.html
var Index []byte
