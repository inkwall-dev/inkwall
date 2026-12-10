// Copyright 2026 The Inkwall Authors
// SPDX-License-Identifier: Apache-2.0

//go:build race

package export

import "time"

// waitFor is how long the harness waits for a condition. The race
// detector makes the exporter several times slower, and CI's runners are
// slower again: 300 records have taken more than 10 s there.
const waitFor = time.Minute
