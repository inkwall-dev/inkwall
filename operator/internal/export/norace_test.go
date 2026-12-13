// Copyright 2026 The Inkwall Authors
// SPDX-License-Identifier: Apache-2.0

//go:build !race

package export

import "time"

// waitFor is how long the harness waits for a condition (race_test.go has
// the race detector's).
const waitFor = 10 * time.Second
