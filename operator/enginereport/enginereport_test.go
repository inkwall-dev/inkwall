// Copyright 2026 The Inkwall Authors
// SPDX-License-Identifier: Apache-2.0

package enginereport

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

// A stopped replica's report never counts as connected, however recent,
// for the engines or the export sinks; ReadStopped lists it. It has no
// updatedAt, so a reader before 0.7.0, which skips a report whose
// updatedAt doesn't parse, doesn't count it either.
func TestStoppedReport(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	report := func(replica, engineID string, stopped bool) client.Object {
		engines, _ := json.Marshal([]Engine{{ID: engineID, ServiceAccount: "sa", Applied: 1}})
		data := map[string]string{EnginesKey: string(engines), ExportKey: `[{"name":"splunk","state":"Exporting"}]`}
		if stopped {
			data[StoppedAtKey] = now.UTC().Format(time.RFC3339Nano)
		} else {
			data[UpdatedAtKey] = now.UTC().Format(time.RFC3339Nano)
		}
		return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: NamePrefix + replica, Labels: map[string]string{Label: "true"}}, Data: data}
	}
	c := fake.NewClientBuilder().WithObjects(report("live", "e1", false), report("gone", "e2", true)).Build()

	engines, _, err := Read(ctx, c, "ns", time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(engines) != 1 || engines[0].ID != "e1" {
		t.Errorf("connected: %v, want e1 only", engines)
	}
	sinks, err := ReadExport(ctx, c, "ns", time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(sinks) != 1 || sinks[0].Replica != "live" {
		t.Errorf("sinks: %v, want the live replica's only", sinks)
	}
	stopped, err := ReadStopped(ctx, c, "ns")
	if err != nil {
		t.Fatal(err)
	}
	if len(stopped) != 1 || stopped[0].Name != NamePrefix+"gone" || len(stopped[0].Engines) != 1 || stopped[0].Engines[0].ID != "e2" ||
		!stopped[0].At.Equal(now.UTC().Truncate(0)) {
		t.Errorf("stopped: %+v, want gone's, with e2", stopped)
	}
}
