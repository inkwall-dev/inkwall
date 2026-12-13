// Copyright 2026 The Inkwall Authors
// SPDX-License-Identifier: Apache-2.0

// Package enginereport reads the engines the operator's replicas report in
// their inkwall-engines-<pod> ConfigMaps (0004 §4.8): which engines are
// connected, the bundle each runs and the one it rejected. The leader
// reads them for the policies' status; inkwallctl status reads them too.
package enginereport

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Labels and keys of the replicas' report ConfigMaps.
const (
	// Label marks a report ConfigMap.
	Label = "waf.inkwall.dev/engines"
	// EnginesKey holds the engines, a JSON array of Engine.
	EnginesKey = "engines.json"
	// UpdatedAtKey is when the replica last wrote it (RFC 3339): a report
	// not refreshed for long is from a replica that is gone.
	UpdatedAtKey = "updatedAt"
	// StoppedAtKey is when the replica stopped (RFC 3339): its engines
	// were connected then, and reconnect elsewhere. A stopped report has
	// no UpdatedAtKey, so no reader, an older replica's neither, takes its
	// engines as connected; the leader learns from it of the engines that
	// haven't reconnected yet (ReadStopped).
	StoppedAtKey = "stoppedAt"
	// LeftOutKey counts the engines left out of a full report.
	LeftOutKey = "leftOut"
	// NamePrefix and the replica's pod name name a report.
	NamePrefix = "inkwall-engines-"
)

// Engine is one connected engine, as a replica reports it.
type Engine struct {
	// ID is the engine's own, from its Hello.
	ID string `json:"id"`
	// ServiceAccount authenticated the stream, as "namespace/name".
	ServiceAccount string `json:"serviceAccount"`
	// Pod and node: from the token when it is bound to a pod, otherwise as
	// the engine reported them.
	PodNamespace  string `json:"podNamespace,omitempty"`
	PodName       string `json:"podName,omitempty"`
	NodeName      string `json:"nodeName,omitempty"`
	EngineVersion string `json:"engineVersion,omitempty"`
	// Applied is the newest bundle version the engine runs.
	Applied uint64 `json:"applied"`
	// Rejected is the newest version the engine refused, and why.
	Rejected    uint64 `json:"rejected,omitempty"`
	RejectError string `json:"rejectError,omitempty"`
	// TrustedKeys are the IDs of the bundle signing keys the engine
	// accepts; empty from an engine older than key rotation.
	TrustedKeys []string `json:"trustedKeys,omitempty"`
	// ProbeReceipts are the receipts of the operator's probes the engine
	// verified where the proxy discards its answer (#475), as its last
	// heartbeat reported them: the leader's probe matches them.
	ProbeReceipts []string `json:"probeReceipts,omitempty"`
	// GeoTable is the hash of the country table the engine holds, in hex
	// (design 0011 §4.4); empty if none, or from an engine before 0.7.0.
	GeoTable string `json:"geoTable,omitempty"`
	// Replica is the operator replica the engine is connected to.
	Replica     string    `json:"replica"`
	ConnectedAt time.Time `json:"connectedAt"`
}

// Read merges the replicas' reports in namespace, skipping those not
// refreshed within stale (their replica is gone) and stopped ones. An engine listed twice,
// while it moves between replicas, counts once, with its newest
// connection: the same engine ID, ServiceAccount and pod, so an engine
// can't hide another's record by naming its engine ID. They are sorted by
// ID. leftOut counts the engines left out
// of full reports: while it isn't 0, the list is incomplete.
func Read(ctx context.Context, c client.Reader, namespace string, stale time.Duration, now time.Time) (engines []Engine, leftOut int, err error) {
	var list corev1.ConfigMapList
	if err := c.List(ctx, &list, client.InNamespace(namespace), client.MatchingLabels{Label: "true"}); err != nil {
		return nil, 0, err
	}
	byID := map[string]Engine{} // by key()
	for _, cm := range list.Items {
		if stopped(&cm) {
			continue
		}
		updated, err := time.Parse(time.RFC3339Nano, cm.Data[UpdatedAtKey])
		if err != nil || now.Sub(updated) > stale {
			continue
		}
		var listed []Engine
		if err := json.Unmarshal([]byte(cm.Data[EnginesKey]), &listed); err != nil {
			continue
		}
		// Missing from an older replica's report: 0.
		n, _ := strconv.Atoi(cm.Data[LeftOutKey])
		leftOut += max(n, 0)
		for _, e := range listed {
			if old, ok := byID[e.key()]; !ok || e.ConnectedAt.After(old.ConnectedAt) {
				byID[e.key()] = e
			}
		}
	}
	engines = make([]Engine, 0, len(byID))
	for _, e := range byID {
		engines = append(engines, e)
	}
	slices.SortFunc(engines, func(a, b Engine) int {
		if c := strings.Compare(a.ID, b.ID); c != 0 {
			return c
		}
		return strings.Compare(a.key(), b.key())
	})
	return engines, leftOut, nil
}

// Stopped is the report of a replica that stopped: the engines connected
// to it then.
type Stopped struct {
	// Name and ResourceVersion are the report ConfigMap's.
	Name            string
	ResourceVersion string
	At              time.Time
	Engines         []Engine
}

// ReadStopped reads the reports in namespace of the replicas that stopped,
// however long ago: the engines on a replica that stopped reconnect
// elsewhere, and while one hasn't, it runs the bundle it last had (#675).
// A new leader learns of them from here: the replica's own leader
// remembered them, but may have stopped too (a rollout). A report whose
// time or engines can't be read is listed with neither.
func ReadStopped(ctx context.Context, c client.Reader, namespace string) ([]Stopped, error) {
	var list corev1.ConfigMapList
	if err := c.List(ctx, &list, client.InNamespace(namespace), client.MatchingLabels{Label: "true"}); err != nil {
		return nil, err
	}
	var out []Stopped
	for _, cm := range list.Items {
		if !stopped(&cm) {
			continue
		}
		s := Stopped{Name: cm.Name, ResourceVersion: cm.ResourceVersion}
		if at, err := time.Parse(time.RFC3339Nano, cm.Data[StoppedAtKey]); err == nil {
			s.At = at
			if err := json.Unmarshal([]byte(cm.Data[EnginesKey]), &s.Engines); err != nil {
				s.Engines = nil
			}
		}
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b Stopped) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// stopped reports whether cm is the report of a replica that stopped.
func stopped(cm *corev1.ConfigMap) bool {
	_, ok := cm.Data[StoppedAtKey]
	return ok
}

// key identifies an engine across the replicas' reports.
func (e Engine) key() string {
	return strings.Join([]string{e.ID, e.ServiceAccount, e.PodNamespace, e.PodName}, "\x00")
}
