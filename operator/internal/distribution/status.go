// Copyright 2026 The Inkwall Authors
// SPDX-License-Identifier: Apache-2.0

package distribution

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sync/errgroup"
	corev1 "k8s.io/api/core/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	wafv1alpha1 "github.com/inkwall-dev/inkwall/operator/api/v1alpha1"
	"github.com/inkwall-dev/inkwall/operator/enginereport"
)

// Reasons of the Enforced condition.
const (
	ReasonEnforced      = "Enforced"
	ReasonEnginesBehind = "EnginesBehind"
	// ReasonEnginesUnreported: a replica's engine report was over its
	// size limit, so not every engine is known.
	ReasonEnginesUnreported = "EnginesUnreported"
	ReasonEngineNack        = "EngineNack"
	ReasonNoEngines         = "NoEngines"
	ReasonNotInBundle       = "NotInBundle"
	// ReasonEnginesOutdated: an engine runs the bundle but is too old to
	// enforce a field the policy sets, which it ignores.
	ReasonEnginesOutdated = "EnginesOutdated"
	// ReasonGeoDatabaseUnavailable: the policy has spec.geo, but the
	// cluster has no country table, or some engines that run the bundle
	// hold none: geo is skipped (or fails closed) there.
	ReasonGeoDatabaseUnavailable = "GeoDatabaseUnavailable"
	// ReasonSuspended: the bundle suspends inspection (the InkwallConfig's
	// spec.suspend), so engines allow every request.
	ReasonSuspended = "Suspended"
)

// suspendedMessage is the Enforced message of a suspended policy.
const suspendedMessage = "InkwallConfig default suspends inspection (spec.suspend): every engine allows every request"

var (
	bundleVersion = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "inkwall_operator_bundle_version",
		Help: "Version of the bundle this replica serves.",
	})
	geoTableBytes = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "inkwall_operator_geo_table_compressed_bytes",
		Help: "Size of the country table the bundle this replica serves names, gzip-compressed, as sent and stored in its Secrets; 0 without one.",
	})
	geoTablesSent = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "inkwall_operator_geo_tables_sent_total",
		Help: "Country tables this replica sent to engines.",
	})
	bundleBytes = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "inkwall_operator_bundle_compressed_bytes",
		Help: "Size of the bundle this replica serves, gzip-compressed, as stored in its Secrets: over 900 KiB it is split into chunks, over 7,200 KiB it can't be published.",
	})
	bundleRawBytes = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "inkwall_operator_bundle_raw_bytes",
		Help: "Size of the bundle this replica serves, signed and decompressed: over 64 MiB it can't be published.",
	})
	engineCount = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "inkwall_operator_engines",
		Help: "Connected engines, by whether they run the current bundle (current, behind, rejected), and by the integration whose proxy pod runs them (unknown: not matched to one yet). Reported by the leader.",
	}, []string{"state", "integration"})
	eventsReceived = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "inkwall_operator_events_received_total",
		Help: "Security events received from the engines on this replica.",
	})
	eventsDroppedByEngines = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "inkwall_operator_engine_events_dropped_total",
		Help: "Security events the engines on this replica reported dropping (their buffer was full).",
	})
	// RequestStatsDropped counts, per policy and report, the request counts
	// this replica drops: here, and in the controlplane package's totals.
	RequestStatsDropped = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "inkwall_operator_request_stats_dropped_total",
		Help: "Policies' request counts this replica dropped, by reason: not_in_bundle (an engine reported a policy the bundle served here doesn't have), latency_buckets (its latency was counted in other buckets: the counts are kept, the latency dropped), evicted (the totals of a policy no longer in the bundle, forgotten so they stay bounded).",
	}, []string{"reason"})
)

// Reasons of RequestStatsDropped.
const (
	DroppedNotInBundle    = "not_in_bundle"
	DroppedLatencyBuckets = "latency_buckets"
	DroppedEvicted        = "evicted"
)

func init() {
	metrics.Registry.MustRegister(bundleVersion, bundleBytes, bundleRawBytes, geoTableBytes, geoTablesSent, engineCount, eventsReceived, eventsDroppedByEngines, RequestStatsDropped)
}

// Enforced computes a policy's Enforced condition: whether every engine
// given runs a bundle that contains the policy's current generation: the
// first such bundle is its status.bundleVersion, and later ones have it
// too. The engines given are those that serve the policy's routes, or all
// of them when that isn't known (ServedPods).
//
// leftOut engines are connected but missing from their replica's report.
// missing counts the policy's proxy pods with the engine container whose
// engine isn't connected: until it is, the pod may serve an older bundle.
//
// The messages don't count engines, so engines connecting or going away
// don't rewrite every policy's status; the inkwall_operator_engines metric
// has the counts. EngineNack names the first engine (by ID) that rejected
// the bundle, with its error.
func Enforced(version int64, engines []Engine, leftOut, missing int) (metav1.ConditionStatus, string, string) {
	if version <= 0 {
		return metav1.ConditionFalse, ReasonNotInBundle, "the policy's current spec is not in a bundle"
	}
	v := uint64(version)
	if len(engines) == 0 && leftOut == 0 {
		return metav1.ConditionFalse, ReasonNoEngines, "no engine is connected"
	}
	current := 0
	var rejectErr string
	for _, e := range engines {
		switch {
		case e.Applied >= v:
			current++
		case e.Rejected >= v && rejectErr == "":
			rejectErr = fmt.Sprintf("%s: %s", engineName(e), e.RejectError)
		}
	}
	total := len(engines) + leftOut
	switch {
	case rejectErr != "":
		return metav1.ConditionFalse, ReasonEngineNack,
			fmt.Sprintf("some engines rejected bundle %d (first: %s)", v, rejectErr)
	case leftOut > 0:
		return metav1.ConditionFalse, ReasonEnginesUnreported,
			fmt.Sprintf("some engines are not in their replica's report (over its size limit), so bundle %d is not known to run everywhere", v)
	case current < total:
		return metav1.ConditionFalse, ReasonEnginesBehind, fmt.Sprintf("some engines don't run bundle %d yet", v)
	case missing > 0:
		return metav1.ConditionFalse, ReasonEnginesBehind,
			fmt.Sprintf("some proxy pods' engines are not connected, so bundle %d is not known to run there", v)
	}
	return metav1.ConditionTrue, ReasonEnforced, fmt.Sprintf("every engine runs bundle %d or later", v)
}

// outdatedEngine returns the first engine too old for a field p sets
// (an engine ignores fields it doesn't know), the field and the version it
// needs; nil when there is none. An engine whose version isn't a release
// (a development build) counts as new enough.
func outdatedEngine(p *wafv1alpha1.WAFPolicy, defaultDeny bool, engines []Engine) (*Engine, string, string) {
	field, need := requirement(p, defaultDeny)
	if field == "" {
		return nil, "", ""
	}
	for i := range engines {
		if tooOld(engines[i], need) {
			return &engines[i], field, fmt.Sprintf("%d.%d.%d", need[0], need[1], need[2])
		}
	}
	return nil, "", ""
}

// tooOld reports whether e runs a release older than need.
func tooOld(e Engine, need [3]int) bool {
	v, ok := releaseVersion(e.EngineVersion)
	return ok && slices.Compare(v[:], need[:]) < 0
}

// requirement returns the field p sets that needs the newest engine (an
// older engine ignores it), and that version; "" when there is none. Of
// fields needing the same version, the first. defaultDeny: the
// InkwallConfig sets spec.engine.denyResponse, every policy's denial
// unless it sets its own, which an older engine ignores too.
func requirement(p *wafv1alpha1.WAFPolicy, defaultDeny bool) (string, [3]int) {
	var field string
	var need [3]int
	set := func(f string, v [3]int) {
		if field == "" || slices.Compare(v[:], need[:]) > 0 {
			field, need = f, v
		}
	}
	if w := p.Spec.WebSocket; w != nil && (len(w.AllowedOrigins) > 0 || len(w.RequiredHeaders) > 0) {
		set("spec.webSocket", [3]int{0, 4, 0})
	}
	if b := p.Spec.Body; b != nil && b.GRPCMessages == wafv1alpha1.GRPCMessagesInspect {
		set("spec.body.grpcMessages", [3]int{0, 4, 0})
	}
	if b := p.Spec.Body; b != nil && b.GRPCStreams == wafv1alpha1.GRPCStreamsPerMessage {
		// An older engine buffers the body: a long client stream or a
		// bidirectional call fails there (#315).
		set("spec.body.grpcStreams", [3]int{0, 6, 0})
	}
	if b := p.Spec.Body; b != nil && b.GRPCSchema != nil && b.GRPCMessages == wafv1alpha1.GRPCMessagesInspect {
		// An older engine reads every message without the schema: number
		// names, which name-based exclusions don't match (design 0013 §4).
		set("spec.body.grpcSchema", [3]int{0, 7, 0})
	}
	if b := p.Spec.Body; b != nil && b.GRPC == wafv1alpha1.GRPCDeny {
		// An older engine lets gRPC through (#367).
		set("spec.body.grpc", [3]int{0, 5, 0})
	}
	if p.Spec.Geo != nil {
		// An older engine denies nothing by country (#724).
		set("spec.geo", [3]int{0, 7, 0})
	}
	if len(p.Spec.RateLimits) > 0 {
		// An older engine limits nothing (#705).
		set("spec.rateLimits", [3]int{0, 7, 0})
	}
	for i, l := range p.Spec.RateLimits {
		if l.Cost == wafv1alpha1.RateLimitLLMTokens {
			// An older engine counts each request as 1 token.
			set(fmt.Sprintf("spec.rateLimits[%d].cost", i), [3]int{0, 7, 0})
		}
	}
	if p.Spec.LLM != nil {
		// An older engine checks none of the LLM endpoints' requests, and
		// its rule sets inspect their bodies as any route's (#277).
		set("spec.llm", [3]int{0, 7, 0})
	}
	switch {
	case p.Spec.DenyResponse != nil:
		// An older engine answers with its own body (#725).
		set("spec.denyResponse", [3]int{0, 7, 0})
	case defaultDeny:
		set("the InkwallConfig's spec.engine.denyResponse", [3]int{0, 7, 0})
	}
	if r := p.Spec.Responses; r != nil && r.Inspect {
		// An older engine inspects requests only (#274).
		set("spec.responses", [3]int{0, 4, 0})
	}
	if r := p.Spec.Responses; r != nil && r.Inspect && r.Streams == wafv1alpha1.StreamsInspect {
		// An older engine lets streams' bodies through uninspected (#323).
		set("spec.responses.streams", [3]int{0, 6, 0})
	}
	for i, b := range p.Spec.RuleSets {
		if b.CRS.NeedsEngine050() {
			// An older engine keeps the CRS's defaults (#352).
			set(fmt.Sprintf("spec.ruleSets[%d].crs", i), [3]int{0, 5, 0})
		}
		if b.Placement == wafv1alpha1.PlacementBeforeCRS {
			// An older engine loads the rule set after the CRS (#423).
			set(fmt.Sprintf("spec.ruleSets[%d].placement", i), [3]int{0, 6, 0})
		}
	}
	if l := p.Spec.IPLists; l != nil && (len(l.Allow) > 0 || len(l.Deny) > 0) {
		// An older engine ignores the lists (#358).
		set("spec.ipLists", [3]int{0, 5, 0})
	}
	for i, e := range p.Spec.Exclusions {
		if e.When.Target() {
			// An older engine ignores the exclusion (#357).
			set(fmt.Sprintf("spec.exclusions[%d].when", i), [3]int{0, 5, 0})
		}
	}
	return field, need
}

// releaseVersion parses "MAJOR.MINOR.PATCH", with or without a leading
// "v", ignoring a pre-release or build suffix.
func releaseVersion(s string) ([3]int, bool) {
	var v [3]int
	s = strings.TrimPrefix(s, "v")
	if i := strings.IndexAny(s, "-+"); i >= 0 {
		s = s[:i]
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return v, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return v, false
		}
		v[i] = n
	}
	return v, true
}

func engineName(e Engine) string {
	if e.PodName != "" {
		return e.PodNamespace + "/" + e.PodName
	}
	return e.ID
}

// Ready combines a policy's conditions (0004 §3.2): True when Accepted,
// Programmed and Enforced all are; otherwise the first that isn't, by its
// reason, so kubectl shows what is missing. Suspended inspection (Enforced's
// reason Suspended) comes first: whatever else holds, every engine allows
// every request (#291).
func Ready(conds []metav1.Condition, generation int64) metav1.Condition {
	if c := meta.FindStatusCondition(conds, wafv1alpha1.ConditionEnforced); c != nil &&
		c.Status != metav1.ConditionTrue && c.Reason == ReasonSuspended {
		return metav1.Condition{Type: wafv1alpha1.ConditionReady, Status: metav1.ConditionFalse, Reason: c.Reason,
			Message: wafv1alpha1.ConditionEnforced + ": " + c.Message, ObservedGeneration: generation}
	}
	for _, t := range []string{wafv1alpha1.ConditionAccepted, wafv1alpha1.ConditionProgrammed, wafv1alpha1.ConditionEnforced} {
		c := meta.FindStatusCondition(conds, t)
		if c == nil {
			return metav1.Condition{Type: wafv1alpha1.ConditionReady, Status: metav1.ConditionFalse, Reason: "Not" + t,
				Message: t + " is not reported yet", ObservedGeneration: generation}
		}
		if c.Status != metav1.ConditionTrue {
			return metav1.Condition{Type: wafv1alpha1.ConditionReady, Status: metav1.ConditionFalse, Reason: c.Reason,
				Message: t + ": " + c.Message, ObservedGeneration: generation}
		}
	}
	return metav1.Condition{Type: wafv1alpha1.ConditionReady, Status: metav1.ConditionTrue, Reason: "Ready",
		Message: "accepted, programmed into the proxy and enforced by every engine", ObservedGeneration: generation}
}

// DefaultConfigEvery is the Reporter's default ConfigEvery.
const DefaultConfigEvery = 5 * time.Second

// DefaultGone is the Reporter's default Gone: more than an engine's longest
// wait between reconnects (30 s), once a replica answers it. It bounds only
// engines that report no pod: one whose pod is known counts while its pod
// exists (#695).
const DefaultGone = 2 * time.Minute

// statusWriters is how many policy statuses the Reporter writes at once.
const statusWriters = 8

// Reporter writes the Enforced condition of every policy. It runs on the
// leader, from the replicas' engine reports.
type Reporter struct {
	Client client.Client
	// Reader reads the reports uncached (the manager doesn't cache them).
	Reader    client.Reader
	Namespace string
	Interval  time.Duration
	// Stale is how old a replica's report may be before it is ignored.
	Stale time.Duration
	// Store has the bundle being served, for the engine metrics.
	Store *Store
	// Served maps policies to the pods that serve them; nil: every engine
	// counts for every policy.
	Served *ServedPods
	// ConfigEvery is the least time between two writes of the engine
	// counts to the InkwallConfig's status, so engines connecting don't
	// churn it; 0: DefaultConfigEvery.
	ConfigEvery time.Duration
	// Gone is how long an engine that disconnected, and reports no pod,
	// still holds back the policies it counts for, while it hasn't run
	// their current version (#675): it serves the bundle it last ran until
	// it reconnects. For a policy whose pods aren't known (raw Envoy, the
	// standalone proxy), nothing else tells that it is missing. An engine
	// that reports its pod holds them back while the pod exists, however
	// long it is away (#695). 0: DefaultGone.
	Gone time.Duration
	// Now is the clock; nil: time.Now.
	Now func() time.Time

	lastConfigWrite time.Time
	// seen: the engines reported, by engineKey, as last reported, and when.
	// The first report takes them from the reports (seed): a new leader
	// doesn't know the engines that were on the old one.
	seen map[string]seenEngine
	// held: the engines disconnected holds back, as of the last report;
	// heldData: as last written to HeldEnginesName (keepHeld).
	held      []heldEngine
	heldData  string
	heldKept  bool
	lastPrune time.Time
}

// HeldEnginesName is the ConfigMap in which the leader keeps the engines
// that hold policies back while they are away (Reporter.disconnected), so
// that the next leader holds them back too: no replica's report lists them
// any more. It has no report label: they aren't connected.
const HeldEnginesName = "inkwall-held-engines"

// heldEngine is an engine in HeldEnginesName: as last reported, and when.
type heldEngine struct {
	Engine   Engine    `json:"engine"`
	LastSeen time.Time `json:"lastSeen"`
}

type seenEngine struct {
	engine Engine
	at     time.Time
	// managed: its pod was an integration's (ServedPods). Such a pod's
	// engine never holds a policy back once disconnected: its pods are
	// known, and a pod deleted (a rollout, a scale-down) is gone for good.
	managed bool
}

func (r *Reporter) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// disconnected remembers the engines connected now, and returns those
// that aren't, as they were last reported: those whose pod still exists,
// and those that report no pod for Gone. Engines whose pod is an
// integration's are left out.
func (r *Reporter) disconnected(ctx context.Context, engines []Engine, served servedView, now time.Time) ([]Engine, error) {
	gone := cmp.Or(r.Gone, DefaultGone)
	if r.seen == nil {
		seen, err := r.seed(ctx, served, gone, now)
		if err != nil {
			return nil, err
		}
		r.seen = seen
	}
	connected := make(map[string]bool, len(engines))
	for _, e := range engines {
		k := engineKey(e)
		connected[k] = true
		managed := r.seen[k].managed || served.integration[enginePod(e)] != ""
		r.seen[k] = seenEngine{engine: e, at: now, managed: managed}
	}
	var out []Engine
	r.held = r.held[:0]
	for k, s := range r.seen {
		switch {
		case connected[k]:
		case s.managed || enginePod(s.engine) == "":
			// Forgotten after Gone; an integration's never holds back.
			if now.Sub(s.at) > gone {
				delete(r.seen, k)
			} else if !s.managed {
				out = append(out, s.engine)
				r.held = append(r.held, heldEngine{Engine: s.engine, LastSeen: s.at})
			}
		default:
			if r.podGone(ctx, s.engine) {
				delete(r.seen, k)
				continue
			}
			out = append(out, s.engine)
			r.held = append(r.held, heldEngine{Engine: s.engine, LastSeen: s.at})
		}
	}
	return out, nil
}

// seed returns what a new leader knows of the engines: those the previous
// leader held back (keepHeld), those on replicas that stopped, however long
// ago (Publisher.stop, #922: after a rollout, no live report lists the engines
// that haven't reconnected yet), and those reported within the last
// Stale+Gone. Of an engine listed more than once, the newest counts; one
// connected now is seen now. The pods of those that aren't connected tell
// whether they still hold policies back, or Gone does.
func (r *Reporter) seed(ctx context.Context, served servedView, gone time.Duration, now time.Time) (map[string]seenEngine, error) {
	seen := map[string]seenEngine{}
	add := func(e Engine, at time.Time) {
		k := engineKey(e)
		if old, ok := seen[k]; ok && old.at.After(at) {
			return
		}
		seen[k] = seenEngine{engine: e, at: at, managed: served.integration[enginePod(e)] != ""}
	}
	held, err := r.readHeld(ctx)
	if err != nil {
		return nil, err
	}
	for _, h := range held {
		add(h.Engine, h.LastSeen)
	}
	stopped, err := enginereport.ReadStopped(ctx, r.Reader, r.Namespace)
	if err != nil {
		return nil, err
	}
	for _, s := range stopped {
		for _, e := range fromReport(s.Engines) {
			add(e, s.At)
		}
	}
	recent, _, err := ReadEngines(ctx, r.Reader, r.Namespace, r.Stale+gone, now)
	if err != nil {
		return nil, err
	}
	for _, e := range recent {
		add(e, now)
	}
	return seen, nil
}

// readHeld reads the engines the previous leader held back; none if it
// kept none, or they can't be read (a leader before 0.7.0 keeps none).
func (r *Reporter) readHeld(ctx context.Context) ([]heldEngine, error) {
	var cm corev1.ConfigMap
	err := r.Reader.Get(ctx, types.NamespacedName{Namespace: r.Namespace, Name: HeldEnginesName}, &cm)
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var held []heldEngine
	if err := json.Unmarshal([]byte(cm.Data[enginesKey]), &held); err != nil {
		return nil, nil
	}
	return held, nil
}

// keepHeld writes the engines held back to HeldEnginesName when they
// changed. An engine's record doesn't change while it is away, so this is
// written when one goes away or stops holding back, not at every report.
func (r *Reporter) keepHeld(ctx context.Context) error {
	held := slices.Clone(r.held)
	slices.SortFunc(held, func(a, b heldEngine) int { return strings.Compare(engineKey(a.Engine), engineKey(b.Engine)) })
	data, left, err := encodeList(held, maxReport)
	if err != nil {
		return err
	}
	if r.heldKept && string(data) == r.heldData {
		return nil
	}
	if left > 0 {
		log.FromContext(ctx).Info("too many engines held back to keep them all for the next leader", "engines", len(held), "leftOut", left)
	}
	var cm corev1.ConfigMap
	key := types.NamespacedName{Namespace: r.Namespace, Name: HeldEnginesName}
	err = r.Reader.Get(ctx, key, &cm)
	switch {
	case apierrors.IsNotFound(err) && len(held) == 0:
		// Nothing held, nothing to keep: not an error (#964).
		err = nil
	case apierrors.IsNotFound(err):
		cm = corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name,
				Labels: map[string]string{"app.kubernetes.io/managed-by": "inkwall-operator"}},
			Data: map[string]string{enginesKey: string(data)},
		}
		err = r.Client.Create(ctx, &cm)
	case err == nil:
		cm.Data = map[string]string{enginesKey: string(data)}
		err = r.Client.Update(ctx, &cm)
	}
	if err != nil {
		return err
	}
	r.heldData, r.heldKept = string(data), true
	return nil
}

// pruneEvery is how often the leader looks for stopped reports to delete.
const pruneEvery = time.Minute

// prune deletes the reports of replicas that stopped over Stale+Gone ago:
// their engines reconnected by then, or this leader holds them back and
// keeps them (keepHeld), which it must have done first. It keeps the
// reports few through rollouts.
func (r *Reporter) prune(ctx context.Context, now time.Time) error {
	if now.Sub(r.lastPrune) < pruneEvery {
		return nil
	}
	stopped, err := enginereport.ReadStopped(ctx, r.Reader, r.Namespace)
	if err != nil {
		return err
	}
	after := r.Stale + cmp.Or(r.Gone, DefaultGone)
	for _, s := range stopped {
		if now.Sub(s.At) <= after {
			continue
		}
		// Not if a replica of the same name has written it since.
		cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: r.Namespace, Name: s.Name}}
		err := r.Client.Delete(ctx, cm, client.Preconditions{ResourceVersion: &s.ResourceVersion})
		if err != nil && !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
			return err
		}
	}
	r.lastPrune = now
	return nil
}

// podGone tells that a disconnected engine's pod was deleted (or is being
// deleted): it won't come back, and doesn't hold policies back. A pod that
// can't be read (the API server down) is taken as there.
func (r *Reporter) podGone(ctx context.Context, e Engine) bool {
	if e.PodName == "" {
		return false
	}
	var pod corev1.Pod
	err := r.Reader.Get(ctx, types.NamespacedName{Namespace: e.PodNamespace, Name: e.PodName}, &pod)
	switch {
	case apierrors.IsNotFound(err):
		return true
	case err != nil:
		return false
	}
	return pod.DeletionTimestamp != nil
}

// engineKey identifies an engine across reconnects: its pod, or its
// ServiceAccount and ID.
func engineKey(e Engine) string {
	if pod := enginePod(e); pod != "" {
		return "pod/" + pod
	}
	return "sa/" + e.ServiceAccount + "/" + e.ID
}

// Start implements manager.Runnable.
func (r *Reporter) Start(ctx context.Context) error {
	logger := log.FromContext(ctx).WithName("enforced")
	tick := time.NewTicker(r.Interval)
	defer tick.Stop()
	for {
		if err := r.report(ctx); err != nil && ctx.Err() == nil {
			logger.Error(err, "can't report engine status")
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			return nil
		}
	}
}

// NeedLeaderElection implements LeaderElectionRunnable.
func (*Reporter) NeedLeaderElection() bool { return true }

func (r *Reporter) report(ctx context.Context) error {
	engines, leftOut, err := ReadEngines(ctx, r.Reader, r.Namespace, r.Stale, time.Now())
	if err != nil {
		return err
	}
	served := r.Served.view()
	now := r.now()
	disconnected, err := r.disconnected(ctx, engines, served, now)
	if err != nil {
		return err
	}
	// Neither stops the policies' status: kept at the next report.
	if err := r.keepHeld(ctx); err != nil {
		log.FromContext(ctx).Error(err, "can't keep the engines held back for the next leader")
	} else if err := r.prune(ctx, now); err != nil {
		log.FromContext(ctx).Error(err, "can't delete the reports of replicas that stopped")
	}
	var policies wafv1alpha1.WAFPolicyList
	if err := r.Client.List(ctx, &policies, client.UnsafeDisableDeepCopy); err != nil {
		return err
	}

	_, latest, _ := r.Store.Current()
	suspended := r.Store.Suspended()
	counts := map[[2]string]float64{}
	for _, e := range engines {
		state := "behind"
		switch {
		case e.Applied >= latest:
			state = "current"
		case e.Rejected >= latest:
			state = "rejected"
		}
		counts[[2]string{state, served.integrationOf(e)}]++
	}
	engineCount.Reset()
	for _, state := range []string{"current", "behind", "rejected"} {
		engineCount.WithLabelValues(state, "unknown").Set(0)
	}
	for k, n := range counts {
		engineCount.WithLabelValues(k[0], k[1]).Set(n)
	}
	defaultDeny, err := r.defaultDenyResponse(ctx)
	if err != nil {
		return err
	}
	if err := r.writeConfig(ctx, engineCounts(engines, leftOut, latest, policies.Items, defaultDeny)); err != nil {
		return err
	}

	// Most policies don't change; those that do are written 8 at a time,
	// like the bundle builder's writes.
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(statusWriters)
	for i := range policies.Items {
		p := &policies.Items[i]
		// The bundle builder reports Accepted and the policy's bundle
		// first, for this generation; wait for it.
		if meta.FindStatusCondition(p.Status.Conditions, wafv1alpha1.ConditionAccepted) == nil ||
			p.Status.ObservedGeneration != p.Generation {
			continue
		}
		key := p.Namespace + "/" + p.Name
		version := r.Store.PolicyVersion(key)
		mine, missing := served.enginesFor(key, engines)
		gone := served.goneFor(key, disconnected)
		// The list is the cache's, not a copy: copy only what is written.
		if _, changed := enforcedConditions(p, defaultDeny, version, suspended, r.Store.GeoNamed(), mine, gone, leftOut, missing); !changed {
			continue
		}
		p = p.DeepCopy()
		g.Go(func() error { return r.write(gctx, p, defaultDeny, version, suspended, mine, gone, leftOut, missing) })
	}
	return g.Wait()
}

// engineCounts counts the engines by the bundle they run (latest is the
// one served), and those older than the newest release a field of some
// policy needs. Engines left out of their replica's report count as
// connected only.
func engineCounts(engines []Engine, leftOut int, latest uint64, policies []wafv1alpha1.WAFPolicy, defaultDeny bool) *wafv1alpha1.EngineCounts {
	n := &wafv1alpha1.EngineCounts{Connected: int32(min(len(engines)+leftOut, math.MaxInt32))} // #nosec G115 -- bounded
	var need [3]int
	for i := range policies {
		if f, v := requirement(&policies[i], defaultDeny); f != "" && slices.Compare(v[:], need[:]) > 0 {
			need = v
		}
	}
	for _, e := range engines {
		switch {
		case e.Applied >= latest:
			n.Current++
		case e.Rejected >= latest:
			n.Rejected++
		default:
			n.Behind++
		}
		if tooOld(e, need) {
			n.Outdated++
		}
	}
	return n
}

// defaultDenyResponse reports whether the InkwallConfig sets
// spec.engine.denyResponse, the denial of every policy without its own
// (#725); false without an InkwallConfig.
func (r *Reporter) defaultDenyResponse(ctx context.Context) (bool, error) {
	var cfg wafv1alpha1.InkwallConfig
	if err := r.Client.Get(ctx, types.NamespacedName{Name: "default"}, &cfg); err != nil {
		return false, client.IgnoreNotFound(err)
	}
	return cfg.Spec.Engine.DenyResponse != nil, nil
}

// writeConfig writes the engine counts to the InkwallConfig's status when
// they changed, at most once per ConfigEvery: a later report writes what a
// skipped one would have.
func (r *Reporter) writeConfig(ctx context.Context, counts *wafv1alpha1.EngineCounts) error {
	now := r.now
	if !r.lastConfigWrite.IsZero() && now().Sub(r.lastConfigWrite) < cmp.Or(r.ConfigEvery, DefaultConfigEvery) {
		return nil
	}
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var cfg wafv1alpha1.InkwallConfig
		if err := r.Client.Get(ctx, types.NamespacedName{Name: "default"}, &cfg); err != nil {
			return err
		}
		if apiequality.Semantic.DeepEqual(cfg.Status.Engines, counts) {
			return nil
		}
		cfg.Status.Engines = counts
		r.lastConfigWrite = now()
		return r.Client.Status().Update(ctx, &cfg)
	})
	return client.IgnoreNotFound(err)
}

// enforcedConditions returns p's conditions with Enforced and Ready set
// from the engines, and whether they changed. p is left as it is.
//
// served is the policy's version in the bundle served (Store.PolicyVersion),
// which may be newer than its status: the builder writes the status after
// publishing. Engines must run it too, so that when inspection resumes,
// engines still on the suspended bundle don't count. A suspended bundle
// enforces nothing.
//
// gone are engines that disconnected recently (Reporter.Gone): each that
// had neither run nor rejected the policy's version counts as missing
// (#675). One that rejected it was EngineNack: gone, it no longer counts,
// as before.
func enforcedConditions(p *wafv1alpha1.WAFPolicy, defaultDeny bool, served uint64, suspended, geoNamed bool, engines, gone []Engine, leftOut, missing int) ([]metav1.Condition, bool) {
	conds := slices.Clone(p.Status.Conditions)
	version := max(p.Status.BundleVersion, int64(served)) // #nosec G115 -- versions count builds
	for _, e := range gone {
		if v := uint64(version); version > 0 && e.Applied < v && e.Rejected < v { // #nosec G115 -- positive
			missing++
		}
	}
	st, reason, msg := Enforced(version, engines, leftOut, missing)
	if st == metav1.ConditionTrue {
		if e, field, need := outdatedEngine(p, defaultDeny, engines); e != nil {
			st, reason = metav1.ConditionFalse, ReasonEnginesOutdated
			msg = fmt.Sprintf("some engines are too old to enforce %s, which they ignore (first: %s runs %s; it needs %s or later)",
				field, engineName(*e), e.EngineVersion, need)
		} else if p.Spec.Geo != nil {
			if ok, m := geoEnforced(geoNamed, engines); !ok {
				st, reason, msg = metav1.ConditionFalse, ReasonGeoDatabaseUnavailable, m
			}
		}
	}
	if suspended {
		st, reason, msg = metav1.ConditionFalse, ReasonSuspended, suspendedMessage
	}
	changed := meta.SetStatusCondition(&conds, metav1.Condition{
		Type: wafv1alpha1.ConditionEnforced, Status: st, Reason: reason, Message: msg, ObservedGeneration: p.Generation,
	})
	if meta.SetStatusCondition(&conds, Ready(conds, p.Generation)) {
		changed = true
	}
	return conds, changed
}

// geoEnforced reports whether a policy's geo is enforced: the bundle names
// a country table, and every engine that runs it holds one. An engine
// still on the previous table during an update enforces geo with it, so
// it counts (the condition doesn't flap at every database update).
func geoEnforced(named bool, engines []Engine) (bool, string) {
	if !named {
		return false, "no country database: set InkwallConfig spec.geo.database (geo is skipped until then)"
	}
	// No counts, as Enforced's messages: engines coming and going don't
	// rewrite the status.
	for i := range engines {
		if engines[i].GeoTable == "" {
			return false, fmt.Sprintf("some engines have no country table (first: %s)", engineName(engines[i]))
		}
	}
	return true, ""
}

func (r *Reporter) write(ctx context.Context, p *wafv1alpha1.WAFPolicy, defaultDeny bool, served uint64, suspended bool, engines, gone []Engine, leftOut, missing int) error {
	first := true
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		if !first {
			if err := r.Client.Get(ctx, client.ObjectKeyFromObject(p), p); err != nil {
				return err
			}
		}
		first = false
		conds, changed := enforcedConditions(p, defaultDeny, served, suspended, r.Store.GeoNamed(), engines, gone, leftOut, missing)
		if !changed {
			return nil
		}
		p.Status.Conditions = conds
		return r.Client.Status().Update(ctx, p)
	})
	if apierrors.IsNotFound(err) {
		return nil
	}
	return err
}
