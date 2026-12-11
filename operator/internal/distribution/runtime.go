// Copyright 2026 The Inkwall Authors
// SPDX-License-Identifier: Apache-2.0

package distribution

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/protobuf/proto"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/certwatcher"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	agentv1 "github.com/inkwall-dev/inkwall/api/agent/v1"
	bundlev1 "github.com/inkwall-dev/inkwall/api/bundle/v1"
	"github.com/inkwall-dev/inkwall/operator/bundle"
	"github.com/inkwall-dev/inkwall/operator/enginereport"
	"github.com/inkwall-dev/inkwall/pkg/bundlesecret"
)

// Each replica publishes its engines in a ConfigMap in its namespace.
//
// +kubebuilder:rbac:groups="",namespace=inkwall-system,resources=configmaps,verbs=get;list;watch;create;update;patch;delete

// BundleSource loads the bundle Secret into the Store on every replica,
// with the country table the bundle names, from its Secrets (design 0011
// §4.4): a replica serves a bundle only once it holds its table.
type BundleSource struct {
	Client    client.Client
	Namespace string
	Store     *Store
}

// SetupWithManager registers the source with mgr.
func (b *BundleSource) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		Named("bundle-source").
		For(&corev1.Secret{}, builder.WithPredicates(predicate.NewPredicateFuncs(func(o client.Object) bool {
			return o.GetNamespace() == b.Namespace && (o.GetName() == bundle.BundleSecret || o.GetName() == bundlesecret.Geo.Name)
		}))).
		// Every replica serves engines, not only the leader.
		WithOptions(controller.Options{NeedLeaderElection: ptr.To(false)}).
		Complete(b)
}

// Reconcile loads the current bundle, and its country table.
func (b *BundleSource) Reconcile(ctx context.Context, _ reconcile.Request) (reconcile.Result, error) {
	var s corev1.Secret
	if err := b.Client.Get(ctx, types.NamespacedName{Namespace: b.Namespace, Name: bundle.BundleSecret}, &s); err != nil {
		// Deleted: engines keep the bundle they have until the builder
		// writes a new one.
		return reconcile.Result{}, client.IgnoreNotFound(err)
	}
	signed, err := bundle.Read(ctx, b.Client, &s)
	if err != nil {
		return reconcile.Result{}, fmt.Errorf("bundle Secret: %w", err)
	}
	var bun bundlev1.Bundle
	if err := proto.Unmarshal(signed.GetBundle(), &bun); err != nil {
		return reconcile.Result{}, fmt.Errorf("bundle Secret: %w", err)
	}
	geo := bun.GetGeoTable().GetSha256()
	if geo != nil && !b.Store.HasGeoTable(geo) {
		gz, err := readGeoTable(ctx, b.Client, b.Namespace, geo)
		if err != nil {
			// The leader writes the table before the bundle, but this
			// replica's cache may see the bundle first: wait for it.
			log.FromContext(ctx).V(1).Info("waiting for the bundle's country table", "version", bun.GetVersion(), "reason", err.Error())
			return reconcile.Result{RequeueAfter: time.Second}, nil
		}
		b.Store.AddGeoTable(geo, gz)
		geoTableBytes.Set(float64(len(gz)))
	}
	if geo == nil {
		geoTableBytes.Set(0)
	}
	b.Store.SetWithGeo(signed, bun.GetVersion(), geo)
	b.Store.SetPolicies(bundle.PolicyVersions(&bun), bun.GetSuspended())
	bundleVersion.Set(float64(bun.GetVersion()))
	bundleBytes.Set(float64(bundle.CompressedSize(&s)))
	bundleRawBytes.Set(float64(proto.Size(signed)))
	log.FromContext(ctx).V(1).Info("serving bundle", "version", bun.GetVersion())
	return reconcile.Result{}, nil
}

// readGeoTable reads the gzipped country table of table hash want from
// its Secrets: the slot the manifest names, or else the other one, which
// keeps the previous table until the leader prunes it once the bundle has
// moved on. A replica that starts while the leader has written a newer
// table, before the bundle that names it, still serves the current one.
func readGeoTable(ctx context.Context, c client.Reader, namespace string, want []byte) ([]byte, error) {
	name := bundlesecret.Geo.Name
	get := func(chunk string) ([]byte, error) {
		var s corev1.Secret
		err := c.Get(ctx, types.NamespacedName{Namespace: namespace, Name: chunk}, &s)
		if apierrors.IsNotFound(err) {
			return nil, fmt.Errorf("%w: Secret %s not found", bundlesecret.ErrIncomplete, chunk)
		}
		return s.Data[bundlesecret.ChunkKey], err
	}
	var s corev1.Secret
	err := c.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, &s)
	if err != nil && !apierrors.IsNotFound(err) {
		return nil, err
	}
	tried := ""
	if m, merr := bundlesecret.Geo.ParseManifest(s.Data[bundlesecret.ManifestKey]); merr == nil {
		tried = m.Slot(name)
		if bytes.Equal(m.SHA256Bytes(), want) {
			return bundlesecret.Join(m, get)
		}
	}
	for _, slot := range []string{"a", "b"} {
		if slot == tried {
			continue
		}
		var buf []byte
		for i := range bundlesecret.Geo.MaxChunks {
			chunk, err := get(bundlesecret.ChunkName(name, slot, i))
			if errors.Is(err, bundlesecret.ErrIncomplete) || len(chunk) == 0 {
				break
			}
			if err != nil {
				return nil, err
			}
			buf = append(buf, chunk...)
			if bytes.Equal(hashOf(buf), want) {
				return buf, nil
			}
		}
	}
	return nil, fmt.Errorf("no slot of the Secret %s holds the table the bundle names yet", name)
}

func hashOf(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}

// GRPCServer serves the BundleService over TLS, with the certificate in
// CertDir (the webhook's), once Ready is closed.
type GRPCServer struct {
	Port    int
	CertDir string
	Ready   <-chan struct{}
	Service agentv1.BundleServiceServer
	// Exporter, if set, starts with the server and stops after it: the
	// manager stops runnables concurrently, so the server stops the
	// exporter itself once its gRPC server has stopped, and no event comes
	// after the export's flush (design 0010 §2.4).
	Exporter Exporter

	started atomic.Bool
}

// Exporter is the security events' export (operator/internal/export).
type Exporter interface {
	Start() error
	Stop()
}

// maxEngineMessage bounds a message from an engine: a batch of events at
// the contract's field limits (about 10 KiB each) fits, with room.
const maxEngineMessage = 4 << 20

// Start implements manager.Runnable.
func (g *GRPCServer) Start(ctx context.Context) error {
	if g.Exporter != nil {
		if err := g.Exporter.Start(); err != nil {
			return fmt.Errorf("events export: %w", err)
		}
		// Deferred first, so it runs last: after the gRPC server stopped.
		defer g.Exporter.Stop()
	}
	select {
	case <-g.Ready:
	case <-ctx.Done():
		return nil
	}
	cw, err := certwatcher.New(filepath.Join(g.CertDir, corev1.TLSCertKey), filepath.Join(g.CertDir, corev1.TLSPrivateKeyKey))
	if err != nil {
		return fmt.Errorf("distribution server certificate: %w", err)
	}
	go func() { _ = cw.Start(ctx) }()

	srv := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: cw.GetCertificate})),
		// Bundles flow out; engines send small messages, and events.
		grpc.MaxRecvMsgSize(maxEngineMessage),
		// Find dead connections, and refuse keepalive floods.
		grpc.KeepaliveParams(keepalive.ServerParameters{Time: 30 * time.Second, Timeout: 10 * time.Second}),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 10 * time.Second, PermitWithoutStream: true}),
		// Stop returns only once every handler has: no stream adds events
		// after the export's flush, even after the 5 s fallback to Stop.
		grpc.WaitForHandlers(true),
	)
	agentv1.RegisterBundleServiceServer(srv, g.Service)
	lis, err := (&net.ListenConfig{}).Listen(ctx, "tcp", fmt.Sprintf(":%d", g.Port))
	if err != nil {
		return fmt.Errorf("distribution server: %w", err)
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(lis) }()
	g.started.Store(true)
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	// Engines reconnect to another replica; give streams a moment to end.
	done := make(chan struct{})
	go func() { srv.GracefulStop(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		srv.Stop()
	}
	return nil
}

// NeedLeaderElection implements LeaderElectionRunnable: every replica
// serves.
func (*GRPCServer) NeedLeaderElection() bool { return false }

// Check is a readiness check: the server is listening.
func (g *GRPCServer) Check(*http.Request) error {
	if !g.started.Load() {
		return errors.New("distribution server not started")
	}
	return nil
}

// Report labels and keys of the replicas' engine ConfigMaps
// (operator/enginereport, which reads them).
const (
	EnginesLabel     = enginereport.Label
	enginesKey       = enginereport.EnginesKey
	updatedAtKey     = enginereport.UpdatedAtKey
	leftOutKey       = enginereport.LeftOutKey
	reportNamePrefix = enginereport.NamePrefix
)

// maxReport bounds a replica's engine list, so its ConfigMap stays under
// the API server's 1 MiB with room for the rest. An engine's record is at
// most about 4 KiB with the limits of server.go, a few hundred bytes in
// practice.
const maxReport = 900 << 10

var enginesLeftOut = prometheus.NewGauge(prometheus.GaugeOpts{
	Name: "inkwall_operator_engines_left_out",
	Help: "Engines connected to this replica left out of its engine report, which would be over the ConfigMap limit: they don't count in Enforced or key rotation.",
})

func init() { metrics.Registry.MustRegister(enginesLeftOut) }

// Publisher writes a replica's engines to its ConfigMap when they change,
// and at least every Refresh, so the leader can tell a live replica from
// a dead one.
type Publisher struct {
	Client client.Client
	// Reader reads uncached: the manager only caches ConfigMaps of rules.
	Reader    client.Reader
	Namespace string
	Replica   string
	// Owner, if set, is the replica's Pod: its ConfigMap goes with it.
	Owner    *metav1.OwnerReference
	Engines  *Table
	Interval time.Duration
	Refresh  time.Duration
	// Export, if set, is the replica's export sinks (design 0010 §8). A
	// change of a sink's state class is written at most every
	// ExportDebounce (default 10 s); counts alone never cause a write.
	Export         func() []enginereport.Sink
	ExportDebounce time.Duration
}

// exportClasses is what of the sinks' states causes a write: each sink and
// its state class, not its counts.
func exportClasses(sinks []enginereport.Sink) string {
	var b strings.Builder
	for _, s := range sinks {
		b.WriteString(s.Name)
		b.WriteByte('=')
		b.WriteString(s.State)
		b.WriteByte(';')
	}
	return b.String()
}

// Start implements manager.Runnable.
func (p *Publisher) Start(ctx context.Context) error {
	logger := log.FromContext(ctx).WithName("engine-report")
	var (
		lastGen     uint64
		lastWrite   time.Time
		written     bool
		lastClasses string
		classWrite  time.Time
	)
	debounce := p.ExportDebounce
	if debounce <= 0 {
		debounce = 10 * time.Second
	}
	tick := time.NewTicker(p.Interval)
	defer tick.Stop()
	for {
		engines, gen := p.Engines.Snapshot()
		var sinks []enginereport.Sink
		if p.Export != nil {
			if sinks = p.Export(); sinks == nil {
				sinks = []enginereport.Sink{}
			}
		}
		classes := exportClasses(sinks)
		classChanged := classes != lastClasses && time.Since(classWrite) >= debounce
		if !written || gen != lastGen || time.Since(lastWrite) >= p.Refresh || classChanged {
			if err := p.write(ctx, engines, sinks); err != nil {
				logger.Error(err, "can't publish the connected engines")
			} else {
				lastGen, lastWrite, written = gen, time.Now(), true
				if classes != lastClasses {
					lastClasses, classWrite = classes, time.Now()
				}
			}
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			p.stop(logger)
			return nil
		}
	}
}

// stop marks the replica's report stopped: its engines reconnect
// elsewhere, and are no longer listed as connected. The report stays, so
// that a new leader still learns of those that haven't reconnected yet,
// which run the bundle they last had: deleted, after a rollout no report
// would name them, and a policy whose pods aren't known (raw Envoy, the
// standalone proxy) would be Enforced by the other engines alone (#675,
// #695, #922). The leader deletes it once it knows them (Reporter.prune). It no
// longer goes with the replica's Pod, deleted next, but with the Pod's own
// owner, its ReplicaSet, so an uninstall still removes it.
//
// If it can't be marked, it is deleted, as before.
func (p *Publisher) stop(logger logr.Logger) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var cm corev1.ConfigMap
	if err := p.Reader.Get(ctx, types.NamespacedName{Namespace: p.Namespace, Name: p.name()}, &cm); err != nil {
		return
	}
	// The engines as last published: the gRPC server stops at the same
	// time, and the table may have lost them already.
	if cm.Data == nil {
		cm.Data = map[string]string{}
	}
	delete(cm.Data, updatedAtKey)
	cm.Data[enginereport.StoppedAtKey] = time.Now().UTC().Format(time.RFC3339Nano)
	cm.OwnerReferences = p.stoppedOwners(ctx)
	if err := p.Client.Update(ctx, &cm); err != nil {
		logger.Info("can't mark the engine report stopped: deleting it", "reason", err.Error())
		_ = client.IgnoreNotFound(p.Client.Delete(ctx, &cm))
	}
}

// stoppedOwners are the owners of a stopped report: the controller of the
// replica's Pod, if it has one; none without an Owner.
func (p *Publisher) stoppedOwners(ctx context.Context) []metav1.OwnerReference {
	if p.Owner == nil {
		return nil
	}
	var pod corev1.Pod
	if err := p.Reader.Get(ctx, types.NamespacedName{Namespace: p.Namespace, Name: p.Owner.Name}, &pod); err != nil {
		return nil
	}
	if ref := metav1.GetControllerOf(&pod); ref != nil {
		// Neither its controller nor blocking its deletion, as the Pod's
		// reference: blockOwnerDeletion takes update on
		// replicasets/finalizers where owner references are enforced
		// (OpenShift), which the operator doesn't have, so the update
		// would fail and the report be deleted.
		return []metav1.OwnerReference{{APIVersion: ref.APIVersion, Kind: ref.Kind, Name: ref.Name, UID: ref.UID}}
	}
	return nil
}

// NeedLeaderElection implements LeaderElectionRunnable.
func (*Publisher) NeedLeaderElection() bool { return false }

func (p *Publisher) name() string { return reportNamePrefix + p.Replica }

func (p *Publisher) write(ctx context.Context, engines []Engine, sinks []enginereport.Sink) error {
	data, left, err := encodeEngines(engines, maxReport)
	if err != nil {
		return err
	}
	enginesLeftOut.Set(float64(left))
	if left > 0 {
		log.FromContext(ctx).Info("the engine report is full: engines left out", "engines", len(engines), "leftOut", left)
	}
	cm := &corev1.ConfigMap{}
	key := types.NamespacedName{Namespace: p.Namespace, Name: p.name()}
	err = p.Reader.Get(ctx, key, cm)
	if apierrors.IsNotFound(err) {
		cm = &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{
			Namespace: key.Namespace,
			Name:      key.Name,
			Labels:    map[string]string{EnginesLabel: "true", "app.kubernetes.io/managed-by": "inkwall-operator"},
		}}
		if p.Owner != nil {
			cm.OwnerReferences = []metav1.OwnerReference{*p.Owner}
		}
		cm.Data = reportData(data, left, sinks)
		return p.Client.Create(ctx, cm)
	}
	if err != nil {
		return err
	}
	// A replica of the same name may have stopped (Publisher.stop): the
	// report is live again, and goes with this Pod.
	if p.Owner != nil {
		cm.OwnerReferences = []metav1.OwnerReference{*p.Owner}
	}
	cm.Data = reportData(data, left, sinks)
	return p.Client.Update(ctx, cm)
}

func reportData(engines []byte, left int, sinks []enginereport.Sink) map[string]string {
	d := map[string]string{
		enginesKey:   string(engines),
		updatedAtKey: time.Now().UTC().Format(time.RFC3339Nano),
		leftOutKey:   strconv.Itoa(left),
	}
	if sinks != nil {
		// Always, [] with no sinks, so the leader tells a replica without
		// sinks from one that doesn't report them. At most 4 sinks with
		// short messages: far within the room maxReport leaves.
		if raw, err := json.Marshal(sinks); err == nil {
			d[enginereport.ExportKey] = string(raw)
		}
	}
	return d
}

// encodeEngines encodes engines as a JSON array of at most limit bytes: the
// first ones that fit, in order. It returns how many were left out.
func encodeEngines(engines []Engine, limit int) ([]byte, int, error) {
	return encodeList(engines, limit)
}

// encodeList encodes items as encodeEngines does.
func encodeList[T any](items []T, limit int) ([]byte, int, error) {
	data := []byte{'['}
	for i, e := range items {
		b, err := json.Marshal(e)
		if err != nil {
			return nil, 0, err
		}
		if len(data)+len(b)+1 > limit {
			return append(data, ']'), len(items) - i, nil
		}
		if i > 0 {
			data = append(data, ',')
		}
		data = append(data, b...)
	}
	return append(data, ']'), 0, nil
}

// ReadEngines merges the replicas' reports (enginereport.Read).
func ReadEngines(ctx context.Context, c client.Reader, namespace string, stale time.Duration, now time.Time) (engines []Engine, leftOut int, err error) {
	reported, leftOut, err := enginereport.Read(ctx, c, namespace, stale, now)
	if err != nil {
		return nil, 0, err
	}
	return fromReport(reported), leftOut, nil
}

// fromReport converts engines as reported.
func fromReport(reported []enginereport.Engine) []Engine {
	engines := make([]Engine, len(reported))
	for i, e := range reported {
		engines[i] = Engine{
			ID: e.ID, ServiceAccount: e.ServiceAccount, PodNamespace: e.PodNamespace, PodName: e.PodName,
			NodeName: e.NodeName, EngineVersion: e.EngineVersion, Applied: e.Applied, Rejected: e.Rejected,
			RejectError: e.RejectError, TrustedKeys: e.TrustedKeys, ProbeReceipts: e.ProbeReceipts, GeoTable: e.GeoTable,
			Replica: e.Replica, ConnectedAt: e.ConnectedAt,
		}
	}
	return engines
}
