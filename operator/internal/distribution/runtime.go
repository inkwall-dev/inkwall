// Copyright 2026 The Inkwall Authors
// SPDX-License-Identifier: Apache-2.0

package distribution

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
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
)

// Each replica publishes its engines in a ConfigMap in its namespace.
//
// +kubebuilder:rbac:groups="",namespace=inkwall-system,resources=configmaps,verbs=get;list;watch;create;update;patch;delete

// BundleSource loads the bundle Secret into the Store on every replica.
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
			return o.GetNamespace() == b.Namespace && o.GetName() == bundle.BundleSecret
		}))).
		// Every replica serves engines, not only the leader.
		WithOptions(controller.Options{NeedLeaderElection: ptr.To(false)}).
		Complete(b)
}

// Reconcile loads the current bundle.
func (b *BundleSource) Reconcile(ctx context.Context, req reconcile.Request) (reconcile.Result, error) {
	var s corev1.Secret
	if err := b.Client.Get(ctx, req.NamespacedName, &s); err != nil {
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
	b.Store.Set(signed, bun.GetVersion())
	b.Store.SetPolicies(bundle.PolicyVersions(&bun), bun.GetSuspended())
	bundleVersion.Set(float64(bun.GetVersion()))
	bundleBytes.Set(float64(bundle.CompressedSize(&s)))
	bundleRawBytes.Set(float64(proto.Size(signed)))
	log.FromContext(ctx).V(1).Info("serving bundle", "version", bun.GetVersion())
	return reconcile.Result{}, nil
}

// GRPCServer serves the BundleService over TLS, with the certificate in
// CertDir (the webhook's), once Ready is closed.
type GRPCServer struct {
	Port    int
	CertDir string
	Ready   <-chan struct{}
	Service agentv1.BundleServiceServer

	started atomic.Bool
}

// maxEngineMessage bounds a message from an engine: a batch of events at
// the contract's field limits (about 10 KiB each) fits, with room.
const maxEngineMessage = 4 << 20

// Start implements manager.Runnable.
func (g *GRPCServer) Start(ctx context.Context) error {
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
}

// Start implements manager.Runnable.
func (p *Publisher) Start(ctx context.Context) error {
	logger := log.FromContext(ctx).WithName("engine-report")
	var (
		lastGen   uint64
		lastWrite time.Time
		written   bool
	)
	tick := time.NewTicker(p.Interval)
	defer tick.Stop()
	for {
		engines, gen := p.Engines.Snapshot()
		if !written || gen != lastGen || time.Since(lastWrite) >= p.Refresh {
			if err := p.write(ctx, engines); err != nil {
				logger.Error(err, "can't publish the connected engines")
			} else {
				lastGen, lastWrite, written = gen, time.Now(), true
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

func (p *Publisher) write(ctx context.Context, engines []Engine) error {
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
		cm.Data = reportData(data, left)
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
	cm.Data = reportData(data, left)
	return p.Client.Update(ctx, cm)
}

func reportData(engines []byte, left int) map[string]string {
	return map[string]string{
		enginesKey:   string(engines),
		updatedAtKey: time.Now().UTC().Format(time.RFC3339Nano),
		leftOutKey:   strconv.Itoa(left),
	}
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
			RejectError: e.RejectError, TrustedKeys: e.TrustedKeys, ProbeReceipts: e.ProbeReceipts, Replica: e.Replica, ConnectedAt: e.ConnectedAt,
		}
	}
	return engines
}
