package waf

import (
	"context"
	"time"
)

type certificateJob struct {
	cancel context.CancelFunc
	retry  chan struct{}
	failed bool
}

// SetDomainManager installs the synchronous manager after startup certificates
// are ready. The registry owns background work for domains added by reload.
func (r *SafeWAFRegistry) SetDomainManager(ctx context.Context, manager DomainManager) {
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()
	r.domainManager = manager
	r.certObservation = globalObservation("certificate_registration", true)
	r.certObservation.record(true)
	r.certCtx = ctx
	r.pendingDomains = make(map[string]*certificateJob)
	r.certSlots = make(chan struct{}, 4)
}

// Called under reloadMu only after a successful publication.
func (r *SafeWAFRegistry) syncCertificates(active map[string]Entry, added []string) {
	for domain, job := range r.pendingDomains {
		if _, ok := active[domain]; !ok {
			job.cancel()
			delete(r.pendingDomains, domain)
		} else if job.failed {
			select {
			case job.retry <- struct{}{}:
			default:
			}
		}
	}
	for _, domain := range added {
		ctx, cancel := context.WithCancel(r.certCtx)
		job := &certificateJob{cancel: cancel, retry: make(chan struct{}, 1)}
		r.pendingDomains[domain] = job
		r.certWorkers.Go(func() { r.manageCertificate(ctx, domain, job) })
	}
	certificateRegistrationsPending.Set(float64(len(r.pendingDomains)))
}

// ManageSync surfaces errors that ManageAsync only logs. Bound concurrent
// calls and retry failed initial loads independently of normal renewal.
func (r *SafeWAFRegistry) manageCertificate(ctx context.Context, domain string, job *certificateJob) {
	defer job.cancel()
	delay := time.Minute
	for ctx.Err() == nil {
		select {
		case r.certSlots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		err := r.domainManager(ctx, []string{domain})
		<-r.certSlots
		r.reloadMu.Lock()
		if ctx.Err() != nil || r.pendingDomains[domain] != job {
			r.reloadMu.Unlock()
			return
		}
		r.certObservation.record(err == nil)
		if err == nil {
			delete(r.pendingDomains, domain)
			certificateRegistrationsPending.Set(float64(len(r.pendingDomains)))
			r.reloadMu.Unlock()
			return
		}
		job.failed = true
		certificateRegistrationFailures.Inc()
		r.reloadMu.Unlock()
		ErrorLog.Errorf("Certificate management failed for %s: %v; retrying", domain, err)
		select {
		case <-ctx.Done():
			return
		case <-job.retry:
		case <-time.After(delay):
			delay = min(delay*2, 24*time.Hour)
		}
		r.reloadMu.Lock()
		job.failed = false
		r.reloadMu.Unlock()
	}
}

func (r *SafeWAFRegistry) stopCertificates() {
	r.reloadMu.Lock()
	for domain, job := range r.pendingDomains {
		job.cancel()
		delete(r.pendingDomains, domain)
	}
	r.reloadMu.Unlock()
	r.certWorkers.Wait()
}
