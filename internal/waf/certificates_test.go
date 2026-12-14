package waf

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/caddyserver/certmagic"
)

type unavailableStorage struct{ certmagic.Storage }

func (unavailableStorage) Load(context.Context, string) ([]byte, error) {
	return nil, errors.New("test storage unavailable")
}

func TestManagedCertificateStorageError(t *testing.T) {
	magic := certmagic.NewDefault()
	magic.Storage = unavailableStorage{}
	// Exercise CertMagic's production synchronous API without storage or ACME traffic.
	if err := magic.ManageSync(t.Context(), []string{"storage.example.com"}); err == nil {
		t.Fatal("storage failure was not observable")
	}
}

func TestCertificateRetriesWithoutReload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := NewWAFRegistry()
		defer r.stopCertificates()
		var attempts atomic.Int32
		r.SetDomainManager(t.Context(), func(ctx context.Context, domains []string) error {
			if attempts.Add(1) < 3 {
				return errors.New("temporary failure")
			}
			return nil
		})
		r.reloadMu.Lock()
		r.syncCertificates(map[string]Entry{"retry.example.com": {}}, []string{"retry.example.com"})
		r.reloadMu.Unlock()
		synctest.Wait()
		if attempts.Load() != 1 || gaugeValue(t, certificateRegistrationsPending) != 1 {
			t.Fatal("missing initial failure")
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if attempts.Load() != 2 {
			t.Fatalf("expected second attempt, got %d", attempts.Load())
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if attempts.Load() != 2 {
			t.Fatal("retry backoff did not increase")
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if attempts.Load() != 3 || gaugeValue(t, certificateRegistrationsPending) != 0 {
			t.Fatal("registration did not recover")
		}
	})
}

// Exercise CertMagic's real storage and issuance path without an ACME account.
type recoveringIssuer struct{ attempts atomic.Int32 }

func (*recoveringIssuer) IssuerKey() string { return "test-issuer" }
func (i *recoveringIssuer) Issue(_ context.Context, csr *x509.CertificateRequest) (*certmagic.IssuedCertificate, error) {
	if i.attempts.Add(1) == 1 {
		return nil, errors.New("temporary issuer failure")
	}
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: csr.DNSNames, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, csr.PublicKey, signer)
	if err != nil {
		return nil, err
	}
	return &certmagic.IssuedCertificate{Certificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}, nil
}

func TestCertificateAcquisitionRecovery(t *testing.T) {
	issuer := new(recoveringIssuer)
	var magic *certmagic.Config
	cache := certmagic.NewCache(certmagic.CacheOptions{GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) { return magic, nil }})
	defer cache.Stop()
	magic = certmagic.New(cache, certmagic.Config{Storage: &certmagic.FileStorage{Path: t.TempDir()}, Issuers: []certmagic.Issuer{issuer}})
	r := NewWAFRegistry()
	r.SetDomainManager(t.Context(), magic.ManageSync)
	defer r.stopCertificates()
	const domain = "retry.example.com"
	active := map[string]Entry{domain: {}}
	r.reloadMu.Lock()
	r.syncCertificates(active, []string{domain})
	r.reloadMu.Unlock()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		r.reloadMu.Lock()
		job := r.pendingDomains[domain]
		if job != nil && job.failed {
			r.syncCertificates(active, nil)
		}
		r.reloadMu.Unlock()
		if job == nil {
			if issuer.attempts.Load() != 2 || len(cache.AllMatchingCertificates(domain)) == 0 || gaugeValue(t, certificateRegistrationsPending) != 0 {
				t.Fatal("registration completed without recovered certificate")
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("registration did not recover")
}
