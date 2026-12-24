package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

func TestFailureThresholdAndFirstSuccessRecoveryWithFakeServer(t *testing.T) {
	var responseCode atomic.Int32
	responseCode.Store(http.StatusServiceUnavailable)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(int(responseCode.Load()))
	}))
	defer server.Close()

	client := server.Client()
	status, failures := "up", 0
	for want := 1; want <= 3; want++ {
		code, elapsed, success, message := probe(context.Background(), client, server.URL, []int{http.StatusOK})
		if code != http.StatusServiceUnavailable || success || elapsed < 0 || message == "" {
			t.Fatalf("failed probe = (%d, %dms, %v, %q)", code, elapsed, success, message)
		}
		status, failures = transition(status, failures, success, 3)
		if want < 3 && status != "up" {
			t.Fatalf("monitor went down after only %d failures", want)
		}
	}
	if status != "down" || failures != 3 {
		t.Fatalf("after three failed probes status/failures = %s/%d", status, failures)
	}

	responseCode.Store(http.StatusOK)
	code, elapsed, success, message := probe(context.Background(), client, server.URL, []int{http.StatusOK})
	if code != http.StatusOK || !success || elapsed < 0 || message != "" {
		t.Fatalf("recovery probe = (%d, %dms, %v, %q)", code, elapsed, success, message)
	}
	status, failures = transition(status, failures, success, 3)
	if status != "up" || failures != 0 {
		t.Fatalf("first successful probe did not recover monitor: %s/%d", status, failures)
	}
}

func TestConfigurableFailureThreshold(t *testing.T) {
	status, failures := transition("up", 0, false, 5)
	if status != "up" || failures != 1 {
		t.Fatalf("first configured failure = %s/%d", status, failures)
	}

	status, failures = transition(status, 4, false, 5)
	if status != "down" || failures != 5 {
		t.Fatalf("configured threshold result = %s/%d", status, failures)
	}

	status, failures = transition("down", 5, true, 5)
	if status != "up" || failures != 0 {
		t.Fatalf("successful recovery = %s/%d", status, failures)
	}
}

func TestProbeHonorsRequestContext(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(100 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	_, _, success, message := probe(ctx, server.Client(), server.URL, []int{http.StatusOK})
	if success || message == "" {
		t.Fatalf("expected a context timeout failure, got success=%v message=%q", success, message)
	}
}

func TestProbeAcceptsAnyConfiguredStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	code, _, success, message := probe(context.Background(), server.Client(), server.URL, []int{http.StatusOK, http.StatusNotFound})
	if code != http.StatusNotFound || !success || message != "" {
		t.Fatalf("multi-status probe = (%d, %v, %q)", code, success, message)
	}
}

func TestRestrictedIPBlocksLocalAndPrivateRanges(t *testing.T) {
	for _, raw := range []string{"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.1.2", "::1", "fc00::1", "fe80::1", "224.0.0.1"} {
		t.Run(raw, func(t *testing.T) {
			if !isRestrictedIP(net.ParseIP(raw)) {
				t.Errorf("expected %s to be rejected", raw)
			}
		})
	}
	if _, err := dialPublicContext(context.Background(), "tcp", "127.0.0.1:80"); err == nil {
		t.Fatal("outbound dialer accepted a loopback address")
	}
	for _, raw := range []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"} {
		t.Run("public-"+strconv.Quote(raw), func(t *testing.T) {
			if isRestrictedIP(net.ParseIP(raw)) {
				t.Errorf("expected public address %s to be allowed", raw)
			}
		})
	}
}
