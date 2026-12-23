package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"testing"
	"testing/synctest"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

var errRefused = errors.New("connection refused")

// scriptedSTS refuses the first `failures` calls and then answers.
type scriptedSTS struct {
	failures int
	calls    int
}

func (s *scriptedSTS) GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	s.calls++
	if s.calls <= s.failures {
		return nil, errRefused
	}
	return &sts.GetCallerIdentityOutput{Arn: aws.String("arn:aws:sts::example-account:assumed-role/payments/session")}, nil
}

// resultLines returns the records a reader of the log takes as the outcome.
func resultLines(t *testing.T, logs *bytes.Buffer) []map[string]any {
	t.Helper()
	var results []map[string]any
	for decoder := json.NewDecoder(logs); decoder.More(); {
		var record map[string]any
		if err := decoder.Decode(&record); err != nil {
			t.Fatal(err)
		}
		if record["msg"] == "caller identity" {
			results = append(results, record)
		}
	}
	return results
}

func TestARefusedIdentityCallIsRetriedUntilItSucceeds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		identity := &scriptedSTS{failures: 2}
		var logs bytes.Buffer

		logCallerIdentity(t.Context(), identity, slog.New(slog.NewJSONHandler(&logs, nil)))

		results := resultLines(t, &logs)
		if len(results) != 1 || results[0]["level"] != "INFO" || results[0]["error"] != nil {
			t.Errorf("result lines = %v, want one INFO", results)
		}
		if identity.calls != 3 {
			t.Errorf("calls = %d, want 3", identity.calls)
		}
	})
}

func TestAnIdentityCallThatKeepsFailingIsGivenUpWithOneError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		identity := &scriptedSTS{failures: 1000}
		var logs bytes.Buffer
		start := time.Now()

		logCallerIdentity(t.Context(), identity, slog.New(slog.NewJSONHandler(&logs, nil)))

		results := resultLines(t, &logs)
		if len(results) != 1 || results[0]["level"] != "ERROR" || results[0]["error"] != "connection refused" {
			t.Errorf("result lines = %v, want one ERROR with the last error", results)
		}
		if identity.calls != 7 || time.Since(start) != 61*time.Second {
			t.Errorf("gave up after %d calls and %v, want 7 and 61s", identity.calls, time.Since(start))
		}
	})
}

func TestCancellationEndsTheRetriesAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		identity := &scriptedSTS{failures: 1000}
		var logs bytes.Buffer
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		start := time.Now()
		go func() {
			defer close(done)
			logCallerIdentity(ctx, identity, slog.New(slog.NewJSONHandler(&logs, nil)))
		}()
		synctest.Wait() // Blocked in the first backoff.

		cancel()
		<-done

		if time.Since(start) != 0 || identity.calls != 1 {
			t.Errorf("stopped after %v and %d calls, want at once and 1", time.Since(start), identity.calls)
		}
		if results := resultLines(t, &logs); len(results) != 1 || results[0]["level"] != "ERROR" {
			t.Errorf("result lines = %v, want one ERROR", results)
		}
	})
}
