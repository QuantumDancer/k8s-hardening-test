package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

type fakeSTS struct {
	output *sts.GetCallerIdentityOutput
	err    error
	called chan struct{}
}

func (f fakeSTS) GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	defer close(f.called)
	return f.output, f.err
}

func startService(t *testing.T, identity fakeSTS) (int, map[string]any) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()

	var logs bytes.Buffer
	done := make(chan error, 1)
	go func() { done <- run(ctx, listener, identity, slog.New(slog.NewJSONHandler(&logs, nil))) }()
	<-identity.called

	response, err := http.Get("http://" + listener.Addr().String() + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if _, err := io.Copy(io.Discard, response.Body); err != nil {
		t.Fatal(err)
	}

	stop()
	if err := <-done; err != nil {
		t.Fatalf("run returned %v", err)
	}
	var record map[string]any
	if err := json.Unmarshal(logs.Bytes(), &record); err != nil {
		t.Fatalf("log is not one JSON record: %v: %q", err, logs.String())
	}
	return response.StatusCode, record
}

func TestStartupLogsTheCallerIdentity(t *testing.T) {
	status, record := startService(t, fakeSTS{
		output: &sts.GetCallerIdentityOutput{
			Account: aws.String("example-account"),
			Arn:     aws.String("arn:aws:sts::example-account:assumed-role/payments/session"),
			UserId:  aws.String("AROAEXAMPLE:session"),
		},
		called: make(chan struct{}),
	})

	if status != http.StatusOK {
		t.Errorf("health status = %d, want 200", status)
	}
	for field, want := range map[string]string{
		"level":   "INFO",
		"msg":     "caller identity",
		"account": "example-account",
		"arn":     "arn:aws:sts::example-account:assumed-role/payments/session",
		"user_id": "AROAEXAMPLE:session",
	} {
		if record[field] != want {
			t.Errorf("log field %s = %v, want %q", field, record[field], want)
		}
	}
}

func TestAFailedIdentityCallIsLoggedAndTheServiceStaysHealthy(t *testing.T) {
	status, record := startService(t, fakeSTS{err: errors.New("no credentials"), called: make(chan struct{})})

	if status != http.StatusOK {
		t.Errorf("health status = %d, want 200", status)
	}
	if record["level"] != "ERROR" || record["error"] != "no credentials" {
		t.Errorf("log record = %v, want an ERROR with the call's error", record)
	}
}

func TestHealthAnswersOnlyReads(t *testing.T) {
	for method, want := range map[string]int{
		http.MethodGet:  http.StatusOK,
		http.MethodPost: http.StatusMethodNotAllowed,
	} {
		response := serve(method, "/healthz")
		if response.Code != want {
			t.Errorf("%s /healthz = %d, want %d", method, response.Code, want)
		}
	}
}

func serve(method, path string) *httptest.ResponseRecorder {
	recorder := httptest.NewRecorder()
	routes().ServeHTTP(recorder, httptest.NewRequest(method, path, nil))
	return recorder
}
