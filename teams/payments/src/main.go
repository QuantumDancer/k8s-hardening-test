// The payments service. The charge API is increment 8 (#37).
//
// Controls: OWASP-K8S-2025 K04
package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

const (
	address             = ":8080"
	identityCallTimeout = 10 * time.Second
	shutdownTimeout     = 10 * time.Second
)

type identityCaller interface {
	GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error)
}

func routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(http.ResponseWriter, *http.Request) {})
	return mux
}

// A new node can refuse a pod's first calls (ADR 0011, "New nodes").
var identityRetryDelays = []time.Duration{
	time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 30 * time.Second,
}

// scripts/evidence.sh reads the "caller identity" line, so only the final result may use that message.
func logCallerIdentity(ctx context.Context, identity identityCaller, logger *slog.Logger) {
	for attempt := 1; ; attempt++ {
		output, err := callerIdentity(ctx, identity)
		if err == nil {
			logger.Info("caller identity",
				"account", aws.ToString(output.Account),
				"arn", aws.ToString(output.Arn),
				"user_id", aws.ToString(output.UserId))
			return
		}
		if attempt <= len(identityRetryDelays) && ctx.Err() == nil {
			delay := identityRetryDelays[attempt-1]
			logger.Warn("identity attempt failed, retrying",
				"attempt", attempt, "retry_in", delay.String(), "error", err.Error())
			select {
			case <-time.After(delay):
				continue
			case <-ctx.Done():
			}
		}
		logger.Error("caller identity", "error", err.Error())
		return
	}
}

func callerIdentity(ctx context.Context, identity identityCaller) (*sts.GetCallerIdentityOutput, error) {
	ctx, cancel := context.WithTimeout(ctx, identityCallTimeout)
	defer cancel()
	return identity.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
}

// run serves until ctx ends. The identity call runs beside the server, so AWS being slow or
// unreachable never delays health.
func run(ctx context.Context, listener net.Listener, identity identityCaller, logger *slog.Logger) error {
	server := &http.Server{Handler: routes(), ReadHeaderTimeout: 5 * time.Second}

	var calls sync.WaitGroup
	calls.Go(func() { logCallerIdentity(ctx, identity, logger) })
	defer calls.Wait()

	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()

	select {
	case err := <-served:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := server.Shutdown(shutdown); err != nil {
		return err
	}
	if err := <-served; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		logger.Error("loading the AWS configuration", "error", err.Error())
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		logger.Error("listening", "error", err.Error())
		os.Exit(1)
	}
	if err := run(ctx, listener, sts.NewFromConfig(cfg), logger); err != nil {
		logger.Error("serving", "error", err.Error())
		os.Exit(1)
	}
}
