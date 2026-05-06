package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/sdk/resource"
	"go.opentelemetry.io/otel/trace"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"

	pkgerr "github.com/pkg/errors"
	"github.com/lmittmann/tint"
	"github.com/mattn/go-isatty"
	"gopkg.in/natefinch/lumberjack.v2"

	"boot.dev/linko/internal/store"
	"boot.dev/linko/internal/linkoerr"
	"boot.dev/linko/internal/build"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)

	httpPort := flag.Int("port", 8899, "port to listen on")
	dataDir := flag.String("data", "./data", "directory to store data")
	flag.Parse()

	status := run(ctx, cancel, *httpPort, *dataDir)
	cancel()
	os.Exit(status)
}

type closeFunc func() error

type stackTracer interface {
	error
	StackTrace() pkgerr.StackTrace
}

type multiError interface {
	error
	Unwrap() []error
}

func errorAttrs(err error) []slog.Attr {
	attrs := []slog.Attr{
		{
			Key:    "message",
			Value:  slog.StringValue(err.Error()),
		},
	}

	attrs = append(attrs, linkoerr.Attrs(err)...)

	if stackErr, ok := errors.AsType[stackTracer](err); ok {
	    attrs = append(attrs, slog.Attr{
	        Key:    "stack_trace",
	        Value:  slog.StringValue(fmt.Sprintf("%+v", stackErr.StackTrace())),	
	    })
	}

	return attrs
}

func redactURLPassword(value string) string {
	u, err := url.Parse(value)
	if err != nil || u.User == nil {
		return value
	}

	if _, hasPassword := u.User.Password(); !hasPassword {
		return value
	}

	username := u.User.Username()
	u.User = url.UserPassword(username, "[REDACTED]")
	return u.String()
}

var sensitiveKeys = []string{
	"password",
	"key",
	"apikey",
	"secret",
	"pin",
	"creditcardno",
	"user",
}

var tracer trace.Tracer

func replaceAttr(groups []string, a slog.Attr) slog.Attr {
    if slices.Contains(sensitiveKeys, strings.ToLower(a.Key)) {
    	return slog.String(a.Key, "[REDACTED]")
    }

    if a.Value.Kind() == slog.KindString {
    	return slog.String(a.Key, redactURLPassword(a.Value.String()))
    }

	if a.Key != "error" {
		return a
	}

	err, ok := a.Value.Any().(error)
	if !ok {
		return a
	}

	if multiErr, ok := errors.AsType[multiError](err); ok {
		var errAttrs []slog.Attr

		for i, err := range multiErr.Unwrap() {
			errAttrs = append(errAttrs, slog.GroupAttrs(
				fmt.Sprintf("error_%d", i+1),
				errorAttrs(err)...,
			))
		}

		return slog.GroupAttrs("errors", errAttrs...)
	}

	return slog.GroupAttrs("error", errorAttrs(err)...)
}

func initializeLogger() (*slog.Logger, closeFunc, error) {
	logFile := os.Getenv("LINKO_LOG_FILE")
	if logFile == "" {
		handler := tint.NewHandler(os.Stderr, &tint.Options{
		    Level:       slog.LevelDebug,
		    ReplaceAttr: replaceAttr,
		    NoColor:     !isatty.IsTerminal(os.Stderr.Fd()) && !isatty.IsCygwinTerminal(os.Stderr.Fd()),
		})
		logger := slog.New(handler)
		return logger, func() error { return nil }, nil
	}

	logWriter := &lumberjack.Logger{
		Filename:    logFile,
		MaxSize:     1,
		MaxAge:      28,
		MaxBackups:  10,
		LocalTime:   false,
		Compress:    true,
	}

    debugHandler := tint.NewHandler(os.Stderr, &tint.Options{
        Level:       slog.LevelDebug,
        ReplaceAttr: replaceAttr,
        NoColor:     !isatty.IsTerminal(os.Stderr.Fd()) && !isatty.IsCygwinTerminal(os.Stderr.Fd()),
    })

    infoHandler := slog.NewJSONHandler(logWriter, &slog.HandlerOptions{
    	Level:        slog.LevelInfo,
    	ReplaceAttr:  replaceAttr,
    })

    logger := slog.New(slog.NewMultiHandler(
    	debugHandler,
    	infoHandler,
    ))

	cleanup := func() error {
	    return logWriter.Close()
	}

	return logger, cleanup, nil
}

func initTracing(ctx context.Context) (func(context.Context) error, error) {
	exp, err := otlptracegrpc.New(ctx)
	if err != nil {
		return nil, err
	}

	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exp,
		    sdktrace.WithBatchTimeout(2*time.Second),
		),
		sdktrace.WithResource(resource.Default()),
	)

	otel.SetTracerProvider(tp)
	tracer = tp.Tracer("boot.dev/linko")
	return tp.Shutdown, nil
}

func run(ctx context.Context, cancel context.CancelFunc, httpPort int, dataDir string) int {
    shutdownTracing, err := initTracing(ctx)
    if err != nil {
    	return 1
    }

    defer func() {
    	if err := shutdownTracing(context.Background()); err != nil {
    		fmt.Fprintf(os.Stderr, "error shutting down tracer: %v\n", err)
    	}
    }()

    logger, cleanup, err := initializeLogger()

    if err != nil {
    	return 1
    }

    env := os.Getenv("ENV")
    hostname, _ := os.Hostname()

    logger = logger.With(
    	slog.String("git_sha", build.GitSHA),
    	slog.String("build_time", build.BuildTime),
    	slog.String("env", env),
    	slog.String("hostname", hostname),
    )
    
    defer func() {
    	if err := cleanup(); err != nil {
    		fmt.Fprintf(os.Stderr, "error closing logger: %v\n", err)
    	}
    }()

	st, err := store.New(logger, dataDir)
	if err != nil {
		logger.Error(fmt.Sprintf("failed to create store: %v", err))
		return 1
	}

	s := newServer(*st, httpPort, cancel, logger)

	var serverErr error
	go func() {
		serverErr = s.start()
	}()

	<-ctx.Done()
	logger.Debug("Linko is shutting down")

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()

	if err := s.shutdown(shutdownCtx); err != nil {
		logger.Error(fmt.Sprintf("failed to shutdown server: %v", err))
		return 1
	}

	if serverErr != nil && serverErr != http.ErrServerClosed {
		logger.Error(fmt.Sprintf("server error: %v", serverErr))
		return 1
	}

	return 0
}
