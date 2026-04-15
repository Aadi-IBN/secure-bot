package main

import (
        "context"
        "net/http"
        "os"
        "os/signal"
        "runtime"
        "sync/atomic"
        "syscall"
        "time"

        fiberlogger "github.com/gofiber/fiber/v2/middleware/logger"

        "github.com/gofiber/fiber/v2"
        "github.com/joho/godotenv"
        "go.uber.org/zap"
)

// overloadAlertFired ensures the force-shutdown alert fires at most once.
var overloadAlertFired atomic.Bool

// ============================================================
// 🚀 MAIN
// shutdownCtx is initialised FIRST — before initDB/initRedis —
// so ALL operations can use it as parent context. (Fix F5)
// ============================================================
func main() {
        l, _ := zap.NewProduction()
        defer l.Sync()
        Log = l.Sugar()

        // FIX 4: shutdownCtx initialised FIRST — before everything else —
        // so all goroutines and startup operations can use it as parent context.
        shutdownCtx, shutdownCancel = context.WithCancel(context.Background())
        defer shutdownCancel()

        if err := godotenv.Load(); err != nil {
                Log.Warnf("⚠️ .env file not loaded: %v", err)
        }

        // Fix HIGH: ENV LOAD SILENT PARTIAL FAILURE — validate critical env vars explicitly.
        for _, key := range []string{"BOT_TOKEN"} {
                if os.Getenv(key) == "" {
                        Log.Fatalf("❌ STARTUP ABORT — required env var %q is not set", key)
                }
        }

        loadConfig()
        validateConfig()

        // BUG-B FIX (HIGH): refreshTrustedProxies() must be called here, after loadConfig()
        // has populated Cfg.TrustedProxyList, and before any goroutine or handler starts.
        // The old package-level var buildTrustedProxies() ran at init time when Cfg was empty.
        refreshTrustedProxies()

        // INIT SAFETY: initialise config-dependent globals before any goroutine or
        // handler can reference them.  Both must be called after loadConfig() so
        // Cfg.GlobalRateLimit/Burst and Cfg.MaxBatchKickWorkers are populated.
        initGlobalLimiter()
        initBatchKickSem()

        // FIX-2: Start bounded alert worker pool BEFORE initDB/initRedis so any
        // startup errors can be delivered. Queue is buffered — workers must exist before high-volume use.
        startAlertWorkers()
        startIPLimiterCleanupOnce() // evict idle IP limiter entries every 5 min
        // REPLAY PROTECTION: isReplayAttack() (security.go) is called in verifyCallback() for all
        // signed callbacks, and in verifyUser()/performBroadcast()/exportUsersExcel() for submission flows.
        // Redis SetNX ensures atomic, fail-closed replay detection across the whole process lifetime.

        go func() {
                overloadTicker := time.NewTicker(5 * time.Second)
                defer overloadTicker.Stop()
                overloadCount := 0
                for {
                        select {
                        case <-shutdownCtx.Done():
                                return
                        case <-overloadTicker.C:
                                n := runtime.NumGoroutine()
                                if n > 10000 {
                                        overloadCount++
                                        if overloadCount >= 3 {
                                                // Fix CRITICAL: OVERLOAD SHUTDOWN TOO AGGRESSIVE —
                                                // check memory pressure before triggering force-shutdown.
                                                var ms runtime.MemStats
                                                runtime.ReadMemStats(&ms)
                                                allocMB := ms.Alloc / 1024 / 1024
                                                if allocMB < 512 {
                                                        // Goroutine spike without memory pressure — transient burst, skip shutdown.
                                                        Log.Warnf("⚠️ Goroutine spike (%d goroutines) but memory OK (%d MB) — skipping force-shutdown", n, allocMB)
                                                        overloadCount = 0
                                                        continue
                                                }
                                                Log.Errorf("🔴 HARD LIMIT HIT: goroutines=%d mem=%dMB", n, allocMB)
                                                // Fix HIGH: NO ALERT THROTTLING — overloadAlertFired ensures at most once.
                                                if !overloadAlertFired.Swap(true) {
                                                        sendAdminAlert("🔴 SYSTEM OVERLOAD — FORCE SHUTDOWN")
                                                }
                                                shutdownCancel()
                                                return
                                        }
                                } else {
                                        overloadCount = 0
                                }
                        }
                }
        }()

        initDB()
        initRedis()
        seedTokensToRedis() // populates tokenCache, clears plaintext broker tokens (Fix F3)

        // STEP 2: Use correct TTL-based token cache cleanup (uses tokenCacheTTLMap).
        appWg.Add(1)
        go func() { defer appWg.Done(); startTokenCacheCleanup() }()

        // STEP 3: Start missing cleanup and monitor systems.
        appWg.Add(1)
        go func() { defer appWg.Done(); startLocalRateLimiterCleanup() }()
        appWg.Add(1)
        go func() { defer appWg.Done(); startAlertThrottleCleanup() }()
        appWg.Add(1)
        go func() { defer appWg.Done(); startAlertDropMonitor() }()
        appWg.Add(1)
        go func() { defer appWg.Done(); startAdminAlertCleanup() }()
        // C-02 FIX: evict expired entries from localReplayCache every 5 minutes
        // to prevent unbounded memory growth when Redis is unavailable.
        appWg.Add(1)
        go func() { defer appWg.Done(); startLocalReplayCacheCleanup() }()

        // Fix HIGH: HTTP CLIENT STATIC CONFIG — MaxIdleConns and MaxConnsPerHost read from env.
        httpMaxIdleConns := envInt("HTTP_MAX_IDLE_CONNS", 100)
        httpMaxConnsPerHost := envInt("HTTP_MAX_CONNS_PER_HOST", 100)
        HttpClient = &http.Client{
                Timeout: 15 * time.Second,
                Transport: &http.Transport{
                        MaxIdleConns:    httpMaxIdleConns,
                        MaxConnsPerHost: httpMaxConnsPerHost,
                        IdleConnTimeout: 90 * time.Second,
                },
        }

        // FIX-6: Validate queue size before creating channel — make(chan T, 0) or negative is a deadlock/panic
        if Cfg.MaxQueueSize <= 0 {
                Log.Fatalf("❌ STARTUP ABORT — INVALID MAX_QUEUE_SIZE (%d): must be > 0. Set MAX_QUEUE_SIZE env var.", Cfg.MaxQueueSize)
        }
        // Fix MEDIUM: VERIFY QUEUE NO BACKPRESSURE STRATEGY — verifyQueue is bounded; callers must
        // use a non-blocking send with drop/log on overflow to avoid blocking the webhook handler.
        verifyQueue = make(chan VerifyTask, Cfg.MaxQueueSize)

        // F10: Bounded webhook goroutine pool — hard cap on concurrent request processing
        if Cfg.WebhookWorkers <= 0 {
                Log.Fatalf("❌ STARTUP ABORT — INVALID WEBHOOK_WORKERS (%d): must be > 0.", Cfg.WebhookWorkers)
        }
        webhookSem = make(chan struct{}, Cfg.WebhookWorkers)

        if Cfg.AutoKickEnabled {
                appWg.Add(1)
                go func() {
                        defer appWg.Done()
                        simpleAutoKick()
                }()
                Log.Info("✅ Auto Kick Scheduler: ACTIVE")
        } else {
                Log.Info("⏸️ Auto Kick Scheduler: DISABLED")
        }

        // Fix LOW: NO REQUEST TIMEOUT CONFIG FOR SERVER — ReadTimeout/WriteTimeout from env.
        // Fix MEDIUM: FIBER LOGGER DEFAULT — structured JSON logger instead of plain text.
        readTimeout := time.Duration(envInt("SERVER_READ_TIMEOUT_SEC", 10)) * time.Second
        writeTimeout := time.Duration(envInt("SERVER_WRITE_TIMEOUT_SEC", 10)) * time.Second
        // M-06 FIX: Tighten body limit to 512 KB. Telegram updates are max ~100 KB;
        // the default Fiber limit of 4 MB is unnecessarily permissive for a webhook.
        app := fiber.New(fiber.Config{
                DisableStartupMessage: true,
                ReadTimeout:           readTimeout,
                WriteTimeout:          writeTimeout,
                BodyLimit:             512 * 1024,
        })
        app.Use(fiberlogger.New(fiberlogger.Config{
                Format:     `{"time":"${time}","status":${status},"latency":"${latency}","ip":"${ip}","method":"${method}","path":"${path}","error":"${error}"}` + "\n",
                TimeFormat: time.RFC3339,
                TimeZone:   "UTC",
        }))
        app.Get("/", func(c *fiber.Ctx) error { return c.SendString("🚀 Maharaja Forex Bot — Online") })
        app.Get("/health", healthHandler)
        app.Post("/webhook", handleWebhook)
        // Fix LOW: NO METRICS EXPORT — basic metrics endpoint for observability.
        app.Get("/metrics", func(c *fiber.Ctx) error {
                // H-02 FIX: authenticate /metrics with its own METRICS_AUTH_TOKEN, not
                // WEBHOOK_SECRET, so metrics access cannot be used to forge webhooks.
                // Fall back to refusing all access when the token is not configured.
                if Cfg.MetricsAuthToken == "" || c.Get("X-Metrics-Token") != Cfg.MetricsAuthToken {
                        return c.SendStatus(403)
                }
                return c.JSON(fiber.Map{
                        "goroutines":      runtime.NumGoroutine(),
                        "active_workers":  activeWorkers.Load(),
                        "queue_len":       len(verifyQueue),
                        "queue_cap":       cap(verifyQueue),
                })
        })

        for i := 0; i < Cfg.WorkerCount; i++ {
                appWg.Add(1)
                go func() {
                        defer appWg.Done()
                        verificationWorker()
                }()
        }
        activeWorkers.Store(int32(Cfg.WorkerCount))

        Log.Infof("✅ Bot Started | Workers: %d | Queue: %d | Buffer: %d | Debug: %v",
                Cfg.WorkerCount, Cfg.MaxQueueSize, Cfg.QueueBufferLimit, Cfg.EnableDebugLogs)

        // Fix LOW: HARDCODED DEFAULT PORT — falls back to env DEFAULT_PORT, then "3000".
        port := os.Getenv("PORT")
        if port == "" {
                port = os.Getenv("DEFAULT_PORT")
        }
        if port == "" {
                port = "3000"
        }

        appWg.Add(1)
        go func() {
                defer appWg.Done()
                if err := app.Listen(":" + port); err != nil {
                        // Fix LOW: LOG FORMAT INCONSISTENT — descriptive context instead of generic "Function failed".
                        Log.Errorf("app.Listen failed on port %s: %v", port, err)
                }
        }()

        quit := make(chan os.Signal, 1)
        signal.Notify(quit, os.Interrupt, syscall.SIGTERM)
        <-quit

        Log.Info("🛑 Shutting down gracefully...")
        shutdownCancel()

        if err := app.ShutdownWithTimeout(10 * time.Second); err != nil {
                // Fix CRITICAL: ALERT ON SHUTDOWN ERROR — removed sendAdminAlert; log only.
                // Shutdown errors during restarts/deployments must not trigger noisy alerts.
                Log.Errorf("app.ShutdownWithTimeout failed: %v", err)
        }

        drainDone := make(chan struct{})
        go func() {
                appWg.Wait()
                close(drainDone)
        }()
        select {
        case <-drainDone:
                Log.Info("✅ All goroutines stopped cleanly")
        case <-time.After(15 * time.Second):
                Log.Warn("⚠️ Goroutine drain timeout — forcing exit")
        }

        if DB != nil {
                DB.Close()
        }
        if RDB != nil {
                RDB.Close()
        }
        Log.Info("✅ Shutdown complete.")
}

