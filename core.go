package main

import (
        "context"
        "encoding/hex"
        "fmt"
        "net/http"
        "net/url"
        "os"
        "strconv"
        "strings"
        "sync"
        "sync/atomic"
        "time"

        "github.com/jackc/pgx/v5/pgxpool"
        "github.com/redis/go-redis/v9"
        "go.uber.org/zap"
        "golang.org/x/time/rate"
)

// ============================================================
// ⚙️ AppConfig — SINGLE SOURCE OF TRUTH
// ============================================================
type AppConfig struct {
        // --- Telegram Config ---
        BotToken      string
        WebhookSecret string
        ClientName    string
        VipChannelID  string
        SSMChannelID  string
        SupportURL    string
        WhatsAppURL   string
        VideoURL      string
        AdminIDs      []int64

        // AES-256 key (32 bytes from 64-char hex ENCRYPTION_KEY env)
        EncryptionKey []byte

        // H-02 FIX: separate auth token for /metrics — must not share WEBHOOK_SECRET.
        // Configurable via METRICS_AUTH_TOKEN env var.
        MetricsAuthToken string

        // --- Rate Limiting & Queue ---
        RateLimitPerUser   int
        RateLimitWindowSec int
        MaxBatchErrors     int
        MaxQueueSize       int
        QueueBufferLimit   int
        WorkerCount        int

        // --- Alert Config ---
        AdminAlertRateSec  int
        CallbackHMACSecret string

        // --- Feature Flags ---
        EnableXM        bool
        EnableVantage   bool
        EnableExness    bool
        AutoKickEnabled bool

        // --- Broadcast ---
        BroadcastWorkers    int
        BroadcastRetryCount int
        BroadcastDelayMS    int

        // --- Webhook ---
        // F10: Max concurrent webhook goroutines — DoS protection
        WebhookWorkers int

        // --- Alert Workers ---
        // AlertWorkers is the size of the alert delivery worker pool.
        // Configurable via ALERT_WORKERS env var (default 5).
        AlertWorkers int

        // MaxBatchKickWorkers is the max concurrent executeBatchKick goroutines.
        // Configurable via MAX_BATCH_KICK_WORKERS env var (default 5).
        MaxBatchKickWorkers int

        // --- Account Validation ---
        MinAccountIDLength int
        MaxAccountIDLength int

        // --- Debug & Masking ---
        EnableDebugLogs   bool
        MaskSensitiveData bool

        // --- Callback & Security ---
        // Callback replay protection: max age in seconds before a signed callback is rejected.
        // Default 300 (5 minutes). Increase to 900 for slow networks.
        // MAX enforced: 86400. Setting > 86400 is rejected at startup.
        CallbackExpirySeconds int

        // Webhook IP filter: when enabled, only accept requests from Telegram's published IP ranges.
        // Only enable if NOT behind a proxy/load balancer that masks the source IP.
        // Telegram published ranges: 149.154.160.0/20 and 91.108.4.0/22
        WebhookIPFilterEnabled bool

        // When true, the webhook handler trusts X-Forwarded-For for IP filter checks.
        // ONLY enable this if your reverse proxy strips/overwrites X-Forwarded-For reliably.
        // If false and WEBHOOK_IP_FILTER=true, c.IP() is used (direct TCP connection IP).
        TrustedProxy bool

        // --- Database Config ---
        DBUser    string
        DBPass    string
        DBHost    string
        DBPort    string
        DBName    string
        DBMaxConn int

        // --- Redis Config ---
        RedisHost     string
        RedisPort     string
        RedisPass     string
        RedisDB       int
        RedisPoolSize int
        RedisMinIdle  int

        // --- XM Broker --- (tokens cleared to "" after seeding — Fix F3)
        XMToken       string
        XMAPIUrl      string
        XMRegLink     string
        XMPartnerCode string
        XMVideoURL    string

        // --- Vantage Broker ---
        VantageUserID          int
        VantageSecret          string // cleared after seeding (Fix F3)
        VantageAPIUrl          string
        VantageActivityAPIUrl  string
        VantageRegLink         string
        VantagePartnerCode     string
        VantageVideoURL        string

        // --- Export ---
        ExportLimit int

        // --- Exness Broker ---
        ExnessLogin       string
        ExnessPassword    string
        ExnessToken       string // cleared after seeding (Fix F3)
        ExnessRegLink     string
        ExnessPartnerCode string
        ExnessVideoURL    string

        // --- Global Rate Limiter ---
        // [CRITICAL] GLOBAL LIMITER CONFIG — replaces hardcoded rate.NewLimiter(1000,2000).
        // Configurable via GLOBAL_RATE_LIMIT (req/s) and GLOBAL_RATE_BURST env vars.
        GlobalRateLimit int
        GlobalRateBurst int

        // --- Per-IP Rate Limiter ---
        // IPRateLimitPerSec is the sustained request rate allowed per remote IP (req/s).
        // Configurable via IP_RATE_LIMIT_PER_SEC env var (default 10).
        IPRateLimitPerSec int
        // IPRateBurst is the burst capacity for the per-IP rate limiter.
        // Configurable via IP_RATE_BURST env var (default 20).
        IPRateBurst int

        // --- Callback Validation ---
        // CallbackMaxLen is the maximum byte length of an incoming callback_data string.
        // Configurable via CALLBACK_MAX_LEN env var (default 120).
        CallbackMaxLen int

        // CallbackFutureWindowSec is the max seconds a callback timestamp may be in the future.
        // Configurable via CALLBACK_FUTURE_WINDOW_SEC env var (default 60).
        CallbackFutureWindowSec int

        // TrustedProxyList is a comma-separated list of additional trusted proxy IPs/CIDRs.
        // Configurable via TRUSTED_PROXY_LIST env var.
        TrustedProxyList []string
}

// ============================================================
// GLOBAL VARS
// ============================================================
var (
        Cfg        AppConfig
        DB         *pgxpool.Pool
        RDB        *redis.Client
        HttpClient *http.Client
        Log        *zap.SugaredLogger

        verifyQueue chan VerifyTask

        // F10: Webhook concurrency semaphore — bounded goroutine pool
        webhookSem chan struct{}

        // Fix 5: Webhook pool-full alert rate limiter — prevents alert spam on sustained flood
        webhookAlertMu   sync.Mutex
        webhookAlertLast time.Time

        // Admin alert rate-limiting (in-memory, Redis-independent)
        adminAlertMu    sync.Mutex
        adminAlertTimes = map[string]time.Time{}

        // Token seed once-protection (Redis-independent)
        seedTokensDone bool
        seedTokensMu   sync.Mutex

        // Shutdown context — initialized FIRST in main(), before initDB/initRedis
        shutdownCtx    context.Context
        shutdownCancel context.CancelFunc

        // Active worker counter
        activeWorkers atomic.Int32

        // Global WaitGroup — tracks ALL goroutines
        appWg sync.WaitGroup

        // ─────────────────────────────────────────────────────────
        // Fix F1: In-memory fallback rate limiter
        // Used when Redis is unavailable — SAME limits enforced, never fail-open
        // ─────────────────────────────────────────────────────────
        localRateLimiter = map[int64]*UserRate{}
        rateMu           sync.Mutex

        // ─────────────────────────────────────────────────────────
        // Fix F3: Encrypted in-memory token cache
        // Values stored as AES-256-GCM ciphertext (identical format to Redis)
        // Fallback when Redis is unavailable — NEVER stores plaintext
        // ─────────────────────────────────────────────────────────
        tokenCache    = map[string]string{}
        tokenCacheTTLMap = map[string]time.Time{} // [HIGH] TTL per key; zero = no expiry — used by startTokenCacheCleanup()
        tokenCacheMu  sync.RWMutex

        // FIX-2: Bounded alert delivery — 5 workers drain a buffered channel.
        // sendAdminAlert() never spawns goroutines directly; it just enqueues.
        // Max goroutine count for alerts is exactly 5, regardless of alert rate.
        alertQueue = make(chan string, 100)

        // FIX-5: Bounded batch kick semaphore — configurable via MAX_BATCH_KICK_WORKERS.
        // [MEDIUM] ALERT WORKER CHANNEL INIT ORDER BUG: declared nil here;
        // must be initialised via initBatchKickSem() after loadConfig() so
        // Cfg.MaxBatchKickWorkers is populated and capacity is never 0.
        batchKickSem chan struct{}

        // PATCH 1: Global + per-IP rate limiter — anti-DoS.
        // [CRITICAL] GLOBAL LIMITER STATIC CONFIG: declared nil here;
        // must be initialised via initGlobalLimiter() after loadConfig() so
        // rate/burst come from Cfg.GlobalRateLimit / Cfg.GlobalRateBurst.
        globalLimiter *rate.Limiter

        // PATCH 5: Alert circuit-breaker counter
        alertDropped atomic.Int32

        // [HIGH] IP LIMITER MEMORY LEAK RISK: sync.Once guards that
        // startIPLimiterCleanup() is launched exactly once regardless of
        // how many call sites exist, so cleanup is always guaranteed.
        ipCleanupOnce sync.Once
)

// PATCH 1: Per-IP rate limiter map — anti-DoS; values are *ipEntry.
// Cleaned up by startIPLimiterCleanupOnce() — call from main().
var ipLimiters sync.Map

// Fix F1: Per-user rate counter with window expiry
type UserRate struct {
        Count    int
        Reset    time.Time
        LastSeen time.Time // FIX-6: tracks when this entry was last created/accessed — for oldest-first eviction
}

// ============================================================
// ⚙️ CONFIG LOADER
// ============================================================
func loadConfig() {
        Cfg.BotToken = getEnv("BOT_TOKEN", "")
        Cfg.WebhookSecret = getEnv("WEBHOOK_SECRET", "")
        Cfg.ClientName = getEnv("CLIENT_NAME", "Maharaja Forex")
        Cfg.VipChannelID = getEnv("VIP_CHANNEL_ID", "")
        Cfg.SSMChannelID = getEnv("SSM_CHANNEL_ID", "")
        Cfg.SupportURL = getEnv("SUPPORT_CHAT_URL", "")
        Cfg.WhatsAppURL = getEnv("WHATSAPP_SUPPORT_URL", "")
        Cfg.VideoURL = getEnv("TUTORIAL_VIDEO_URL", "")

        // [HIGH] ENV FALLBACK SILENT MISCONFIG: warn on every invalid ADMIN_IDS entry
        // so production misconfiguration is never hidden.
        adminsStr := getEnv("ADMIN_IDS", "")
        for _, idStr := range strings.Split(adminsStr, ",") {
                trimmed := strings.TrimSpace(idStr)
                if trimmed == "" {
                        continue
                }
                if id, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
                        Cfg.AdminIDs = append(Cfg.AdminIDs, id)
                } else {
                        Log.Warnf("⚠️ loadConfig: invalid ADMIN_IDS entry %q — skipping (must be a valid int64 Telegram user ID)", trimmed)
                }
        }

        encKeyHex := getEnv("ENCRYPTION_KEY", "")
        if encKeyHex != "" {
                decoded, err := hex.DecodeString(encKeyHex)
                if err != nil || len(decoded) != 32 {
                        Log.Fatal("❌ ENCRYPTION_KEY must be valid 64-char hex (32 bytes). Generate: openssl rand -hex 32")
                }
                Cfg.EncryptionKey = decoded
        }

        Cfg.RateLimitPerUser = envInt("RATE_LIMIT_PER_USER", 10)
        Cfg.RateLimitWindowSec = envInt("RATE_LIMIT_WINDOW", 60)
        Cfg.MaxBatchErrors = envInt("MAX_BATCH_ERRORS", 5)
        Cfg.MaxQueueSize = envInt("MAX_QUEUE_SIZE", 5000)
        Cfg.QueueBufferLimit = envInt("QUEUE_BUFFER_LIMIT", 500)
        Cfg.AdminAlertRateSec = envInt("ADMIN_ALERT_RATE_SEC", 60)
        Cfg.CallbackHMACSecret = getEnv("CALLBACK_HMAC_SECRET", "")
        Cfg.WorkerCount = envInt("WORKER_COUNT", 16)

        Cfg.EnableXM = envBool("ENABLE_XM", true)
        Cfg.EnableVantage = envBool("ENABLE_VANTAGE", true)
        Cfg.EnableExness = envBool("ENABLE_EXNESS", true)
        Cfg.AutoKickEnabled = envBool("AUTO_KICK_ENABLED", true)

        Cfg.BroadcastWorkers = envInt("BROADCAST_WORKERS", 10)
        Cfg.BroadcastRetryCount = envInt("BROADCAST_RETRY_COUNT", 2)
        Cfg.BroadcastDelayMS = envInt("BROADCAST_DELAY_MS", 40)

        // F10: Max concurrent webhook goroutines — prevents goroutine flood DoS
        Cfg.WebhookWorkers = envInt("WEBHOOK_WORKERS", 256)

        Cfg.AlertWorkers = envInt("ALERT_WORKERS", 5)
        Cfg.MaxBatchKickWorkers = envInt("MAX_BATCH_KICK_WORKERS", 5)

        Cfg.MinAccountIDLength = envInt("MIN_ACCOUNT_ID_LENGTH", 4)
        Cfg.MaxAccountIDLength = envInt("MAX_ACCOUNT_ID_LENGTH", 20)

        Cfg.EnableDebugLogs = envBool("ENABLE_DEBUG_LOGS", false)
        Cfg.MaskSensitiveData = envBool("MASK_SENSITIVE_DATA", true)
        Cfg.CallbackExpirySeconds = envInt("CALLBACK_EXPIRY_SECONDS", 300)
        Cfg.WebhookIPFilterEnabled = envBool("WEBHOOK_IP_FILTER", false)
        Cfg.TrustedProxy = envBool("TRUSTED_PROXY", false)

        Cfg.DBUser = getEnv("DB_USER", "")
        Cfg.DBPass = getEnv("DB_PASS", "")
        Cfg.DBHost = getEnv("DB_HOST", "localhost")
        Cfg.DBPort = getEnv("DB_PORT", "5432")
        Cfg.DBName = getEnv("DB_NAME", "")
        Cfg.DBMaxConn = envInt("DB_MAX_CONNS", 50)

        Cfg.RedisHost = getEnv("REDIS_HOST", "127.0.0.1")
        Cfg.RedisPort = getEnv("REDIS_PORT", "6379")
        Cfg.RedisPass = getEnv("REDIS_PASS", "")
        Cfg.RedisDB = envInt("REDIS_DB", 0)
        Cfg.RedisPoolSize = envInt("REDIS_POOL_SIZE", 100)
        Cfg.RedisMinIdle = envInt("REDIS_MIN_IDLE", 20)

        Cfg.XMToken = getEnv("XM_TOKEN", "")
        Cfg.XMAPIUrl = getEnv("XM_API_URL", "https://mypartners.xm.com/api/")
        Cfg.XMRegLink = getEnv("XM_REG_LINK", "")
        Cfg.XMPartnerCode = getEnv("XM_PARTNER_CODE", "")
        Cfg.XMVideoURL = getEnv("XM_VIDEO_URL", "")

        Cfg.VantageUserID = envInt("VANTAGE_USER_ID", 0)
        Cfg.VantageSecret = getEnv("VANTAGE_SECRET", "")
        Cfg.VantageAPIUrl = getEnv("VANTAGE_API_URL", "https://openapi.vantagemarkets.com/api/ibData/accountData")
        Cfg.VantageActivityAPIUrl = getEnv("VANTAGE_ACTIVITY_API_URL", "https://openapi.vantagemarkets.com/api/ibData/commissionData")
        Cfg.VantageRegLink = getEnv("VANTAGE_REG_LINK", "")
        Cfg.VantagePartnerCode = getEnv("VANTAGE_PARTNER_CODE", "")
        Cfg.VantageVideoURL = getEnv("VANTAGE_VIDEO_URL", "")

        Cfg.ExnessLogin = getEnv("EXNESS_LOGIN", "")
        Cfg.ExnessPassword = getEnv("EXNESS_PASSWORD", "")
        Cfg.ExnessToken = getEnv("EXNESS_TOKEN", "")
        Cfg.ExnessRegLink = getEnv("EXNESS_REG_LINK", "")
        Cfg.ExnessPartnerCode = getEnv("EXNESS_PARTNER_CODE", "")
        Cfg.ExnessVideoURL = getEnv("EXNESS_VIDEO_URL", "")

        Cfg.ExportLimit = envInt("EXPORT_LIMIT", 5000)

        // [CRITICAL] GLOBAL LIMITER CONFIG: load from env so rate/burst are not hardcoded.
        Cfg.GlobalRateLimit = envInt("GLOBAL_RATE_LIMIT", 1000)
        Cfg.GlobalRateBurst = envInt("GLOBAL_RATE_BURST", 2000)

        // Per-IP rate limiter config (referenced by getIPLimiter in security.go).
        Cfg.IPRateLimitPerSec = envInt("IP_RATE_LIMIT_PER_SEC", 10)
        Cfg.IPRateBurst = envInt("IP_RATE_BURST", 20)

        // Callback max length (referenced by validateCallbackData in security.go).
        Cfg.CallbackMaxLen = envInt("CALLBACK_MAX_LEN", 120)

        Cfg.CallbackFutureWindowSec = envInt("CALLBACK_FUTURE_WINDOW_SEC", 60)
        // H-02 FIX: dedicated metrics auth token — never shares WEBHOOK_SECRET.
        Cfg.MetricsAuthToken = getEnv("METRICS_AUTH_TOKEN", "")
        trustedProxyList := getEnv("TRUSTED_PROXY_LIST", "")
        if trustedProxyList != "" {
                for _, p := range strings.Split(trustedProxyList, ",") {
                        p = strings.TrimSpace(p)
                        if p != "" {
                                Cfg.TrustedProxyList = append(Cfg.TrustedProxyList, p)
                        }
                }
        }

        Log.Infof("✅ Config Loaded | XM=%v Vantage=%v Exness=%v | AutoKick=%v",
                Cfg.EnableXM, Cfg.EnableVantage, Cfg.EnableExness, Cfg.AutoKickEnabled)
}

// ============================================================
// ✅ STARTUP VALIDATION
// ============================================================
func validateConfig() {
        type check struct{ key, val string }
        required := []check{
                {"BOT_TOKEN", Cfg.BotToken},
                {"VIP_CHANNEL_ID", Cfg.VipChannelID},
                {"WEBHOOK_SECRET", Cfg.WebhookSecret},
                {"CALLBACK_HMAC_SECRET", Cfg.CallbackHMACSecret},
                {"ADMIN_IDS", getEnv("ADMIN_IDS", "")},
                {"DB_USER", Cfg.DBUser},
                {"DB_PASS", Cfg.DBPass},
                {"DB_NAME", Cfg.DBName},
                {"ENCRYPTION_KEY", getEnv("ENCRYPTION_KEY", "")},
        }
        var missing []string
        for _, r := range required {
                if strings.TrimSpace(r.val) == "" {
                        missing = append(missing, r.key)
                }
        }
        if len(missing) > 0 {
                Log.Fatalf("❌ STARTUP ABORT — Missing critical ENV vars: [%s]\n  Generate ENCRYPTION_KEY: openssl rand -hex 32",
                        strings.Join(missing, ", "))
        }
        if len(Cfg.AdminIDs) == 0 {
                Log.Fatal("❌ STARTUP ABORT — ADMIN_IDS must contain at least one valid Telegram user ID")
        }
        if Cfg.QueueBufferLimit <= 0 || Cfg.QueueBufferLimit >= Cfg.MaxQueueSize {
                Log.Fatalf("❌ STARTUP ABORT — QUEUE_BUFFER_LIMIT (%d) must be > 0 and < MAX_QUEUE_SIZE (%d)",
                        Cfg.QueueBufferLimit, Cfg.MaxQueueSize)
        }
        // BUG-4 FIX: MaxBatchErrors=0 causes circuit breaker to trigger on 1st message
        if Cfg.MaxBatchErrors <= 0 {
                Log.Fatalf("❌ STARTUP ABORT — MAX_BATCH_ERRORS (%d) must be > 0 (recommended: 5)", Cfg.MaxBatchErrors)
        }
        // BUG-5 FIX: WebhookWorkers=0 would make make(chan struct{}, 0) — blocking semaphore, all requests dropped
        if Cfg.WebhookWorkers <= 0 {
                Log.Fatalf("❌ STARTUP ABORT — INVALID WEBHOOK_WORKERS (%d): must be > 0. Set WEBHOOK_WORKERS env var.", Cfg.WebhookWorkers)
        }
        if Cfg.WorkerCount <= 0 {
                Log.Fatalf("❌ STARTUP ABORT — INVALID WORKER_COUNT (%d): must be > 0. Set WORKER_COUNT env var.", Cfg.WorkerCount)
        }
        if Cfg.MaxBatchKickWorkers <= 0 {
                Log.Fatalf("❌ STARTUP ABORT — INVALID MAX_BATCH_KICK_WORKERS (%d): must be > 0. Set MAX_BATCH_KICK_WORKERS env var.", Cfg.MaxBatchKickWorkers)
        }
        // FIX 5D: Enforce minimum CALLBACK_HMAC_SECRET length.
        // A secret shorter than 32 bytes provides fewer than 256 bits of entropy —
        // making offline brute-force attacks against the 32-char hex HMAC truncation feasible.
        // 32 bytes matches the security level of HMAC-SHA256.
        if len(Cfg.CallbackHMACSecret) < 32 {
                Log.Fatalf("❌ STARTUP ABORT — CALLBACK_HMAC_SECRET must be >= 32 characters (got %d).\n  Generate: openssl rand -hex 32",
                        len(Cfg.CallbackHMACSecret))
        }

        // [LOW] CALLBACK EXPIRY MAX NOT ENFORCED: enforce the documented 86400-second ceiling.
        if Cfg.CallbackExpirySeconds > 86400 {
                Log.Fatalf("❌ STARTUP ABORT — CALLBACK_EXPIRY_SECONDS (%d) exceeds maximum allowed value of 86400 (24 h). Reduce CALLBACK_EXPIRY_SECONDS.",
                        Cfg.CallbackExpirySeconds)
        }

        // [LOW] NO CONFIG VALIDATION FOR URL FIELDS: validate non-empty URL fields
        // so invalid values are caught at startup rather than at request time.
        urlFields := map[string]string{
                "SUPPORT_CHAT_URL":  Cfg.SupportURL,
                "WHATSAPP_SUPPORT_URL": Cfg.WhatsAppURL,
                "XM_API_URL":        Cfg.XMAPIUrl,
                "VANTAGE_API_URL":           Cfg.VantageAPIUrl,
                "VANTAGE_ACTIVITY_API_URL":  Cfg.VantageActivityAPIUrl,
        }
        for name, rawURL := range urlFields {
                if rawURL == "" {
                        continue
                }
                if _, err := url.ParseRequestURI(rawURL); err != nil {
                        Log.Fatalf("❌ STARTUP ABORT — Invalid URL for %s=%q: %v", name, rawURL, err)
                }
        }

        // [CRITICAL] GLOBAL LIMITER: validate values so initGlobalLimiter() never
        // creates a zero-rate or zero-burst limiter that drops all traffic silently.
        if Cfg.GlobalRateLimit <= 0 {
                Log.Fatalf("❌ STARTUP ABORT — GLOBAL_RATE_LIMIT (%d) must be > 0.", Cfg.GlobalRateLimit)
        }
        if Cfg.GlobalRateBurst <= 0 {
                Log.Fatalf("❌ STARTUP ABORT — GLOBAL_RATE_BURST (%d) must be > 0.", Cfg.GlobalRateBurst)
        }

        Log.Info("✅ All critical ENV vars validated")
}

// ============================================================
// 🔐 TOKEN MANAGEMENT
// Fix F3: Seed → encrypt → store in Redis AND in-memory cache →
//         clear plaintext from Cfg immediately.
//         Broker tokens (XM, Vantage, Exness) are NEVER readable
//         as plaintext after startup completes.
// ============================================================

func seedTokensToRedis() {
        // REPLAY PROTECTION: prevent concurrent double-seeding (race on startup)
        // Uses local mutex+flag — Redis-independent
        seedTokensMu.Lock()
        if seedTokensDone {
                seedTokensMu.Unlock()
                Log.Warn("⚠️ seedTokensToRedis: duplicate call detected — skipping")
                return
        }
        seedTokensDone = true
        seedTokensMu.Unlock()

        // Bot token — kept in Cfg.BotToken for sendCriticalAlert fallback only
        if Cfg.BotToken != "" {
                setTokenCache("bot", Cfg.BotToken)
                if err := storeEncryptedToken("bot", Cfg.BotToken, 0); err != nil {
                        Log.Errorf("⚠️ seedTokensToRedis: failed to seed bot token to Redis: %v", err)
                }
        }

        // XM token
        if Cfg.XMToken != "" {
                setTokenCache("xm", Cfg.XMToken)
                if err := storeEncryptedToken("xm", Cfg.XMToken, 0); err != nil {
                        Log.Errorf("⚠️ seedTokensToRedis: failed to seed XM token to Redis: %v", err)
                }
                Cfg.XMToken = ""
        }

        // Vantage secret
        if Cfg.VantageSecret != "" {
                setTokenCache("vantage_secret", Cfg.VantageSecret)
                if err := storeEncryptedToken("vantage_secret", Cfg.VantageSecret, 0); err != nil {
                        Log.Errorf("⚠️ seedTokensToRedis: failed to seed Vantage secret to Redis: %v", err)
                }
                Cfg.VantageSecret = ""
        }

        // Exness token — seed from ENV if present, or load from Redis, or renew
        if Cfg.ExnessToken != "" {
                setTokenCache("exness", Cfg.ExnessToken)
                if err := storeEncryptedToken("exness", Cfg.ExnessToken, 24*time.Hour); err != nil {
                        Log.Errorf("⚠️ seedTokensToRedis: failed to seed Exness token to Redis: %v", err)
                }
                Cfg.ExnessToken = ""
        } else if !isRedisAvailable() {
                // [MEDIUM] REDIS NIL HANDLING INCONSISTENT: use isRedisAvailable() for consistent nil guard.
                Log.Warn("⚠️ seedTokensToRedis: Redis unavailable — EXNESS_TOKEN not in ENV, fetching fresh from API")
                renewExnessToken()
        } else {
                ctx, cancel := context.WithTimeout(shutdownCtx, 3*time.Second) // Fix F5
                existing, err := RDB.Get(ctx, "token:exness").Result()
                cancel()
                if err != nil || existing == "" {
                        Log.Warn("⚠️ seedTokensToRedis: EXNESS_TOKEN not in ENV/Redis — fetching fresh from API")
                        renewExnessToken()
                } else if _, decErr := decryptValue(existing); decErr != nil {
                        // Legacy plaintext or corrupted — renew and re-encrypt
                        Log.Warn("⚠️ seedTokensToRedis: Exness Redis token not AES-encrypted (migration) — renewing")
                        renewExnessToken()
                } else {
                        // Valid encrypted value in Redis — mirror into cache
                        tokenCacheMu.Lock()
                        tokenCache["exness"] = existing
                        tokenCacheMu.Unlock()
                }
        }

        // F2: Encrypt Exness login/password credentials and clear from Cfg.
        // renewExnessToken() reads these from the encrypted cache — never from Cfg.
        if Cfg.ExnessLogin != "" {
                setTokenCache("exness_login", Cfg.ExnessLogin)
                if err := storeEncryptedToken("exness_login", Cfg.ExnessLogin, 0); err != nil {
                        Log.Errorf("⚠️ seedTokensToRedis: failed to seed Exness login to Redis: %v", err)
                }
                Cfg.ExnessLogin = ""
        }
        if Cfg.ExnessPassword != "" {
                setTokenCache("exness_password", Cfg.ExnessPassword)
                if err := storeEncryptedToken("exness_password", Cfg.ExnessPassword, 0); err != nil {
                        Log.Errorf("⚠️ seedTokensToRedis: failed to seed Exness password to Redis: %v", err)
                }
                Cfg.ExnessPassword = ""
        }

        Log.Info("✅ All tokens seeded (AES-256 encrypted). Plaintext broker tokens + credentials cleared from memory.")
}

func initDB() {
        if Cfg.DBUser == "" || Cfg.DBPass == "" || Cfg.DBName == "" {
                sendCriticalAlert("❌ DB startup failed: DB_USER, DB_PASS, or DB_NAME missing!")
                Log.Fatal("❌ STARTUP ABORT: DB credentials required")
        }
        dsn := fmt.Sprintf("postgres://%s:%s@%s:%s/%s",
                Cfg.DBUser, Cfg.DBPass, Cfg.DBHost, Cfg.DBPort, Cfg.DBName)
        config, err := pgxpool.ParseConfig(dsn)
        if err != nil {
                sendCriticalAlert(fmt.Sprintf("❌ DB config parse error: %v", err))
                Log.Fatal("DB Config Error:", err)
        }
        config.MaxConns = int32(Cfg.DBMaxConn)
        // shutdownCtx is initialised before initDB() is called (Fix F5)
        DB, err = pgxpool.NewWithConfig(shutdownCtx, config)
        if err != nil {
                sendCriticalAlert(fmt.Sprintf("❌ DB CONNECTION FAILED: %v", err))
                Log.Fatal("❌ DB Connection FAILED:", err)
        }
        // [MEDIUM] DB PASSWORD EXPOSURE WINDOW: clear DB password from memory
        // immediately after pool creation to minimise the exposure window.
        Cfg.DBPass = ""
        sqlSchema := `
        CREATE TABLE IF NOT EXISTS users (
                tg_id BIGINT PRIMARY KEY, first_name TEXT, username TEXT,
                status TEXT DEFAULT 'active', join_date TIMESTAMP DEFAULT NOW(),
                notify BOOLEAN DEFAULT TRUE, language VARCHAR(5) DEFAULT 'hi'
        );
        CREATE TABLE IF NOT EXISTS verifications (
                acc_id TEXT PRIMARY KEY, tg_id BIGINT, broker TEXT,
                invite_link TEXT, is_used BOOLEAN DEFAULT FALSE,
                verified_at TIMESTAMP, last_trade_date TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS support (
                id SERIAL PRIMARY KEY, user_id BIGINT, username TEXT,
                message TEXT, created_at TIMESTAMP DEFAULT NOW()
        );`
        if _, err := DB.Exec(shutdownCtx, sqlSchema); err != nil { // Fix F5
                Log.Errorf("DB exec error applying schema: %v", err)
                return
        }
        if _, err := DB.Exec(shutdownCtx, `ALTER TABLE users ADD COLUMN IF NOT EXISTS first_name TEXT;`); err != nil {
                Log.Errorf("DB exec error altering users table: %v", err)
                return
        }
        if _, err := DB.Exec(shutdownCtx, `ALTER TABLE verifications ADD COLUMN IF NOT EXISTS last_trade_date TIMESTAMP;`); err != nil {
                Log.Errorf("DB exec error altering verifications table: %v", err)
                return
        }
        if _, err := DB.Exec(shutdownCtx, `
                CREATE INDEX IF NOT EXISTS idx_verif_tg  ON verifications(tg_id);
                CREATE INDEX IF NOT EXISTS idx_verif_acc ON verifications(acc_id);`); err != nil {
                Log.Errorf("DB exec error creating indexes: %v", err)
                return
        }
        Log.Info("✅ DB Connected & Schema Ready")
}

func initRedis() {
        addr := fmt.Sprintf("%s:%s", Cfg.RedisHost, Cfg.RedisPort)
        RDB = redis.NewClient(&redis.Options{
                Network:      "tcp",
                Addr:         addr,
                Password:     Cfg.RedisPass,
                DB:           Cfg.RedisDB,
                PoolSize:     Cfg.RedisPoolSize,
                MinIdleConns: Cfg.RedisMinIdle,
        })
        ctx, cancel := context.WithTimeout(shutdownCtx, 5*time.Second) // Fix F5
        defer cancel()
        if err := RDB.Ping(ctx).Err(); err != nil {
                sendCriticalAlert(fmt.Sprintf("❌ REDIS FAILED: %s — %v", addr, err))
                Log.Fatalf("❌ Redis FAILED: %v", err)
        }
        Log.Infof("✅ Redis Connected: %s DB:%d", addr, Cfg.RedisDB)
}

// ============================================================
// UTILITY HELPERS — only called during loadConfig()
// ============================================================
func getEnv(key, def string) string {
        if v := os.Getenv(key); v != "" {
                return v
        }
        return def
}

func envInt(key string, def int) int {
        if v := os.Getenv(key); v != "" {
                if i, err := strconv.Atoi(v); err == nil {
                        return i
                }
                Log.Warnf("⚠️ Invalid value for %s=%q — using default %d", key, v, def)
        }
        return def
}

func envBool(key string, def bool) bool {
        if v := os.Getenv(key); v != "" {
                switch strings.ToLower(v) {
                case "true", "1", "yes":
                        return true
                case "false", "0", "no":
                        return false
                default:
                        Log.Warnf("⚠️ Invalid value for %s=%q — using default %v", key, v, def)
                }
        }
        return def
}

// ============================================================
// TELEGRAM API PAYLOAD STRUCTS
// Replaces map[string]interface{} marshaling — zero heap alloc
// for map headers, typed fields, no string key copies.
// ============================================================

// TGSendMessage is the payload for sendMessage / sendHTMLMessage.
type TGSendMessage struct {
        ChatID      int64       `json:"chat_id"`
        Text        string      `json:"text"`
        ParseMode   string      `json:"parse_mode,omitempty"`
        ReplyMarkup interface{} `json:"reply_markup,omitempty"`
}

// TGEditMessage is the payload for editMessageText.
type TGEditMessage struct {
        ChatID      int64       `json:"chat_id"`
        MessageID   int         `json:"message_id"`
        Text        string      `json:"text"`
        ParseMode   string      `json:"parse_mode,omitempty"`
        ReplyMarkup interface{} `json:"reply_markup,omitempty"`
}

// TGAnswerCallback is the payload for answerCallbackQuery.
type TGAnswerCallback struct {
        CallbackQueryID string `json:"callback_query_id"`
}

// TGChatAction is the payload for sendChatAction.
type TGChatAction struct {
        ChatID int64  `json:"chat_id"`
        Action string `json:"action"`
}

// TGCreateInviteLink is the payload for createChatInviteLink.
// ChatID is string because Cfg.VipChannelID / Cfg.SSMChannelID are strings.
type TGCreateInviteLink struct {
        ChatID      string `json:"chat_id"`
        MemberLimit int    `json:"member_limit"`
}

// TGCopyMessage is the payload for copyMessage (broadcast).
type TGCopyMessage struct {
        ChatID     int64 `json:"chat_id"`
        FromChatID int64 `json:"from_chat_id"`
        MessageID  int   `json:"message_id"`
}

// TGBanMember is the payload for banChatMember / unbanChatMember.
// ChatID is string because Cfg.VipChannelID is a string.
type TGBanMember struct {
        ChatID string `json:"chat_id"`
        UserID int64  `json:"user_id"`
}

// Button represents a single Telegram inline keyboard button.
// Replaces map[string]string{"text": …, "callback_data": …} — typed, zero heap alloc for map headers.
type Button struct {
        Text         string `json:"text"`
        CallbackData string `json:"callback_data,omitempty"`
        URL          string `json:"url,omitempty"`
}

// InlineKeyboard is the typed reply_markup wrapper for Telegram inline keyboards.
// Replaces all map[string]interface{}{"inline_keyboard": …} usage — zero heap alloc
// for map headers, typed fields, no string key copies at marshal time.
type InlineKeyboard struct {
        InlineKeyboard [][]Button `json:"inline_keyboard"`
}

// ============================================================
// BROKER API PAYLOAD STRUCTS
// ============================================================

// VantageCheckPayload is the Vantage broker API payload for account verification.
type VantageCheckPayload struct {
        UserID    int    `json:"userId"`
        Secret    string `json:"secret"`
        StartTime string `json:"startTime"`
        EndTime   string `json:"endTime"`
}

// VantageActivityPayload is the Vantage broker API payload for activity checks.
type VantageActivityPayload struct {
        UserID int    `json:"userId"`
        Secret string `json:"secret"`
}

// ExnessAuthPayload is the Exness affiliate login payload for token renewal.
type ExnessAuthPayload struct {
        Login    string `json:"login"`
        Password string `json:"password"`
}

// ============================================================
// IP LIMITER ENTRY — tracks rate limiter + last-seen time.
// lastSeen is updated atomically on every request so the periodic
// cleanup goroutine can evict entries that have been idle > 15 min.
// ============================================================
type ipEntry struct {
        limiter  *rate.Limiter
        lastSeen atomic.Int64 // Unix nanoseconds; updated on every Allow() call
}

// ============================================================
// BOT TOKEN CACHE — avoids Redis round-trip + decrypt on every
// Telegram API call. Reads directly from the in-memory encrypted
// tokenCache (populated at startup by seedTokensToRedis).
// No plaintext is persisted — decryptValue is called per-access,
// reusing the cached AES-GCM instance (negligible CPU cost).
// Falls back to getBotToken() (Redis + Cfg.BotToken) on cache miss.
// ============================================================
func getBotTokenCached() string {
        tokenCacheMu.RLock()
        enc, ok := tokenCache["bot"]
        tokenCacheMu.RUnlock()
        if ok && enc != "" {
                if plain, err := decryptValue(enc); err == nil && plain != "" {
                        return plain
                }
        }
        // Fallback: full lookup through Redis and Cfg.BotToken.
        return getBotToken()
}

// ============================================================
// SHARED DOMAIN TYPES — single source of truth (FIX 8)
// These were previously duplicated in workers.go — removed from there.
// ============================================================

type InactiveUser struct {
        TgID          int64  `json:"tg_id"`
        AccID         string `json:"acc_id"`
        Broker        string `json:"broker"`
        FirstName     string `json:"first_name"`
        Username      string `json:"username"`
        LastTradeDate string `json:"last_trade_date"`
        Reason        string `json:"reason"`
}

type BroadcastAudience string

const (
        AudienceAll       BroadcastAudience = "all"
        AudienceXM        BroadcastAudience = "xm"
        AudienceVantage   BroadcastAudience = "vantage"
        AudienceExness    BroadcastAudience = "exness"
        AudienceVIPActive BroadcastAudience = "vip_active"
)

// ============================================================
// LOCAL RATE LIMITER CLEANUP — evicts idle entries from
// localRateLimiter to prevent unbounded memory growth.
// Call as: go startLocalRateLimiterCleanup() from main().
// ============================================================
func startLocalRateLimiterCleanup() {
        ticker := time.NewTicker(10 * time.Minute)
        for {
                select {
                case <-shutdownCtx.Done():
                        ticker.Stop()
                        return
                case <-ticker.C:
                        cutoff := time.Now().Add(-15 * time.Minute)
                        rateMu.Lock()
                        for uid, ur := range localRateLimiter {
                                if ur.LastSeen.Before(cutoff) {
                                        delete(localRateLimiter, uid)
                                }
                        }
                        rateMu.Unlock()
                }
        }
}

// ============================================================
// ALERT THROTTLE CLEANUP — evicts stale entries from alertThrottleAt
// to prevent the map from growing unboundedly under sustained alert storms.
// [MEDIUM] ISSUE-13: Call as: go startAlertThrottleCleanup() from main().
// ============================================================
func startAlertThrottleCleanup() {
        ticker := time.NewTicker(10 * time.Minute)
        for {
                select {
                case <-shutdownCtx.Done():
                        ticker.Stop()
                        return
                case <-ticker.C:
                        cutoff := time.Now().Add(-alertThrottleDuration * 2)
                        alertThrottleMu.Lock()
                        for key, t := range alertThrottleAt {
                                if t.Before(cutoff) {
                                        delete(alertThrottleAt, key)
                                }
                        }
                        alertThrottleMu.Unlock()
                }
        }
}

// ============================================================
// [CRITICAL] GLOBAL LIMITER — CONFIG-BASED INIT
// initGlobalLimiter MUST be called after loadConfig() so that
// Cfg.GlobalRateLimit and Cfg.GlobalRateBurst are populated.
// ============================================================
func initGlobalLimiter() {
        globalLimiter = rate.NewLimiter(rate.Limit(Cfg.GlobalRateLimit), Cfg.GlobalRateBurst)
        Log.Infof("✅ initGlobalLimiter: rate=%d/s burst=%d", Cfg.GlobalRateLimit, Cfg.GlobalRateBurst)
}

// ============================================================
// [MEDIUM] BATCH KICK SEMAPHORE — POST-CONFIG INIT
// initBatchKickSem MUST be called after loadConfig() so that
// Cfg.MaxBatchKickWorkers is populated and capacity is never 0.
// ============================================================
func initBatchKickSem() {
        batchKickSem = make(chan struct{}, Cfg.MaxBatchKickWorkers)
        Log.Infof("✅ initBatchKickSem: capacity=%d", Cfg.MaxBatchKickWorkers)
}

// ============================================================
// [CRITICAL] ALERT QUEUE DROP — RELIABLE ENQUEUE WITH RETRY
// enqueueAlert attempts to deliver msg to alertQueue up to 3 times
// with a 15 ms backoff between attempts (non-blocking retry).
// Only increments alertDropped if all attempts are exhausted, so
// startAlertDropMonitor() can surface the event in logs.
// sendAdminAlert() MUST call enqueueAlert() instead of writing to
// alertQueue directly to benefit from this retry guarantee.
// ============================================================
func enqueueAlert(msg string) {
        for i := 0; i < 3; i++ {
                select {
                case alertQueue <- msg:
                        return
                default:
                }
                if i < 2 {
                        select {
                        case <-time.After(15 * time.Millisecond):
                        case <-shutdownCtx.Done():
                                alertDropped.Add(1)
                                return
                        }
                }
        }
        alertDropped.Add(1)
}

// ============================================================
// [CRITICAL] ALERT QUEUE DROP MONITOR
// startAlertDropMonitor periodically checks alertDropped and
// logs a warning so dropped alerts are never silently lost.
// Call as: go startAlertDropMonitor() from main().
// ============================================================
func startAlertDropMonitor() {
        ticker := time.NewTicker(1 * time.Minute)
        for {
                select {
                case <-shutdownCtx.Done():
                        ticker.Stop()
                        return
                case <-ticker.C:
                        dropped := alertDropped.Swap(0)
                        if dropped > 0 {
                                Log.Warnf("⚠️ startAlertDropMonitor: %d admin alert(s) dropped in last 1 min — alertQueue full (capacity=%d). Consider increasing ALERT_WORKERS or queue size.",
                                        dropped, cap(alertQueue))
                        }
                }
        }
}

// ============================================================
// [HIGH] ALERT RATE LIMIT MAP CLEANUP
// startAdminAlertCleanup evicts stale keys from adminAlertTimes
// to prevent unbounded map growth over long uptimes.
// Call as: go startAdminAlertCleanup() from main().
// ============================================================
func startAdminAlertCleanup() {
        ticker := time.NewTicker(10 * time.Minute)
        for {
                select {
                case <-shutdownCtx.Done():
                        ticker.Stop()
                        return
                case <-ticker.C:
                        // Evict entries older than 2× the alert rate window.
                        cutoff := time.Now().Add(-time.Duration(Cfg.AdminAlertRateSec*2) * time.Second)
                        adminAlertMu.Lock()
                        for k, t := range adminAlertTimes {
                                if t.Before(cutoff) {
                                        delete(adminAlertTimes, k)
                                }
                        }
                        adminAlertMu.Unlock()
                }
        }
}

// ============================================================
// [HIGH] TOKEN CACHE TTL CLEANUP
// startTokenCacheCleanup evicts expired entries from tokenCache
// using tokenCacheTTLMap metadata so the map cannot grow unboundedly.
// Entries with a zero TTL (e.g. long-lived broker tokens) are kept.
// Call as: go startTokenCacheCleanup() from main().
// ============================================================
func startTokenCacheCleanup() {
        ticker := time.NewTicker(10 * time.Minute)
        for {
                select {
                case <-shutdownCtx.Done():
                        ticker.Stop()
                        return
                case <-ticker.C:
                        now := time.Now()
                        tokenCacheMu.Lock()
                        for k, exp := range tokenCacheTTLMap {
                                if !exp.IsZero() && now.After(exp) {
                                        delete(tokenCache, k)
                                        delete(tokenCacheTTLMap, k)
                                }
                        }
                        tokenCacheMu.Unlock()
                }
        }
}

// ============================================================
// [HIGH] IP LIMITER CLEANUP — GUARANTEED START
// startIPLimiterCleanupOnce uses sync.Once so the cleanup
// goroutine is launched exactly once regardless of call-site count.
// Call from main() instead of calling startIPLimiterCleanup() directly.
// ============================================================
func startIPLimiterCleanupOnce() {
        ipCleanupOnce.Do(func() {
                appWg.Add(1)
                go func() { defer appWg.Done(); startIPLimiterCleanup() }()
        })
}

// ============================================================
// [MEDIUM] REDIS NIL GUARD — CONSISTENT HELPER
// isRedisAvailable returns true only when RDB is initialised.
// Use this instead of inline RDB != nil checks everywhere.
// ============================================================
func isRedisAvailable() bool {
        return RDB != nil
}


