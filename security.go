package main

import (
        "bytes"
        "context"
        "crypto/aes"
        "crypto/cipher"
        "crypto/hmac"
        cryptorand "crypto/rand"
        "crypto/sha256"
        "encoding/base64"
        "encoding/hex"
        "encoding/json"
        "errors"
        "fmt"
        "io"
        "math/rand" // non-crypto: used only for retry jitter (see doRequestWithRetry)
        "net"
        "net/http"
        "sort"
        "strconv"
        "strings"
        "sync"
        "sync/atomic"
        "time"
        "unicode"

        "github.com/gofiber/fiber/v2"
        "github.com/redis/go-redis/v9"
        "golang.org/x/time/rate"
)

// ============================================================
// Fix LOW: NO METRICS FOR SECURITY EVENTS — atomic counters
// ============================================================
var (
        secMetricHMACFailures    atomic.Int64
        secMetricReplayBlocks    atomic.Int64
        secMetricRateLimitBlocks atomic.Int64
        secMetricIPBlocks        atomic.Int64
)

// ============================================================
// Fix CRITICAL: TOKEN RETRIEVAL ALERT FLOOD — per-failure-type throttle.
// Prevents a Redis outage from firing one alert per request per key.
// ============================================================
var tokenAlertThrottle sync.Map // map[string]time.Time — category → last alert sent

const tokenAlertThrottleTTL = 1 * time.Minute

func sendThrottledTokenAlert(category, msg string) {
        if val, loaded := tokenAlertThrottle.Load(category); loaded {
                if t, ok := val.(time.Time); ok && time.Since(t) < tokenAlertThrottleTTL {
                        return
                }
        }
        tokenAlertThrottle.Store(category, time.Now())
        sendAdminAlert(msg)
}

// ============================================================
// Fix HIGH: REDIS FAILURE ALERT SPAM (RATE LIMITER) — per-category throttle.
// ============================================================
var rateLimitAlertThrottle sync.Map // map[string]time.Time

const rateLimitAlertThrottleTTL = 1 * time.Minute

func sendThrottledRateLimitAlert(category, msg string) {
        if val, loaded := rateLimitAlertThrottle.Load(category); loaded {
                if t, ok := val.(time.Time); ok && time.Since(t) < rateLimitAlertThrottleTTL {
                        return
                }
        }
        rateLimitAlertThrottle.Store(category, time.Now())
        sendAdminAlert(msg)
}

// ============================================================
// Fix CRITICAL: FAIL-CLOSED = SYSTEM LOCK RISK — local replay cache fallback.
// When RDB is nil, use an in-memory sync.Map for replay detection instead of
// blocking ALL callbacks. Partial fail-open: first use of a key is allowed.
// ============================================================
var localReplayCache sync.Map // map[string]time.Time — key → expiry

// startLocalReplayCacheCleanup sweeps expired entries from localReplayCache
// every 5 minutes to prevent unbounded memory growth when Redis is unavailable.
// C-02 FIX: without eviction the sync.Map grows indefinitely during Redis outages.
// Must be launched via appWg in main() so graceful shutdown is honoured.
func startLocalReplayCacheCleanup() {
        ticker := time.NewTicker(5 * time.Minute)
        for {
                select {
                case <-shutdownCtx.Done():
                        ticker.Stop()
                        return
                case <-ticker.C:
                        now := time.Now()
                        localReplayCache.Range(func(k, v interface{}) bool {
                                if exp, ok := v.(time.Time); ok && now.After(exp) {
                                        localReplayCache.Delete(k)
                                }
                                return true
                        })
                }
        }
}

// boundedCallbackExpiry returns CallbackExpirySeconds clamped to [60, 86400].
// Fix MEDIUM: REPLAY KEY TTL DEPENDENT — enforce min/max bounds on misconfigured values.
func boundedCallbackExpiry() int64 {
        const minExpiry = 60    // 1 minute minimum
        const maxExpiry = 86400 // 24 hours maximum
        s := int64(Cfg.CallbackExpirySeconds)
        if s < minExpiry {
                s = minExpiry
        }
        if s > maxExpiry {
                s = maxExpiry
        }
        return s
}

// ============================================================
// Fix LOW: CALLBACK PREFIX LIST STATIC — named constants for maintainability.
// ============================================================
const (
        cbPrefixVerify     = "verify_"
        cbPrefixReveal     = "reveal_"
        cbPrefixAd         = "ad_"
        cbPrefixIB         = "ib_"
        cbPrefixBrd        = "brd_"
        cbPrefixP          = "p_"
        cbPrefixInfo       = "info_"
        cbPrefixSetLang    = "setlang_"
        cbPrefixLangSwitch = "lang_switch_"
        cbPrefixKick       = "kick_"
)

// Fix MEDIUM: TOKEN CACHE MEMORY RISK — hard cap enforced in setTokenCache.
const tokenCacheHardCap = 1000

// ============================================================
// PATCH 1: Per-IP rate limiter — anti-DoS
// ============================================================
// getIPLimiter returns (or creates) the per-IP rate limiter.
// It updates lastSeen atomically on every call so the cleanup
// goroutine can evict entries idle for > 15 minutes.
func getIPLimiter(ip string) *rate.Limiter {
        now := time.Now().UnixNano()
        if val, ok := ipLimiters.Load(ip); ok {
                e := val.(*ipEntry)
                e.lastSeen.Store(now)
                return e.limiter
        }
        // Fix HIGH: IP LIMITER STATIC CONFIG — rate and burst from Cfg, with safe defaults.
        ipRatePerSec := rate.Limit(10)
        if Cfg.IPRateLimitPerSec > 0 {
                ipRatePerSec = rate.Limit(Cfg.IPRateLimitPerSec)
        }
        ipBurst := 20
        if Cfg.IPRateBurst > 0 {
                ipBurst = Cfg.IPRateBurst
        }
        e := &ipEntry{limiter: rate.NewLimiter(ipRatePerSec, ipBurst)}
        e.lastSeen.Store(now)
        // LoadOrStore is safe under concurrent creation — only one entry wins.
        actual, _ := ipLimiters.LoadOrStore(ip, e)
        return actual.(*ipEntry).limiter
}

// startIPLimiterCleanup launches a background goroutine that evicts
// ipLimiters entries that have been idle for more than 15 minutes.
// Runs every 5 minutes; respects graceful shutdown via shutdownCtx.
func startIPLimiterCleanup() {
        go func() {
                t := time.NewTicker(5 * time.Minute)
                defer t.Stop()
                for {
                        select {
                        case <-t.C:
                                threshold := time.Now().Add(-15 * time.Minute).UnixNano()
                                ipLimiters.Range(func(key, val interface{}) bool {
                                        if val.(*ipEntry).lastSeen.Load() < threshold {
                                                ipLimiters.Delete(key)
                                        }
                                        return true
                                })
                        case <-shutdownCtx.Done():
                                return
                        }
                }
        }()
}

// ============================================================
// 🔐 TELEGRAM IP VALIDATION — webhook source defence-in-depth
// Telegram published webhook source ranges:
//   149.154.160.0/20 and 91.108.4.0/22
// Only used when WEBHOOK_IP_FILTER=true.
// ============================================================
var (
        telegramIPNets   []*net.IPNet
        telegramCIDROnce sync.Once
)

func initTelegramIPNets() {
        telegramCIDROnce.Do(func() {
                for _, cidr := range []string{
                        "149.154.160.0/20",
                        "91.108.4.0/22",
                } {
                        _, ipNet, err := net.ParseCIDR(cidr)
                        if err != nil {
                                Log.Errorf("net.ParseCIDR error for CIDR %s: %v", cidr, err)
                                if shouldSendAlert("cidr_parse") {
                                        sendAdminAlert(fmt.Sprintf("⚠️ *net.ParseCIDR Error* (initTelegramIPNets CIDR=%s): %v", cidr, err))
                                }
                                continue
                        }
                        telegramIPNets = append(telegramIPNets, ipNet)
                }
        })
}

// isTelegramIP returns true when ipStr is within Telegram's documented IP ranges.
// Strips port suffix before parsing (in case the address includes a port).
func isTelegramIP(ipStr string) bool {
        initTelegramIPNets()
        host := ipStr
        if h, _, err := net.SplitHostPort(ipStr); err == nil {
                host = h
        }
        ip := net.ParseIP(host)
        if ip == nil {
                return false
        }
        for _, ipNet := range telegramIPNets {
                if ipNet.Contains(ip) {
                        return true
                }
        }
        return false
}

// ============================================================
// Fix F8: STRICT CALLBACK VALIDATION — prefix + length + charset + structure
// validateCallbackData is the FIRST gate: cheap checks only.
// validateCallbackStructure is the SECOND gate: per-type semantic check.
// ANY callback failing either gate is silently dropped.
// ============================================================

// Fix LOW: CALLBACK PREFIX LIST STATIC — use named constants.
var allowedCallbackPrefixes = []string{
        cbPrefixVerify, cbPrefixReveal, cbPrefixAd, cbPrefixIB, cbPrefixBrd,
        cbPrefixP, cbPrefixInfo, cbPrefixSetLang, cbPrefixLangSwitch, cbPrefixKick,
}

// allowedAdCallbacks and allowedPCallbacks are package-level to avoid
// allocating a new map on every callback validation (hot path).
var allowedAdCallbacks = map[string]bool{
        "panel": true, "stats": true, "users": true,
        "search": true, "export": true, "switch_user": true, "brd": true,
}

var allowedPCallbacks = map[string]bool{
        "home": true, "acc": true, "brokers": true, "sup": true,
        "logout": true, "switch_admin": true,
}

// safeCallbackRune returns true if rune is in the allowed charset.
// Allowed: letters, digits, underscore, hyphen, dot (for HMAC hex).
func safeCallbackRune(r rune) bool {
        return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-' || r == '.'
}

// validateCallbackData enforces length, charset, prefix, and per-type structure.
func validateCallbackData(data string) bool {
        // Gate 1: length — Fix MEDIUM: CALLBACK LENGTH LIMIT HARD-CODED — use Cfg with fallback.
        maxLen := Cfg.CallbackMaxLen
        if maxLen <= 0 {
                maxLen = 120
        }
        if len(data) == 0 || len(data) > maxLen {
                return false
        }
        // Gate 2: charset — reject anything outside safe alphabet before any parsing
        for _, r := range data {
                if !safeCallbackRune(r) {
                        return false
                }
        }
        // Gate 3: prefix whitelist + structure
        for _, prefix := range allowedCallbackPrefixes {
                if strings.HasPrefix(data, prefix) {
                        return validateCallbackStructure(prefix, data)
                }
        }
        return false
}

// validateCallbackStructure enforces the semantic shape of each callback type.
// Rules per type are documented inline.
func validateCallbackStructure(prefix, data string) bool {
        payload := strings.TrimPrefix(data, prefix) // everything after the prefix

        switch prefix {
        case cbPrefixVerify:
                // verify_<broker> — broker must be one of the known values
                return payload == "xm" || payload == "vantage" || payload == "exness"

        case cbPrefixReveal:
                // reveal_<signedPayload> — payload must be non-empty; HMAC verifyCallback does the rest
                return len(payload) >= 4

        case cbPrefixAd:
                // ad_<action> — fixed set of allowed admin actions
                return allowedAdCallbacks[payload]

        case cbPrefixIB:
                // ib_<action> or ib_page_<n> or ib_kickbroker_<broker> or ib_confirm_broker_<broker>
                if payload == "kickall" || payload == "brokerwise" || payload == "fulllist" || payload == "cancel" ||
                        payload == "confirm_all" {
                        return true
                }
                if strings.HasPrefix(payload, "page_") {
                        _, err := strconv.Atoi(strings.TrimPrefix(payload, "page_"))
                        if err != nil {
                                // Fix HIGH: CALLBACK VALIDATION LOG SPAM — downgrade to Warn; attacker input must not flood error logs.
                                // Fix LOW: LOG FORMAT INCONSISTENT — descriptive context.
                                Log.Warnf("validateCallbackStructure: ib_ page parse error: %v", err)
                                return false
                        }
                        return true
                }
                if strings.HasPrefix(payload, "kickbroker_") {
                        b := strings.TrimPrefix(payload, "kickbroker_")
                        return b == "xm" || b == "vantage" || b == "exness"
                }
                if strings.HasPrefix(payload, "confirm_broker_") {
                        b := strings.TrimPrefix(payload, "confirm_broker_")
                        return b == "xm" || b == "vantage" || b == "exness"
                }
                return false

        case cbPrefixBrd:
                // brd_audience_<target>
                if strings.HasPrefix(payload, "audience_") {
                        a := strings.TrimPrefix(payload, "audience_")
                        return a == "all" || a == "xm" || a == "vantage" || a == "exness" || a == "vip_active"
                }
                return false

        case cbPrefixP:
                // p_<action> — fixed user-panel actions
                return allowedPCallbacks[payload]

        case cbPrefixInfo:
                // info_<type>
                return payload == "terms" || payload == "privacy" || payload == "faq"

        case cbPrefixSetLang:
                // setlang_<lang>_<infoType>
                parts := strings.SplitN(payload, "_", 2)
                if len(parts) != 2 {
                        return false
                }
                langOK := parts[0] == "hi" || parts[0] == "en"
                typeOK := parts[1] == "terms" || parts[1] == "privacy" || parts[1] == "faq"
                return langOK && typeOK

        case cbPrefixLangSwitch:
                // lang_switch_<infoType>
                return payload == "terms" || payload == "privacy" || payload == "faq"

        case cbPrefixKick:
                // kick_yes_<tgID>_<accID> or kick_no_<tgID>_<accID>
                if strings.HasPrefix(payload, "yes_") || strings.HasPrefix(payload, "no_") {
                        rest := payload[4:] // strip "yes_" or "no_"
                        idx := strings.Index(rest, "_")
                        if idx < 1 {
                                return false
                        }
                        _, err := strconv.ParseInt(rest[:idx], 10, 64)
                        accPart := rest[idx+1:]
                        if err != nil {
                                // Fix HIGH: CALLBACK VALIDATION LOG SPAM — downgrade to Warn.
                                // Fix LOW: LOG FORMAT INCONSISTENT — descriptive context.
                                Log.Warnf("validateCallbackStructure: kick_ tgID parse error: %v", err)
                                return false
                        }
                        return len(accPart) >= 1
                }
                return false
        }
        return false
}

// ============================================================
// AES-256-GCM ENCRYPTION
// encryptValue / decryptValue — both ends of every token operation.
// Random nonce per call → no deterministic ciphertext in Redis.
// NEVER log plaintext output of decryptValue.
// BUG-8 FIX: GCM instance cached at package level after first use.
// Creating a new AES block cipher on every call was O(n) crypto setup
// per token operation under load. The key is immutable after loadConfig.
// ============================================================

var (
        aesGCM    cipher.AEAD
        aesGCMMu  sync.Once
        aesGCMErr error
)

// initAESGCM initialises the cached GCM instance (idempotent via sync.Once).
func initAESGCM() (cipher.AEAD, error) {
        aesGCMMu.Do(func() {
                if len(Cfg.EncryptionKey) != 32 {
                        aesGCMErr = fmt.Errorf("encryption key not initialised (need 32 bytes)")
                        return
                }
                block, err := aes.NewCipher(Cfg.EncryptionKey)
                if err != nil {
                        aesGCMErr = fmt.Errorf("aes.NewCipher: %w", err)
                        return
                }
                aesGCM, aesGCMErr = cipher.NewGCM(block)
        })
        return aesGCM, aesGCMErr
}

func encryptValue(plaintext string) (string, error) {
        gcm, err := initAESGCM()
        if err != nil {
                // Fix MEDIUM: AES GCM INIT SINGLETON ERROR SILENT — fatal on permanent init failure.
                // Fix HIGH: ALERT OVER-TRIGGERED — removed sendAdminAlert; this is a startup config error, Log.Fatalf is correct.
                Log.Fatalf("encryptValue: initAESGCM failed (unrecoverable — check ENCRYPTION_KEY): %v", err)
                return "", err
        }
        nonce := make([]byte, gcm.NonceSize())
        if _, err := io.ReadFull(cryptorand.Reader, nonce); err != nil {
                return "", fmt.Errorf("nonce gen: %w", err)
        }
        return base64.StdEncoding.EncodeToString(gcm.Seal(nonce, nonce, []byte(plaintext), nil)), nil
}

func decryptValue(encoded string) (string, error) {
        gcm, err := initAESGCM()
        if err != nil {
                // Fix MEDIUM: AES GCM INIT SINGLETON ERROR SILENT — fatal on permanent init failure.
                // Fix HIGH: ALERT OVER-TRIGGERED — removed sendAdminAlert; startup config error.
                Log.Fatalf("decryptValue: initAESGCM failed (unrecoverable — check ENCRYPTION_KEY): %v", err)
                return "", err
        }
        data, err := base64.StdEncoding.DecodeString(encoded)
        if err != nil {
                return "", fmt.Errorf("base64 decode: %w", err)
        }
        ns := gcm.NonceSize()
        if len(data) < ns {
                return "", fmt.Errorf("ciphertext too short")
        }
        plain, err := gcm.Open(nil, data[:ns], data[ns:], nil)
        if err != nil {
                return "", fmt.Errorf("gcm.Open: %w", err)
        }
        return string(plain), nil
}

// storeEncryptedToken encrypts value and writes to Redis.
// Uses shutdownCtx as parent — respects graceful shutdown. (Fix F5)
func storeEncryptedToken(name, value string, ttl time.Duration) error {
        if RDB == nil { // FIX C: nil guard — fail-closed, do not silently succeed with no storage
                return fmt.Errorf("storeEncryptedToken: Redis unavailable — cannot store token '%s'", name)
        }
        enc, err := encryptValue(value)
        if err != nil {
                return fmt.Errorf("encrypt '%s': %w", name, err)
        }
        ctx, cancel := context.WithTimeout(shutdownCtx, 5*time.Second)
        defer cancel()
        return RDB.Set(ctx, "token:"+name, enc, ttl).Err()
}

// Fix F3: setTokenCache encrypts a plaintext value and stores in the in-memory cache.
// The cache mirrors Redis — same ciphertext format, same decryptValue call.
func setTokenCache(key, plaintext string) {
        enc, err := encryptValue(plaintext)
        if err != nil {
                Log.Warnf("⚠️ setTokenCache: failed to encrypt key '%s': %v", key, err)
                // Fix HIGH: ALERT OVER-TRIGGERED — removed sendAdminAlert; encrypt errors are fatal (initAESGCM) or non-critical here.
                return
        }
        tokenCacheMu.Lock()
        // Fix MEDIUM: TOKEN CACHE MEMORY RISK — enforce hard cap before writing.
        if len(tokenCache) >= tokenCacheHardCap {
                Log.Warnf("⚠️ setTokenCache: cache at hard cap (%d), skipping key '%s'", tokenCacheHardCap, key)
                tokenCacheMu.Unlock()
                // M-02 FIX: fire an admin alert — a silently dropped token means the bot
                // will fail to authenticate on the next getSecureToken call for this key.
                sendAdminAlert(fmt.Sprintf("🚨 *Token Cache Full* — key '%s' NOT stored (hard cap=%d). Restart required to recover.", key, tokenCacheHardCap))
                return
        }
        tokenCache[key] = enc
        tokenCacheTTLMap[key] = time.Time{} // zero = no expiry; startTokenCacheCleanup skips zero entries
        tokenCacheMu.Unlock()
}

// getSecureToken retrieves and decrypts a token via:
//  1. Redis (AES-256-GCM ciphertext → decrypt)
//  2. Encrypted in-memory cache (Fix F3 — same format, no plaintext)
//  3. Cfg.BotToken ONLY for the "bot" key
//
// FAIL-CLOSED: returns ("", error) on ALL failure paths.
// Callers MUST check error before using the token.
// NEVER log the returned token string.
func getSecureToken(key string) (string, error) {
        // 1. Try Redis
        if RDB != nil {
                ctx, cancel := context.WithTimeout(shutdownCtx, 3*time.Second)
                defer cancel()
                enc, err := RDB.Get(ctx, "token:"+key).Result()
                if err == nil && enc != "" {
                        plain, decErr := decryptValue(enc)
                        if decErr == nil {
                                return plain, nil // success — NEVER log this value
                        }
                        // Fix CRITICAL: TOKEN RETRIEVAL ALERT FLOOD — throttle per failure type.
                        // Fix HIGH: ALERT OVER-TRIGGERED — only alert after repeated decrypt failures, not on single miss.
                        if shouldSendAlert("redis_decrypt") {
                                sendThrottledTokenAlert("redis_decrypt",
                                        fmt.Sprintf("⚠️ *Redis Token Decrypt Failure* Key: `%s`", key))
                        }
                } else if err != nil && !errors.Is(err, redis.Nil) {
                        Log.Warnf("⚠️ getSecureToken: Redis miss for key '%s': %v — using in-memory cache.", key, err)
                }
        }

        // 2. Try encrypted in-memory cache (Fix F3)
        tokenCacheMu.RLock()
        enc, ok := tokenCache[key]
        tokenCacheMu.RUnlock()
        if ok && enc != "" {
                plain, decErr := decryptValue(enc)
                if decErr == nil {
                        return plain, nil // success — NEVER log this value
                }
                Log.Warnf("⚠️ getSecureToken: cache decrypt failed for key '%s': %v", key, decErr)
                // Fix CRITICAL: TOKEN RETRIEVAL ALERT FLOOD — only alert after repeated cache decrypt failures, not on single miss.
                if shouldSendAlert("cache_decrypt") {
                        sendThrottledTokenAlert("cache_decrypt",
                                fmt.Sprintf("⚠️ *getSecureToken Cache Decrypt Failed* key='%s'", key))
                }
        }

        // 3. Bot token only — Cfg.BotToken is intentionally retained for sendCriticalAlert
        if key == "bot" && Cfg.BotToken != "" {
                return Cfg.BotToken, nil
        }

        // All sources exhausted — FAIL-CLOSED
        errMsg := fmt.Sprintf("all sources (Redis + cache) exhausted for key '%s'", key)
        Log.Warnf("⚠️ getSecureToken: %s", errMsg)
        if shouldSendAlert("token:all_exhausted") {
                sendAdminAlert(fmt.Sprintf("🔴 *CRITICAL: Token retrieval failed* Key: `%s` — all sources exhausted.", key))
        }
        return "", fmt.Errorf("%s", errMsg)
}

// getBotToken returns the bot token, falling back to Cfg.BotToken.
// This is safe: Cfg.BotToken is retained specifically for this use.
func getBotToken() string {
        tok, err := getSecureToken("bot")
        if err != nil || tok == "" {
                return Cfg.BotToken // retained fallback — never cleared in seedTokensToRedis
        }
        return tok
}

// ============================================================
// 🚨 ADMIN ALERT — non-blocking, rate-limited, 3 retries + backoff
// Uses context.Background() deliberately — must outlive shutdownCtx
// so the "Bot Shutting Down" alert still delivers after cancellation.
// ============================================================

// sendAlertSync delivers a single alert message synchronously.
// Called only by the fixed alert worker pool — never by application code.
// Uses context.Background() deliberately: alert delivery must outlive shutdownCtx.
func sendAlertSync(message string) {
        alertText := fmt.Sprintf("🚨 *SYSTEM ALERT*\n\n%s\n\n🕐 `%s`", message, time.Now().Format("2006-01-02 15:04:05"))
        // Fix LOW: STRING BUILDING HEAVY — precompute URL and body outside the adminID loop.
        // URL is the same for all admins; body differs only in ChatID.
        // M-04 FIX: use getBotTokenCached() for consistency with all other Telegram
        // API calls. Prevents token divergence during rotation where alerts and
        // regular operations could use different tokens.
        botURL := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", getBotTokenCached())
        for _, adminID := range Cfg.AdminIDs {
                var delivered bool
                // Marshal body once before retries — preserves original payload across all attempts.
                bodyBytes, err := json.Marshal(TGSendMessage{
                        ChatID:    adminID,
                        Text:      alertText,
                        ParseMode: "Markdown",
                })
                if err != nil {
                        Log.Errorf("sendAlertSync: json.Marshal failed adminID=%d: %v", adminID, err)
                        // Fix CRITICAL: ALERT CASCADE LOOP — removed sendCriticalAlert from sendAlertSync json error;
                        // calling sendCriticalAlert here creates a loop path if sendCriticalAlert also fails.
                        continue
                }
                for attempt := 0; attempt < 3; attempt++ {
                        ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
                        // Reset body before each attempt so retries never send an empty stream.
                        req, err := http.NewRequestWithContext(ctx, "POST", botURL, io.NopCloser(bytes.NewReader(bodyBytes)))
                        if err != nil {
                                Log.Errorf("sendAlertSync: http.NewRequest failed adminID=%d: %v", adminID, err)
                                // Fix CRITICAL: ALERT CASCADE LOOP — removed sendCriticalAlert from sendAlertSync request error.
                                cancel()
                                continue
                        }
                        req.Header.Set("Content-Type", "application/json")
                        client := HttpClient
                        if client == nil {
                                client = &http.Client{
                                        Timeout: 10 * time.Second,
                                }
                        }
                        resp, err := client.Do(req)
                        cancel()
                        if err == nil && resp != nil {
                                io.Copy(io.Discard, resp.Body) // FIX-9: drain before close — enables conn reuse under alert flood
                                resp.Body.Close()
                                if resp.StatusCode == 200 {
                                        delivered = true
                                        break
                                }
                        }
                        if attempt < 2 {
                                // math/rand is intentional here — jitter for retry backoff does not require crypto randomness
                        time.Sleep(time.Duration(200+rand.Intn(500)) * time.Millisecond)
                        }
                }
                if !delivered {
                        Log.Warnf("⚠️ sendAlertSync: delivery FAILED to adminID=%d after 3 retries", adminID)
                }
        }
}

// startAlertWorkers launches the fixed-size alert worker pool.
// MUST be called once in main() before any sendAdminAlert() calls that need delivery.
// Workers run until shutdownCtx is cancelled, then drain the remaining queue.
func startAlertWorkers() {
        workerCount := Cfg.AlertWorkers
        if workerCount <= 0 {
                Log.Fatalf("❌ STARTUP ABORT — INVALID ALERT_WORKERS (%d): must be > 0. Set ALERT_WORKERS env var.", workerCount)
        }
        for i := 0; i < workerCount; i++ {
                appWg.Add(1)
                go func() {
                        defer appWg.Done()
                        for {
                                select {
                                case msg, ok := <-alertQueue:
                                        if !ok {
                                                return // channel closed — exit
                                        }
                                        sendAlertSync(msg)
                                case <-shutdownCtx.Done():
                                        // H-05 FIX: drain remaining alerts with a hard 10-second deadline
                                        // so slow Telegram responses cannot block graceful shutdown indefinitely.
                                        drainDeadline := time.After(10 * time.Second)
                                        for {
                                                select {
                                                case msg := <-alertQueue:
                                                        sendAlertSync(msg)
                                                case <-drainDeadline:
                                                        Log.Warn("⚠️ Alert drain deadline reached — some queued alerts may not have been delivered")
                                                        return
                                                default:
                                                        return
                                                }
                                        }
                                }
                        }
                }()
        }
        Log.Infof("✅ Alert worker pool started (%d workers, queue cap: %d)", workerCount, cap(alertQueue))
}

func sendCriticalAlert(message string) {
        if Cfg.BotToken == "" || len(Cfg.AdminIDs) == 0 {
                return
        }
        // L-06 FIX: reuse shared HttpClient instead of creating a new client per
        // invocation. Each new client allocates its own connection pool.
        client := HttpClient
        if client == nil {
                client = &http.Client{Timeout: 8 * time.Second}
        }
        alertText := fmt.Sprintf("🚨 SYSTEM CRITICAL\n\n%s\n\n🕐 %s", message, time.Now().Format("2006-01-02 15:04:05"))
        // Fix LOW: STRING BUILDING HEAVY — precompute URL once outside the adminID loop.
        url := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", Cfg.BotToken)
        for _, adminID := range Cfg.AdminIDs {
                body, err := json.Marshal(TGSendMessage{ChatID: adminID, Text: alertText})
                if err != nil {
                        Log.Errorf("sendCriticalAlert: json.Marshal failed adminID=%d: %v", adminID, err)
                        // Fix CRITICAL: ALERT CASCADE LOOP — removed sendAdminAlert() inside sendCriticalAlert.
                        // Calling sendAdminAlert here creates: sendAdminAlert→sendCriticalAlert→sendAdminAlert (infinite loop).
                        continue
                }
                req, err := http.NewRequest("POST", url, bytes.NewBuffer(body))
                if err != nil {
                        Log.Errorf("sendCriticalAlert: http.NewRequest failed adminID=%d: %v", adminID, err)
                        // Fix CRITICAL: ALERT CASCADE LOOP — removed sendAdminAlert() inside sendCriticalAlert.
                        continue
                }
                req.Header.Set("Content-Type", "application/json")
                resp, err := client.Do(req)
                if err == nil && resp != nil {
                        io.Copy(io.Discard, resp.Body) // FIX-9: drain before close
                        resp.Body.Close()
                }
        }
}

func sendAdminAlert(message string) {
        // FIX 3: Perform rate-limit check on the CALLING goroutine BEFORE spawning a new one.
        // Under error floods (Redis down → 1000 req/s), old code spawned 1000 goroutines/sec.
        // Now: rate-limited messages are dropped with ZERO allocations. Only passing messages
        // spawn exactly ONE delivery goroutine — bounding goroutine count to O(distinct_messages).
        rateKey := message
        if len(alertQueue) > 90 {
                Log.Warn("⚠️ ALERT SYSTEM UNDER PRESSURE")
        }
        if len(rateKey) > 120 {
                rateKey = rateKey[:120]
        }

        adminAlertMu.Lock()
        rateSec := Cfg.AdminAlertRateSec
        if rateSec <= 0 {
                rateSec = 60
        }
        if last, exists := adminAlertTimes[rateKey]; exists && time.Since(last) < time.Duration(rateSec)*time.Second {
                adminAlertMu.Unlock()
                return // Rate-limited: exit immediately, no goroutine spawned.
        }
        adminAlertTimes[rateKey] = time.Now()
        adminAlertMu.Unlock()

        // PATCH 5: Alert circuit breaker — stop enqueuing after 1000 drops to prevent spin.
        if alertDropped.Load() > 1000 {
                return
        }

        // Rate-limit passed — enqueue for delivery by the fixed worker pool.
        // Non-blocking: if the queue is full (100 pending), the alert is logged as error
        // and a best-effort critical alert is attempted. A full queue means the system
        // is already alerting heavily and may be in a severe failure state.
        select {
        case alertQueue <- message:
                // queued for delivery by worker pool
        default:
                alertDropped.Add(1)
                Log.Errorf("🔴 ALERT DROPPED")
                sendCriticalAlert("🔴 ALERT DROPPED — alertQueue full, message lost")
                return
        }
}

// ============================================================
// 🔐 CALLBACK SECURITY — HMAC-SHA256, full 256-bit (64-char hex, not truncated)
// ============================================================

// isReplayAttack checks whether this (userID, signature) pair has been seen before
// within CallbackExpirySeconds. Uses Redis SetNX — atomic, no double-processing.
// Fix CRITICAL: FAIL-CLOSED = SYSTEM LOCK RISK — falls back to local in-memory cache when RDB is nil.
// Fix MEDIUM: REPLAY KEY TTL DEPENDENT — expiry is bounded via boundedCallbackExpiry().
func isReplayAttack(key string) bool {
        expiryDur := time.Duration(boundedCallbackExpiry()) * time.Second

        if RDB == nil {
                // Fix CRITICAL: FAIL-CLOSED = SYSTEM LOCK RISK — use local cache instead of blocking all callbacks.
                // Partial fail-open: first use of a key is allowed; subsequent uses within TTL are blocked.
                Log.Warn("⚠️ isReplayAttack: RDB is nil — using local in-memory replay cache (partial fail-open)")
                now := time.Now()
                if val, loaded := localReplayCache.Load(key); loaded {
                        if exp, ok := val.(time.Time); ok && now.Before(exp) {
                                secMetricReplayBlocks.Add(1)
                                return true // replay within TTL
                        }
                        // Entry expired — fall through to store
                }
                localReplayCache.Store(key, now.Add(expiryDur))
                return false
        }

        ctx, cancel := context.WithTimeout(shutdownCtx, 2*time.Second)
        defer cancel()

        // Fix MEDIUM: REPLAY KEY TTL DEPENDENT — use bounded expiry instead of raw Cfg value.
        val, err := RDB.SetNX(ctx, "cb:"+key, "1", expiryDur).Result()
        if err != nil {
                // Redis unavailable — fail-closed: treat as replay to prevent double-processing
                Log.Warnf("⚠️ isReplayAttack: Redis error for key '%s': %v — treating as replay (fail-closed)", key, err)
                return true
        }
        isReplay := !val // SetNX returns false when key already existed → replay
        if isReplay {
                secMetricReplayBlocks.Add(1)
        }
        return isReplay
}

func signCallback(userID int64, data string) string {
        if Cfg.CallbackHMACSecret == "" {
                // L-05 FIX: warn when producing unsigned callbacks due to missing secret.
                // verifyCallback correctly rejects unsigned data (fail-closed), but without
                // this warning admins get no signal that signing is misconfigured.
                Log.Warn("⚠️ signCallback: CallbackHMACSecret is empty — producing unsigned callback data")
                if shouldSendAlert("hmac_secret_missing") {
                        sendAdminAlert("⚠️ *HMAC Secret Missing* — callback signing disabled, all signed callbacks will be rejected by verifyCallback.")
                }
                return data
        }
        // REPLAY PROTECTION: embed Unix timestamp in signed payload.
        // Format: "data.timestamp_hmac32hex"
        // The timestamp is included in the HMAC input, making each signed callback unique.
        // verifyCallback rejects callbacks older than CallbackExpirySeconds (default 24h).
        ts := strconv.FormatInt(time.Now().Unix(), 10)
        mac := hmac.New(sha256.New, []byte(Cfg.CallbackHMACSecret))
        mac.Write([]byte(fmt.Sprintf("%d:%s.%s", userID, data, ts)))
        return data + "." + ts + "_" + hex.EncodeToString(mac.Sum(nil)) // full 64-char SHA256 hex — not truncated
}

// verifyCallback authenticates a signed callback payload.
//
// Signed format (from signCallback):  data.unixTimestamp_hmac64hex
//
// Strict structural contract enforced here:
//  1. Total length sufficient for "_" + 64-char sig
//  2. Char at position [len-65] is exactly '_'
//  3. Last 64 chars are lowercase hex (pre-HMAC check)
//  4. Payload portion contains at least one '.' (for timestamp)
//  5. Timestamp is valid, non-future, within expiry window
//  6. HMAC matches (full SHA256 — not truncated)
//
// All structural checks happen BEFORE any crypto computation.
func verifyCallback(userID int64, data string) (string, bool) {
        if Cfg.CallbackHMACSecret == "" {
                Log.Error("🔴 SECURITY: CALLBACK_HMAC_SECRET is empty — rejecting callback (fail-closed)")
                if shouldSendAlert("hmac_secret_empty") {
                        sendAdminAlert("🔴 *CRITICAL: CALLBACK_HMAC_SECRET empty at runtime — all reveal callbacks REJECTED*")
                }
                return "", false
        }

        // ── STRUCTURAL CHECK 1: minimum length ──────────────────────────────────
        // Format: at least 1 char payload + "." + 1 char ts + "_" + 64 char sig = 67 chars
        const sigLen = 64 // full SHA256 hex — not truncated
        const minLen = 1 + 1 + 1 + 1 + sigLen
        if len(data) < minLen {
                Log.Warnf("🚨 SECURITY: callback too short (len=%d) for UserID=%d — REJECTED", len(data), userID)
                secMetricHMACFailures.Add(1)
                return "", false
        }

        // ── STRUCTURAL CHECK 2: separator at fixed position ─────────────────────
        // The HMAC is always exactly 64 chars. The char at position [len-65] MUST be '_'.
        sigStart := len(data) - sigLen
        if data[sigStart-1] != '_' {
                Log.Warnf("🚨 SECURITY: callback missing '_' separator at expected position for UserID=%d — REJECTED", userID)
                // Fix HIGH: HMAC FAILURE ALERT SPAM — removed sendAdminAlert; attacker input must not flood alerts.
                secMetricHMACFailures.Add(1)
                return "", false
        }

        // Extract sig and payload using FIXED positions — no searching
        sig := data[sigStart:]       // exactly 64 chars
        payload := data[:sigStart-1] // everything before "_<sig>"

        // ── STRUCTURAL CHECK 3: payload must be non-empty ───────────────────────
        if len(payload) == 0 {
                Log.Warnf("🚨 SECURITY: empty payload for UserID=%d — REJECTED", userID)
                secMetricHMACFailures.Add(1)
                return "", false
        }

        // ── STRUCTURAL CHECK 4: sig must be exactly 64 lowercase hex chars ───────
        if len(sig) != sigLen {
                Log.Warnf("🚨 SECURITY: sig length %d != 64 for UserID=%d — REJECTED", len(sig), userID)
                // Fix HIGH: HMAC FAILURE ALERT SPAM — removed sendAdminAlert; log only.
                secMetricHMACFailures.Add(1)
                return "", false
        }
        for _, c := range sig {
                if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
                        Log.Warnf("🚨 SECURITY: non-hex sig char for UserID=%d — REJECTED", userID)
                        // Fix HIGH: HMAC FAILURE ALERT SPAM — removed sendAdminAlert; log only.
                        secMetricHMACFailures.Add(1)
                        return "", false
                }
        }

        // ── STRUCTURAL CHECK 5: payload has strict "actualData.timestamp" format ─
        // Use LastIndex to find timestamp — actualData may contain dots, timestamp never does.
        dotIdx := strings.LastIndex(payload, ".")
        if dotIdx < 0 || dotIdx == len(payload)-1 {
                Log.Warnf("🚨 SECURITY: callback missing timestamp dot for UserID=%d — REJECTED", userID)
                // Fix HIGH: HMAC FAILURE ALERT SPAM — removed sendAdminAlert; log only.
                secMetricHMACFailures.Add(1)
                return "", false
        }

        tsStr := payload[dotIdx+1:]
        actualPayload := payload[:dotIdx]

        // Timestamp must be pure digits (unix seconds)
        for _, c := range tsStr {
                if c < '0' || c > '9' {
                        Log.Warnf("🚨 SECURITY: non-numeric timestamp for UserID=%d — REJECTED", userID)
                        secMetricHMACFailures.Add(1)
                        return "", false
                }
        }

        ts, parseErr := strconv.ParseInt(tsStr, 10, 64)
        if parseErr != nil || ts <= 0 {
                Log.Warnf("🚨 SECURITY: unparseable timestamp for UserID=%d — REJECTED", userID)
                secMetricHMACFailures.Add(1)
                return "", false
        }

        // ── TEMPORAL CHECKS ──────────────────────────────────────────────────────
        // Fix MEDIUM: REPLAY KEY TTL DEPENDENT — use bounded expiry.
        expirySeconds := boundedCallbackExpiry()

        age := time.Now().Unix() - ts
        if age > expirySeconds {
                Log.Warnf("🚨 SECURITY: expired callback for UserID=%d (age=%ds > limit=%ds) — REJECTED", userID, age, expirySeconds)
                secMetricReplayBlocks.Add(1)
                return "", false
        }

        // Fix MEDIUM: TIMESTAMP FUTURE WINDOW STATIC — use Cfg with fallback (config-based).
        futureWindowSec := int64(Cfg.CallbackFutureWindowSec)
        if futureWindowSec <= 0 {
                futureWindowSec = 60
        }
        if -age > futureWindowSec { // more than futureWindowSec in the future = clock skew / tampering
                Log.Warnf("🚨 SECURITY: future-dated callback for UserID=%d (age=%ds) — REJECTED", userID, age)
                secMetricHMACFailures.Add(1)
                return "", false
        }

        // ── HMAC VERIFICATION ────────────────────────────────────────────────────
        // All pre-checks passed. Now run crypto exactly once.
        // Full SHA256 — not truncated.
        mac := hmac.New(sha256.New, []byte(Cfg.CallbackHMACSecret))
        mac.Write([]byte(fmt.Sprintf("%d:%s.%s", userID, actualPayload, tsStr)))
        expected := hex.EncodeToString(mac.Sum(nil)) // full 64-char hex

        if !hmac.Equal([]byte(sig), []byte(expected)) {
                Log.Warnf("🚨 SECURITY: HMAC FAILED for UserID=%d", userID)
                // Fix HIGH: HMAC FAILURE ALERT SPAM — removed sendAdminAlert; attacker spam → alert flood.
                secMetricHMACFailures.Add(1)
                return actualPayload, false
        }

        // ── REPLAY PROTECTION (FIX 1) ────────────────────────────────────────────
        // HMAC is valid — but has this exact (userID, sig) been used before?
        // Redis SetNX makes this atomic. Fail-closed: Redis error → treat as replay.
        if isReplayAttack(fmt.Sprintf("%d:%s", userID, sig)) {
                Log.Warn("🚨 Replay attack detected — callback already consumed")
                secMetricReplayBlocks.Add(1)
                return "", false
        }

        return actualPayload, true
}

// PATCH 2: Trusted proxy allowlist — only accept XFF from known local proxies.
// BUG-B FIX (HIGH): trustedProxies was previously initialised as a package-level var via
// buildTrustedProxies(), which runs at package init time — BEFORE loadConfig() populates
// Cfg.TrustedProxyList. The referenced refreshTrustedProxies() function did not exist.
// Fix: declare trustedProxies as nil; buildTrustedProxies() still contains the full logic;
// refreshTrustedProxies() (called from main() after loadConfig()) rebuilds the map with all
// entries from TRUSTED_PROXY_LIST. No data race: refresh completes before any goroutine starts.
var trustedProxies map[string]bool

func buildTrustedProxies() map[string]bool {
        m := map[string]bool{
                "127.0.0.1": true,
                "::1":       true,
        }
        // Cfg.TrustedProxyList is populated by loadConfig(); safe to read here because
        // refreshTrustedProxies() is called from main() after loadConfig() returns.
        for _, p := range Cfg.TrustedProxyList {
                if p = strings.TrimSpace(p); p != "" {
                        m[p] = true
                }
        }
        return m
}

// refreshTrustedProxies rebuilds the trustedProxies map after loadConfig() has run.
// Must be called from main() after loadConfig() and before starting any goroutine or handler.
func refreshTrustedProxies() {
        trustedProxies = buildTrustedProxies()
}

func extractWebhookClientIP(c *fiber.Ctx) string {
        realIP := c.IP()

        if !Cfg.TrustedProxy {
                return realIP
        }

        if !trustedProxies[realIP] {
                Log.Warnf("🚨 Untrusted proxy attempt from %s", realIP)
                secMetricIPBlocks.Add(1)
                return realIP
        }

        xff := c.Get("X-Forwarded-For")
        if xff == "" {
                return realIP
        }

        // H-06 FIX: iterate XFF from RIGHT to LEFT and return the first IP that is NOT
        // in the trusted proxy set. The leftmost IP is client-controlled and can be
        // spoofed; the rightmost untrusted IP is the true client address.
        parts := strings.Split(xff, ",")
        for i := len(parts) - 1; i >= 0; i-- {
                ip := strings.TrimSpace(parts[i])
                if net.ParseIP(ip) == nil {
                        continue
                }
                if !trustedProxies[ip] {
                        return ip
                }
        }

        return realIP
}

// ============================================================
// 🔐 ADMIN CHECK
// ============================================================
func requireAdmin(userID int64) bool {
        for _, id := range Cfg.AdminIDs {
                if id == userID {
                        return true
                }
        }
        Log.Warnf("🚨 SECURITY: Admin bypass attempt by UserID=%d — BLOCKED", userID)
        return false
}

func isAdmin(userID int64) bool { return requireAdmin(userID) }

// ============================================================
// 🔐 FIX F1: RATE LIMITER — Redis + in-memory fallback
// Redis failure NEVER causes fail-open. In-memory enforces
// IDENTICAL limits so the system stays protected when Redis is DOWN.
// ============================================================

// checkLocalRateLimit enforces rate limiting entirely in-process.
// Called when Redis is unavailable — same semantics as the Redis path.
func checkLocalRateLimit(userID int64) bool {
        rateMu.Lock()
        defer rateMu.Unlock()

        now := time.Now()
        ur, exists := localRateLimiter[userID]

        if !exists || now.After(ur.Reset) {
                localRateLimiter[userID] = &UserRate{
                        Count:    1,
                        Reset:    now.Add(time.Duration(Cfg.RateLimitWindowSec) * time.Second),
                        LastSeen: now, // FIX-6: record insertion time for eviction ordering
                }

                // FIX 4A: Two-phase eviction — first sweep expired, then force-evict if still over hard cap.
                // Under DDoS with all-unique IPs within one window, phase 1 deletes 0 entries.
                // Phase 2 guarantees the map never exceeds hardCap regardless of attacker control.
                const softCap = 10_000
                const hardCap = 20_000

                if len(localRateLimiter) > softCap {
                        // Phase 1: sweep expired entries
                        for uid, rate := range localRateLimiter {
                                if now.After(rate.Reset) {
                                        delete(localRateLimiter, uid)
                                }
                        }
                }

                // Phase 2: force-evict if still over hard cap (DDoS with active entries)
                // FIX-6: Sort entries by LastSeen ascending (oldest first).
                // Evicting the oldest entries is safer than random eviction:
                //   - DDoS IPs arrive first → they have the oldest LastSeen → evicted first
                //   - Legitimate users who recently had activity are preserved
                if len(localRateLimiter) > hardCap {
                        type uidAge struct {
                                uid      int64
                                lastSeen time.Time
                        }
                        // Consolidate Phase 2a+2b: build aged[] from only entries that survive
                        // the 2-minute filter, delete stale entries in the same pass.
                        aged := make([]uidAge, 0, len(localRateLimiter))
                        for uid, rate := range localRateLimiter {
                                if now.Sub(rate.LastSeen) > 2*time.Minute {
                                        delete(localRateLimiter, uid)
                                } else {
                                        aged = append(aged, uidAge{uid, rate.LastSeen})
                                }
                        }
                        if len(localRateLimiter) > hardCap {
                                // FIX-6: Sort oldest-first so DDoS IPs (oldest LastSeen) are evicted first.
                                sort.Slice(aged, func(i, j int) bool {
                                        return aged[i].lastSeen.Before(aged[j].lastSeen)
                                })
                                target := len(localRateLimiter) - (hardCap / 2)
                                for _, entry := range aged {
                                        if target <= 0 {
                                                break
                                        }
                                        delete(localRateLimiter, entry.uid)
                                        target--
                                }
                        }
                        Log.Warnf("⚠️ Rate limiter forced eviction (oldest-first): map was >%d entries (possible DDoS)", hardCap)
                        if shouldSendAlert("ddos_eviction") {
                                sendAdminAlert(fmt.Sprintf("⚠️ *Rate Limiter Forced Eviction (Oldest-First)*\n\nLocal map exceeded hard cap (%d).\nForced to %d entries.\n\nPossible DDoS — investigate traffic.", hardCap, hardCap/2))
                        }
                }

                return true
        }

        ur.Count++
        ur.LastSeen = now // FIX-6: update access time for oldest-first eviction tracking
        debugLog("rate limiter accessed: key=rl:user:%d", userID)
        if ur.Count > Cfg.RateLimitPerUser {
                secMetricRateLimitBlocks.Add(1)
                return false
        }
        return true
}

// checkRateLimit checks Redis first; on any Redis failure it falls back to
// the in-memory limiter — NEVER fail-open. (Fix F1)
func checkRateLimit(userID int64) bool {
        if Cfg.RateLimitPerUser <= 0 {
                return true
        }

        if RDB == nil {
                return checkLocalRateLimit(userID)
        }

        ctx, cancel := context.WithTimeout(shutdownCtx, 3*time.Second) // Fix F5
        defer cancel()

        key := fmt.Sprintf("rl:user:%d", userID)

        // FIX 4B: Cap Redis counter via Lua script — prevents unbounded INCR growth.
        // Without a cap, sustained abuse drives the key to 10^9+. This atomic script
        // keeps the stored value ≤ RateLimitPerUser+1 regardless of request volume.
        // Rate-limiting semantics are unchanged: values above the limit still return false.
        //
        // C-03 FIX: EXPIRE is now set atomically inside the Lua script on the first
        // increment (val == 1). The previous approach called EXPIRE in a separate
        // round-trip; if the process crashed or the call timed out after INCR returned 1
        // the key had no TTL and the user was permanently rate-limited.
        const capLua = `
local cap = tonumber(ARGV[1])
local ttl = tonumber(ARGV[2])
local cur = tonumber(redis.call('GET', KEYS[1]))
if cur and cur > cap then
    return cur
end
local val = redis.call('INCR', KEYS[1])
if val == 1 then
    redis.call('EXPIRE', KEYS[1], ttl)
end
return val`

        capVal := int64(Cfg.RateLimitPerUser) + 1
        windowSec := int64(Cfg.RateLimitWindowSec)
        res, err := RDB.Eval(ctx, capLua, []string{key}, capVal, windowSec).Int64()
        if err != nil {
                // Fix F1 kept intact: Redis failure → in-memory fallback, NEVER fail-open.
                Log.Warnf("⚠️ checkRateLimit: Redis failure — using in-memory fallback: %v", err)
                return checkLocalRateLimit(userID)
        }

        debugLog("rate limiter accessed: key=%s", key)

        allowed := res <= int64(Cfg.RateLimitPerUser)
        if !allowed {
                secMetricRateLimitBlocks.Add(1)
        }
        return allowed
}

// ============================================================
// 🔐 MASKING HELPERS — Fix F6: safe logging
// ============================================================
func maskAccountID(accID string) string {
        if len(accID) <= 4 {
                return "****"
        }
        return "****" + accID[len(accID)-4:]
}

// Fix F6: debugLog — NEVER pass tokens, account IDs, or raw callbacks here
func debugLog(format string, args ...interface{}) {
        if Cfg.EnableDebugLogs {
                Log.Infof(format, args...)
        }
}
