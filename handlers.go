package main

import (
        "context"
        "errors"
        "fmt"
        "runtime/debug"
        "strconv"
        "strings"
        "sync/atomic"
        "time"
        "unicode"

        "github.com/gofiber/fiber/v2"
        "github.com/redis/go-redis/v9"
)

// ============================================================
// CONSTANTS
// ============================================================
const (
        msgTooManyRequests = "Too Many Requests"
        msgServerBusy      = "⚠️ Server busy, please try again later"
)

var broadcastSem = make(chan struct{}, 1)

// ============================================================
// STRUCTS
// ============================================================
type Update struct {
        Message *struct {
                MessageID int `json:"message_id"`
                From      struct {
                        ID        int64  `json:"id"`
                        FirstName string `json:"first_name"`
                        Username  string `json:"username"`
                } `json:"from"`
                Chat struct {
                        ID int64 `json:"id"`
                } `json:"chat"`
                Text string `json:"text"`
        } `json:"message"`
        CallbackQuery *struct {
                ID      string `json:"id"`
                Data    string `json:"data"`
                Message *struct {
                        Chat struct {
                                ID int64 `json:"id"`
                        } `json:"chat"`
                        MessageID int `json:"message_id"`
                } `json:"message"`
                From struct {
                        ID        int64  `json:"id"`
                        FirstName string `json:"first_name"`
                } `json:"from"`
        } `json:"callback_query"`
        ChatMember *struct {
                NewChatMember struct {
                        Status string `json:"status"`
                } `json:"new_chat_member"`
                InviteLink *struct {
                        InviteLink string `json:"invite_link"`
                } `json:"invite_link"`
        } `json:"chat_member"`
}

type VerifyTask struct {
        ChatID    int64
        UserID    int64
        Broker    string
        AccountID string
        Name      string
        MessageID int
}

// [MEDIUM] VERIFY QUEUE DROP counter — tracks total dropped tasks for monitoring
var verifyDropped atomic.Int32

// [ISSUE 2] BODY PARSER METRIC: tracks invalid/unparseable payloads received
var invalidPayloadCount atomic.Int32

// [ISSUE 3] REQUEST ID: monotonic counter for lightweight per-request tracing
var reqCounter atomic.Int64

// generateRequestID returns a lightweight unique request ID — no external deps.
func generateRequestID() string {
        return fmt.Sprintf("%x-%d", time.Now().UnixNano(), reqCounter.Add(1))
}

// handleWebhook — Telegram webhook endpoint.
// Security layers (applied in order):
//  1. WEBHOOK_SECRET header validation (always enforced — startup abort if missing)
//  2. IP allowlist check (optional, WEBHOOK_IP_FILTER=true)
//     Uses extractWebhookClientIP() which respects TRUSTED_PROXY setting.
//  3. Bounded goroutine pool via webhookSem
func handleWebhook(c *fiber.Ctx) error {
        // [ISSUE 3] REQUEST ID: generate per-request trace ID for log correlation
        reqID := generateRequestID()

        // ── PATCH 1: Global + per-IP rate limit — anti-DoS ──────────────────────
        clientIP := extractWebhookClientIP(c)
        if !globalLimiter.Allow() {
                Log.Warnf("[req:%s] handleWebhook: global rate limit exceeded — 429", reqID)
                return c.Status(429).SendString(msgTooManyRequests)
        }
        if !getIPLimiter(clientIP).Allow() {
                Log.Warnf("[req:%s] handleWebhook: per-IP rate limit exceeded ip=%s — 429", reqID, clientIP)
                return c.Status(429).SendString(msgTooManyRequests)
        }

        // ── LAYER 1: Secret token validation ────────────────────────────────────
        // Cfg.WebhookSecret is validated non-empty at startup (validateConfig).
        // Double-check at runtime — defence against config mutation bugs.
        if Cfg.WebhookSecret == "" {
                Log.Errorf("[req:%s] 🔴 SECURITY: WebhookSecret empty at runtime — all webhooks REJECTED", reqID)
                if shouldSendAlert("webhook_secret_empty") {
                        sendAdminAlert("🔴 *CRITICAL: WEBHOOK_SECRET empty at runtime — bot is rejecting all updates!*")
                }
                return c.SendStatus(500)
        }
        if c.Get("X-Telegram-Bot-Api-Secret-Token") != Cfg.WebhookSecret {
                Log.Warnf("[req:%s] 🚨 SECURITY: Unauthorized webhook attempt — wrong or missing secret token", reqID)
                return c.SendStatus(403)
        }

        // ── LAYER 2: IP allowlist (opt-in) ──────────────────────────────────────
        // Only enable when you know your network topology:
        //   - Direct connection from Telegram: set WEBHOOK_IP_FILTER=true, TRUSTED_PROXY=false
        //   - Behind a trusted reverse proxy:  set WEBHOOK_IP_FILTER=true, TRUSTED_PROXY=true
        //   - Behind a proxy that you DON'T control: leave WEBHOOK_IP_FILTER=false
        if Cfg.WebhookIPFilterEnabled {
                ip := clientIP
                if !isTelegramIP(ip) {
                        Log.Warnf("[req:%s] 🚨 SECURITY: Webhook from non-Telegram IP %s — BLOCKED (WEBHOOK_IP_FILTER=true, TRUSTED_PROXY=%v)",
                                reqID, ip, Cfg.TrustedProxy)
                        // [CRITICAL] ALERT STORM FIX: removed sendAdminAlert — user-triggerable, causes alert flood
                        return c.SendStatus(403)
                }
        }

        // ── LAYER 3: Parse and dispatch ─────────────────────────────────────────
        var update Update
        if err := c.BodyParser(&update); err != nil {
                // [HIGH] CALLBACK PARSE ERROR LOG FIX: added function + context to log
                // [ISSUE 2] BODY PARSER METRIC: increment counter on invalid payload
                Log.Errorf("[req:%s] handleWebhook: body parse error: %v", reqID, err)
                invalidPayloadCount.Add(1)
                return c.SendStatus(200)
        }

        select {
        case webhookSem <- struct{}{}:
                appWg.Add(1)
                go func(u Update) {
                        defer appWg.Done()
                        defer func() { <-webhookSem }()
                        processUpdate(u)
                }(update)
                return c.SendStatus(200)
        default:
                Log.Warnf("[req:%s] ⚠️ Webhook pool full — dropping request (429)", reqID)
                if shouldSendAlert("webhook_pool_full") {
                        sendAdminAlert(fmt.Sprintf("⚠️ *Webhook Pool Full*\n\nWorkers: %d/%d — requests being dropped!", len(webhookSem), cap(webhookSem)))
                }
                // [HIGH] BACKPRESSURE SLEEP FIX: removed blocking time.Sleep — wastes goroutine under high load
                return c.Status(429).SendString(msgTooManyRequests)
        }
}

// ============================================================
// 🔐 HEALTH ENDPOINT
// GET /health → DB, Redis, queue depth, worker count
// Uses shutdownCtx as parent for DB/Redis pings (Fix F5)
// ============================================================
func healthHandler(c *fiber.Ctx) error {
        dbOK := false
        if DB != nil {
                ctx, cancel := context.WithTimeout(shutdownCtx, 2*time.Second) // Fix F5
                dbOK = DB.Ping(ctx) == nil
                cancel()
        }
        redisOK := false
        if RDB != nil {
                ctx, cancel := context.WithTimeout(shutdownCtx, 2*time.Second) // Fix F5
                redisOK = RDB.Ping(ctx).Err() == nil
                cancel()
        }
        status, httpCode := "ok", 200
        if !dbOK || !redisOK {
                status, httpCode = "degraded", 503
        }
        return c.Status(httpCode).JSON(fiber.Map{
                "status":    status,
                "timestamp": time.Now().UTC().Format(time.RFC3339),
                "db":        fiber.Map{"ok": dbOK},
                "redis":     fiber.Map{"ok": redisOK},
                "queue": fiber.Map{
                        "depth":           len(verifyQueue),
                        "capacity":        cap(verifyQueue),
                        "workers":         activeWorkers.Load(),
                        "total_dropped":   verifyDropped.Load(),       // [MEDIUM] VERIFY QUEUE METRICS: exposed verifyDropped counter
                        "invalid_payload": invalidPayloadCount.Load(), // [ISSUE 2] BODY PARSER METRIC: exposed invalid payload counter
                },
        })
}

// ============================================================
// 🔄 PROCESS UPDATE
// ============================================================
func processUpdate(u Update) {
        defer func() {
                if r := recover(); r != nil {
                        // [MEDIUM] PANIC RECOVERY FIX: added stack trace via debug.Stack()
                        Log.Errorf("⚠️ processUpdate panicked: %v\nStack:\n%s", r, debug.Stack())
                        if shouldSendAlert("panic:processUpdate") {
                                sendAdminAlert(fmt.Sprintf("🔴 *PANIC — processUpdate*\n\n💥 `%v`\n\nOne update dropped. Bot running.", r))
                        }
                }
        }()

        ctx, cancel := context.WithTimeout(shutdownCtx, 5*time.Second)
        defer cancel()

        // FIX-1: Safe chatID extraction — u.Message may be nil when update is a callback or chat_member event.
        // Accessing u.Message.Chat.ID directly when u.Message==nil causes a nil pointer panic.
        if activeWorkers.Load() > int32(Cfg.WorkerCount*2) {
                Log.Warn("⚠️ SYSTEM BUSY — HIGH LOAD")
                var chatID int64
                if u.Message != nil {
                        chatID = u.Message.Chat.ID
                } else if u.CallbackQuery != nil && u.CallbackQuery.Message != nil && u.CallbackQuery.Message.Chat.ID != 0 {
                        chatID = u.CallbackQuery.Message.Chat.ID
                } else {
                        // No addressable chat — log and return; cannot notify user
                        Log.Warn("⚠️ SYSTEM BUSY: no addressable chat in update — dropping silently")
                        return
                }
                sendMessage(chatID, "⏳ Server busy, please wait...", nil)
                return
        }

        // 1. JOIN TRACKING
        if u.ChatMember != nil && u.ChatMember.NewChatMember.Status == "member" {
                if u.ChatMember.InviteLink != nil {
                        // FIX 2: handle DB.Exec error — was silently discarding errors on join tracking
                        if _, err := DB.Exec(ctx, "UPDATE verifications SET is_used=TRUE WHERE invite_link=$1",
                                u.ChatMember.InviteLink.InviteLink); err != nil {
                                // [HIGH] DB ALERT ON NON-CRITICAL FAILURE FIX: removed sendAdminAlert — single query fail, log only
                                Log.Errorf("DB exec error (is_used update): %v", err)
                                return
                        }
                }
                return
        }

        // 2. CALLBACKS
        if u.CallbackQuery != nil {
                // REPLAY PROTECTION: deduplicate callback query IDs (Telegram may re-deliver)
                if u.CallbackQuery.ID != "" {
                        if isReplayAttack("cbq:" + u.CallbackQuery.ID) {
                                Log.Warnf("⚠️ Duplicate callback query ID=%s — dropped", u.CallbackQuery.ID)
                                return
                        }
                }
                // Basic structural guard
                if u.CallbackQuery.ID == "" || u.CallbackQuery.Data == "" {
                        Log.Warn("⚠️ SECURITY: Malformed callback (empty ID or Data) — REJECTED")
                        return
                }

                userID := u.CallbackQuery.From.ID
                raw := u.CallbackQuery.Data
                if !validateCallbackData(raw) {
                        Log.Warnf("🚨 SECURITY: Raw callback blocked before HMAC for UserID=%d (len=%d) — DROPPED", userID, len(raw))
                        return
                }

                var data string
                if strings.HasPrefix(raw, "reveal_") {
                        payload, ok := verifyCallback(userID, raw)
                        if !ok {
                                return
                        }
                        if !validateCallbackData(payload) {
                                Log.Warnf("🚨 SECURITY: Callback payload failed schema validation for UserID=%d — DROPPED", userID)
                                return
                        }
                        data = payload
                } else {
                        data = raw
                }

                if u.CallbackQuery == nil || u.CallbackQuery.Message == nil {
                        return
                }
                chatID := u.CallbackQuery.Message.Chat.ID
                msgID := u.CallbackQuery.Message.MessageID

                // Fix F6: NEVER log raw callback data — it may contain signed payloads
                debugLog("🔘 Callback: UserID=%d len=%d", userID, len(data))
                answerCallback(u.CallbackQuery.ID)

                if !checkRateLimit(userID) {
                        return
                }

                // BATCH KICK HANDLERS
                if data == "ib_brokerwise" && requireAdmin(userID) {
                        showBrokerWiseBreakdown(chatID, msgID)
                        return
                }
                if data == "ib_fulllist" && requireAdmin(userID) {
                        showInactiveFullList(chatID, msgID, 0)
                        return
                }
                if strings.HasPrefix(data, "ib_page_") && requireAdmin(userID) {
                        page, err := strconv.Atoi(strings.TrimPrefix(data, "ib_page_"))
                        if err != nil {
                                // [HIGH] CALLBACK PARSE ERROR LOG FIX: added function + context
                                Log.Errorf("handleCallback: ib_page_ parse error (UserID=%d): %v", userID, err)
                                return
                        }
                        showInactiveFullList(chatID, msgID, page)
                        return
                }
                if data == "ib_kickall" && requireAdmin(userID) {
                        showKickAllConfirmation(chatID, msgID, "all")
                        return
                }
                if strings.HasPrefix(data, "ib_kickbroker_") && requireAdmin(userID) {
                        showKickAllConfirmation(chatID, msgID, strings.TrimPrefix(data, "ib_kickbroker_"))
                        return
                }
                if data == "ib_confirm_all" && requireAdmin(userID) {
                        // FIX-5: Bounded goroutine — batchKickSem limits concurrent batch kicks to 5.
                        // Non-blocking acquire: if all 5 slots are busy, reject with a user message.
                        select {
                        case batchKickSem <- struct{}{}:
                                appWg.Add(1)
                                go func() {
                                        defer appWg.Done()
                                        defer func() { <-batchKickSem }()
                                        executeBatchKick(chatID, msgID, "all")
                                }()
                        default:
                                // [HIGH] BATCH KICK ALERT USER-TRIGGERABLE FIX: removed sendAdminAlert — admin-triggerable spam
                                editMessage(chatID, msgID, "⚠️ **System Busy**\n\nA kick operation is already running. Please wait.", nil)
                        }
                        return
                }
                if strings.HasPrefix(data, "ib_confirm_broker_") && requireAdmin(userID) {
                        broker := strings.TrimPrefix(data, "ib_confirm_broker_")
                        // FIX-5: Bounded goroutine — same batchKickSem as confirm_all.
                        select {
                        case batchKickSem <- struct{}{}:
                                appWg.Add(1)
                                go func(b string) {
                                        defer appWg.Done()
                                        defer func() { <-batchKickSem }()
                                        executeBatchKick(chatID, msgID, b)
                                }(broker)
                        default:
                                // [HIGH] BATCH KICK ALERT USER-TRIGGERABLE FIX: removed sendAdminAlert — admin-triggerable spam
                                editMessage(chatID, msgID, "⚠️ **System Busy**\n\nA kick operation is already running. Please wait.", nil)
                        }
                        return
                }
                if data == "ib_cancel" && requireAdmin(userID) {
                        editMessage(chatID, msgID, "❌ **Cancelled**\n\nKoi bhi user kick nahi kiya gaya.", nil)
                        return
                }

                // INDIVIDUAL KICK HANDLERS
                if strings.HasPrefix(data, "kick_yes_") && requireAdmin(userID) {
                        parts := strings.SplitN(strings.TrimPrefix(data, "kick_yes_"), "_", 2)
                        if len(parts) == 2 {
                                tgID, err := strconv.ParseInt(parts[0], 10, 64)
                                if err != nil {
                                        // [HIGH] CALLBACK PARSE ERROR LOG FIX: added function + context
                                        Log.Errorf("handleCallback: kick_yes_ tgID parse error (UserID=%d): %v", userID, err)
                                        return
                                }
                                executeKick(tgID, parts[1], chatID, msgID)
                        }
                        return
                }
                if strings.HasPrefix(data, "kick_no_") && requireAdmin(userID) {
                        parts := strings.SplitN(strings.TrimPrefix(data, "kick_no_"), "_", 2)
                        if len(parts) == 2 {
                                tgID, err := strconv.ParseInt(parts[0], 10, 64)
                                if err != nil {
                                        // [HIGH] CALLBACK PARSE ERROR LOG FIX: added function + context
                                        Log.Errorf("handleCallback: kick_no_ tgID parse error (UserID=%d): %v", userID, err)
                                        return
                                }
                                editMessage(chatID, msgID, fmt.Sprintf("⏭️ **Kick Skipped**\n\nUser `%d` — Account `%s` VIP mein rakha gaya.",
                                        tgID, maskAccountID(parts[1])), nil)
                        }
                        return
                }

                // BROADCAST CALLBACKS
                if data == "ad_brd" && requireAdmin(userID) {
                        showBroadcastAudienceMenu(chatID, msgID)
                        return
                }
                if strings.HasPrefix(data, "brd_audience_") && requireAdmin(userID) {
                        audience := strings.TrimPrefix(data, "brd_audience_")
                        setAdminBroadcastAudience(userID, audience)
                        kb := InlineKeyboard{InlineKeyboard: [][]Button{{{Text: "❌ Cancel", CallbackData: "ad_panel"}}}}
                        editMessage(chatID, msgID, fmt.Sprintf("📢 **Broadcast Ready**\n\n🎯 Audience: %s\n\nAb message bhejo:", getBroadcastAudienceLabel(BroadcastAudience(audience))), kb)
                        setState(userID, "WAITING_BROADCAST")
                        return
                }

                // NORMAL BOT CALLBACKS
                if strings.HasPrefix(data, "verify_") {
                        broker := strings.TrimPrefix(data, "verify_")
                        if !isBrokerEnabled(broker) {
                                sendMessage(chatID, fmt.Sprintf("⚠️ **%s Verification Temporarily Disabled**", strings.ToUpper(broker)), nil)
                                return
                        }
                        // FIX 1: nil guard before RDB.Set
                        if RDB == nil {
                                Log.Warn("⚠️ Redis unavailable — broker state not persisted (verify_ callback)")
                        } else {
                                if err := RDB.Set(ctx, fmt.Sprintf("user:%d:state", userID), "WAITING_"+strings.ToUpper(broker), 5*time.Minute).Err(); err != nil {
                                        Log.Errorf("Redis set error (verify_ state UserID=%d): %v", userID, err)
                                }
                        }
                        caption := fmt.Sprintf("✅ **%s Selected**\n\nPlease enter your **Trading Account Number** below:", strings.ToUpper(broker))
                        if err := sendLocalPhoto(chatID, fmt.Sprintf("images/%s.jpg", strings.ToLower(broker)), caption); err != nil {
                                sendMessage(chatID, caption, nil)
                        }
                } else if data == "p_home" {
                        var count int
                        if err := DB.QueryRow(ctx, "SELECT COUNT(*) FROM verifications WHERE tg_id=$1", userID).Scan(&count); err != nil {
                                Log.Errorf("DB queryrow error (p_home verif count UserID=%d): %v", userID, err)
                                sendBrokerMenu(chatID)
                                return
                        }
                        if count > 0 {
                                showUserPanel(chatID, userID)
                        } else {
                                sendBrokerMenu(chatID)
                        }
                } else if data == "ad_panel" && requireAdmin(userID) {
                        sendAdminPanel(chatID)
                } else if data == "ad_stats" && requireAdmin(userID) {
                        showAdminStats(chatID)
                } else if data == "ad_users" && requireAdmin(userID) {
                        showUserList(chatID)
                } else if data == "ad_search" && requireAdmin(userID) {
                        setState(userID, "WAITING_SEARCH")
                        kb := InlineKeyboard{InlineKeyboard: [][]Button{{{Text: "🔙 Back", CallbackData: "ad_panel"}}}}
                        sendMessage(chatID, "🔍 **User Search**\n\nTelegram ID ya Trading Account Number enter karo:", kb)
                } else if data == "ad_export" && requireAdmin(userID) {
                        exportUsersExcel(chatID)
                } else if data == "ad_switch_user" && requireAdmin(userID) {
                        showUserPanel(chatID, userID)
                } else if data == "p_switch_admin" && requireAdmin(userID) {
                        sendAdminPanel(chatID)
                } else if strings.HasPrefix(data, "reveal_") {
                        // BUG-A FIX (CRITICAL): `data` is already the verified inner payload
                        // returned by the outer verifyCallback call at the top of this handler
                        // (e.g. "reveal_xm_1234"). Calling verifyCallback a second time on the
                        // trimmed string (e.g. "xm_1234") is wrong — it has no timestamp/sig
                        // suffix, so its length < 68 and verifyCallback always returns false,
                        // making the VIP link reveal permanently broken. Use `data` directly.
                        trimmed := strings.TrimPrefix(data, "reveal_")
                        parts := strings.SplitN(trimmed, "_", 2)
                        if len(parts) == 2 {
                                revealLink(chatID, userID, parts[0], parts[1])
                        }
                } else if data == "p_acc" {
                        showVerifiedAccounts(chatID, userID)
                } else if data == "p_brokers" {
                        sendBrokerMenu(chatID)
                } else if data == "p_sup" {
                        kb := InlineKeyboard{InlineKeyboard: [][]Button{
                                {{Text: "🟢 WhatsApp Support", URL: Cfg.WhatsAppURL}},
                                {{Text: "🔵 Telegram Support", URL: Cfg.SupportURL}},
                                {{Text: "🔙 Back", CallbackData: "p_home"}},
                        }}
                        sendMessage(chatID, "📩 **Support**", kb)
                } else if data == "p_logout" {
                        sendMessage(chatID, "🔒 **Secure Logout Successful**", nil)
                        sendBrokerMenu(chatID)
                } else if strings.HasPrefix(data, "info_") {
                        infoType := strings.TrimPrefix(data, "info_")
                        langKey := fmt.Sprintf("user:%d:lang_selected", userID)
                        // FIX 1: nil guard before RDB.Get
                        var isSelected string
                        if RDB == nil {
                                Log.Warn("⚠️ Redis unavailable — defaulting to language selection screen")
                        } else {
                                var langGetErr error
                                isSelected, langGetErr = RDB.Get(ctx, langKey).Result()
                                if langGetErr != nil && !errors.Is(langGetErr, redis.Nil) {
                                        // redis.Nil means key not found — expected, isSelected stays "" (language not yet chosen).
                                        // Any other error is a real Redis failure — log and degrade gracefully.
                                        Log.Warnf("⚠️ Redis get error (lang_selected UserID=%d): %v", userID, langGetErr)
                                        // isSelected remains "" → user sees language selection screen (safe degradation)
                                }
                        }
                        if isSelected == "true" {
                                lang := getUserLanguage(userID)
                                content := getInfoContent(infoType, lang)
                                kb := InlineKeyboard{InlineKeyboard: [][]Button{
                                        {{Text: "🌐 Change Language", CallbackData: "lang_switch_" + infoType}},
                                        {{Text: "🔙 Back", CallbackData: "p_brokers"}},
                                }}
                                sendMessage(chatID, content, kb)
                        } else {
                                kb := InlineKeyboard{InlineKeyboard: [][]Button{
                                        {{Text: "🟢 Hinglish", CallbackData: "setlang_hi_" + infoType}},
                                        {{Text: "🔵 English", CallbackData: "setlang_en_" + infoType}},
                                }}
                                sendMessage(chatID, "🌐 **Select Language** / **Bhasha Chunein**", kb)
                        }
                } else if strings.HasPrefix(data, "setlang_") {
                        parts := strings.SplitN(strings.TrimPrefix(data, "setlang_"), "_", 2)
                        if len(parts) == 2 {
                                setUserLanguage(userID, parts[0])
                                // FIX 1: nil guard before RDB.Set
                                if RDB == nil {
                                        Log.Warn("⚠️ Redis unavailable — lang_selected flag not persisted")
                                } else {
                                        if err := RDB.Set(ctx, fmt.Sprintf("user:%d:lang_selected", userID), "true", 0).Err(); err != nil {
                                                Log.Errorf("Redis set error (lang_selected UserID=%d): %v", userID, err)
                                        }
                                }
                                content := getInfoContent(parts[1], parts[0])
                                kb := InlineKeyboard{InlineKeyboard: [][]Button{
                                        {{Text: "🌐 Change Language", CallbackData: "lang_switch_" + parts[1]}},
                                        {{Text: "🔙 Back", CallbackData: "p_brokers"}},
                                }}
                                sendMessage(chatID, content, kb)
                        }
                } else if strings.HasPrefix(data, "lang_switch_") {
                        infoType := strings.TrimPrefix(data, "lang_switch_")
                        kb := InlineKeyboard{InlineKeyboard: [][]Button{
                                {{Text: "🟢 Hinglish", CallbackData: "setlang_hi_" + infoType}},
                                {{Text: "🔵 English", CallbackData: "setlang_en_" + infoType}},
                        }}
                        sendMessage(chatID, "🌐 **Select Language** / **Bhasha Chunein**", kb)
                }
                return
        }

        // 3. TEXT MESSAGES
        if u.Message != nil {
                chatID := u.Message.Chat.ID
                userID := u.Message.From.ID
                text := u.Message.Text

                // Fix F6: NEVER log message text — may contain account IDs
                debugLog("📩 Message: UserID=%d Len=%d", userID, len(text))

                if !checkRateLimit(userID) {
                        return
                }
                saveUserBasicInfo(userID, u.Message.From.FirstName, u.Message.From.Username)
                sendChatAction(chatID, "typing")

                if text == "/admin" && requireAdmin(userID) {
                        sendAdminPanel(chatID)
                        return
                }

                state := ""
                // FIX 1: nil guard before RDB.Get — treat Redis-unavailable as no state
                if RDB == nil {
                        Log.Warn("⚠️ Redis unavailable — cannot retrieve user state, treating as stateless")
                } else {
                        if val, err := RDB.Get(ctx, fmt.Sprintf("user:%d:state", userID)).Result(); err == nil {
                                state = val
                        } else if !errors.Is(err, redis.Nil) {
                                Log.Warnf("⚠️ Redis get error (user state UserID=%d): %v", userID, err)
                        }
                }

                if state != "" && !strings.HasPrefix(text, "/") {
                        if state == "WAITING_SEARCH" && requireAdmin(userID) {
                                performUserSearch(chatID, text)
                                clearState(userID)
                                return
                        }
                        if state == "WAITING_BROADCAST" && requireAdmin(userID) {
                                audience := getAdminBroadcastAudience(userID)
                                select {
                                case broadcastSem <- struct{}{}:
                                        appWg.Add(1)
                                        go func(a BroadcastAudience) {
                                                defer appWg.Done()
                                                defer func() { <-broadcastSem }()
                                                performBroadcast(chatID, u.Message.MessageID, u.Message.Chat.ID, a)
                                        }(audience)
                                default:
                                        sendMessage(chatID, "⚠️ **Broadcast Already Running** — please wait for it to finish.", nil)
                                }
                                clearState(userID)
                                clearAdminBroadcastAudience(userID)
                                return
                        }

                        var broker string
                        switch state {
                        case "WAITING_XM":
                                broker = "XM"
                        case "WAITING_VANTAGE":
                                broker = "Vantage"
                        case "WAITING_EXNESS":
                                broker = "Exness"
                        }

                        if broker != "" {
                                cleanText := strings.TrimSpace(text)
                                if len(cleanText) < Cfg.MinAccountIDLength {
                                        sendMessage(chatID, fmt.Sprintf("🚫 **Invalid Input**\n\nToo short. Minimum %d digits.", Cfg.MinAccountIDLength), nil)
                                        return
                                }
                                if len(cleanText) > Cfg.MaxAccountIDLength {
                                        sendMessage(chatID, fmt.Sprintf("🚫 **Invalid Input**\n\nToo long. Maximum %d digits.", Cfg.MaxAccountIDLength), nil)
                                        return
                                }
                                for _, r := range cleanText {
                                        if !unicode.IsDigit(r) {
                                                sendMessage(chatID, "🚫 **Invalid Format**\n\nNumbers only. No text or emojis.", nil)
                                                return
                                        }
                                }

                                // Non-blocking queue enqueue
                                qMsgID := sendMessageReturnID(chatID, "⏳ **Verification Queued**\n\nPlease wait...", nil)
                                task := VerifyTask{
                                        UserID:    userID,
                                        ChatID:    chatID,
                                        Broker:    broker,
                                        AccountID: cleanText,
                                        Name:      u.Message.From.FirstName,
                                        MessageID: qMsgID,
                                }
                                // [ISSUE 1] QUEUE RELIABILITY FIX: bounded retry loop — 5 attempts with 20ms backoff
                                enqueued := false
                                for i := 0; i < 5; i++ {
                                        select {
                                        case verifyQueue <- task:
                                                enqueued = true
                                        default:
                                                time.Sleep(20 * time.Millisecond)
                                        }
                                        if enqueued {
                                                break
                                        }
                                }
                                if !enqueued {
                                        verifyDropped.Add(1)
                                        Log.Warnf("⚠️ verifyQueue full — dropping task after 5 retries (total dropped: %d)", verifyDropped.Load())
                                        sendMessage(chatID, msgServerBusy, nil)
                                        // [CRITICAL] ALERT STORM FIX: no sendAdminAlert — user-triggerable
                                }
                                clearState(userID)
                                return
                        }
                }

                if text == "/start" {
                        var count int
                        if err := DB.QueryRow(ctx, "SELECT COUNT(*) FROM verifications WHERE tg_id=$1", userID).Scan(&count); err != nil {
                                Log.Errorf("DB queryrow error (/start verif count UserID=%d): %v", userID, err)
                                sendBrokerMenu(chatID)
                                return
                        }
                        if count > 0 {
                                showUserPanel(chatID, userID)
                        } else {
                                sendBrokerMenu(chatID)
                        }
                } else if text == "/help" {
                        sendMessage(chatID, fmt.Sprintf("📩 Contact: %s", Cfg.SupportURL), nil)
                } else if state == "" {
                        sendMessage(chatID, "⚠️ **Invalid Command**\n\nType /start to restart the bot.", nil)
                }
        }
}
