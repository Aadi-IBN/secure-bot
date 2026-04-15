package main

import (
        "bytes"
        "context"
        "encoding/json"
        "fmt"
        "html"
        "io"
        "math/rand"
        "net/http"
        "net/url"
        "runtime/debug"
        "strconv"
        "strings"
        "sync"
        "sync/atomic"
        "time"
)

// ============================================================
// CONFIGURABLE CONSTANTS
// [LOW]    HARDCODED TIME VALUES — 200ms, 2s replaced with named constants
// [MEDIUM] JITTER HARD-CODED    — rand.Intn(500) replaced with named constant
// ============================================================
const (
        broadcastRetryBaseDelayMS = 200
        broadcastRetryJitterMS    = 500
        kickCheckActivityDelayMS  = 200
        rateLimitSleepDuration    = 2 * time.Second
        inactiveMaxTotal          = 50000
)

// ============================================================
// THROTTLED ALERT HELPER
// Uses shouldSendAlert from workers.go (single global alert throttle system).
// ============================================================
func throttledAdminAlert(key, msg string) {
        if shouldSendAlert(key) {
                sendAdminAlert(msg)
        }
}

func showBroadcastAudienceMenu(chatID int64, msgID int) {
        var rows [][]Button
        rows = append(rows, []Button{{Text: "📢 All Users", CallbackData: "brd_audience_all"}})
        if Cfg.EnableXM {
                rows = append(rows, []Button{{Text: "🦁 XM Users Only", CallbackData: "brd_audience_xm"}})
        }
        if Cfg.EnableVantage {
                rows = append(rows, []Button{{Text: "📈 Vantage Users Only", CallbackData: "brd_audience_vantage"}})
        }
        if Cfg.EnableExness {
                rows = append(rows, []Button{{Text: "🟡 Exness Users Only", CallbackData: "brd_audience_exness"}})
        }
        rows = append(rows,
                []Button{{Text: "💎 Active VIP Only", CallbackData: "brd_audience_vip_active"}},
                []Button{{Text: "❌ Cancel", CallbackData: "ad_panel"}},
        )
        kb := InlineKeyboard{InlineKeyboard: rows}
        if msgID > 0 {
                editMessage(chatID, msgID, "📢 **Broadcast System**\n\n🎯 Audience select karo:", kb)
        } else {
                sendMessage(chatID, "📢 **Broadcast System**\n\n🎯 Audience select karo:", kb)
        }
}

func getBroadcastAudienceLabel(a BroadcastAudience) string {
        switch a {
        case AudienceAll:
                return "📢 All Users"
        case AudienceXM:
                return "🦁 XM Users"
        case AudienceVantage:
                return "📈 Vantage Users"
        case AudienceExness:
                return "🟡 Exness Users"
        case AudienceVIPActive:
                return "💎 Active VIP Members"
        default:
                return "📢 All Users"
        }
}

var adminAudienceLocal sync.Map

func parseAudience(val string) BroadcastAudience {
        switch BroadcastAudience(val) {
        case AudienceAll, AudienceXM, AudienceVantage, AudienceExness, AudienceVIPActive:
                return BroadcastAudience(val)
        default:
                Log.Warnf("parseAudience: unknown audience %q — defaulting to all", val)
                return AudienceAll
        }
}

func setAdminBroadcastAudience(userID int64, audience string) {
        parsed := parseAudience(audience)
        adminAudienceLocal.Store(userID, parsed)
        if RDB == nil {
                return
        }
        ctx, cancel := context.WithTimeout(shutdownCtx, 5*time.Second)
        defer cancel()
        if err := RDB.Set(ctx, fmt.Sprintf("admin:%d:brd_audience", userID), string(parsed), 10*time.Minute).Err(); err != nil {
                Log.Errorf("setAdminBroadcastAudience Redis set error userID=%d: %v", userID, err)
        }
}

func getAdminBroadcastAudience(userID int64) BroadcastAudience {
        if RDB == nil {
                if v, ok := adminAudienceLocal.Load(userID); ok {
                        return v.(BroadcastAudience)
                }
                return AudienceAll
        }
        ctx, cancel := context.WithTimeout(shutdownCtx, 3*time.Second)
        defer cancel()
        val, err := RDB.Get(ctx, fmt.Sprintf("admin:%d:brd_audience", userID)).Result()
        if err != nil || val == "" {
                if v, ok := adminAudienceLocal.Load(userID); ok {
                        return v.(BroadcastAudience)
                }
                return AudienceAll
        }
        a := parseAudience(val)
        return a
}

func clearAdminBroadcastAudience(userID int64) {
        adminAudienceLocal.Delete(userID)
        if RDB == nil {
                return
        }
        ctx, cancel := context.WithTimeout(shutdownCtx, 5*time.Second)
        defer cancel()
        if err := RDB.Del(ctx, fmt.Sprintf("admin:%d:brd_audience", userID)).Err(); err != nil {
                Log.Warnf("clearAdminBroadcastAudience Redis Del error userID=%d: %v", userID, err)
        }
}

func streamBroadcastUsers(audience BroadcastAudience, fn func(uid int64) bool) (int, error) {
        ctx, cancel := context.WithTimeout(shutdownCtx, 30*time.Minute)
        defer cancel()
        var query string
        var args []interface{}
        switch audience {
        case AudienceXM:
                query, args = "SELECT DISTINCT tg_id FROM verifications WHERE LOWER(broker)=$1", []interface{}{"xm"}
        case AudienceVantage:
                query, args = "SELECT DISTINCT tg_id FROM verifications WHERE LOWER(broker)=$1", []interface{}{"vantage"}
        case AudienceExness:
                query, args = "SELECT DISTINCT tg_id FROM verifications WHERE LOWER(broker)=$1", []interface{}{"exness"}
        case AudienceVIPActive:
                query = "SELECT DISTINCT tg_id FROM verifications WHERE is_used=TRUE"
        default:
                query = "SELECT tg_id FROM users"
        }
        rows, err := DB.Query(ctx, query, args...)
        if err != nil {
                // [MEDIUM] DB ALERT OVERUSE: log only — caller decides whether to alert
                Log.Errorf("streamBroadcastUsers DB query error audience=%s: %v", audience, err)
                return 0, err
        }
        defer rows.Close()
        count := 0
        var scanErr error
        for rows.Next() {
                var uid int64
                if err := rows.Scan(&uid); err != nil {
                        // [CRITICAL] ALERT STORM: scan errors are not system failures — log only, no alert
                        Log.Errorf("streamBroadcastUsers DB scan error audience=%s: %v", audience, err)
                        scanErr = err
                        break
                }
                count++
                if !fn(uid) {
                        break
                }
        }
        if scanErr != nil {
                Log.Errorf("streamBroadcastUsers scan failure audience=%s count=%d: %v", audience, count, scanErr)
                return count, scanErr
        }
        if err := rows.Err(); err != nil {
                // [MEDIUM] STREAM ERROR OVER-ESCALATION: log only — no alert for transient DB issues
                Log.Errorf("streamBroadcastUsers rows.Err audience=%s: %v", audience, err)
                return count, err
        }
        return count, nil
}

func countBroadcastUsers(audience BroadcastAudience) (int, error) {
        ctx, cancel := context.WithTimeout(shutdownCtx, 10*time.Second)
        defer cancel()
        var query string
        var args []interface{}
        switch audience {
        case AudienceXM:
                query, args = "SELECT COUNT(DISTINCT tg_id) FROM verifications WHERE LOWER(broker)=$1", []interface{}{"xm"}
        case AudienceVantage:
                query, args = "SELECT COUNT(DISTINCT tg_id) FROM verifications WHERE LOWER(broker)=$1", []interface{}{"vantage"}
        case AudienceExness:
                query, args = "SELECT COUNT(DISTINCT tg_id) FROM verifications WHERE LOWER(broker)=$1", []interface{}{"exness"}
        case AudienceVIPActive:
                query = "SELECT COUNT(DISTINCT tg_id) FROM verifications WHERE is_used=TRUE"
        default:
                query = "SELECT COUNT(*) FROM users"
        }
        var n int
        if err := DB.QueryRow(ctx, query, args...).Scan(&n); err != nil {
                // [MEDIUM] DB ALERT OVERUSE: log only — caller decides whether to alert
                Log.Errorf("countBroadcastUsers DB queryrow error audience=%s: %v", audience, err)
                return 0, err
        }
        return n, nil
}

func performBroadcast(adminChatID int64, messageID int, fromChatID int64, audience BroadcastAudience) {
        defer func() {
                if r := recover(); r != nil {
                        // [LOW] PANIC STACK TRACE MISSING: include full stack trace
                        Log.Errorf("performBroadcast panicked: %v\n%s", r, debug.Stack())
                        if shouldSendAlert("panic:performBroadcast") {
                                sendAdminAlert(fmt.Sprintf("🔴 *PANIC — performBroadcast*\n\n💥 `%v`\n🎯 Audience: `%s`", r, audience))
                        }
                }
        }()

        audienceLabel := getBroadcastAudienceLabel(audience)

        brdReplayKey := fmt.Sprintf("broadcast:%d", adminChatID)
        if isReplayAttack(brdReplayKey) {
                sendMessage(adminChatID, "⚠️ **Broadcast Already Running**\n\nA broadcast for this audience is already in progress.", nil)
                return
        }

        sendMessage(adminChatID, fmt.Sprintf("⏳ **Broadcasting...**\n\n🎯 %s | Workers: %d", audienceLabel, Cfg.BroadcastWorkers), nil)

        total, countErr := countBroadcastUsers(audience)
        if countErr != nil {
                Log.Errorf("countBroadcastUsers error audience=%s: %v", audience, countErr)
                sendMessage(adminChatID, "❌ DB Error fetching user count.", nil)
                return
        }
        if total == 0 {
                sendMessage(adminChatID, fmt.Sprintf("⚠️ No users for audience: %s", audienceLabel), nil)
                return
        }

        var sent, failed, blocked int64
        var broadcastStopped int32

        var blockedUsers []int64
        var blockedMu sync.Mutex

        rateLimiter := time.NewTicker(time.Duration(Cfg.BroadcastDelayMS) * time.Millisecond)
        defer rateLimiter.Stop()

        // [MEDIUM] NO BACKPRESSURE CONTROL: bounded worker pool — workCh capacity == BroadcastWorkers;
        // dispatch blocks when pool is full, providing natural backpressure.
        workCh := make(chan int64, Cfg.BroadcastWorkers)
        var wg sync.WaitGroup

        progressDone := make(chan struct{})
        progressMsgID := sendMessageReturnID(adminChatID, fmt.Sprintf("📊 **Broadcast Progress**\n\n👥 Total: %d\n⏳ Sending...", total), nil)
        go func() {
                defer func() {
                        if r := recover(); r != nil {
                                Log.Errorf("performBroadcast progress reporter panicked: %v", r)
                        }
                }()
                t := time.NewTicker(5 * time.Second)
                defer t.Stop()
                for {
                        select {
                        case <-progressDone:
                                return
                        case <-t.C:
                                s, f, b := atomic.LoadInt64(&sent), atomic.LoadInt64(&failed), atomic.LoadInt64(&blocked)
                                editMessage(adminChatID, progressMsgID,
                                        fmt.Sprintf("📊 **Progress**\n\n✅ %d  ❌ %d  🚫 %d  ⏳ %d/%d", s, f, b, s+f+b, total), nil)
                        }
                }
        }()

        // Fixed pool of exactly BroadcastWorkers goroutines — no unbounded goroutine spawning
        for w := 0; w < Cfg.BroadcastWorkers; w++ {
                wg.Add(1)
                go func() {
                        defer wg.Done()
                        for {
                                select {
                                case userID, ok := <-workCh:
                                        if !ok {
                                                return
                                        }
                                        // [CRITICAL] FAILED COUNT WRONG: broadcastStopped is a stop-condition flag,
                                        // NOT a worker failure — removed incorrect atomic.AddInt64(&failed, 1)
                                        if atomic.LoadInt32(&broadcastStopped) == 1 {
                                                continue
                                        }

                                        var lastErr error
                                        for attempt := 0; attempt <= Cfg.BroadcastRetryCount; attempt++ {
                                                if atomic.LoadInt32(&broadcastStopped) == 1 {
                                                        return
                                                }
                                                if attempt > 0 {
                                                        // [MEDIUM] JITTER HARD-CODED: use named constants
                                                        time.Sleep(time.Duration(broadcastRetryBaseDelayMS+rand.Intn(broadcastRetryJitterMS)) * time.Millisecond)
                                                }
                                                bCtx, bCancel := context.WithTimeout(shutdownCtx, 10*time.Second)
                                                url := fmt.Sprintf("https://api.telegram.org/bot%s/copyMessage", getBotTokenCached())
                                                payload, err := json.Marshal(TGCopyMessage{
                                                        ChatID:     userID,
                                                        FromChatID: fromChatID,
                                                        MessageID:  messageID,
                                                })
                                                if err != nil {
                                                        Log.Errorf("performBroadcast json.Marshal TGCopyMessage userID=%d: %v", userID, err)
                                                        bCancel()
                                                        return
                                                }
                                                req, err := http.NewRequestWithContext(bCtx, "POST", url, bytes.NewBuffer(payload))
                                                if err != nil {
                                                        Log.Errorf("performBroadcast http.NewRequestWithContext userID=%d: %v", userID, err)
                                                        bCancel()
                                                        return
                                                }
                                                req.Header.Set("Content-Type", "application/json")
                                                resp, err := doRequestWithRetry(req)
                                                bCancel()

                                                if err != nil {
                                                        lastErr = err
                                                        continue
                                                }
                                                // [HIGH] RETRY WITHOUT ERROR CLASSIFICATION:
                                                // Permanent errors (401, 404, 410) must NOT be retried.
                                                switch resp.StatusCode {
                                                case 200:
                                                        io.Copy(io.Discard, resp.Body)
                                                        resp.Body.Close()
                                                        atomic.AddInt64(&sent, 1)
                                                        return
                                                case 403:
                                                        // [MEDIUM] M-05 BOT-BLOCKED VS PRIVACY-RESTRICTED:
                                                        // Only permanently delete users who have explicitly blocked the bot
                                                        // or have deactivated accounts. Other 403 reasons (e.g. privacy
                                                        // settings, channel restrictions) must NOT cause record deletion.
                                                        var tgErr struct {
                                                                Description string `json:"description"`
                                                        }
                                                        bodyBytes, _ := io.ReadAll(resp.Body)
                                                        resp.Body.Close()
                                                        _ = json.Unmarshal(bodyBytes, &tgErr)
                                                        atomic.AddInt64(&blocked, 1)
                                                        desc := strings.ToLower(tgErr.Description)
                                                        if strings.Contains(desc, "blocked by the user") ||
                                                                strings.Contains(desc, "user is deactivated") {
                                                                blockedMu.Lock()
                                                                blockedUsers = append(blockedUsers, userID)
                                                                blockedMu.Unlock()
                                                        }
                                                        return
                                                case 400:
                                                        // 400 = Bad Request — treat as permanent send failure, do NOT delete the user record.
                                                        io.Copy(io.Discard, resp.Body)
                                                        resp.Body.Close()
                                                        atomic.AddInt64(&failed, 1)
                                                        return
                                                case 401, 404, 410:
                                                        // Permanent — do NOT retry
                                                        io.Copy(io.Discard, resp.Body)
                                                        resp.Body.Close()
                                                        atomic.AddInt64(&failed, 1)
                                                        return
                                                case 429:
                                                        io.Copy(io.Discard, resp.Body)
                                                        resp.Body.Close()
                                                        // [LOW] HARDCODED TIME: use named constant
                                                        time.Sleep(rateLimitSleepDuration)
                                                        lastErr = fmt.Errorf("rate limited")
                                                        continue
                                                default:
                                                        io.Copy(io.Discard, resp.Body)
                                                        resp.Body.Close()
                                                        lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
                                                        continue
                                                }
                                        }

                                        if lastErr != nil {
                                                newFailed := atomic.AddInt64(&failed, 1)
                                                if newFailed >= int64(Cfg.MaxBatchErrors) {
                                                        if atomic.CompareAndSwapInt32(&broadcastStopped, 0, 1) {
                                                                if shouldSendAlert("broadcast:circuit_breaker") {
                                                                        sendAdminAlert(fmt.Sprintf(
                                                                                "🔴 *Broadcast Circuit Breaker TRIGGERED*\n\n🎯 %s\n❌ Failures: %d\n✅ Sent: %d\n\nAll workers STOPPED.",
                                                                                audienceLabel, newFailed, atomic.LoadInt64(&sent)))
                                                                }
                                                                Log.Warnf("performBroadcast circuit_breaker triggered failures=%d audience=%s", newFailed, audience)
                                                        }
                                                }
                                        }
                                case <-shutdownCtx.Done():
                                        return
                                }
                        }
                }()
        }

        _, streamErr := streamBroadcastUsers(audience, func(uid int64) bool {
                if atomic.LoadInt32(&broadcastStopped) == 1 {
                        return false
                }
                <-rateLimiter.C
                select {
                case workCh <- uid:
                case <-shutdownCtx.Done():
                        return false
                }
                return true
        })

        close(workCh)
        wg.Wait()
        close(progressDone)

        if streamErr != nil {
                Log.Errorf("performBroadcast stream error audience=%s: %v", audience, streamErr)
                return
        }

        if len(blockedUsers) > 0 {
                appWg.Add(1)
                go func(uids []int64) {
                        defer appWg.Done()
                        const chunkSize = 100
                        for i := 0; i < len(uids); i += chunkSize {
                                end := i + chunkSize
                                if end > len(uids) {
                                        end = len(uids)
                                }
                                chunk := uids[i:end]
                                cleanCtx, cleanCancel := context.WithTimeout(shutdownCtx, 15*time.Second)
                                tx, txErr := DB.Begin(cleanCtx)
                                if txErr != nil {
                                        Log.Errorf("performBroadcast TX begin error batch delete: %v", txErr)
                                        if shouldSendAlert("broadcast:tx_cleanup") {
                                                sendAdminAlert(fmt.Sprintf("⚠️ *TX Begin Error* (broadcast batch delete): %v", txErr))
                                        }
                                        cleanCancel()
                                        return
                                }
                                if _, err1 := tx.Exec(cleanCtx, "DELETE FROM verifications WHERE tg_id = ANY($1)", chunk); err1 != nil {
                                        tx.Rollback(cleanCtx)
                                        Log.Errorf("performBroadcast TX exec error batch delete verifications: %v", err1)
                                        if shouldSendAlert("broadcast:tx_cleanup") {
                                                sendAdminAlert(fmt.Sprintf("⚠️ *TX Exec Error* (broadcast batch delete verifications): %v", err1))
                                        }
                                        cleanCancel()
                                        return
                                }
                                if _, err2 := tx.Exec(cleanCtx, "DELETE FROM users WHERE tg_id = ANY($1)", chunk); err2 != nil {
                                        tx.Rollback(cleanCtx)
                                        Log.Errorf("performBroadcast TX exec error batch delete users: %v", err2)
                                        if shouldSendAlert("broadcast:tx_cleanup") {
                                                sendAdminAlert(fmt.Sprintf("⚠️ *TX Exec Error* (broadcast batch delete users): %v", err2))
                                        }
                                        cleanCancel()
                                        return
                                }
                                if err := tx.Commit(cleanCtx); err != nil {
                                        tx.Rollback(cleanCtx)
                                        Log.Errorf("performBroadcast TX commit error batch delete: %v", err)
                                        if shouldSendAlert("broadcast:tx_cleanup") {
                                                sendAdminAlert(fmt.Sprintf("⚠️ *TX Commit Error* (broadcast batch delete): %v\n\n%d records may NOT be deleted!", err, len(chunk)))
                                        }
                                        cleanCancel()
                                        return
                                }
                                cleanCancel()
                        }
                        // [LOW] NO METRICS EXPORT: structured completion metric via log
                        Log.Infof("performBroadcast batch_clean blocked_users=%d", len(uids))
                }(blockedUsers)
        }

        s, f, b := atomic.LoadInt64(&sent), atomic.LoadInt64(&failed), atomic.LoadInt64(&blocked)
        cbNote := ""
        if atomic.LoadInt32(&broadcastStopped) == 1 {
                cbNote = "\n⚠️ **Circuit Breaker: TRIGGERED** — broadcast stopped early!"
        }
        editMessage(adminChatID, progressMsgID, fmt.Sprintf(
                "✅ **Broadcast Complete**\n\n🎯 %s\n📨 Sent: %d  🚫 Blocked: %d  ❌ Failed: %d  📊 Total: %d\n⚙️ Workers: %d | Delay: %dms%s",
                audienceLabel, s, b, f, total, Cfg.BroadcastWorkers, Cfg.BroadcastDelayMS, cbNote), nil)
        // [LOW] NO METRICS EXPORT: structured completion metrics via log
        Log.Infof("performBroadcast done audience=%s sent=%d failed=%d blocked=%d circuit_breaker=%v",
                audience, s, f, b, atomic.LoadInt32(&broadcastStopped) == 1)
}

// ============================================================
// AUTO KICK — 15-DAY INACTIVITY
// ============================================================
func simpleAutoKick() {
        select {
        case <-time.After(5 * time.Minute):
        case <-shutdownCtx.Done():
                Log.Info("simpleAutoKick: shutdown during warmup — exiting")
                return
        }

        appWg.Add(1)
        go func() { defer appWg.Done(); runKickCheck() }()

        ticker := time.NewTicker(24 * time.Hour)
        defer ticker.Stop()
        for {
                select {
                case <-ticker.C:
                        appWg.Add(1)
                        go func() { defer appWg.Done(); runKickCheck() }()
                case <-shutdownCtx.Done():
                        Log.Info("simpleAutoKick: shutdown — stopping")
                        return
                }
        }
}

func runKickCheck() {
        defer func() {
                if r := recover(); r != nil {
                        // [LOW] PANIC STACK TRACE MISSING: include full stack trace
                        Log.Errorf("runKickCheck panicked: %v\n%s", r, debug.Stack())
                        if shouldSendAlert("panic:runKickCheck") {
                                sendAdminAlert(fmt.Sprintf("🔴 *PANIC — runKickCheck*\n\n💥 `%v`\n\nInactive users may NOT have been processed!", r))
                        }
                }
        }()

        Log.Info("🔍 Starting 15-day inactivity check...")
        // [CRITICAL] MEMORY BUILDUP: context extended to 30min to cover full streaming +
        // per-account API check time rather than only the initial DB query.
        ctx, cancel := context.WithTimeout(shutdownCtx, 30*time.Minute)
        defer cancel()
        rows, err := DB.Query(ctx, `
                SELECT v.tg_id, v.acc_id, v.broker, v.verified_at,
                       COALESCE(u.first_name, '') as first_name,
                       COALESCE(u.username, '') as username
                FROM verifications v LEFT JOIN users u ON v.tg_id = u.tg_id`)
        if err != nil {
                Log.Errorf("runKickCheck DB query error: %v", err)
                if shouldSendAlert("db:autokick") {
                        sendAdminAlert(fmt.Sprintf("🔴 *DB Failure — Auto Kick*\n\nError: %v\n\nInactive users NOT processed!", err))
                }
                return
        }
        defer rows.Close()

        type Entry struct {
                TgID       int64
                AccID      string
                Broker     string
                VerifiedAt time.Time
                FirstName  string
                Username   string
        }

        fifteenDaysAgo := time.Now().AddDate(0, 0, -15)

        // [MEDIUM] LARGE SLICE BUILDUP (inactiveUsers): bounded at inactiveMaxTotal entries
        var inactiveUsers []InactiveUser
        totalChecked := 0

        // [HIGH] API DOWN ALERT INSIDE LOOP: once-per-run flags — fires at most one alert
        // per broker per runKickCheck call regardless of how many accounts are affected.
        exnessAPIDown := false
        vantageAPIDown := false
        xmAPIDown := false

        // [CRITICAL] MEMORY BUILDUP: stream and process inline — no full []Entry slice allocated.
        // Memory usage is O(1) per row; only the bounded inactiveUsers slice grows.
        for rows.Next() {
                select {
                case <-shutdownCtx.Done():
                        Log.Info("runKickCheck: shutdown — stopping mid-check")
                        return
                default:
                }

                var e Entry
                if err := rows.Scan(&e.TgID, &e.AccID, &e.Broker, &e.VerifiedAt, &e.FirstName, &e.Username); err != nil {
                        // [CRITICAL] ALERT STORM: scan errors are not system failures — log only, no alert
                        Log.Errorf("runKickCheck DB scan error: %v", err)
                        return
                }
                totalChecked++

                if !isBrokerEnabled(e.Broker) {
                        continue
                }

                var lastTradeDate *time.Time
                var reason string
                var isInactive bool

                switch strings.ToLower(e.Broker) {
                case "exness":
                        lastTradeDate, reason = checkExnessActivity(e.AccID)
                        if reason == "CONNECTION_ERROR" || reason == "CONFIG_ERROR" || reason == "TOKEN_EXPIRED" {
                                // [HIGH] API DOWN ALERT INSIDE LOOP: alert once per run
                                if !exnessAPIDown {
                                        exnessAPIDown = true
                                        if shouldSendAlert("exness_api") {
                                                throttledAdminAlert("exness_api_down", "⚠️ *Exness API Down*\n\nAccounts SKIPPED.")
                                        }
                                }
                                continue
                        }
                        if reason == "NOT_FOUND" {
                                // M-04 FIX: account is no longer under this affiliate — treat as
                                // inactive with a specific reason, consistent with XM handling.
                                isInactive, reason = true, "Ab affiliate ke under nahi"
                        } else if lastTradeDate == nil || lastTradeDate.Before(fifteenDaysAgo) {
                                isInactive = true
                                if reason == "NEVER_TRADED" {
                                        reason = "Kabhi trade nahi kiya"
                                } else {
                                        reason = "15 din se koi trade nahi"
                                }
                        }
                case "vantage":
                        lastTradeDate, reason = checkVantageActivity(e.AccID)
                        if reason == "CONNECTION_ERROR" || reason == "CONFIG_ERROR" {
                                // [HIGH] API DOWN ALERT INSIDE LOOP: alert once per run
                                if !vantageAPIDown {
                                        vantageAPIDown = true
                                        if shouldSendAlert("vantage_api") {
                                                throttledAdminAlert("vantage_api_down", "⚠️ *Vantage API Down / Token Missing*\n\nAccounts SKIPPED.")
                                        }
                                }
                                continue
                        }
                        if lastTradeDate == nil || lastTradeDate.Before(fifteenDaysAgo) {
                                isInactive = true
                                if reason == "NEVER_TRADED" {
                                        reason = "Kabhi trade nahi kiya"
                                } else {
                                        reason = "15 din se koi trade nahi"
                                }
                        }
                case "xm":
                        archived, validated, xmErr := checkXMActivity(e.AccID)
                        if xmErr == "CONNECTION_ERROR" || xmErr == "CONFIG_ERROR" {
                                // [HIGH] API DOWN ALERT INSIDE LOOP: alert once per run
                                if !xmAPIDown {
                                        xmAPIDown = true
                                        if shouldSendAlert("xm_api") {
                                                throttledAdminAlert("xm_api_down", "⚠️ *XM API Down / Token Missing*\n\nAccounts SKIPPED.")
                                        }
                                }
                                continue
                        }
                        if xmErr == "NOT_FOUND" {
                                isInactive, reason = true, "Ab affiliate ke under nahi"
                        } else if archived {
                                isInactive, reason = true, "Account archived/closed"
                        } else if !validated {
                                isInactive, reason = true, "Account validated nahi"
                        } else if e.VerifiedAt.Before(fifteenDaysAgo) {
                                isInactive, reason = true, "15 din se koi activity nahi"
                        }
                }

                if isInactive {
                        if lastTradeDate != nil {
                                uCtx, uCancel := context.WithTimeout(shutdownCtx, 5*time.Second)
                                if _, uErr := DB.Exec(uCtx, `UPDATE verifications SET last_trade_date=$1 WHERE acc_id=$2`, lastTradeDate, e.AccID); uErr != nil {
                                        Log.Errorf("runKickCheck last_trade_date update accID=%s: %v", maskAccountID(e.AccID), uErr)
                                        uCancel()
                                        return
                                }
                                uCancel()
                        }
                        lastStr := "Kabhi Nahi"
                        if lastTradeDate != nil {
                                lastStr = lastTradeDate.Format("02 Jan 2006")
                        }
                        // [MEDIUM] LARGE SLICE BUILDUP: enforce cap to bound memory
                        if len(inactiveUsers) < inactiveMaxTotal {
                                inactiveUsers = append(inactiveUsers, InactiveUser{
                                        TgID: e.TgID, AccID: e.AccID, Broker: e.Broker,
                                        FirstName: e.FirstName, Username: e.Username,
                                        LastTradeDate: lastStr, Reason: reason,
                                })
                        } else {
                                Log.Warnf("runKickCheck inactiveUsers cap reached=%d tgID=%d skipped", inactiveMaxTotal, e.TgID)
                        }
                }

                // [LOW] HARDCODED TIME VALUES: use named constant
                select {
                case <-time.After(time.Duration(kickCheckActivityDelayMS) * time.Millisecond):
                case <-shutdownCtx.Done():
                        Log.Info("runKickCheck: shutdown during activity scan — stopping")
                        return
                }
        }

        // [MEDIUM] STREAM ERROR OVER-ESCALATION: log only — no alert for transient DB issues
        if err := rows.Err(); err != nil {
                Log.Errorf("runKickCheck rows.Err: %v", err)
                return
        }

        // [LOW] NO METRICS EXPORT: structured completion metrics via log
        Log.Infof("runKickCheck total_checked=%d inactive=%d", totalChecked, len(inactiveUsers))

        if totalChecked == 0 {
                return
        }

        if len(inactiveUsers) == 0 {
                for _, adminID := range Cfg.AdminIDs {
                        sendMessage(adminID, fmt.Sprintf("✅ **Inactivity Check Complete**\n\n📅 %s\n\n🎉 Koi user inactive nahi!", time.Now().Format("02 Jan 2006")), nil)
                }
                return
        }

        batchJSON, err := json.Marshal(inactiveUsers)
        if err != nil {
                if shouldSendAlert("batch:marshal") {
                        sendAdminAlert(fmt.Sprintf("⚠️ *inactive_batch Marshal Failed*: %v — batch NOT stored in Redis", err))
                }
                return
        }
        encBatch, encErr := encryptValue(string(batchJSON))
        if encErr != nil {
                if shouldSendAlert("batch:encrypt") {
                        sendAdminAlert(fmt.Sprintf("⚠️ *inactive_batch Encrypt Failed*: %v — batch NOT stored in Redis", encErr))
                }
        } else {
                setInactiveBatchLocal(inactiveUsers)
                if RDB == nil {
                        Log.Warn("runKickCheck: Redis unavailable — inactive_batch stored in-memory only")
                } else {
                        storeCtx, storeCancel := context.WithTimeout(shutdownCtx, 5*time.Second)
                        if err := RDB.Set(storeCtx, "inactive_batch", encBatch, 24*time.Hour).Err(); err != nil {
                                Log.Errorf("runKickCheck: Redis write failure inactive_batch: %v", err)
                        }
                        storeCancel()
                }
        }

        for _, adminID := range Cfg.AdminIDs {
                sendInactiveSummary(adminID, inactiveUsers)
        }
}

func sendInactiveSummary(adminChatID int64, users []InactiveUser) {
        xm, vantage, exness := 0, 0, 0
        for _, u := range users {
                switch strings.ToLower(u.Broker) {
                case "xm":
                        xm++
                case "vantage":
                        vantage++
                case "exness":
                        exness++
                }
        }
        msg := fmt.Sprintf(`📊 <b>INACTIVITY REPORT</b>
━━━━━━━━━━━━━━━━━━
📅 <b>Date:</b> %s ⏰ %s
🔴 <b>Total Inactive: %d</b>
🦁 XM: <b>%d</b>  📈 Vantage: <b>%d</b>  🟡 Exness: <b>%d</b>
━━━━━━━━━━━━━━━━━━
<i>15 din se trade nahi</i>`,
                time.Now().Format("02 Jan 2006"), time.Now().Format("15:04"),
                len(users), xm, vantage, exness)
        kb := InlineKeyboard{InlineKeyboard: [][]Button{
                {{Text: "✅ Sabko Kick Karo", CallbackData: "ib_kickall"}},
                {{Text: "🏦 Broker-wise Dekho", CallbackData: "ib_brokerwise"}},
                {{Text: "📋 Full List Dekho", CallbackData: "ib_fulllist"}},
                {{Text: "❌ Abhi Kuch Mat Karo", CallbackData: "ib_cancel"}},
        }}
        sendHTMLMessage(adminChatID, msg, kb)
}

func showBrokerWiseBreakdown(chatID int64, msgID int) {
        users := getInactiveBatch()
        if users == nil {
                editMessage(chatID, msgID, "⚠️ **Session Expired**\n\nKripya dobara /admin karein.", nil)
                return
        }
        xmU, vU, eU := []InactiveUser{}, []InactiveUser{}, []InactiveUser{}
        for _, u := range users {
                switch strings.ToLower(u.Broker) {
                case "xm":
                        xmU = append(xmU, u)
                case "vantage":
                        vU = append(vU, u)
                case "exness":
                        eU = append(eU, u)
                }
        }
        msg := fmt.Sprintf("🏦 <b>BROKER-WISE BREAKDOWN</b>\n━━━━━━━━━━━━━━━━━━\n🦁 XM: <b>%d</b>  📈 Vantage: <b>%d</b>  🟡 Exness: <b>%d</b>",
                len(xmU), len(vU), len(eU))
        kb := InlineKeyboard{InlineKeyboard: [][]Button{
                {{Text: fmt.Sprintf("🦁 XM (%d) Kick", len(xmU)), CallbackData: "ib_kickbroker_xm"}},
                {{Text: fmt.Sprintf("📈 Vantage (%d) Kick", len(vU)), CallbackData: "ib_kickbroker_vantage"}},
                {{Text: fmt.Sprintf("🟡 Exness (%d) Kick", len(eU)), CallbackData: "ib_kickbroker_exness"}},
                {{Text: "✅ Sabko Kick", CallbackData: "ib_kickall"}, {Text: "📋 Full List", CallbackData: "ib_fulllist"}},
                {{Text: "❌ Cancel", CallbackData: "ib_cancel"}},
        }}
        editMessageHTML(chatID, msgID, msg, kb)
}

func showInactiveFullList(chatID int64, msgID int, page int) {
        users := getInactiveBatch()
        if users == nil {
                editMessage(chatID, msgID, "⚠️ **Session Expired**\n\nKripya dobara /admin karein.", nil)
                return
        }
        perPage, total := 10, len(users)
        if total == 0 {
                editMessage(chatID, msgID, "✅ **No inactive users in current batch.**", nil)
                return
        }
        totalPages := (total + perPage - 1) / perPage
        if page >= totalPages {
                page = totalPages - 1
        }
        if page < 0 {
                page = 0
        }
        start := page * perPage
        end := start + perPage
        if end > total {
                end = total
        }
        msg := fmt.Sprintf("📋 <b>INACTIVE USERS</b> (%d-%d of %d)\n━━━━━━━━━━━━━━━━━━\n", start+1, end, total)
        for i, u := range users[start:end] {
                name := html.EscapeString(u.FirstName)
                if u.Username != "" {
                        name += " (@" + html.EscapeString(u.Username) + ")"
                }
                if name == "" {
                        name = fmt.Sprintf("ID: %d", u.TgID)
                }
                icon := "🏦"
                switch strings.ToLower(u.Broker) {
                case "xm":
                        icon = "🦁"
                case "vantage":
                        icon = "📈"
                case "exness":
                        icon = "🟡"
                }
                msg += fmt.Sprintf("%d. <b>%s</b>\n   %s %s | <code>%s</code>\n   📅 %s | ❌ %s\n\n",
                        start+i+1, name, icon, u.Broker, maskAccountID(u.AccID), u.LastTradeDate, u.Reason)
        }
        navRow := []Button{}
        if page > 0 {
                navRow = append(navRow, Button{Text: "◀️ Prev", CallbackData: fmt.Sprintf("ib_page_%d", page-1)})
        }
        navRow = append(navRow, Button{Text: fmt.Sprintf("Page %d/%d", page+1, totalPages), CallbackData: "ib_cancel"})
        if page < totalPages-1 {
                navRow = append(navRow, Button{Text: "Next ▶️", CallbackData: fmt.Sprintf("ib_page_%d", page+1)})
        }
        kb := InlineKeyboard{InlineKeyboard: [][]Button{
                navRow,
                {{Text: "✅ Sabko Kick", CallbackData: "ib_kickall"}, {Text: "🏦 Broker-wise", CallbackData: "ib_brokerwise"}},
                {{Text: "❌ Cancel", CallbackData: "ib_cancel"}},
        }}
        editMessageHTML(chatID, msgID, msg, kb)
}

func showKickAllConfirmation(chatID int64, msgID int, brokerFilter string) {
        users := getInactiveBatch()
        if users == nil {
                editMessage(chatID, msgID, "⚠️ **Session Expired**", nil)
                return
        }
        count, brokerName := 0, "Sabhi Brokers"
        if brokerFilter == "all" {
                count = len(users)
        } else {
                for _, u := range users {
                        if strings.EqualFold(u.Broker, brokerFilter) {
                                count++
                        }
                }
                brokerName = strings.ToUpper(brokerFilter)
        }
        confirmData := "ib_confirm_all"
        if brokerFilter != "all" {
                confirmData = "ib_confirm_broker_" + brokerFilter
        }
        msg := fmt.Sprintf("⚠️ <b>FINAL CONFIRMATION</b>\n━━━━━━━━━━━━━━━━━━\nAap <b>%d users</b> ko VIP se remove karenge.\n🏦 %s | ⚙️ CB: %d errors\nYeh action REVERSE nahi hoga.\n━━━━━━━━━━━━━━━━━━\nConfirm?",
                count, brokerName, Cfg.MaxBatchErrors)
        kb := InlineKeyboard{InlineKeyboard: [][]Button{{
                {Text: "✅ Confirm Kick", CallbackData: confirmData},
                {Text: "❌ Cancel", CallbackData: "ib_cancel"},
        }}}
        editMessageHTML(chatID, msgID, msg, kb)
}

func executeBatchKick(chatID int64, msgID int, brokerFilter string) {
        users := getInactiveBatch()
        if users == nil {
                editMessage(chatID, msgID, "⚠️ **Session Expired**", nil)
                return
        }

        var toKick []InactiveUser
        if brokerFilter == "all" {
                toKick = users
        } else {
                for _, u := range users {
                        if strings.EqualFold(u.Broker, brokerFilter) {
                                toKick = append(toKick, u)
                        }
                }
        }

        total := len(toKick)
        if total == 0 {
                editMessage(chatID, msgID, "⚠️ **Koi user nahi mila**", nil)
                return
        }

        editMessageHTML(chatID, msgID, fmt.Sprintf("⏳ <b>Kicking %d users...</b>\n\nCircuit breaker: %d max errors", total, Cfg.MaxBatchErrors), nil)

        results := map[string]map[string]int{
                "xm": {"s": 0, "e": 0}, "vantage": {"s": 0, "e": 0}, "exness": {"s": 0, "e": 0},
        }
        totalSuccess, totalError := 0, 0
        var kickedAccIDs []string
        cbTriggered := false

        for i, u := range toKick {
                select {
                case <-shutdownCtx.Done():
                        return
                default:
                }

                if totalError >= Cfg.MaxBatchErrors && !cbTriggered {
                        cbTriggered = true
                        if shouldSendAlert("kickbatch:circuit_breaker") {
                                sendAdminAlert(fmt.Sprintf("🔴 *Circuit Breaker Triggered*\n\nKick stopped after %d errors.\n✅ %d kicked  ❌ %d errors  📊 %d remaining",
                                        totalError, totalSuccess, totalError, total-i))
                        }
                        editMessageHTML(chatID, msgID, fmt.Sprintf("🚨 <b>Circuit Breaker!</b>\n\n%d errors ke baad stopped.\n✅ %d kicked  ❌ %d errors",
                                totalError, totalSuccess, totalError), nil)
                        break
                }

                if i > 0 && i%10 == 0 {
                        editMessageHTML(chatID, msgID, fmt.Sprintf("⏳ <b>Progress: %d/%d</b>\n✅ %d  ❌ %d errors", i, total, totalSuccess, totalError), nil)
                }

                kickOK := kickUserFromVIP(u.TgID)

                bKey := strings.ToLower(u.Broker)
                if _, ok := results[bKey]; !ok {
                        results[bKey] = map[string]int{"s": 0, "e": 0}
                }
                if kickOK {
                        kickedAccIDs = append(kickedAccIDs, u.AccID)
                        results[bKey]["s"]++
                        totalSuccess++
                } else {
                        results[bKey]["e"]++
                        totalError++
                }

                select {
                case <-time.After(100 * time.Millisecond):
                case <-shutdownCtx.Done():
                        return
                }
        }

        if len(kickedAccIDs) > 0 {
                const chunkSize = 100

                // ISSUE-03 FIX: Atomic CTE — delete verifications + users in a single
                // transaction per chunk so partial deletes cannot occur.
                for i := 0; i < len(kickedAccIDs); i += chunkSize {
                        end := i + chunkSize
                        if end > len(kickedAccIDs) {
                                end = len(kickedAccIDs)
                        }
                        chunk := kickedAccIDs[i:end]
                        bCtx, bCancel := context.WithTimeout(shutdownCtx, 15*time.Second)
                        tx, txErr := DB.Begin(bCtx)
                        if txErr != nil {
                                Log.Errorf("executeBatchKick TX begin error: %v", txErr)
                                if shouldSendAlert("kickbatch:tx") {
                                        sendAdminAlert(fmt.Sprintf("⚠️ *TX Begin Error* (atomic delete): %v\n\n%d records may remain!", txErr, len(kickedAccIDs)-i))
                                }
                                bCancel()
                                return
                        }
                        // C-01 FIX: guard the user deletion with NOT EXISTS so that users who
                        // still have at least one OTHER active verification are never removed.
                        // Without this guard the original CTE deleted the users row even when
                        // only one of their broker accounts was kicked.
                        _, err := tx.Exec(bCtx, `
                                WITH deleted_verifications AS (
                                        DELETE FROM verifications WHERE acc_id = ANY($1) RETURNING tg_id
                                )
                                DELETE FROM users
                                WHERE tg_id IN (SELECT DISTINCT tg_id FROM deleted_verifications)
                                AND NOT EXISTS (
                                        SELECT 1 FROM verifications WHERE verifications.tg_id = users.tg_id
                                )
                        `, chunk)
                        if err != nil {
                                tx.Rollback(bCtx)
                                Log.Errorf("executeBatchKick DB exec error atomic delete: %v", err)
                                if shouldSendAlert("kickbatch:tx") {
                                        sendAdminAlert(fmt.Sprintf("⚠️ *DB Exec Error* (atomic delete)\n\nError: %v\n\n%d records may remain!", err, len(chunk)))
                                }
                                bCancel()
                                return
                        }
                        if err := tx.Commit(bCtx); err != nil {
                                tx.Rollback(bCtx)
                                Log.Errorf("executeBatchKick TX commit error: %v", err)
                                if shouldSendAlert("kickbatch:tx") {
                                        sendAdminAlert(fmt.Sprintf("⚠️ *TX Commit Error* (atomic delete): %v\n\n%d records may NOT be deleted!", err, len(chunk)))
                                }
                                bCancel()
                                return
                        }
                        bCancel()
                }

                // [LOW] NO METRICS EXPORT: structured completion metric via log
                Log.Infof("executeBatchKick deleted verifications+users for %d acc_ids (atomic CTE)", len(kickedAccIDs))
        }

        delCtx, delCancel := context.WithTimeout(shutdownCtx, 3*time.Second)
        if RDB != nil {
                if err := RDB.Del(delCtx, "inactive_batch").Err(); err != nil {
                        Log.Warnf("executeBatchKick Redis Del error inactive_batch: %v", err)
                }
        }
        delCancel()

        report := fmt.Sprintf(`✅ <b>KICK COMPLETE</b>
━━━━━━━━━━━━━━━━━━
✅ <b>Kicked:</b> %d  ❌ <b>Errors:</b> %d  📊 <b>Total:</b> %d
🦁 XM: %d  📈 Vantage: %d  🟡 Exness: %d
━━━━━━━━━━━━━━━━━━
📨 <i>Sabko notification bhej diya gaya</i>`,
                totalSuccess, totalError, total,
                results["xm"]["s"], results["vantage"]["s"], results["exness"]["s"])

        editMessageHTML(chatID, msgID, report,
                InlineKeyboard{InlineKeyboard: [][]Button{{{Text: "🔙 Admin Panel", CallbackData: "ad_panel"}}}})
        Log.Infof("executeBatchKick success=%d error=%d", totalSuccess, totalError)
}

var (
        inactiveBatchMu    sync.RWMutex
        inactiveBatchLocal []InactiveUser
)

func setInactiveBatchLocal(users []InactiveUser) {
        inactiveBatchMu.Lock()
        inactiveBatchLocal = users
        inactiveBatchMu.Unlock()
}

func getInactiveBatchLocal() []InactiveUser {
        inactiveBatchMu.RLock()
        defer inactiveBatchMu.RUnlock()
        if inactiveBatchLocal == nil {
                return nil
        }
        cp := make([]InactiveUser, len(inactiveBatchLocal))
        copy(cp, inactiveBatchLocal)
        return cp
}

func getInactiveBatch() []InactiveUser {
        if RDB == nil {
                return getInactiveBatchLocal()
        }
        ctx, cancel := context.WithTimeout(shutdownCtx, 5*time.Second)
        defer cancel()
        enc, err := RDB.Get(ctx, "inactive_batch").Result()
        if err != nil || enc == "" {
                return getInactiveBatchLocal()
        }
        data, decErr := decryptValue(enc)
        if decErr != nil {
                Log.Errorf("getInactiveBatch decrypt failed: %v", decErr)
                if shouldSendAlert("batch:decrypt") {
                        sendAdminAlert(fmt.Sprintf("⚠️ *inactive_batch Decrypt Failed*: %v — session reset required", decErr))
                }
                return nil
        }
        var users []InactiveUser
        if err := json.Unmarshal([]byte(data), &users); err != nil {
                Log.Errorf("getInactiveBatch json.Unmarshal error: %v", err)
                if shouldSendAlert("batch:unmarshal") {
                        sendAdminAlert(fmt.Sprintf("⚠️ *json.Unmarshal Error* (getInactiveBatch): %v — session reset required", err))
                }
                return nil
        }
        return users
}

// ============================================================
// BROKER ACTIVITY CHECKS
// ============================================================
func checkExnessActivity(accID string) (*time.Time, string) {
        token, tokenErr := getSecureToken("exness")
        if tokenErr != nil || token == "" {
                if shouldSendAlert("exness_token") {
                        throttledAdminAlert("exness_token_missing", "🔴 *Exness Token Missing*")
                }
                return nil, "CONFIG_ERROR"
        }
        today := time.Now().Format("2006-01-02")
        ctx, cancel := context.WithTimeout(shutdownCtx, 30*time.Second)
        defer cancel()
        req, err := http.NewRequestWithContext(ctx, "GET", "https://my.exnessaffiliates.com/api/reports/clients/accounts/", nil)
        if err != nil {
                // [CRITICAL] ALERT STORM: request-build errors are not system failures — log only
                Log.Errorf("checkExnessActivity http.NewRequestWithContext accID=%s: %v", maskAccountID(accID), err)
                return nil, "REQUEST_ERROR"
        }
        req.Header.Set("Authorization", "JWT "+token)
        req.Header.Set("Accept", "application/json")
        q := req.URL.Query()
        q.Add("limit", "10")
        q.Add("offset", "0")
        q.Add("from", "2020-01-01")
        q.Add("to", today)
        q.Add("client_account", accID)
        req.URL.RawQuery = q.Encode()
        resp, err := doRequestWithRetry(req)
        if err != nil {
                // [CRITICAL] ALERT STORM: API retry errors — log only; caller fires once-per-run alert
                Log.Errorf("checkExnessActivity doRequestWithRetry accID=%s: %v", maskAccountID(accID), err)
                return nil, "CONNECTION_ERROR"
        }
        defer resp.Body.Close()
        if resp.StatusCode == 401 {
                renewExnessTokenOnce()
                return nil, "TOKEN_EXPIRED"
        }
        // [HIGH] HTTP RESPONSE VALIDATION: strict status check
        if resp.StatusCode != 200 {
                Log.Errorf("checkExnessActivity non-200 status=%d accID=%s", resp.StatusCode, maskAccountID(accID))
                return nil, "API_ERROR"
        }
        // BUG-D FIX (LOW): io.ReadAll already consumes the full body to EOF.
        // The subsequent io.Copy(io.Discard, resp.Body) was a no-op — removed.
        bodyBytes, readErr := io.ReadAll(resp.Body)
        if readErr != nil {
                // [CRITICAL] ALERT STORM: read errors are not system failures — log only
                Log.Errorf("checkExnessActivity io.ReadAll accID=%s: %v", maskAccountID(accID), readErr)
                return nil, "API_ERROR"
        }
        type exnessActivityItem struct {
                ClientAccount          interface{} `json:"client_account"`
                ClientAccountLastTrade interface{} `json:"client_account_last_trade"`
        }
        type exnessActivityResponse struct {
                Data []exnessActivityItem `json:"data"`
        }
        var items []exnessActivityItem
        if err := json.Unmarshal(bodyBytes, &items); err != nil {
                var wrapped exnessActivityResponse
                if err2 := json.Unmarshal(bodyBytes, &wrapped); err2 != nil {
                        // [CRITICAL] ALERT STORM: decode errors are not system failures — log only
                        Log.Errorf("checkExnessActivity JSON decode accID=%s: %v", maskAccountID(accID), err)
                        return nil, "API_ERROR"
                }
                items = wrapped.Data
        }
        if len(items) == 10 {
                Log.Warnf("checkExnessActivity: received exactly limit=10 results for accID=%s — possible pagination issue (server may not filter by client_account)", maskAccountID(accID))
        }

        target := strings.TrimSpace(accID)
        for _, item := range items {
                var accStr string
                switch v := item.ClientAccount.(type) {
                case string:
                        accStr = strings.TrimSpace(v)
                case float64:
                        accStr = strconv.FormatFloat(v, 'f', -1, 64)
                }
                if accStr != target {
                        continue
                }
                if item.ClientAccountLastTrade != nil {
                        if ds, ok := item.ClientAccountLastTrade.(string); ok && ds != "" {
                                for _, layout := range []string{"2006-01-02", "2006-01-02T15:04:05"} {
                                        if t, err := time.Parse(layout, ds); err == nil {
                                                return &t, "Success"
                                        }
                                }
                        }
                }
                return nil, "NEVER_TRADED"
        }
        return nil, "NOT_FOUND"
}

func checkVantageActivity(accID string) (*time.Time, string) {
        vantageSecret, vsErr := getSecureToken("vantage_secret")
        if vsErr != nil || vantageSecret == "" {
                if shouldSendAlert("vantage_secret") {
                        throttledAdminAlert("vantage_secret_missing", "🔴 *Vantage Secret Missing* — activity check failing! Check Redis/cache/env.")
                }
                return nil, "CONFIG_ERROR"
        }
        payload, err := json.Marshal(VantageActivityPayload{UserID: Cfg.VantageUserID, Secret: vantageSecret})
        if err != nil {
                // [CRITICAL] ALERT STORM: marshal errors are not system failures — log only
                Log.Errorf("checkVantageActivity json.Marshal accID=%s: %v", maskAccountID(accID), err)
                return nil, "JSON_ERROR"
        }
        ctx, cancel := context.WithTimeout(shutdownCtx, 30*time.Second)
        defer cancel()
        vantageActivityURL := Cfg.VantageActivityAPIUrl
        if vantageActivityURL == "" {
                vantageActivityURL = "https://openapi.vantagemarkets.com/api/ibData/commissionData"
        }
        req, err := http.NewRequestWithContext(ctx, "POST",
                vantageActivityURL, bytes.NewBuffer(payload))
        if err != nil {
                // [CRITICAL] ALERT STORM: request-build errors are not system failures — log only
                Log.Errorf("checkVantageActivity http.NewRequestWithContext accID=%s: %v", maskAccountID(accID), err)
                return nil, "REQUEST_ERROR"
        }
        req.Header.Set("Content-Type", "application/json")
        resp, err := doRequestWithRetry(req)
        if err != nil {
                // [CRITICAL] ALERT STORM: API retry errors — log only; caller fires once-per-run alert
                Log.Errorf("checkVantageActivity doRequestWithRetry accID=%s: %v", maskAccountID(accID), err)
                return nil, "CONNECTION_ERROR"
        }
        defer resp.Body.Close()
        // [HIGH] HTTP RESPONSE VALIDATION: strict status check
        if resp.StatusCode != 200 {
                Log.Errorf("checkVantageActivity non-200 status=%d accID=%s", resp.StatusCode, maskAccountID(accID))
                return nil, "API_ERROR"
        }
        var result struct {
                Code int `json:"code"`
                Data []struct {
                        Account       interface{} `json:"account"`
                        LastTradeTime interface{} `json:"lastTradeTime"`
                } `json:"data"`
        }
        if err := json.NewDecoder(resp.Body).Decode(&result); err != nil || result.Code != 1 {
                io.Copy(io.Discard, resp.Body)
                return nil, "API_ERROR"
        }
        io.Copy(io.Discard, resp.Body)
        target := strings.TrimSpace(accID)
        for _, acc := range result.Data {
                var accStr string
                switch v := acc.Account.(type) {
                case float64:
                        accStr = strconv.FormatInt(int64(v), 10)
                case string:
                        accStr = strings.TrimSpace(v)
                }
                if accStr != target {
                        continue
                }
                if acc.LastTradeTime == nil {
                        return nil, "NEVER_TRADED"
                }
                switch v := acc.LastTradeTime.(type) {
                case float64:
                        t := time.Unix(int64(v)/1000, 0)
                        return &t, "Success"
                case string:
                        if v == "" {
                                return nil, "NEVER_TRADED"
                        }
                        for _, layout := range []string{"2006-01-02T15:04:05", "2006-01-02"} {
                                if t, err := time.Parse(layout, v); err == nil {
                                        return &t, "Success"
                                }
                        }
                }
                return nil, "PARSE_ERROR"
        }
        return nil, "NOT_FOUND"
}

func checkXMActivity(accID string) (bool, bool, string) {
        xmToken, xmErr := getSecureToken("xm")
        if xmErr != nil || xmToken == "" {
                if shouldSendAlert("xm_token") {
                        throttledAdminAlert("xm_token_missing", "🔴 *XM Token Missing* — activity check failing! Check Redis/cache/env.")
                }
                return false, false, "CONFIG_ERROR"
        }
        ctx, cancel := context.WithTimeout(shutdownCtx, 15*time.Second)
        defer cancel()
        req, err := http.NewRequestWithContext(ctx, "GET",
                fmt.Sprintf("https://mypartners.xm.com/api/traders/%s", url.PathEscape(accID)), nil)
        if err != nil {
                // [CRITICAL] ALERT STORM: request-build errors are not system failures — log only
                Log.Errorf("checkXMActivity http.NewRequestWithContext accID=%s: %v", maskAccountID(accID), err)
                return false, false, "REQUEST_ERROR"
        }
        req.Header.Set("Authorization", "Bearer "+xmToken)
        req.Header.Set("User-Agent", "Mozilla/5.0")
        resp, err := doRequestWithRetry(req)
        if err != nil {
                // [CRITICAL] ALERT STORM: API retry errors — log only; caller fires once-per-run alert
                Log.Errorf("checkXMActivity doRequestWithRetry accID=%s: %v", maskAccountID(accID), err)
                return false, false, "CONNECTION_ERROR"
        }
        defer resp.Body.Close()
        // [HIGH] HTTP RESPONSE VALIDATION: strict per-status handling
        switch resp.StatusCode {
        case 404:
                return false, false, "NOT_FOUND"
        case 401:
                if shouldSendAlert("xm_token_expired") {
                        throttledAdminAlert("xm_token_expired", "⚠️ *XM Token Expired* — Update XM_TOKEN immediately!")
                }
                return false, false, "UNAUTHORIZED"
        case 200:
        default:
                Log.Errorf("checkXMActivity non-200 status=%d accID=%s", resp.StatusCode, maskAccountID(accID))
                return false, false, "API_ERROR"
        }
        var result struct {
                Archived  bool `json:"archived"`
                Validated bool `json:"validated"`
        }
        if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
                io.Copy(io.Discard, resp.Body)
                return false, false, "PARSE_ERROR"
        }
        io.Copy(io.Discard, resp.Body)
        return result.Archived, result.Validated, "Success"
}

// ============================================================
// INDIVIDUAL KICK
// ============================================================
func executeKick(tgID int64, accID string, adminChatID int64, adminMsgID int) {
        if ok := kickUserFromVIP(tgID); !ok {
                Log.Errorf("executeKick kickUserFromVIP failed — skipping DB deletion tgID=%d", tgID)
                editMessage(adminChatID, adminMsgID,
                        fmt.Sprintf("❌ **Kick Failed**\n\nCould not remove user `%d` from VIP — no DB changes made.", tgID), nil)
                return
        }
        ctx, cancel := context.WithTimeout(shutdownCtx, 10*time.Second)
        defer cancel()
        if _, err := DB.Exec(ctx, `DELETE FROM verifications WHERE acc_id=$1`, accID); err != nil {
                // [CRITICAL] ALERT STORM: individual user DB errors are not system failures — log only
                Log.Errorf("executeKick DB exec error delete verifications accID=%s: %v", maskAccountID(accID), err)
                return
        }
        var remaining int
        if err := DB.QueryRow(ctx, `SELECT COUNT(*) FROM verifications WHERE tg_id=$1`, tgID).Scan(&remaining); err != nil {
                // [CRITICAL] ALERT STORM: individual user DB errors are not system failures — log only
                Log.Errorf("executeKick DB queryrow error remaining count tgID=%d: %v", tgID, err)
                return
        }
        if remaining == 0 {
                if _, err := DB.Exec(ctx, `DELETE FROM users WHERE tg_id=$1`, tgID); err != nil {
                        // [CRITICAL] ALERT STORM: individual user DB errors are not system failures — log only
                        Log.Errorf("executeKick DB exec error delete users tgID=%d: %v", tgID, err)
                        return
                }
        }
        editMessage(adminChatID, adminMsgID,
                fmt.Sprintf("✅ **Kick Executed**\n\nUser `%d` — Account `%s` removed.", tgID, maskAccountID(accID)), nil)
}

func kickUserFromVIP(userID int64) bool {
        body, err := json.Marshal(TGBanMember{ChatID: Cfg.VipChannelID, UserID: userID})
        if err != nil {
                Log.Errorf("kickUserFromVIP json.Marshal userID=%d: %v", userID, err)
                return false
        }
        banURL := fmt.Sprintf("https://api.telegram.org/bot%s/banChatMember", getBotTokenCached())
        ctx1, cancel1 := context.WithTimeout(shutdownCtx, 10*time.Second)
        req1, err := http.NewRequestWithContext(ctx1, "POST", banURL, bytes.NewBuffer(body))
        if err != nil {
                Log.Errorf("kickUserFromVIP http.NewRequestWithContext ban userID=%d: %v", userID, err)
                cancel1()
                return false
        }
        req1.Header.Set("Content-Type", "application/json")
        resp1, err1 := doRequestWithRetry(req1)
        cancel1()
        if err1 != nil {
                Log.Errorf("kickUserFromVIP doRequestWithRetry ban userID=%d: %v", userID, err1)
                return false
        }
        banOK := resp1.StatusCode == 200
        if !banOK {
                Log.Warnf("kickUserFromVIP ban non-200 status=%d userID=%d", resp1.StatusCode, userID)
        }
        io.Copy(io.Discard, resp1.Body)
        resp1.Body.Close()

        if !banOK {
                return false
        }

        select {
        case <-time.After(2 * time.Second):
        case <-shutdownCtx.Done():
                return false
        }

        // L-08 FIX: re-marshal for the unban request rather than sharing the same
        // byte slice. The first bytes.NewBuffer(body) is consumed by the ban HTTP
        // request; creating an explicit new marshal makes the independence explicit
        // and safe regardless of any future changes to the ban request path.
        unbanBody, err := json.Marshal(TGBanMember{ChatID: Cfg.VipChannelID, UserID: userID})
        if err != nil {
                Log.Errorf("kickUserFromVIP json.Marshal unban userID=%d: %v", userID, err)
                return false
        }
        unbanURL := fmt.Sprintf("https://api.telegram.org/bot%s/unbanChatMember", getBotTokenCached())
        ctx2, cancel2 := context.WithTimeout(shutdownCtx, 10*time.Second)
        req2, err := http.NewRequestWithContext(ctx2, "POST", unbanURL, bytes.NewBuffer(unbanBody))
        if err != nil {
                Log.Errorf("kickUserFromVIP http.NewRequestWithContext unban userID=%d: %v", userID, err)
                cancel2()
                return false
        }
        req2.Header.Set("Content-Type", "application/json")
        resp2, err2 := doRequestWithRetry(req2)
        cancel2()
        if err2 != nil {
                Log.Errorf("kickUserFromVIP doRequestWithRetry unban userID=%d: %v", userID, err2)
                return false
        }
        if resp2.StatusCode != 200 {
                Log.Warnf("kickUserFromVIP unban non-200 status=%d userID=%d", resp2.StatusCode, userID)
        }
        io.Copy(io.Discard, resp2.Body)
        resp2.Body.Close()

        lang := getUserLanguage(userID)
        kickMsg := "⚠️ **Access Revoked**\n\nAapko VIP Group se remove kiya gaya hai kyunki aapne 15 din se koi trade nahi ki hai.\n\nWapas join karne ke liye /start karein."
        if lang == "en" {
                kickMsg = "⚠️ **Access Revoked**\n\nYou have been removed from the VIP Group due to 15 days of trading inactivity.\n\nTo rejoin, verify again using /start."
        }
        sendMessage(userID, kickMsg, nil)
        return true
}
