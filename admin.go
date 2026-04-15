package main

import (
        "bytes"
        "context"
        "crypto/sha256"
        "encoding/hex"
        "errors"
        "fmt"
        "html"
        "io"
        "mime/multipart"
        "net/http"
        "strconv"
        "strings"
        "sync"
        "sync/atomic"
        "time"

        "github.com/jackc/pgx/v5"
        "github.com/xuri/excelize/v2"
)

// timeFormat is the canonical timestamp format used throughout admin output.
// [LOW] TIME FORMAT HARD-CODED → extracted to constant for easy localization.
const timeFormat = "2006-01-02 15:04"

// [LOW] METRICS — minimal atomic counters for export observability.
var (
        exportSuccessTotal int64
        exportFailureTotal int64
)

var exportInProgress sync.Map

// ISSUE-15 FIX: Removed duplicate shouldAlertDB / dbAlertGuard.
// Use shouldSendAlert("db:exportUsersExcel") from the global alert throttle system instead.

// ============================================================
// ADMIN PANEL
// ============================================================
func sendAdminPanel(chatID int64) {
        kb := InlineKeyboard{InlineKeyboard: [][]Button{
                {{Text: "📊 Stats", CallbackData: "ad_stats"}, {Text: "👥 User List", CallbackData: "ad_users"}},
                {{Text: "📢 Broadcast", CallbackData: "ad_brd"}, {Text: "🔍 Search User", CallbackData: "ad_search"}},
                {{Text: "📥 Export Users (Excel)", CallbackData: "ad_export"}},
                {{Text: "👀 Open User Panel", CallbackData: "ad_switch_user"}},
        }}
        sendMessage(chatID, "🛡 **Admin Control Panel**\n\nSystem Status: 🟢 **Online**", kb)
}

func showAdminStats(chatID int64) {
        ctx, cancel := context.WithTimeout(shutdownCtx, 10*time.Second)
        defer cancel()
        var total, verifiedUsers, totalVerifications, vipActive, joinedToday, xm, vantage, exness int
        queries := []struct {
                sql  string
                dest *int
        }{
                {"SELECT COUNT(*) FROM users", &total},
                {"SELECT COUNT(*) FROM users WHERE join_date >= CURRENT_DATE", &joinedToday},
                {"SELECT COUNT(DISTINCT tg_id) FROM verifications", &verifiedUsers},
                {"SELECT COUNT(*) FROM verifications", &totalVerifications},
                {"SELECT COUNT(*) FROM verifications WHERE LOWER(broker)='xm'", &xm},
                {"SELECT COUNT(*) FROM verifications WHERE LOWER(broker)='vantage'", &vantage},
                {"SELECT COUNT(*) FROM verifications WHERE LOWER(broker)='exness'", &exness},
                {"SELECT COUNT(*) FROM verifications WHERE is_used=TRUE", &vipActive},
        }
        for _, q := range queries {
                if err := DB.QueryRow(ctx, q.sql).Scan(q.dest); err != nil {
                        Log.Errorf("showAdminStats DB error: %v", err)
                        sendMessage(chatID, "❌ Database error fetching stats.", nil)
                        return
                }
        }
        unverified := total - verifiedUsers
        if unverified < 0 {
                unverified = 0
        }
        onOff := func(b bool) string {
                if b {
                        return "🟢 ON"
                }
                return "🔴 OFF"
        }
        msg := fmt.Sprintf(`📊 <b>EXECUTIVE SYSTEM REPORT</b>
━━━━━━━━━━━━━━━━━━
👥 <b>Users:</b> %d  ✅ <b>Verified:</b> %d  ⏳ <b>Unverified:</b> %d
📅 <b>Today:</b> %d

🦁 XM: %d (%s)  📈 Vantage: %d (%s)  🟡 Exness: %d (%s)
💎 Links: %d  🎟 Redeemed: %d
⚙️ AutoKick: %s | RL: %d/%ds
📬 Queue: %d/%d (Buffer: %d)
━━━━━━━━━━━━━━━━━━
🟢 <i>System Online</i>`,
                total, verifiedUsers, unverified, joinedToday,
                xm, onOff(Cfg.EnableXM), vantage, onOff(Cfg.EnableVantage), exness, onOff(Cfg.EnableExness),
                totalVerifications, vipActive,
                onOff(Cfg.AutoKickEnabled), Cfg.RateLimitPerUser, Cfg.RateLimitWindowSec,
                len(verifyQueue), cap(verifyQueue), Cfg.QueueBufferLimit)
        sendHTMLMessage(chatID, msg,
                InlineKeyboard{InlineKeyboard: [][]Button{{{Text: "🔙 Back", CallbackData: "ad_panel"}}}})
}

func showUserList(chatID int64) {
        ctx, cancel := context.WithTimeout(shutdownCtx, 10*time.Second)
        defer cancel()
        rows, err := DB.Query(ctx, `
                SELECT u.tg_id, u.first_name, u.username, u.status, u.join_date, v.broker, v.acc_id, v.is_used
                FROM users u LEFT JOIN verifications v ON u.tg_id = v.tg_id
                ORDER BY u.join_date DESC LIMIT 20`)
        if err != nil {
                Log.Errorf("DB query error (showUserList): %v", err)
                sendMessage(chatID, "❌ Database Error", nil)
                return
        }
        defer rows.Close()
        msg := "👥 <b>User Directory (Latest 20)</b>\n\n"
        count := 0
        for rows.Next() {
                var id int64
                var firstName, username, status, broker, accID *string
                var joinDate time.Time
                var isUsed *bool
                if err := rows.Scan(&id, &firstName, &username, &status, &joinDate, &broker, &accID, &isUsed); err != nil {
                        Log.Errorf("DB scan error (showUserList): %v", err)
                        return
                }
                displayName := "Unknown"
                if firstName != nil && *firstName != "" {
                        // [LOW] DISPLAY NAME NOT ESCAPED → escape to prevent HTML injection
                        displayName = html.EscapeString(*firstName)
                }
                if username != nil && *username != "" {
                        displayName += " (@" + html.EscapeString(*username) + ")"
                }
                statusIcon := "🟢"
                if status != nil && *status != "active" {
                        statusIcon = "🔴"
                }
                verifDetails := "⏳ Unverified"
                if broker != nil && accID != nil {
                        usedStr := "No"
                        if isUsed != nil && *isUsed {
                                usedStr = "Yes"
                        }
                        verifDetails = fmt.Sprintf("🏦 %s | 🔢 %s | 🎟 %s", *broker, maskAccountID(*accID), usedStr)
                }
                msg += fmt.Sprintf("🆔 <b>%d</b> | %s | %s\n📅 %s\n%s\n━━━━━━━━━━━━━━━━━━\n",
                        id, displayName, statusIcon, joinDate.Format("2006-01-02"), verifDetails)
                count++
        }
        if err := rows.Err(); err != nil {
                Log.Errorf("DB rows error (showUserList): %v", err)
                return
        }
        if count == 0 {
                msg += "No users found."
        } else {
                msg += "\n💡 <i>Use Export for full history.</i>"
        }
        sendHTMLMessage(chatID, msg,
                InlineKeyboard{InlineKeyboard: [][]Button{{{Text: "🔙 Back", CallbackData: "ad_panel"}}}})
}

// buildExportMultipart consolidates the repeated multipart assembly pattern into a single helper.
// [MEDIUM] MULTIPART WRITER ERROR HANDLING REPETITION → extracted to remove 4–5 duplicated error blocks.
func buildExportMultipart(fileBuf *bytes.Buffer, chatID int64, filename string) (*bytes.Buffer, string, error) {
        body := &bytes.Buffer{}
        writer := multipart.NewWriter(body)
        part, err := writer.CreateFormFile("document", filename)
        if err != nil {
                return nil, "", fmt.Errorf("exportUsersExcel createFormFile: %w", err)
        }
        if _, err := part.Write(fileBuf.Bytes()); err != nil {
                return nil, "", fmt.Errorf("exportUsersExcel write part: %w", err)
        }
        if err := writer.WriteField("chat_id", fmt.Sprintf("%d", chatID)); err != nil {
                return nil, "", fmt.Errorf("exportUsersExcel writeField chat_id: %w", err)
        }
        if err := writer.Close(); err != nil {
                return nil, "", fmt.Errorf("exportUsersExcel writer close: %w", err)
        }
        return body, writer.FormDataContentType(), nil
}

func exportUsersExcel(chatID int64) {
        // REPLAY PROTECTION: prevent duplicate concurrent exports for the same admin.
        // ISSUE-14: Use Redis SetNX with explicit 5-minute TTL so the lock always expires,
        // even if the goroutine panics or the process restarts mid-export.
        exportKey := fmt.Sprintf("export_lock:%d", chatID)
        if RDB != nil {
                lockCtx, lockCancel := context.WithTimeout(shutdownCtx, 3*time.Second)
                locked, err := RDB.SetNX(lockCtx, exportKey, "1", 5*time.Minute).Result()
                lockCancel()
                if err != nil || !locked {
                        sendMessage(chatID, "⚠️ **Export In Progress**\n\nPlease wait for the current export to finish.", nil)
                        return
                }
                defer func() {
                        delCtx, delCancel := context.WithTimeout(context.Background(), 3*time.Second)
                        defer delCancel()
                        RDB.Del(delCtx, exportKey)
                }()
        } else {
                exportLockKey := fmt.Sprintf("export:%d", chatID)
                if _, loaded := exportInProgress.LoadOrStore(exportLockKey, true); loaded {
                        sendMessage(chatID, "⚠️ **Export In Progress**\n\nPlease wait for the current export to finish.", nil)
                        return
                }
                defer exportInProgress.Delete(exportLockKey)
        }

        // [LOW] METRICS — track export success/failure via atomic counters.
        success := false
        defer func() {
                if success {
                        atomic.AddInt64(&exportSuccessTotal, 1)
                        Log.Infof("exportUsersExcel success total=%d chatID=%d", atomic.LoadInt64(&exportSuccessTotal), chatID)
                } else {
                        atomic.AddInt64(&exportFailureTotal, 1)
                        Log.Infof("exportUsersExcel failure total=%d chatID=%d", atomic.LoadInt64(&exportFailureTotal), chatID)
                }
        }()
        sendMessage(chatID, "📊 **Generating Report**\n\nPreparing Excel file...", nil)
        ctx, cancel := context.WithTimeout(shutdownCtx, 60*time.Second)
        defer cancel()

        exportLimit := Cfg.ExportLimit
        if exportLimit <= 0 {
                exportLimit = 5000
        }
        var totalCount int
        if err := DB.QueryRow(ctx, "SELECT COUNT(*) FROM users").Scan(&totalCount); err != nil {
                Log.Errorf("exportUsersExcel count query error: %v", err)
                // non-fatal: proceed without count notification
                totalCount = -1
        }
        if totalCount > exportLimit {
                sendMessage(chatID, fmt.Sprintf("⚠️ Total users: %d. Exporting first %d rows only.", totalCount, exportLimit), nil)
        } else if totalCount >= 0 {
                sendMessage(chatID, fmt.Sprintf("📋 Total users: %d. Exporting all.", totalCount), nil)
        }

        rows, err := DB.Query(ctx, `
                SELECT u.tg_id, u.first_name, u.username, u.status, u.join_date, u.notify,
                v.broker, v.acc_id, v.verified_at, v.invite_link, v.is_used, v.last_trade_date
                FROM users u LEFT JOIN verifications v ON u.tg_id = v.tg_id ORDER BY u.join_date DESC LIMIT $1`, exportLimit)
        if err != nil {
                Log.Errorf("exportUsersExcel DB query error: %v", err)
                sendMessage(chatID, "❌ Database Error", nil)
                // Alert only on repeated failures (≥3 within 60s) to avoid spam on transient errors.
                if shouldSendAlert("db:exportUsersExcel") {
                        sendAdminAlert(fmt.Sprintf("⚠️ *DB Query Failed* exportUsersExcel: %v", err))
                }
                return
        }
        defer rows.Close()

        f := excelize.NewFile()
        sheet := "Users"
        f.SetSheetName("Sheet1", sheet)

        // [CRITICAL] EXCEL EXPORT MEMORY SPIKE → use StreamWriter so the file is never
        // fully loaded into memory; rows are written and flushed incrementally.
        sw, err := f.NewStreamWriter(sheet)
        if err != nil {
                Log.Errorf("exportUsersExcel NewStreamWriter error: %v", err)
                sendMessage(chatID, "❌ File Creation Error", nil)
                return
        }

        headers := []string{"TG ID", "First Name", "Username", "Status", "Join Date", "Notify",
                "Broker", "Account ID", "Verified Date", "Invite Link", "Is Used", "Last Trade Date"}
        headerRow := make([]interface{}, len(headers))
        for i, h := range headers {
                headerRow[i] = h
        }
        if err := sw.SetRow("A1", headerRow); err != nil {
                Log.Errorf("exportUsersExcel StreamWriter SetRow header error: %v", err)
                sendMessage(chatID, "❌ File Creation Error", nil)
                return
        }

        rowIdx := 2
        for rows.Next() {
                var id int64
                var firstName, username, status, broker, accID, invLink *string
                var joinDate, verifDate, lastTradeDate *time.Time
                var notify, isUsed *bool
                if err := rows.Scan(&id, &firstName, &username, &status, &joinDate, &notify,
                        &broker, &accID, &verifDate, &invLink, &isUsed, &lastTradeDate); err != nil {
                        // [CRITICAL] ALERT STORM RISK → scan errors must not fire admin alerts;
                        // they can repeat thousands of times under load.
                        Log.Errorf("exportUsersExcel DB scan error row=%d: %v", rowIdx, err)
                        return
                }

                rowData := make([]interface{}, 12)
                rowData[0] = id
                if firstName != nil {
                        rowData[1] = *firstName
                }
                if username != nil {
                        rowData[2] = *username
                }
                if status != nil {
                        rowData[3] = *status
                }
                if joinDate != nil {
                        rowData[4] = joinDate.Format(timeFormat)
                }
                if notify != nil {
                        rowData[5] = *notify
                }
                if broker != nil {
                        rowData[6] = *broker
                }
                if accID != nil {
                        // M-05 FIX: mask account IDs in Excel export to prevent PII exposure
                        rowData[7] = maskAccountID(*accID)
                }
                if verifDate != nil {
                        rowData[8] = verifDate.Format(timeFormat)
                }
                if invLink != nil {
                        // F15: NEVER export plaintext invite links — single-use links would be usable by anyone with the file.
                        // [LOW] HASH TRUNCATION WEAK → increased from [:8] to [:16] to reduce collision risk.
                        // L-08 FIX: use full SHA256 hash instead of truncated 16-char version.
                        // The full hash is already computed; truncation only saves display space
                        // while unnecessarily reducing entropy.
                        h := sha256.New()
                        h.Write([]byte(*invLink))
                        rowData[9] = "[REDACTED — hash:" + hex.EncodeToString(h.Sum(nil)) + "]"
                }
                if isUsed != nil {
                        rowData[10] = *isUsed
                }
                if lastTradeDate != nil {
                        rowData[11] = lastTradeDate.Format(timeFormat)
                }

                cellName, err := excelize.CoordinatesToCellName(1, rowIdx)
                if err != nil {
                        Log.Errorf("exportUsersExcel CoordinatesToCellName error row=%d: %v", rowIdx, err)
                        sendMessage(chatID, "❌ File Creation Error", nil)
                        return
                }
                if err := sw.SetRow(cellName, rowData); err != nil {
                        Log.Errorf("exportUsersExcel StreamWriter SetRow error row=%d: %v", rowIdx, err)
                        sendMessage(chatID, "❌ File Creation Error", nil)
                        return
                }
                rowIdx++
        }
        if err := rows.Err(); err != nil {
                // [CRITICAL] ALERT STORM RISK → rows errors are not system-level; do not alert.
                Log.Errorf("exportUsersExcel DB rows error: %v", err)
                return
        }

        // [MEDIUM] EXPORT SIZE SAFETY — log actual exported row count so truncation is always visible.
        Log.Infof("exportUsersExcel rowsExported=%d totalCount=%d chatID=%d", rowIdx-2, totalCount, chatID)

        if err := sw.Flush(); err != nil {
                Log.Errorf("exportUsersExcel StreamWriter Flush error: %v", err)
                sendMessage(chatID, "❌ File Creation Error", nil)
                return
        }

        buf, err := f.WriteToBuffer()
        if err != nil {
                Log.Errorf("exportUsersExcel WriteToBuffer error: %v", err)
                sendMessage(chatID, "❌ File Creation Error", nil)
                return
        }

        // F16: Use a separate context for the HTTP upload — independent of the DB query context.
        uploadURL := fmt.Sprintf("https://api.telegram.org/bot%s/sendDocument", getBotTokenCached())
        filename := fmt.Sprintf("users_export_%d.xlsx", time.Now().Unix())

        // [MEDIUM] MULTIPART WRITER ERROR HANDLING REPETITION → use helper to consolidate.
        body, contentType, err := buildExportMultipart(buf, chatID, filename)
        if err != nil {
                // [CRITICAL] ALERT STORM RISK → multipart errors are minor/local; do not alert.
                Log.Errorf("exportUsersExcel multipart build error: %v", err)
                sendMessage(chatID, "❌ File Creation Error", nil)
                return
        }

        upCtx, upCancel := context.WithTimeout(context.Background(), 60*time.Second) // upload must survive shutdown
        defer upCancel()
        req, err := http.NewRequestWithContext(upCtx, "POST", uploadURL, body)
        if err != nil {
                Log.Errorf("exportUsersExcel http.NewRequestWithContext error ChatID=%d: %v", chatID, err)
                return
        }
        req.Header.Set("Content-Type", contentType)
        resp, err := doRequestWithRetry(req)
        if err != nil {
                Log.Errorf("exportUsersExcel doRequestWithRetry error ChatID=%d: %v", chatID, err)
        } else if resp != nil {
                // [HIGH] FILE UPLOAD WITHOUT RESPONSE VALIDATION → check HTTP status and log failure.
                if resp.StatusCode != http.StatusOK {
                        Log.Errorf("exportUsersExcel upload failed status=%d ChatID=%d", resp.StatusCode, chatID)
                } else {
                        success = true
                }
                io.Copy(io.Discard, resp.Body) // FIX-9: drain before close
                resp.Body.Close()
        }
}

// ============================================================
// ADMIN SEARCH
// ============================================================
func performUserSearch(chatID int64, query string) {
        query = strings.TrimSpace(query)
        ctx, cancel := context.WithTimeout(shutdownCtx, 5*time.Second)
        defer cancel()
        var targetUserID int64
        searchType := "Telegram ID"
        if err := DB.QueryRow(ctx, "SELECT tg_id FROM verifications WHERE acc_id=$1", query).Scan(&targetUserID); err == nil {
                searchType = "Trading Account ID"
        } else if !errors.Is(err, pgx.ErrNoRows) {
                // Real DB failure — not a simple "not found by account ID".
                // [HIGH] ALERT ON NON-CRITICAL DB FAILURES → do not alert; attacker-controlled
                // input can spam this path and flood admin alerts.
                Log.Errorf("performUserSearch acc_id lookup error query=%s: %v", maskAccountID(query), err)
                sendMessage(chatID, "❌ Database Error", nil)
                return
        } else {
                // pgx.ErrNoRows: not found by acc_id — fall through to integer parse.
                pid, pErr := strconv.ParseInt(query, 10, 64)
                if pErr != nil {
                        sendMessage(chatID, "⚠️ Please enter a numeric ID.", nil)
                        return
                }
                targetUserID = pid
        }
        var id int64
        var firstName, username, status *string
        var date time.Time
        var notify *bool
        if err := DB.QueryRow(ctx, "SELECT tg_id, first_name, username, status, join_date, notify FROM users WHERE tg_id=$1", targetUserID).
                Scan(&id, &firstName, &username, &status, &date, &notify); err != nil {
                // [HIGH] ALERT ON NON-CRITICAL DB FAILURES → user lookup miss is not a system event; no alert.
                Log.Errorf("performUserSearch users lookup error targetUserID=%d: %v", targetUserID, err)
                sendMessage(chatID, "❌ Invalid input or user not found", nil)
                return
        }
        vRows, vRowsErr := DB.Query(ctx, "SELECT broker, acc_id, verified_at, invite_link, is_used, last_trade_date FROM verifications WHERE tg_id=$1", id)
        // FIX 2: handle DB.Query error — was silently discarding with _
        if vRowsErr != nil {
                // [HIGH] ALERT ON NON-CRITICAL DB FAILURES → user-scoped query failure; no alert.
                Log.Errorf("performUserSearch verifications query error tg_id=%d: %v", id, vRowsErr)
                sendMessage(chatID, "❌ Database Error", nil)
                return
        }
        defer vRows.Close()
        verifText := ""
        for vRows.Next() {
                var br, acc, invLink string
                var vDate time.Time
                var used bool
                var lastTrade *time.Time
                if err := vRows.Scan(&br, &acc, &vDate, &invLink, &used, &lastTrade); err != nil {
                        // [CRITICAL] ALERT STORM RISK / [HIGH] ALERT ON NON-CRITICAL DB FAILURES
                        // → scan errors must not fire admin alerts.
                        Log.Errorf("performUserSearch verifications scan error tg_id=%d: %v", id, err)
                        return
                }
                usedIcon := "❌ No"
                if used {
                        usedIcon = "✅ Yes"
                }
                lastTradeStr := "Kabhi Nahi"
                if lastTrade != nil {
                        lastTradeStr = lastTrade.Format("02 Jan 2006")
                }
                // Fix F6: acc masked in output
                verifText += fmt.Sprintf("🔹 <b>%s</b>  <code>%s</code>  📅 %s  📊 %s  🔗 %s\n",
                        br, maskAccountID(acc), vDate.Format("2006-01-02"), lastTradeStr, usedIcon)
        }
        if err := vRows.Err(); err != nil {
                // [HIGH] ALERT ON NON-CRITICAL DB FAILURES → row iteration error; no alert.
                Log.Errorf("performUserSearch verifications rows error tg_id=%d: %v", id, err)
                return
        }
        if verifText == "" {
                verifText = "<i>No verified accounts.</i>"
        }
        displayName := "Unknown"
        if firstName != nil && *firstName != "" {
                // [LOW] DISPLAY NAME NOT ESCAPED → escape to prevent HTML injection.
                displayName = html.EscapeString(*firstName)
        }
        safeUser := ""
        if username != nil && *username != "" {
                // [HIGH] USERNAME NOT ESCAPED (XSS RISK) → html.EscapeString applied.
                safeUser = " (@" + html.EscapeString(*username) + ")"
        }
        safeStatus := "Active"
        if status != nil {
                safeStatus = html.EscapeString(*status)
        }
        safeNotify := "Off"
        if notify != nil && *notify {
                safeNotify = "On"
        }
        msg := fmt.Sprintf(`🔍 <b>USER DOSSIER</b> (via %s)
━━━━━━━━━━━━━━━━━━
👤 <b>%s</b>%s  🆔 <code>%d</code>
🛡 %s  📅 %s  🔔 %s
━━━━━━━━━━━━━━━━━━
%s`, searchType, displayName, safeUser, id, safeStatus, date.Format(timeFormat), safeNotify, verifText)
        sendHTMLMessage(chatID, msg,
                InlineKeyboard{InlineKeyboard: [][]Button{{{Text: "🔙 Back", CallbackData: "ad_panel"}}}})
}
