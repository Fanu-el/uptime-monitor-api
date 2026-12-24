package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

type tenantBot struct {
	tenantID     int64
	tokenCipher  []byte
	lastUpdateID int64
}

func (a *app) telegramUpdates(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	workers := make(chan struct{}, 12)
	var inFlight sync.Map
	var wg sync.WaitGroup
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			return
		case <-ticker.C:
			rows, err := a.db.QueryContext(ctx, `SELECT c.tenant_id,c.token_cipher,c.last_update_id FROM telegram_configs c JOIN tenants t ON t.id=c.tenant_id WHERE c.enabled=true AND t.status='active'`)
			if err != nil {
				a.logger.Error("telegram poll query failed", "error", err)
				continue
			}
			bots := []tenantBot{}
			for rows.Next() {
				var b tenantBot
				if rows.Scan(&b.tenantID, &b.tokenCipher, &b.lastUpdateID) == nil {
					bots = append(bots, b)
				}
			}
			rows.Close()
			for _, bot := range bots {
				if _, ok := inFlight.LoadOrStore(bot.tenantID, struct{}{}); ok {
					continue
				}
				select {
				case workers <- struct{}{}:
					wg.Add(1)
					go func(b tenantBot) {
						defer wg.Done()
						defer func() { <-workers; inFlight.Delete(b.tenantID) }()
						pollCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
						defer cancel()
						a.pollTenantBot(pollCtx, b)
					}(bot)
				default:
					inFlight.Delete(bot.tenantID)
				}
			}
		}
	}
}

func (a *app) pollTenantBot(ctx context.Context, b tenantBot) {
	block, err := telegramCipher()
	if err != nil {
		return
	}
	if len(b.tokenCipher) < block.NonceSize() {
		return
	}
	plain, err := block.Open(nil, b.tokenCipher[:block.NonceSize()], b.tokenCipher[block.NonceSize():], nil)
	if err != nil {
		a.logger.Error("telegram token decryption failed", "error", err)
		return
	}
	token := string(plain)
	allowed := url.QueryEscape(`["message"]`)
	updates, err := telegramRequest[[]telegramUpdate](ctx, token, fmt.Sprintf("getUpdates?offset=%d&timeout=0&allowed_updates=%s", b.lastUpdateID+1, allowed))
	if err != nil {
		a.logger.Warn("telegram update poll failed", "tenant_id", b.tenantID, "error", err)
		return
	}
	for _, update := range updates {
		if update.Message != nil && !update.Message.From.IsBot && update.Message.Chat.Type == "private" {
			a.handleBotMessage(ctx, b.tenantID, token, update.Message.Chat.ID, strings.TrimSpace(update.Message.Text))
		}
		if update.UpdateID > b.lastUpdateID {
			if _, err = a.db.ExecContext(ctx, `UPDATE telegram_configs SET last_update_id=GREATEST(last_update_id,$2) WHERE tenant_id=$1`, b.tenantID, update.UpdateID); err != nil {
				a.logger.Error("telegram update cursor failed", "tenant_id", b.tenantID, "error", err)
				return
			}
			b.lastUpdateID = update.UpdateID
		}
	}
}

func (a *app) handleBotMessage(ctx context.Context, tenantID int64, token string, chatID int64, text string) {
	parts := strings.Fields(text)
	if len(parts) == 0 {
		return
	}
	command := telegramCommand(parts[0])
	if command == "/start" {
		a.startBotLogin(ctx, tenantID, token, chatID)
		return
	}
	if command != "/status" && command != "/monitors" && command != "/help" && command != "/logout" {
		return
	}
	var userID int64
	var role string
	err := a.db.QueryRowContext(ctx, `SELECT u.id,u.role FROM telegram_sessions s JOIN users u ON u.id=s.user_id JOIN tenants t ON t.id=s.tenant_id WHERE s.tenant_id=$1 AND s.chat_id=$2 AND s.expires_at>now() AND u.active=true AND t.status='active'`, tenantID, chatID).Scan(&userID, &role)
	if err != nil {
		a.sendBotText(ctx, token, chatID, "Your Echo account is not linked, or its 30-day session expired. Send /start to sign in again.")
		return
	}
	if command == "/logout" {
		_, _ = a.db.ExecContext(ctx, `DELETE FROM telegram_sessions WHERE tenant_id=$1 AND chat_id=$2`, tenantID, chatID)
		a.sendBotText(ctx, token, chatID, "You are signed out of Echo. Send /start whenever you want to sign in again.")
		return
	}
	if command == "/help" {
		a.sendBotText(ctx, token, chatID, "Echo monitor commands:\n/status — tenant health summary\n/monitors — monitor status list\n/logout — end this Telegram session")
		return
	}
	if command == "/status" {
		a.sendBotStatus(ctx, token, tenantID, chatID)
		return
	}
	if command == "/monitors" {
		a.sendBotMonitors(ctx, token, tenantID, chatID)
	}
}

func telegramCommand(raw string) string { return strings.ToLower(strings.Split(raw, "@")[0]) }

func (a *app) startBotLogin(ctx context.Context, tenantID int64, token string, chatID int64) {
	var code [32]byte
	if _, err := rand.Read(code[:]); err != nil {
		return
	}
	raw := hex.EncodeToString(code[:])
	_, err := a.db.ExecContext(ctx, `DELETE FROM telegram_auth_codes WHERE tenant_id=$1 AND chat_id=$2`, tenantID, chatID)
	if err != nil {
		return
	}
	_, err = a.db.ExecContext(ctx, `INSERT INTO telegram_auth_codes(token_hash,tenant_id,chat_id,expires_at) VALUES($1,$2,$3,now()+interval '15 minutes')`, hashToken(raw), tenantID, chatID)
	if err != nil {
		return
	}
	base := strings.TrimRight(env("PUBLIC_WEB_URL", env("WEB_ORIGIN", "http://localhost:2324")), "/")
	link := base + "/telegram/authorize/" + url.PathEscape(raw)
	a.sendBotText(ctx, token, chatID, fmt.Sprintf("Your Telegram user ID is %d. Add this ID to your Echo profile or have your tenant admin add it to Team access.\n\nSign in to your Echo tenant account to link this chat for bot commands. This one-time link expires in 15 minutes:\n%s", chatID, link))
}

func (a *app) sendBotStatus(ctx context.Context, token string, tenantID, chatID int64) {
	var up, down, paused int
	err := a.db.QueryRowContext(ctx, `SELECT count(*) FILTER(WHERE status='up' AND paused=false),count(*) FILTER(WHERE status='down' AND paused=false),count(*) FILTER(WHERE paused=true) FROM monitors WHERE tenant_id=$1`, tenantID).Scan(&up, &down, &paused)
	if err != nil {
		a.sendBotText(ctx, token, chatID, "Echo could not load monitor status right now.")
		return
	}
	var detail string
	if down > 0 {
		rows, e := a.db.QueryContext(ctx, `SELECT name FROM monitors WHERE tenant_id=$1 AND status='down' AND paused=false ORDER BY name LIMIT 8`, tenantID)
		if e == nil {
			names := []string{}
			for rows.Next() {
				var name string
				if rows.Scan(&name) == nil {
					names = append(names, "• "+name)
				}
			}
			rows.Close()
			if len(names) > 0 {
				detail = "\n\nNeeds attention:\n" + strings.Join(names, "\n")
			}
		}
	}
	state := "All active monitors are operational."
	if down > 0 {
		state = "Some monitors need attention."
	}
	a.sendBotText(ctx, token, chatID, fmt.Sprintf("Echo tenant status\n\n%d operational · %d down · %d paused\n%s%s", up, down, paused, state, detail))
}

func (a *app) sendBotMonitors(ctx context.Context, token string, tenantID, chatID int64) {
	rows, err := a.db.QueryContext(ctx, `SELECT name,status,paused FROM monitors WHERE tenant_id=$1 ORDER BY name LIMIT 30`, tenantID)
	if err != nil {
		a.sendBotText(ctx, token, chatID, "Echo could not load monitors right now.")
		return
	}
	defer rows.Close()
	lines := []string{"Tenant monitors:"}
	for rows.Next() {
		var name, status string
		var paused bool
		if rows.Scan(&name, &status, &paused) == nil {
			if paused {
				status = "paused"
			}
			lines = append(lines, "• "+name+" — "+status)
		}
	}
	if len(lines) == 1 {
		lines = append(lines, "No monitors have been added yet.")
	}
	if len(lines) > 31 {
		lines = append(lines, "Showing first 30 monitors.")
	}
	a.sendBotText(ctx, token, chatID, strings.Join(lines, "\n"))
}

func (a *app) sendBotText(ctx context.Context, token string, chatID int64, text string) {
	values := url.Values{"chat_id": {strconv.FormatInt(chatID, 10)}, "text": {text}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.telegram.org/bot"+token+"/sendMessage", strings.NewReader(values.Encode()))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		a.logger.Warn("telegram response send failed", "error", err)
		return
	}
	defer resp.Body.Close()
	var result telegramEnvelope[json.RawMessage]
	if json.NewDecoder(resp.Body).Decode(&result) == nil && !result.OK {
		a.logger.Warn("telegram rejected bot response", "description", result.Description)
	}
}
