package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

type principal struct {
	ID         int64  `json:"id"`
	Email      string `json:"email"`
	Role       string `json:"role"`
	TenantID   *int64 `json:"tenant_id"`
	TenantName string `json:"tenant_name,omitempty"`
	TenantSlug string `json:"tenant_slug,omitempty"`
}
type principalKey struct{}

func current(r *http.Request) principal {
	p, _ := r.Context().Value(principalKey{}).(principal)
	return p
}
func hashToken(raw string) string { h := sha256.Sum256([]byte(raw)); return hex.EncodeToString(h[:]) }
func (a *app) authenticate(r *http.Request) (principal, bool) {
	c, e := r.Cookie("echo_session")
	if e != nil || a.db == nil {
		return principal{}, false
	}
	var p principal
	var tid sql.NullInt64
	err := a.db.QueryRowContext(r.Context(), `SELECT u.id,u.email,u.role,u.tenant_id,COALESCE(t.name,''),COALESCE(t.slug,'') FROM sessions s JOIN users u ON u.id=s.user_id LEFT JOIN tenants t ON t.id=u.tenant_id WHERE s.token_hash=$1 AND s.expires_at>now() AND u.active=true AND (u.role='super_admin' OR t.status='active')`, hashToken(c.Value)).Scan(&p.ID, &p.Email, &p.Role, &tid, &p.TenantName, &p.TenantSlug)
	if err != nil {
		return principal{}, false
	}
	if tid.Valid {
		p.TenantID = &tid.Int64
	}
	return p, true
}
func (a *app) require(next http.Handler, roles ...string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := a.authenticate(r)
		if !ok {
			fail(w, 401, errors.New("authentication required"))
			return
		}
		allowed := false
		for _, role := range roles {
			if p.Role == role {
				allowed = true
			}
		}
		if !allowed {
			fail(w, 403, errors.New("permission denied"))
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, p)))
	})
}
func (a *app) requireTenant(h http.Handler) http.Handler { return a.require(h, "tenant_admin") }
func (a *app) requireTenantUser(h http.Handler) http.Handler {
	return a.require(h, "tenant_admin", "tenant_member")
}
func (a *app) requireSuper(h http.Handler) http.Handler { return a.require(h, "super_admin") }

func (a *app) listTenantUsers(w http.ResponseWriter, r *http.Request) {
	p := current(r)
	rows, err := a.db.QueryContext(r.Context(), `SELECT id,display_name,email,role,active,COALESCE(telegram_chat_id::text,''),created_at FROM users WHERE tenant_id=$1 ORDER BY created_at`, *p.TenantID)
	if err != nil {
		fail(w, 500, err)
		return
	}
	defer rows.Close()
	type tenantUser struct {
		ID             int64     `json:"id"`
		Name           string    `json:"name"`
		Email          string    `json:"email"`
		Role           string    `json:"role"`
		Active         bool      `json:"active"`
		TelegramChatID string    `json:"telegram_chat_id"`
		Created        time.Time `json:"created_at"`
	}
	out := []tenantUser{}
	for rows.Next() {
		var u tenantUser
		if err = rows.Scan(&u.ID, &u.Name, &u.Email, &u.Role, &u.Active, &u.TelegramChatID, &u.Created); err != nil {
			fail(w, 500, err)
			return
		}
		out = append(out, u)
	}
	writeJSON(w, 200, out)
}

func (a *app) createTenantUser(w http.ResponseWriter, r *http.Request) {
	p := current(r)
	var body struct {
		Name           string `json:"name"`
		Email          string `json:"email"`
		Password       string `json:"password"`
		TelegramChatID string `json:"telegram_chat_id"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body) != nil || strings.TrimSpace(body.Name) == "" || !strings.Contains(body.Email, "@") || len(body.Password) < 12 {
		fail(w, 400, errors.New("name, valid email, and a password of at least 12 characters are required"))
		return
	}
	chatID, chatErr := strconv.ParseInt(strings.TrimSpace(body.TelegramChatID), 10, 64)
	if chatErr != nil || chatID < 1 {
		fail(w, 400, errors.New("a positive Telegram user ID is required"))
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(body.Password), bcrypt.DefaultCost)
	if err != nil {
		fail(w, 500, err)
		return
	}
	var id int64
	err = a.db.QueryRowContext(r.Context(), `INSERT INTO users(email,password_hash,display_name,role,tenant_id,telegram_chat_id) VALUES(lower($1),$2,$3,'tenant_member',$4,$5) RETURNING id`, strings.TrimSpace(body.Email), string(hash), strings.TrimSpace(body.Name), *p.TenantID, chatID).Scan(&id)
	if err != nil {
		fail(w, 409, errors.New("an account with that email or Telegram ID already exists"))
		return
	}
	writeJSON(w, 201, map[string]any{"id": id, "name": strings.TrimSpace(body.Name), "email": strings.TrimSpace(body.Email), "role": "tenant_member", "active": true, "telegram_chat_id": strconv.FormatInt(chatID, 10)})
}

func (a *app) getProfile(w http.ResponseWriter, r *http.Request) {
	p := current(r)
	var chatID string
	err := a.db.QueryRowContext(r.Context(), `SELECT COALESCE(telegram_chat_id::text,'') FROM users WHERE id=$1 AND tenant_id=$2`, p.ID, *p.TenantID).Scan(&chatID)
	if err != nil {
		fail(w, 500, err)
		return
	}
	writeJSON(w, 200, map[string]string{"telegram_chat_id": chatID})
}

func (a *app) updateProfile(w http.ResponseWriter, r *http.Request) {
	p := current(r)
	var body struct {
		TelegramChatID string `json:"telegram_chat_id"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body) != nil {
		fail(w, 400, errors.New("invalid profile"))
		return
	}
	value := strings.TrimSpace(body.TelegramChatID)
	if value == "" {
		_, err := a.db.ExecContext(r.Context(), `UPDATE users SET telegram_chat_id=NULL WHERE id=$1 AND tenant_id=$2`, p.ID, *p.TenantID)
		if err != nil {
			fail(w, 409, errors.New("could not clear this Telegram ID"))
			return
		}
		writeJSON(w, 200, map[string]string{"telegram_chat_id": ""})
		return
	}
	chatID, err := strconv.ParseInt(value, 10, 64)
	if err != nil || chatID < 1 {
		fail(w, 400, errors.New("enter a positive numeric Telegram user ID"))
		return
	}
	_, err = a.db.ExecContext(r.Context(), `UPDATE users SET telegram_chat_id=$3 WHERE id=$1 AND tenant_id=$2`, p.ID, *p.TenantID, chatID)
	if err != nil {
		fail(w, 409, errors.New("this Telegram ID is already assigned in your tenant"))
		return
	}
	writeJSON(w, 200, map[string]string{"telegram_chat_id": strconv.FormatInt(chatID, 10)})
}

func (a *app) updatePassword(w http.ResponseWriter, r *http.Request) {
	p := current(r)
	var body struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body) != nil {
		fail(w, 400, errors.New("invalid password change request"))
		return
	}
	if err := validatePasswordChange(body.CurrentPassword, body.NewPassword); err != nil {
		fail(w, 400, err)
		return
	}

	var hash string
	err := a.db.QueryRowContext(r.Context(), `SELECT password_hash FROM users WHERE id=$1 AND tenant_id=$2 AND active=true`, p.ID, *p.TenantID).Scan(&hash)
	if err != nil || bcrypt.CompareHashAndPassword([]byte(hash), []byte(body.CurrentPassword)) != nil {
		fail(w, 401, errors.New("current password is incorrect"))
		return
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte(body.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		fail(w, 500, err)
		return
	}
	if _, err = a.db.ExecContext(r.Context(), `UPDATE users SET password_hash=$3 WHERE id=$1 AND tenant_id=$2 AND active=true`, p.ID, *p.TenantID, string(newHash)); err != nil {
		fail(w, 500, errors.New("could not update password"))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func validatePasswordChange(currentPassword, newPassword string) error {
	if currentPassword == "" {
		return errors.New("enter your current password")
	}
	if len(newPassword) < 12 {
		return errors.New("the new password must be at least 12 characters")
	}
	if currentPassword == newPassword {
		return errors.New("the new password must be different from the current password")
	}
	return nil
}

func (a *app) updateTenantUser(w http.ResponseWriter, r *http.Request) {
	p := current(r)
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		fail(w, 400, errors.New("invalid user id"))
		return
	}
	if id == p.ID {
		fail(w, 400, errors.New("you cannot deactivate your own account"))
		return
	}
	var body struct {
		Active *bool `json:"active"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body) != nil || body.Active == nil {
		fail(w, 400, errors.New("active status is required"))
		return
	}
	var role string
	err = a.db.QueryRowContext(r.Context(), `SELECT role FROM users WHERE id=$1 AND tenant_id=$2`, id, *p.TenantID).Scan(&role)
	if err != nil {
		fail(w, 404, errors.New("user not found"))
		return
	}
	if role == "tenant_admin" && !*body.Active {
		var admins int
		_ = a.db.QueryRowContext(r.Context(), `SELECT count(*) FROM users WHERE tenant_id=$1 AND role='tenant_admin' AND active=true`, *p.TenantID).Scan(&admins)
		if admins < 2 {
			fail(w, 409, errors.New("a tenant must keep at least one active administrator"))
			return
		}
	}
	_, err = a.db.ExecContext(r.Context(), `UPDATE users SET active=$3 WHERE id=$1 AND tenant_id=$2`, id, *p.TenantID, *body.Active)
	if err != nil {
		fail(w, 500, err)
		return
	}
	if !*body.Active {
		_, _ = a.db.ExecContext(r.Context(), `DELETE FROM telegram_sessions WHERE user_id=$1`, id)
	}
	writeJSON(w, 200, map[string]bool{"active": *body.Active})
}

func (a *app) authorizeTelegramUser(w http.ResponseWriter, r *http.Request) {
	p := current(r)
	var body struct {
		Code string `json:"code"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body) != nil || body.Code == "" {
		fail(w, 400, errors.New("one-time Telegram login code is required"))
		return
	}
	tx, err := a.db.BeginTx(r.Context(), nil)
	if err != nil {
		fail(w, 500, err)
		return
	}
	defer tx.Rollback()
	var chatID int64
	err = tx.QueryRowContext(r.Context(), `SELECT chat_id FROM telegram_auth_codes WHERE token_hash=$1 AND tenant_id=$2 AND expires_at>now() FOR UPDATE`, hashToken(body.Code), *p.TenantID).Scan(&chatID)
	if err != nil {
		fail(w, 400, errors.New("this Telegram sign-in link is invalid or expired"))
		return
	}
	_, err = tx.ExecContext(r.Context(), `DELETE FROM telegram_sessions WHERE tenant_id=$1 AND user_id=$2`, *p.TenantID, p.ID)
	if err == nil {
		_, err = tx.ExecContext(r.Context(), `INSERT INTO telegram_sessions(tenant_id,user_id,chat_id,expires_at) VALUES($1,$2,$3,now()+interval '30 days') ON CONFLICT(tenant_id,chat_id) DO UPDATE SET user_id=EXCLUDED.user_id,expires_at=EXCLUDED.expires_at,created_at=now()`, *p.TenantID, p.ID, chatID)
	}
	if err == nil {
		_, err = tx.ExecContext(r.Context(), `DELETE FROM telegram_auth_codes WHERE token_hash=$1`, hashToken(body.Code))
	}
	if err != nil {
		fail(w, 500, errors.New("could not link Telegram to this account"))
		return
	}
	if err = tx.Commit(); err != nil {
		fail(w, 500, err)
		return
	}
	writeJSON(w, 200, map[string]any{"linked": true, "expires_in_days": 30})
}
func (a *app) login(w http.ResponseWriter, r *http.Request) {
	if a.db == nil {
		fail(w, 503, errors.New("database unavailable"))
		return
	}
	var b struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&b) != nil {
		fail(w, 400, errors.New("invalid login request"))
		return
	}
	var hash string
	err := a.db.QueryRowContext(r.Context(), `SELECT password_hash FROM users WHERE lower(email)=lower($1) AND active=true`, strings.TrimSpace(b.Email)).Scan(&hash)
	if err != nil || bcrypt.CompareHashAndPassword([]byte(hash), []byte(b.Password)) != nil {
		fail(w, 401, errors.New("invalid credentials"))
		return
	}
	var token [32]byte
	if _, err = rand.Read(token[:]); err != nil {
		fail(w, 500, errors.New("could not create session"))
		return
	}
	raw := hex.EncodeToString(token[:])
	var userID int64
	_ = a.db.QueryRowContext(r.Context(), `SELECT id FROM users WHERE lower(email)=lower($1)`, strings.TrimSpace(b.Email)).Scan(&userID)
	if _, err = a.db.ExecContext(r.Context(), `INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,now()+interval '24 hours')`, hashToken(raw), userID); err != nil {
		fail(w, 500, errors.New("could not create session"))
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "echo_session", Value: raw, Path: "/", HttpOnly: true, Secure: os.Getenv("COOKIE_SECURE") == "true", SameSite: http.SameSiteLaxMode, MaxAge: 86400})
	var p principal
	var tid sql.NullInt64
	_ = a.db.QueryRowContext(r.Context(), `SELECT u.id,u.email,u.role,u.tenant_id,COALESCE(t.name,''),COALESCE(t.slug,'') FROM users u LEFT JOIN tenants t ON t.id=u.tenant_id WHERE u.id=$1`, userID).Scan(&p.ID, &p.Email, &p.Role, &tid, &p.TenantName, &p.TenantSlug)
	if tid.Valid {
		p.TenantID = &tid.Int64
	}
	writeJSON(w, 200, map[string]any{"authenticated": true, "user": p})
}
func (a *app) logout(w http.ResponseWriter, r *http.Request) {
	if c, e := r.Cookie("echo_session"); e == nil {
		_, _ = a.db.ExecContext(r.Context(), `DELETE FROM sessions WHERE token_hash=$1`, hashToken(c.Value))
	}
	http.SetCookie(w, &http.Cookie{Name: "echo_session", Value: "", Path: "/", HttpOnly: true, Secure: os.Getenv("COOKIE_SECURE") == "true", SameSite: http.SameSiteLaxMode, MaxAge: -1})
	w.WriteHeader(204)
}
func (a *app) session(w http.ResponseWriter, r *http.Request) {
	p, ok := a.authenticate(r)
	if !ok {
		writeJSON(w, 200, map[string]any{"authenticated": false})
		return
	}
	writeJSON(w, 200, map[string]any{"authenticated": true, "user": p})
}
func (a *app) adminTenants(w http.ResponseWriter, r *http.Request) {
	rows, e := a.db.QueryContext(r.Context(), `SELECT t.id,t.name,t.slug,t.status,t.created_at,count(m.id) FROM tenants t LEFT JOIN monitors m ON m.tenant_id=t.id GROUP BY t.id ORDER BY t.created_at DESC`)
	if e != nil {
		fail(w, 500, e)
		return
	}
	defer rows.Close()
	type item struct {
		ID       int64     `json:"id"`
		Name     string    `json:"name"`
		Slug     string    `json:"slug"`
		Status   string    `json:"status"`
		Created  time.Time `json:"created_at"`
		Monitors int       `json:"monitor_count"`
	}
	out := []item{}
	for rows.Next() {
		var x item
		if e = rows.Scan(&x.ID, &x.Name, &x.Slug, &x.Status, &x.Created, &x.Monitors); e != nil {
			fail(w, 500, e)
			return
		}
		out = append(out, x)
	}
	writeJSON(w, 200, out)
}
func (a *app) createTenant(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Name     string `json:"name"`
		Slug     string `json:"slug"`
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&b) != nil || strings.TrimSpace(b.Name) == "" || !regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`).MatchString(b.Slug) || !strings.Contains(b.Email, "@") || len(b.Password) < 12 {
		fail(w, 400, errors.New("name, valid slug, email and password (12+ characters) are required"))
		return
	}
	hash, e := bcrypt.GenerateFromPassword([]byte(b.Password), bcrypt.DefaultCost)
	if e != nil {
		fail(w, 500, e)
		return
	}
	tx, e := a.db.BeginTx(r.Context(), nil)
	if e != nil {
		fail(w, 500, e)
		return
	}
	defer tx.Rollback()
	var id int64
	if e = tx.QueryRowContext(r.Context(), `INSERT INTO tenants(name,slug) VALUES($1,$2) RETURNING id`, strings.TrimSpace(b.Name), b.Slug).Scan(&id); e == nil {
		_, e = tx.ExecContext(r.Context(), `INSERT INTO users(email,password_hash,role,tenant_id) VALUES(lower($1),$2,'tenant_admin',$3)`, strings.TrimSpace(b.Email), string(hash), id)
	}
	if e != nil {
		fail(w, 409, errors.New("tenant slug or admin email already exists"))
		return
	}
	if e = tx.Commit(); e != nil {
		fail(w, 500, e)
		return
	}
	writeJSON(w, 201, map[string]any{"id": id, "name": b.Name, "slug": b.Slug, "status": "active"})
}
func (a *app) updateTenant(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var b struct {
		Status string `json:"status"`
	}
	if json.NewDecoder(r.Body).Decode(&b) != nil || (b.Status != "active" && b.Status != "suspended") {
		fail(w, 400, errors.New("status must be active or suspended"))
		return
	}
	res, e := a.db.ExecContext(r.Context(), `UPDATE tenants SET status=$2 WHERE id=$1`, id, b.Status)
	if e != nil {
		fail(w, 500, e)
		return
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		fail(w, 404, errors.New("tenant not found"))
		return
	}
	writeJSON(w, 200, map[string]string{"status": b.Status})
}
func (a *app) adminMonitors(w http.ResponseWriter, r *http.Request) {
	rows, e := a.db.QueryContext(r.Context(), `SELECT m.id,m.tenant_id,t.name,m.name,m.url,m.status,m.paused FROM monitors m JOIN tenants t ON t.id=m.tenant_id ORDER BY t.name,m.name`)
	if e != nil {
		fail(w, 500, e)
		return
	}
	defer rows.Close()
	type item struct {
		ID       int64  `json:"id"`
		TenantID int64  `json:"tenant_id"`
		Tenant   string `json:"tenant_name"`
		Name     string `json:"name"`
		URL      string `json:"url"`
		Status   string `json:"status"`
		Paused   bool   `json:"paused"`
	}
	out := []item{}
	for rows.Next() {
		var x item
		if e = rows.Scan(&x.ID, &x.TenantID, &x.Tenant, &x.Name, &x.URL, &x.Status, &x.Paused); e != nil {
			fail(w, 500, e)
			return
		}
		out = append(out, x)
	}
	writeJSON(w, 200, out)
}
func (a *app) getTelegram(w http.ResponseWriter, r *http.Request) {
	p := current(r)
	var username string
	e := a.db.QueryRowContext(r.Context(), `SELECT bot_username FROM telegram_configs WHERE tenant_id=$1 AND enabled=true`, *p.TenantID).Scan(&username)
	writeJSON(w, 200, map[string]any{"configured": e == nil, "bot_username": username})
}
func (a *app) putTelegram(w http.ResponseWriter, r *http.Request) {
	p := current(r)
	var b struct {
		Token string `json:"bot_token"`
		Chat  string `json:"chat_id"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&b) != nil || strings.TrimSpace(b.Token) == "" || strings.TrimSpace(b.Chat) == "" {
		fail(w, 400, errors.New("bot token and chat id required"))
		return
	}
	block, e := telegramCipher()
	if e != nil {
		fail(w, 500, e)
		return
	}
	nonce := make([]byte, block.NonceSize())
	if _, e = rand.Read(nonce); e != nil {
		fail(w, 500, e)
		return
	}
	blob := block.Seal(nonce, nonce, []byte(b.Token), nil)
	_, e = a.db.ExecContext(r.Context(), `INSERT INTO telegram_configs(tenant_id,token_cipher,chat_id) VALUES($1,$2,$3) ON CONFLICT(tenant_id) DO UPDATE SET token_cipher=EXCLUDED.token_cipher,chat_id=EXCLUDED.chat_id,enabled=true,updated_at=now()`, *p.TenantID, blob, strings.TrimSpace(b.Chat))
	if e != nil {
		fail(w, 500, e)
		return
	}
	writeJSON(w, 200, map[string]bool{"configured": true})
}
func telegramCipher() (cipher.AEAD, error) {
	key := os.Getenv("TELEGRAM_ENCRYPTION_KEY")
	if key == "" {
		return nil, errors.New("telegram encryption is not configured")
	}
	sum := sha256.Sum256([]byte(key))
	block, e := aes.NewCipher(sum[:])
	if e != nil {
		return nil, e
	}
	return cipher.NewGCM(block)
}

type telegramEnvelope[T any] struct {
	OK          bool   `json:"ok"`
	Result      T      `json:"result"`
	Description string `json:"description"`
}

type telegramBot struct {
	Username string `json:"username"`
}
type telegramWebhook struct {
	URL string `json:"url"`
}
type telegramUpdate struct {
	UpdateID int64 `json:"update_id"`
	Message  *struct {
		Text string `json:"text"`
		Chat struct {
			ID   int64  `json:"id"`
			Type string `json:"type"`
		} `json:"chat"`
		From struct {
			ID    int64 `json:"id"`
			IsBot bool  `json:"is_bot"`
		} `json:"from"`
	} `json:"message"`
}

func telegramRequest[T any](ctx context.Context, token, method string) (T, error) {
	var zero T
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.telegram.org/bot"+token+"/"+method, nil)
	if err != nil {
		return zero, errors.New("invalid Telegram request")
	}
	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return zero, errors.New("could not reach Telegram")
	}
	defer resp.Body.Close()
	var envelope telegramEnvelope[T]
	if err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&envelope); err != nil {
		return zero, errors.New("Telegram returned an invalid response")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || !envelope.OK {
		return zero, errors.New("Telegram rejected the bot token or request")
	}
	return envelope.Result, nil
}

func (a *app) connectTelegram(w http.ResponseWriter, r *http.Request) {
	p := current(r)
	var body struct {
		Token string `json:"bot_token"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body) != nil || !regexp.MustCompile(`^[0-9]+:[A-Za-z0-9_-]{20,}$`).MatchString(strings.TrimSpace(body.Token)) {
		fail(w, 400, errors.New("enter a valid Telegram bot token"))
		return
	}
	token := strings.TrimSpace(body.Token)
	bot, err := telegramRequest[telegramBot](r.Context(), token, "getMe")
	if err != nil {
		fail(w, 400, err)
		return
	}
	if bot.Username == "" {
		fail(w, 400, errors.New("Telegram did not return a bot username"))
		return
	}
	webhook, err := telegramRequest[telegramWebhook](r.Context(), token, "getWebhookInfo")
	if err != nil {
		fail(w, 502, err)
		return
	}
	if webhook.URL != "" {
		fail(w, 409, errors.New("this bot already has a webhook; disconnect that integration before using the Echo bot"))
		return
	}
	block, err := telegramCipher()
	if err != nil {
		fail(w, 500, err)
		return
	}
	nonce := make([]byte, block.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		fail(w, 500, err)
		return
	}
	ciphertext := block.Seal(nonce, nonce, []byte(token), nil)
	tx, err := a.db.BeginTx(r.Context(), nil)
	if err != nil {
		fail(w, 500, err)
		return
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(r.Context(), `INSERT INTO telegram_configs(tenant_id,token_cipher,chat_id,bot_username,enabled,last_update_id) VALUES($1,$2,'',$3,true,0) ON CONFLICT(tenant_id) DO UPDATE SET token_cipher=EXCLUDED.token_cipher,chat_id='',bot_username=EXCLUDED.bot_username,enabled=true,last_update_id=0,updated_at=now()`, *p.TenantID, ciphertext, bot.Username)
	if err == nil {
		_, err = tx.ExecContext(r.Context(), `DELETE FROM telegram_sessions WHERE tenant_id=$1`, *p.TenantID)
	}
	if err == nil {
		_, err = tx.ExecContext(r.Context(), `DELETE FROM telegram_auth_codes WHERE tenant_id=$1`, *p.TenantID)
	}
	if err != nil {
		fail(w, 500, errors.New("could not save the tenant bot"))
		return
	}
	if err = tx.Commit(); err != nil {
		fail(w, 500, err)
		return
	}
	writeJSON(w, 200, map[string]any{"configured": true, "bot_username": bot.Username})
}
