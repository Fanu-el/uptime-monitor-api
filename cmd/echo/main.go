package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"golang.org/x/crypto/bcrypt"
)

type Monitor struct {
	ID             int64   `json:"id"`
	TenantID       int64   `json:"tenant_id"`
	Name           string  `json:"name"`
	URL            string  `json:"url"`
	Interval       int     `json:"interval_seconds"`
	Timeout        int     `json:"timeout_seconds"`
	Expected       []int   `json:"expected_status"`
	Status         string  `json:"status"`
	Paused         bool    `json:"paused"`
	Published      bool    `json:"published"`
	LastResponseMS *int64  `json:"last_response_ms"`
	Uptime24       float64 `json:"uptime_24h"`
	Uptime30       float64 `json:"uptime_30d"`
}

func decodeExpectedStatus(raw []byte) ([]int, error) {
	var statuses []int
	if err := json.Unmarshal(raw, &statuses); err != nil {
		return nil, err
	}
	if len(statuses) == 0 {
		return nil, errors.New("expected status list is empty")
	}
	return statuses, nil
}

func validExpectedStatuses(statuses []int) bool {
	if len(statuses) == 0 {
		return false
	}
	seen := make(map[int]struct{}, len(statuses))
	for _, status := range statuses {
		if status < 100 || status > 599 {
			return false
		}
		seen[status] = struct{}{}
	}
	return len(seen) == len(statuses)
}

type Check struct {
	ID         int64     `json:"id"`
	MonitorID  int64     `json:"monitor_id"`
	StatusCode int       `json:"status_code"`
	ResponseMS int64     `json:"response_time_ms"`
	Error      string    `json:"error,omitempty"`
	Success    bool      `json:"success"`
	Created    time.Time `json:"created_at"`
}
type app struct {
	db               *sql.DB
	logger           *slog.Logger
	failureThreshold int
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	dsn := os.Getenv("DATABASE_URL")
	var db *sql.DB
	if dsn != "" {
		var err error
		db, err = sql.Open("pgx", dsn)
		if err != nil {
			logger.Error("database config failed", "error", err)
			os.Exit(1)
		}
		db.SetMaxOpenConns(12)
		db.SetMaxIdleConns(4)
		db.SetConnMaxLifetime(30 * time.Minute)
		if err = db.PingContext(ctx); err != nil {
			logger.Error("database unavailable", "error", err)
			os.Exit(1)
		}
		if err = migrate(ctx, db); err != nil {
			logger.Error("migration failed", "error", err)
			os.Exit(1)
		}
	}
	failureThreshold, err := strconv.Atoi(env("FAILURE_THRESHOLD", "3"))
	if err != nil || failureThreshold < 1 {
		logger.Warn("invalid FAILURE_THRESHOLD, using 3", "value", os.Getenv("FAILURE_THRESHOLD"))
		failureThreshold = 3
	}
	a := &app{db: db, logger: logger, failureThreshold: failureThreshold}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/auth/login", a.login)
	mux.HandleFunc("POST /api/auth/logout", a.logout)
	mux.HandleFunc("GET /api/auth/session", a.session)
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]string{"status": "ok", "app": "echo"})
	})
	var background sync.WaitGroup
	if db != nil {
		mux.Handle("GET /api/monitors", a.requireTenantUser(http.HandlerFunc(a.listMonitors)))
		mux.Handle("POST /api/monitors", a.requireTenant(http.HandlerFunc(a.createMonitor)))
		mux.Handle("GET /api/monitors/{id}", a.requireTenantUser(http.HandlerFunc(a.getMonitor)))
		mux.Handle("PATCH /api/monitors/{id}", a.requireTenant(http.HandlerFunc(a.updateMonitor)))
		mux.Handle("DELETE /api/monitors/{id}", a.requireTenant(http.HandlerFunc(a.deleteMonitor)))
		mux.Handle("GET /api/monitors/{id}/checks", a.requireTenantUser(http.HandlerFunc(a.checks)))
		mux.Handle("GET /api/monitors/{id}/incidents", a.requireTenantUser(http.HandlerFunc(a.incidents)))
		mux.Handle("GET /api/admin/tenants", a.requireSuper(http.HandlerFunc(a.adminTenants)))
		mux.Handle("POST /api/admin/tenants", a.requireSuper(http.HandlerFunc(a.createTenant)))
		mux.Handle("PATCH /api/admin/tenants/{id}", a.requireSuper(http.HandlerFunc(a.updateTenant)))
		mux.Handle("GET /api/admin/monitors", a.requireSuper(http.HandlerFunc(a.adminMonitors)))
		mux.Handle("GET /api/tenant/telegram", a.requireTenant(http.HandlerFunc(a.getTelegram)))
		mux.Handle("POST /api/tenant/telegram/connect", a.requireTenant(http.HandlerFunc(a.connectTelegram)))
		mux.Handle("GET /api/tenant/users", a.requireTenant(http.HandlerFunc(a.listTenantUsers)))
		mux.Handle("POST /api/tenant/users", a.requireTenant(http.HandlerFunc(a.createTenantUser)))
		mux.Handle("PATCH /api/tenant/users/{id}", a.requireTenant(http.HandlerFunc(a.updateTenantUser)))
		mux.Handle("GET /api/profile", a.requireTenantUser(http.HandlerFunc(a.getProfile)))
		mux.Handle("PATCH /api/profile", a.requireTenantUser(http.HandlerFunc(a.updateProfile)))
		mux.Handle("PATCH /api/profile/password", a.requireTenantUser(http.HandlerFunc(a.updatePassword)))
		mux.Handle("POST /api/telegram/authorize", a.requireTenantUser(http.HandlerFunc(a.authorizeTelegramUser)))
		mux.HandleFunc("GET /api/public/status/{slug}", a.publicStatus)
		mux.HandleFunc("GET /api/public/status", a.publicStatus)
		background.Add(3)
		go func() { defer background.Done(); a.scheduler(ctx) }()
		go func() { defer background.Done(); a.retention(ctx) }()
		go func() { defer background.Done(); a.telegramUpdates(ctx) }()
	}
	handler := cors(mux)
	srv := &http.Server{Addr: ":" + env("PORT", "3798"), Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		logger.Info("Echo API listening", "port", env("PORT", "3798"))
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Error("server failed", "error", err)
			cancel()
		}
	}()
	<-ctx.Done()
	stop, done := context.WithTimeout(context.Background(), 15*time.Second)
	defer done()
	_ = srv.Shutdown(stop)
	background.Wait()
	if db != nil {
		_ = db.Close()
	}
}
func migrate(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	statements := []string{
		`CREATE TABLE IF NOT EXISTS tenants(id BIGSERIAL PRIMARY KEY,name TEXT NOT NULL,slug TEXT NOT NULL UNIQUE,status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','suspended')),created_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
		`CREATE TABLE IF NOT EXISTS users(id BIGSERIAL PRIMARY KEY,email TEXT NOT NULL UNIQUE,password_hash TEXT NOT NULL,display_name TEXT NOT NULL DEFAULT '',role TEXT NOT NULL CHECK(role IN ('super_admin','tenant_admin','tenant_member')),tenant_id BIGINT REFERENCES tenants(id) ON DELETE CASCADE,active BOOLEAN NOT NULL DEFAULT true,created_at TIMESTAMPTZ NOT NULL DEFAULT now(),CHECK((role='super_admin' AND tenant_id IS NULL) OR (role IN ('tenant_admin','tenant_member') AND tenant_id IS NOT NULL)))`,
		`ALTER TABLE users ADD COLUMN IF NOT EXISTS display_name TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE users ADD COLUMN IF NOT EXISTS telegram_chat_id BIGINT`,
		`CREATE UNIQUE INDEX IF NOT EXISTS users_tenant_telegram_chat_id ON users(tenant_id,telegram_chat_id) WHERE tenant_id IS NOT NULL AND telegram_chat_id IS NOT NULL`,
		`ALTER TABLE users DROP CONSTRAINT IF EXISTS users_role_check`,
		`ALTER TABLE users ADD CONSTRAINT users_role_check CHECK(role IN ('super_admin','tenant_admin','tenant_member'))`,
		`ALTER TABLE users DROP CONSTRAINT IF EXISTS users_check`,
		`ALTER TABLE users DROP CONSTRAINT IF EXISTS users_tenant_role_check`,
		`ALTER TABLE users ADD CONSTRAINT users_tenant_role_check CHECK((role='super_admin' AND tenant_id IS NULL) OR (role IN ('tenant_admin','tenant_member') AND tenant_id IS NOT NULL))`,
		`CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY,user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,expires_at TIMESTAMPTZ NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
		`CREATE TABLE IF NOT EXISTS monitors(id BIGSERIAL PRIMARY KEY,name TEXT NOT NULL,url TEXT NOT NULL,interval_seconds INT NOT NULL CHECK(interval_seconds>=30),timeout_seconds INT NOT NULL CHECK(timeout_seconds BETWEEN 1 AND 60),expected_status INT NOT NULL DEFAULT 200,expected_status_codes JSONB NOT NULL DEFAULT '[200]'::jsonb,status TEXT NOT NULL DEFAULT 'up',paused BOOLEAN NOT NULL DEFAULT false,published BOOLEAN NOT NULL DEFAULT true,failures INT NOT NULL DEFAULT 0,last_response_ms BIGINT,created_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
		`ALTER TABLE monitors ADD COLUMN IF NOT EXISTS expected_status_codes JSONB`,
		`UPDATE monitors SET expected_status_codes=to_jsonb(ARRAY[expected_status]) WHERE expected_status_codes IS NULL`,
		`ALTER TABLE monitors ALTER COLUMN expected_status_codes SET DEFAULT '[200]'::jsonb`,
		`ALTER TABLE monitors ALTER COLUMN expected_status_codes SET NOT NULL`,
		`ALTER TABLE monitors ADD COLUMN IF NOT EXISTS tenant_id BIGINT REFERENCES tenants(id) ON DELETE CASCADE`,
		`CREATE TABLE IF NOT EXISTS check_results(id BIGSERIAL PRIMARY KEY,monitor_id BIGINT NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,status_code INT NOT NULL DEFAULT 0,response_time_ms BIGINT NOT NULL,error TEXT NOT NULL DEFAULT '',success BOOLEAN NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
		`CREATE INDEX IF NOT EXISTS checks_monitor_time ON check_results(monitor_id,created_at DESC)`,
		`CREATE TABLE IF NOT EXISTS incidents(id BIGSERIAL PRIMARY KEY,monitor_id BIGINT NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,started_at TIMESTAMPTZ NOT NULL DEFAULT now(),resolved_at TIMESTAMPTZ,summary TEXT NOT NULL DEFAULT 'Monitor is down')`,
		`CREATE TABLE IF NOT EXISTS telegram_configs(tenant_id BIGINT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,token_cipher BYTEA NOT NULL,chat_id TEXT NOT NULL DEFAULT '',bot_username TEXT NOT NULL DEFAULT '',pairing_code TEXT NOT NULL DEFAULT '',enabled BOOLEAN NOT NULL DEFAULT true,updated_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
		`ALTER TABLE telegram_configs ADD COLUMN IF NOT EXISTS bot_username TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE telegram_configs ADD COLUMN IF NOT EXISTS pairing_code TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE telegram_configs ADD COLUMN IF NOT EXISTS last_update_id BIGINT NOT NULL DEFAULT 0`,
		`CREATE TABLE IF NOT EXISTS telegram_pairings(tenant_id BIGINT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,token_cipher BYTEA NOT NULL,bot_username TEXT NOT NULL,pairing_code TEXT NOT NULL,expires_at TIMESTAMPTZ NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
		`INSERT INTO telegram_configs(tenant_id,token_cipher,chat_id,bot_username,enabled,last_update_id) SELECT tenant_id,token_cipher,'',bot_username,true,0 FROM telegram_pairings ON CONFLICT(tenant_id) DO NOTHING`,
		`UPDATE telegram_configs SET chat_id='' WHERE chat_id<>''`,
		`DELETE FROM telegram_pairings`,
		`CREATE TABLE IF NOT EXISTS telegram_auth_codes(token_hash TEXT PRIMARY KEY,tenant_id BIGINT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,chat_id BIGINT NOT NULL,expires_at TIMESTAMPTZ NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
		`CREATE TABLE IF NOT EXISTS telegram_sessions(tenant_id BIGINT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,chat_id BIGINT NOT NULL,expires_at TIMESTAMPTZ NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT now(),PRIMARY KEY(tenant_id,chat_id),UNIQUE(tenant_id,user_id))`,
		`INSERT INTO tenants(name,slug) VALUES('Legacy','legacy') ON CONFLICT(slug) DO NOTHING`,
		`UPDATE monitors SET tenant_id=(SELECT id FROM tenants WHERE slug='legacy') WHERE tenant_id IS NULL`,
		`ALTER TABLE monitors ALTER COLUMN tenant_id SET NOT NULL`,
	}
	for _, s := range statements {
		if _, err = tx.ExecContext(ctx, s); err != nil {
			return err
		}
	}
	{
		legacyID, _ := func() (int64, error) {
			var id int64
			e := tx.QueryRowContext(ctx, `SELECT id FROM tenants WHERE slug='legacy'`).Scan(&id)
			return id, e
		}()
		adminPassword := os.Getenv("ADMIN_PASSWORD")
		if adminPassword != "" {
			email := env("ADMIN_EMAIL", "admin@legacy.local")
			hash, e := bcrypt.GenerateFromPassword([]byte(adminPassword), bcrypt.DefaultCost)
			if e != nil {
				return e
			}
			if _, e = tx.ExecContext(ctx, `INSERT INTO users(email,password_hash,role,tenant_id) VALUES(lower($1),$2,'tenant_admin',$3) ON CONFLICT(email) DO NOTHING`, email, string(hash), legacyID); e != nil {
				return e
			}
		}
		saEmail, saPassword := os.Getenv("SUPER_ADMIN_EMAIL"), os.Getenv("SUPER_ADMIN_PASSWORD")
		if saEmail != "" && saPassword != "" {
			hash, e := bcrypt.GenerateFromPassword([]byte(saPassword), bcrypt.DefaultCost)
			if e != nil {
				return e
			}
			if _, e = tx.ExecContext(ctx, `INSERT INTO users(email,password_hash,role) VALUES(lower($1),$2,'super_admin') ON CONFLICT(email) DO NOTHING`, saEmail, string(hash)); e != nil {
				return e
			}
		}
	}
	return tx.Commit()
}
func (a *app) listMonitors(w http.ResponseWriter, r *http.Request) {
	p := current(r)
	rows, err := a.db.QueryContext(r.Context(), `SELECT m.id,m.name,m.url,m.interval_seconds,m.timeout_seconds,m.expected_status_codes,m.status,m.paused,m.published,m.last_response_ms,COALESCE(100.0*count(c.id) FILTER(WHERE c.success AND c.created_at>now()-interval '24 hours')/NULLIF(count(c.id) FILTER(WHERE c.created_at>now()-interval '24 hours'),0),100),COALESCE(100.0*count(c.id) FILTER(WHERE c.success AND c.created_at>now()-interval '30 days')/NULLIF(count(c.id) FILTER(WHERE c.created_at>now()-interval '30 days'),0),100) FROM monitors m LEFT JOIN check_results c ON c.monitor_id=m.id AND c.created_at>now()-interval '30 days' WHERE m.tenant_id=$1 GROUP BY m.id ORDER BY m.created_at DESC`, *p.TenantID)
	if err != nil {
		fail(w, 500, err)
		return
	}
	defer rows.Close()
	out := []Monitor{}
	for rows.Next() {
		var m Monitor
		var expectedJSON []byte
		if err = rows.Scan(&m.ID, &m.Name, &m.URL, &m.Interval, &m.Timeout, &expectedJSON, &m.Status, &m.Paused, &m.Published, &m.LastResponseMS, &m.Uptime24, &m.Uptime30); err != nil {
			fail(w, 500, err)
			return
		}
		if m.Expected, err = decodeExpectedStatus(expectedJSON); err != nil {
			fail(w, 500, err)
			return
		}
		out = append(out, m)
	}
	writeJSON(w, 200, out)
}
func (a *app) createMonitor(w http.ResponseWriter, r *http.Request) {
	var v struct {
		Name      string `json:"name"`
		URL       string `json:"url"`
		Interval  int    `json:"interval_seconds"`
		Timeout   int    `json:"timeout_seconds"`
		Expected  []int  `json:"expected_status"`
		Published bool   `json:"published"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&v) != nil || strings.TrimSpace(v.Name) == "" {
		fail(w, 400, errors.New("valid name and monitor body required"))
		return
	}
	if len(v.Expected) == 0 {
		v.Expected = []int{200}
	}
	if v.Interval == 0 {
		v.Interval = 60
	}
	if v.Timeout == 0 {
		v.Timeout = 10
	}
	if v.Published == false { /* false remains an intentional choice */
	}
	if v.Interval < 30 || v.Timeout < 1 || v.Timeout > 60 || !validExpectedStatuses(v.Expected) {
		fail(w, 400, errors.New("interval must be >=30s, timeout 1..60s, and expected statuses must be unique values from 100..599"))
		return
	}
	if err := validatePublicURL(v.URL); err != nil {
		fail(w, 400, err)
		return
	}
	var m Monitor
	p := current(r)
	expectedJSON, err := json.Marshal(v.Expected)
	if err != nil {
		fail(w, 500, err)
		return
	}
	err = a.db.QueryRowContext(r.Context(), `INSERT INTO monitors(tenant_id,name,url,interval_seconds,timeout_seconds,expected_status_codes,published) VALUES($1,$2,$3,$4,$5,$6::jsonb,$7) RETURNING id,name,url,interval_seconds,timeout_seconds,expected_status_codes,status,paused,published`, *p.TenantID, strings.TrimSpace(v.Name), v.URL, v.Interval, v.Timeout, expectedJSON, v.Published).Scan(&m.ID, &m.Name, &m.URL, &m.Interval, &m.Timeout, &expectedJSON, &m.Status, &m.Paused, &m.Published)
	if err != nil {
		fail(w, 500, err)
		return
	}
	m.Expected, err = decodeExpectedStatus(expectedJSON)
	if err != nil {
		fail(w, 500, err)
		return
	}
	writeJSON(w, 201, m)
}
func (a *app) getMonitor(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var m Monitor
	p := current(r)
	var expectedJSON []byte
	err := a.db.QueryRowContext(r.Context(), `SELECT id,name,url,interval_seconds,timeout_seconds,expected_status_codes,status,paused,published,last_response_ms FROM monitors WHERE id=$1 AND tenant_id=$2`, id, *p.TenantID).Scan(&m.ID, &m.Name, &m.URL, &m.Interval, &m.Timeout, &expectedJSON, &m.Status, &m.Paused, &m.Published, &m.LastResponseMS)
	if err != nil {
		fail(w, 404, errors.New("monitor not found"))
		return
	}
	m.Expected, err = decodeExpectedStatus(expectedJSON)
	if err != nil {
		fail(w, 500, err)
		return
	}
	writeJSON(w, 200, m)
}
func (a *app) updateMonitor(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var patch map[string]json.RawMessage
	if json.NewDecoder(r.Body).Decode(&patch) != nil {
		fail(w, 400, errors.New("invalid JSON"))
		return
	}
	var old Monitor
	principal := current(r)
	var expectedJSON []byte
	err := a.db.QueryRowContext(r.Context(), `SELECT id,name,url,interval_seconds,timeout_seconds,expected_status_codes,status,paused,published FROM monitors WHERE id=$1 AND tenant_id=$2`, id, *principal.TenantID).Scan(&old.ID, &old.Name, &old.URL, &old.Interval, &old.Timeout, &expectedJSON, &old.Status, &old.Paused, &old.Published)
	if err != nil {
		fail(w, 404, errors.New("monitor not found"))
		return
	}
	old.Expected, err = decodeExpectedStatus(expectedJSON)
	if err != nil {
		fail(w, 500, err)
		return
	}
	read := func(k string, out any) {
		if b := patch[k]; len(b) > 0 {
			_ = json.Unmarshal(b, out)
		}
	}
	read("name", &old.Name)
	read("url", &old.URL)
	read("interval_seconds", &old.Interval)
	read("timeout_seconds", &old.Timeout)
	read("expected_status", &old.Expected)
	read("paused", &old.Paused)
	read("published", &old.Published)
	if strings.TrimSpace(old.Name) == "" || old.Interval < 30 || old.Timeout < 1 || old.Timeout > 60 || !validExpectedStatuses(old.Expected) {
		fail(w, 400, errors.New("invalid monitor fields"))
		return
	}
	if err = validatePublicURL(old.URL); err != nil {
		fail(w, 400, err)
		return
	}
	expectedJSON, err = json.Marshal(old.Expected)
	if err != nil {
		fail(w, 500, err)
		return
	}
	_, err = a.db.ExecContext(r.Context(), `UPDATE monitors SET name=$3,url=$4,interval_seconds=$5,timeout_seconds=$6,expected_status_codes=$7::jsonb,paused=$8,published=$9 WHERE id=$1 AND tenant_id=$2`, id, *principal.TenantID, old.Name, old.URL, old.Interval, old.Timeout, expectedJSON, old.Paused, old.Published)
	if err != nil {
		fail(w, 500, err)
		return
	}
	old.ID = id
	writeJSON(w, 200, old)
}
func (a *app) deleteMonitor(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	p := current(r)
	res, err := a.db.ExecContext(r.Context(), `DELETE FROM monitors WHERE id=$1 AND tenant_id=$2`, id, *p.TenantID)
	if err != nil {
		fail(w, 500, err)
		return
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		fail(w, 404, errors.New("monitor not found"))
		return
	}
	w.WriteHeader(204)
}
func (a *app) checks(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	p := current(r)
	rows, err := a.db.QueryContext(r.Context(), `SELECT c.id,c.monitor_id,c.status_code,c.response_time_ms,c.error,c.success,c.created_at FROM check_results c JOIN monitors m ON m.id=c.monitor_id WHERE c.monitor_id=$1 AND m.tenant_id=$2 ORDER BY c.created_at DESC LIMIT 200`, id, *p.TenantID)
	if err != nil {
		fail(w, 500, err)
		return
	}
	defer rows.Close()
	out := []Check{}
	for rows.Next() {
		var c Check
		if err = rows.Scan(&c.ID, &c.MonitorID, &c.StatusCode, &c.ResponseMS, &c.Error, &c.Success, &c.Created); err != nil {
			fail(w, 500, err)
			return
		}
		out = append(out, c)
	}
	writeJSON(w, 200, out)
}
func (a *app) incidents(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	p := current(r)
	rows, err := a.db.QueryContext(r.Context(), `SELECT i.id,i.monitor_id,i.started_at,i.resolved_at,i.summary FROM incidents i JOIN monitors m ON m.id=i.monitor_id WHERE i.monitor_id=$1 AND m.tenant_id=$2 ORDER BY i.started_at DESC LIMIT 100`, id, *p.TenantID)
	if err != nil {
		fail(w, 500, err)
		return
	}
	defer rows.Close()
	type incident struct {
		ID        int64      `json:"id"`
		MonitorID int64      `json:"monitor_id"`
		Started   time.Time  `json:"started_at"`
		Resolved  *time.Time `json:"resolved_at"`
		Summary   string     `json:"summary"`
	}
	out := []incident{}
	for rows.Next() {
		var v incident
		if err = rows.Scan(&v.ID, &v.MonitorID, &v.Started, &v.Resolved, &v.Summary); err != nil {
			fail(w, 500, err)
			return
		}
		out = append(out, v)
	}
	writeJSON(w, 200, out)
}
func (a *app) publicStatus(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	if slug == "" {
		slug = "legacy"
	}
	rows, err := a.db.QueryContext(r.Context(), `SELECT m.id,m.name,m.url,m.status,m.paused,m.last_response_ms FROM monitors m JOIN tenants t ON t.id=m.tenant_id WHERE m.published=true AND t.status='active' AND t.slug=$1 ORDER BY m.name`, slug)
	if err != nil {
		fail(w, 500, err)
		return
	}
	defer rows.Close()
	type v struct {
		ID     int64  `json:"id"`
		Name   string `json:"name"`
		URL    string `json:"url"`
		Status string `json:"status"`
		Paused bool   `json:"paused"`
		Last   *int64 `json:"last_response_ms"`
	}
	out := []v{}
	for rows.Next() {
		var x v
		if err = rows.Scan(&x.ID, &x.Name, &x.URL, &x.Status, &x.Paused, &x.Last); err != nil {
			fail(w, 500, err)
			return
		}
		out = append(out, x)
	}
	writeJSON(w, 200, out)
}
func (a *app) scheduler(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	workers := make(chan struct{}, 8)
	var inFlight sync.WaitGroup
	var scheduled sync.Map
	for {
		select {
		case <-ctx.Done():
			inFlight.Wait()
			return
		case <-ticker.C:
			rows, err := a.db.QueryContext(ctx, `SELECT m.id,m.url,m.timeout_seconds,m.expected_status_codes FROM monitors m JOIN tenants t ON t.id=m.tenant_id WHERE m.paused=false AND t.status='active' AND (NOT EXISTS(SELECT 1 FROM check_results c WHERE c.monitor_id=m.id) OR (SELECT max(created_at) FROM check_results c WHERE c.monitor_id=m.id)<now()-make_interval(secs=>m.interval_seconds))`)
			if err != nil {
				a.logger.Error("scheduler query failed", "error", err)
				continue
			}
			type due struct {
				id       int64
				url      string
				timeout  int
				expected []int
			}
			list := []due{}
			for rows.Next() {
				var d due
				var expectedJSON []byte
				if rows.Scan(&d.id, &d.url, &d.timeout, &expectedJSON) == nil {
					d.expected, err = decodeExpectedStatus(expectedJSON)
					if err != nil {
						a.logger.Error("invalid monitor expected statuses", "monitor_id", d.id, "error", err)
						continue
					}
					list = append(list, d)
				}
			}
			rows.Close()
			for _, d := range list {
				if ctx.Err() != nil {
					inFlight.Wait()
					return
				}
				if _, alreadyScheduled := scheduled.LoadOrStore(d.id, struct{}{}); alreadyScheduled {
					continue
				}
				select {
				case workers <- struct{}{}:
					inFlight.Add(1)
					go func(d due) {
						defer inFlight.Done()
						defer func() { <-workers }()
						defer scheduled.Delete(d.id)
						checkCtx, cancel := context.WithTimeout(context.Background(), time.Duration(d.timeout+5)*time.Second)
						defer cancel()
						a.check(checkCtx, d.id, d.url, d.timeout, d.expected)
					}(d)
				default:
					scheduled.Delete(d.id)
				}
			}
		}
	}
}
func (a *app) check(ctx context.Context, id int64, target string, timeout int, expected []int) {
	client := &http.Client{Timeout: time.Duration(timeout) * time.Second, Transport: &http.Transport{Proxy: nil, DialContext: dialPublicContext}, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return errors.New("too many redirects")
		}
		return validatePublicURL(req.URL.String())
	}}
	code, ms, ok, msg := probe(ctx, client, target, expected)
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return
	}
	defer tx.Rollback()
	_, _ = tx.ExecContext(ctx, `INSERT INTO check_results(monitor_id,status_code,response_time_ms,error,success) VALUES($1,$2,$3,$4,$5)`, id, code, ms, msg, ok)
	var was string
	var failures int
	_ = tx.QueryRowContext(ctx, `SELECT status,failures FROM monitors WHERE id=$1 FOR UPDATE`, id).Scan(&was, &failures)
	next, failures := transition(was, failures, ok, a.failureThreshold)
	alertState := ""
	_, _ = tx.ExecContext(ctx, `UPDATE monitors SET failures=$2,status=$3,last_response_ms=$4 WHERE id=$1`, id, failures, next, ms)
	if was != "down" && next == "down" {
		_, _ = tx.ExecContext(ctx, `INSERT INTO incidents(monitor_id) VALUES($1)`, id)
		alertState = "down"
	} else if was == "down" && next == "up" {
		_, _ = tx.ExecContext(ctx, `UPDATE incidents SET resolved_at=now() WHERE monitor_id=$1 AND resolved_at IS NULL`, id)
		alertState = "recovered"
	}
	if err = tx.Commit(); err != nil {
		a.logger.Error("check transaction failed", "error", err)
		return
	}
	if alertState != "" {
		a.alert(ctx, id, alertState)
	}
}

func probe(ctx context.Context, client *http.Client, target string, expected []int) (int, int64, bool, string) {
	started := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return 0, time.Since(started).Milliseconds(), false, err.Error()
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, time.Since(started).Milliseconds(), false, err.Error()
	}
	defer resp.Body.Close()
	_, _ = ioCopyNDiscard(resp.Body, 4096)
	ok := statusAccepted(resp.StatusCode, expected)
	message := ""
	if !ok {
		message = fmt.Sprintf("unexpected status code %d", resp.StatusCode)
	}
	return resp.StatusCode, time.Since(started).Milliseconds(), ok, message
}

func statusAccepted(actual int, expected []int) bool {
	for _, status := range expected {
		if status == actual {
			return true
		}
	}
	return false
}

func dialPublicContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	ips := []net.IP{net.ParseIP(host)}
	if ips[0] == nil {
		resolved, lookupErr := net.DefaultResolver.LookupIPAddr(ctx, host)
		if lookupErr != nil {
			return nil, lookupErr
		}
		ips = make([]net.IP, 0, len(resolved))
		for _, entry := range resolved {
			ips = append(ips, entry.IP)
		}
	}
	if len(ips) == 0 {
		return nil, errors.New("target host has no IP addresses")
	}
	for _, ip := range ips {
		if isRestrictedIP(ip) {
			return nil, errors.New("private and local network addresses are not allowed")
		}
	}
	dialer := net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].String(), port))
}

func isRestrictedIP(ip net.IP) bool {
	return ip == nil || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}
func ioCopyNDiscard(r io.Reader, n int64) (int64, error) { return io.CopyN(io.Discard, r, n) }
func (a *app) alert(ctx context.Context, id int64, state string) {
	var blob []byte
	var name, target string
	var tenantID int64
	err := a.db.QueryRowContext(ctx, `SELECT tc.token_cipher,m.name,m.url,m.tenant_id FROM monitors m JOIN telegram_configs tc ON tc.tenant_id=m.tenant_id JOIN tenants t ON t.id=m.tenant_id WHERE m.id=$1 AND tc.enabled=true AND t.status='active'`, id).Scan(&blob, &name, &target, &tenantID)
	if err != nil {
		return
	}
	block, err := telegramCipher()
	if err != nil || len(blob) < block.NonceSize() {
		a.logger.Warn("telegram encryption unavailable")
		return
	}
	token, err := block.Open(nil, blob[:block.NonceSize()], blob[block.NonceSize():], nil)
	if err != nil {
		a.logger.Error("telegram token decryption failed", "error", err)
		return
	}
	text := fmt.Sprintf("Echo: %s is %s (%s)", name, state, target)
	rows, err := a.db.QueryContext(ctx, `SELECT u.telegram_chat_id FROM users u JOIN tenants t ON t.id=u.tenant_id WHERE u.tenant_id=$1 AND u.telegram_chat_id IS NOT NULL AND u.active=true AND t.status='active' ORDER BY u.role,u.id`, tenantID)
	chats := []int64{}
	if err == nil {
		for rows.Next() {
			var chat int64
			if rows.Scan(&chat) == nil {
				chats = append(chats, chat)
			}
		}
		rows.Close()
	}
	for _, chat := range chats {
		a.sendBotText(ctx, string(token), chat, text)
	}
}
func (a *app) retention(ctx context.Context) {
	days, _ := strconv.Atoi(env("RETENTION_DAYS", "30"))
	if days < 1 {
		days = 30
	}
	t := time.NewTicker(24 * time.Hour)
	defer t.Stop()
	for {
		_, _ = a.db.ExecContext(ctx, `DELETE FROM check_results WHERE created_at < now()-($1 * interval '1 day')`, days)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
func validatePublicURL(raw string) error {
	u, err := url.ParseRequestURI(raw)
	if err != nil || u.Hostname() == "" {
		return errors.New("enter a valid URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("only http and https URLs are allowed")
	}
	host := u.Hostname()
	ips, err := net.LookupIP(host)
	if err != nil {
		return errors.New("URL host could not be resolved")
	}
	for _, ip := range ips {
		if isRestrictedIP(ip) {
			return errors.New("private and local network addresses are not allowed")
		}
	}
	return nil
}

func pathID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		fail(w, 400, errors.New("invalid monitor id"))
		return 0, false
	}
	return id, true
}
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{"error": err.Error()})
}
func cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", env("WEB_ORIGIN", "http://localhost:2324"))
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		w.Header().Set("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS")
		if r.Method == "OPTIONS" {
			w.WriteHeader(204)
			return
		}
		next.ServeHTTP(w, r)
	})
}
func env(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}
