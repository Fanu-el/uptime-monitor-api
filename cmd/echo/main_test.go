package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHealth(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	res := httptest.NewRecorder()
	mux.ServeHTTP(res, httptest.NewRequest("GET", "/api/health", nil))
	if res.Code != 200 {
		t.Fatalf("got %d", res.Code)
	}
}

func TestTelegramCommand(t *testing.T) {
	for _, test := range []struct{ input, want string }{{"/status", "/status"}, {"/STATUS@EchoBot", "/status"}, {"/monitors@echo_bot", "/monitors"}} {
		if got := telegramCommand(test.input); got != test.want {
			t.Errorf("telegramCommand(%q)=%q, want %q", test.input, got, test.want)
		}
	}
}

func TestValidatePasswordChange(t *testing.T) {
	tests := []struct {
		name, current, next, want string
	}{
		{"missing current", "", "new-password-123", "enter your current password"},
		{"short new password", "old-password-123", "short", "the new password must be at least 12 characters"},
		{"unchanged password", "same-password-123", "same-password-123", "the new password must be different from the current password"},
		{"valid", "old-password-123", "new-password-123", ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validatePasswordChange(test.current, test.next)
			if test.want == "" && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if test.want != "" && (err == nil || err.Error() != test.want) {
				t.Fatalf("error = %v, want %q", err, test.want)
			}
		})
	}
}
