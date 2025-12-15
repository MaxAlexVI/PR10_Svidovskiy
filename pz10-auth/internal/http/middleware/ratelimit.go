package middleware

import (
	"net/http"
	"sync"
	"time"
)

type RateLimiter struct {
	mu          sync.RWMutex
	clients     map[string]*clientLimiter
	limit       int
	window      time.Duration
	cleanupTime time.Duration
}

type clientLimiter struct {
	requests []time.Time
	mu       sync.RWMutex
}

func NewRateLimiter(limit int, window time.Duration) *RateLimiter {
	return &RateLimiter{
		clients:     make(map[string]*clientLimiter),
		limit:       limit,
		window:      window,
		cleanupTime: window * 2, // Очищаем клиентов, которые не активны в течение 2 окон
	}
}

func (rl *RateLimiter) getLimiter(ip string) *clientLimiter {
	rl.mu.RLock()
	limiter, exists := rl.clients[ip]
	rl.mu.RUnlock()

	if !exists {
		rl.mu.Lock()
		limiter = &clientLimiter{
			requests: make([]time.Time, 0, rl.limit),
		}
		rl.clients[ip] = limiter
		rl.mu.Unlock()
	}

	return limiter
}

func (cl *clientLimiter) Allow() bool {
	cl.mu.Lock()
	defer cl.mu.Unlock()

	now := time.Now()
	
	// Удаляем старые запросы
	windowStart := now.Add(-time.Minute * 5) // 5 минут окно
	validRequests := make([]time.Time, 0, len(cl.requests))
	for _, t := range cl.requests {
		if t.After(windowStart) {
			validRequests = append(validRequests, t)
		}
	}
	cl.requests = validRequests
	
	// Проверяем лимит
	if len(cl.requests) >= 5 { // 5 запросов за 5 минут
		return false
	}
	
	// Добавляем новый запрос
	cl.requests = append(cl.requests, now)
	return true
}

func (rl *RateLimiter) Cleanup() {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	
	cutoff := time.Now().Add(-rl.cleanupTime)
	
	for ip, limiter := range rl.clients {
		limiter.mu.RLock()
		hasRecent := false
		if len(limiter.requests) > 0 {
			lastReq := limiter.requests[len(limiter.requests)-1]
			if lastReq.After(cutoff) {
				hasRecent = true
			}
		}
		limiter.mu.RUnlock()
		
		if !hasRecent {
			delete(rl.clients, ip)
		}
	}
}

func RateLimit(rl *RateLimiter) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := r.RemoteAddr
			if forwarded := r.Header.Get("X-Forwarded-For"); forwarded != "" {
				ip = forwarded
			}

			limiter := rl.getLimiter(ip)
			if !limiter.Allow() {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusTooManyRequests)
				w.Write([]byte(`{"error":"too many requests"}`))
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}