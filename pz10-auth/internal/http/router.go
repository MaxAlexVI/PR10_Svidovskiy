package router

import (
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"example.com/pz10-auth/internal/core"
	"example.com/pz10-auth/internal/http/middleware"
	"example.com/pz10-auth/internal/platform/config"
	"example.com/pz10-auth/internal/platform/jwt"
	"example.com/pz10-auth/internal/repo"
)

func Build(cfg config.Config) http.Handler {
	r := chi.NewRouter()

	// Инициализация зависимостей
	userRepo := repo.NewUserMem()
	jwtv := jwt.NewHS256(cfg.JWTSecret, cfg.AccessTTL, cfg.RefreshTTL)
	refreshStore := repo.NewRefreshStore(jwtv)
	rateLimiter := middleware.NewRateLimiter(cfg.RateLimit, cfg.RateWindow)
	svc := core.NewService(userRepo, jwtv, refreshStore)

	// Публичные маршруты с rate limit
	r.Group(func(pub chi.Router) {
		pub.Use(middleware.RateLimit(rateLimiter))
		pub.Post("/api/v1/login", svc.LoginHandler)
		pub.Post("/api/v1/refresh", svc.RefreshHandler)
		pub.Post("/api/v1/logout", svc.LogoutHandler)
	})

	// Защищённые маршруты для всех аутентифицированных пользователей
	r.Group(func(priv chi.Router) {
		priv.Use(middleware.AuthN(jwtv))
		priv.Use(middleware.AuthZRoles("admin", "user"))
		
		priv.Get("/api/v1/me", svc.MeHandler)
		priv.Get("/api/v1/users/{id}", svc.GetUserHandler)
		priv.Put("/api/v1/users/{id}", svc.UpdateUserHandler)
	})

	// Маршруты только для админов
	r.Group(func(admin chi.Router) {
		admin.Use(middleware.AuthN(jwtv))
		admin.Use(middleware.AuthZRoles("admin"))
		admin.Get("/api/v1/admin/stats", svc.AdminStats)
	})

	// Запускаем периодическую очистку rate limiter
	go func() {
		ticker := time.NewTicker(30 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			rateLimiter.Cleanup()
			refreshStore.Cleanup()
		}
	}()

	return r
}