package core

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"example.com/pz10-auth/internal/http/middleware"
	"example.com/pz10-auth/internal/repo"
	"github.com/golang-jwt/jwt/v5"
)

type userRepo interface {
	CheckPassword(email, pass string) (repo.UserRecord, error)
	ByID(id int64) (repo.UserRecord, error)
}
type jwtSigner interface {
	SignAccess(userID int64, email, role string) (string, error)
	SignRefresh(userID int64) (string, error)
	Parse(tokenStr string) (jwt.MapClaims, error)
	ParseWithoutValidation(tokenStr string) (jwt.MapClaims, error)
}
type refreshStore interface {
	Revoke(token string, exp time.Time)
	IsRevoked(token string) bool
}

type Service struct {
	repo    userRepo
	jwt     jwtSigner
	refresh refreshStore
	users   map[int64]User // Для ABAC примера
}

func NewService(r userRepo, j jwtSigner, refresh refreshStore) *Service {
	// Моковые данные для ABAC примера
	users := map[int64]User{
		1: {ID: 1, Email: "admin@example.com", Role: "admin"},
		2: {ID: 2, Email: "user@example.com", Role: "user"},
		3: {ID: 3, Email: "user2@example.com", Role: "user"},
	}
	
	return &Service{repo: r, jwt: j, refresh: refresh, users: users}
}

func (s *Service) LoginHandler(w http.ResponseWriter, r *http.Request) {
	var in struct{ Email, Password string }
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Email == "" || in.Password == "" {
		httpError(w, 400, "invalid_credentials")
		return
	}
	u, err := s.repo.CheckPassword(in.Email, in.Password)
	if err != nil {
		httpError(w, 401, "unauthorized")
		return
	}
	
	accessToken, err := s.jwt.SignAccess(u.ID, u.Email, u.Role)
	if err != nil {
		httpError(w, 500, "token_error")
		return
	}
	
	refreshToken, err := s.jwt.SignRefresh(u.ID)
	if err != nil {
		httpError(w, 500, "token_error")
		return
	}
	
	jsonOK(w, map[string]any{
		"access_token":  accessToken,
		"refresh_token": refreshToken,
		"token_type":    "Bearer",
		"expires_in":    900, // 15 минут в секундах
	})
}

func (s *Service) RefreshHandler(w http.ResponseWriter, r *http.Request) {
	var in struct{ RefreshToken string }
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.RefreshToken == "" {
		httpError(w, 400, "invalid_request")
		return
	}
	
	// Проверяем, не отозван ли токен
	if s.refresh.IsRevoked(in.RefreshToken) {
		httpError(w, 401, "token_revoked")
		return
	}
	
	// Парсим без валидации, чтобы получить claims
	claims, err := s.jwt.ParseWithoutValidation(in.RefreshToken)
	if err != nil {
		httpError(w, 401, "invalid_token")
		return
	}
	
	// Проверяем тип токена
	tokenType, _ := claims["type"].(string)
	if tokenType != "refresh" {
		httpError(w, 401, "invalid_token_type")
		return
	}
	
	// Теперь парсим с валидацией
	validClaims, err := s.jwt.Parse(in.RefreshToken)
	if err != nil {
		httpError(w, 401, "invalid_token")
		return
	}
	
	// Получаем данные пользователя
	userIDFloat, _ := validClaims["sub"].(float64)
	userID := int64(userIDFloat)
	
	user, err := s.repo.ByID(userID)
	if err != nil {
		httpError(w, 401, "user_not_found")
		return
	}
	
	// Отзываем старый refresh токен
	expFloat, _ := validClaims["exp"].(float64)
	exp := time.Unix(int64(expFloat), 0)
	s.refresh.Revoke(in.RefreshToken, exp)
	
	// Генерируем новую пару токенов
	accessToken, err := s.jwt.SignAccess(user.ID, user.Email, user.Role)
	if err != nil {
		httpError(w, 500, "token_error")
		return
	}
	
	refreshToken, err := s.jwt.SignRefresh(user.ID)
	if err != nil {
		httpError(w, 500, "token_error")
		return
	}
	
	jsonOK(w, map[string]any{
		"access_token":  accessToken,
		"refresh_token": refreshToken,
		"token_type":    "Bearer",
		"expires_in":    900,
	})
}

func (s *Service) LogoutHandler(w http.ResponseWriter, r *http.Request) {
	// Получаем refresh токен из тела запроса
	var in struct{ RefreshToken string }
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.RefreshToken == "" {
		httpError(w, 400, "invalid_request")
		return
	}
	
	// Парсим без валидации для получения exp
	claims, err := s.jwt.ParseWithoutValidation(in.RefreshToken)
	if err != nil {
		httpError(w, 400, "invalid_token")
		return
	}
	
	// Добавляем в blacklist
	expFloat, _ := claims["exp"].(float64)
	exp := time.Unix(int64(expFloat), 0)
	s.refresh.Revoke(in.RefreshToken, exp)
	
	jsonOK(w, map[string]string{"message": "logged_out"})
}

func (s *Service) MeHandler(w http.ResponseWriter, r *http.Request) {
	claims := r.Context().Value(middleware.CtxClaimsKey).(map[string]any)
	jsonOK(w, map[string]any{
		"id":    claims["sub"],
		"email": claims["email"],
		"role":  claims["role"],
	})
}

func (s *Service) AdminStats(w http.ResponseWriter, r *http.Request) {
	jsonOK(w, map[string]any{"users": 2, "version": "1.0"})
}

// ABAC: Получение пользователя по ID (только если user запрашивает свои данные)
func (s *Service) GetUserHandler(w http.ResponseWriter, r *http.Request) {
	claims := r.Context().Value(middleware.CtxClaimsKey).(map[string]any)
	userID := int64(claims["sub"].(float64))
	userRole := claims["role"].(string)
	
	// Извлекаем ID из URL
	requestedIDStr := r.PathValue("id")
	requestedID, err := strconv.ParseInt(requestedIDStr, 10, 64)
	if err != nil {
		httpError(w, 400, "invalid_user_id")
		return
	}
	
	// ABAC правило: user может получать только свои данные, admin - любые
	if userRole == "user" && userID != requestedID {
		httpError(w, 403, "forbidden")
		return
	}
	
	// Получаем данные пользователя
	user, ok := s.users[requestedID]
	if !ok {
		httpError(w, 404, "user_not_found")
		return
	}
	
	jsonOK(w, user)
}

// ABAC: Обновление пользователя
func (s *Service) UpdateUserHandler(w http.ResponseWriter, r *http.Request) {
	claims := r.Context().Value(middleware.CtxClaimsKey).(map[string]any)
	userID := int64(claims["sub"].(float64))
	userRole := claims["role"].(string)
	
	requestedIDStr := r.PathValue("id")
	requestedID, err := strconv.ParseInt(requestedIDStr, 10, 64)
	if err != nil {
		httpError(w, 400, "invalid_user_id")
		return
	}
	
	// ABAC правило: user может обновлять только свои данные, admin - любые
	if userRole == "user" && userID != requestedID {
		httpError(w, 403, "forbidden")
		return
	}
	
	var update struct {
		Email string `json:"email,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&update); err != nil {
		httpError(w, 400, "invalid_request")
		return
	}
	
	// В реальном приложении здесь была бы логика обновления в БД
	jsonOK(w, map[string]any{
		"message": "user_updated",
		"user_id": requestedID,
	})
}

// Утилиты
func jsonOK(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func httpError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}