package repo

import (
	"sync"
	"time"

	"example.com/pz10-auth/internal/platform/jwt"
)

type RefreshStore struct {
	mu        sync.RWMutex
	revoked   map[string]time.Time // token -> expiration time
	validator jwt.Validator
}

func NewRefreshStore(validator jwt.Validator) *RefreshStore {
	return &RefreshStore{
		revoked:   make(map[string]time.Time),
		validator: validator,
	}
}

func (s *RefreshStore) Revoke(token string, exp time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revoked[token] = exp
}

func (s *RefreshStore) IsRevoked(token string) bool {
	s.mu.RLock()
	exp, revoked := s.revoked[token]
	s.mu.RUnlock()
	
	if !revoked {
		return false
	}
	
	// Если срок токена истёк, удаляем из blacklist
	if time.Now().After(exp) {
		s.mu.Lock()
		delete(s.revoked, token)
		s.mu.Unlock()
		return false
	}
	
	return true
}

func (s *RefreshStore) Cleanup() {
	s.mu.Lock()
	defer s.mu.Unlock()
	
	now := time.Now()
	for token, exp := range s.revoked {
		if now.After(exp) {
			delete(s.revoked, token)
		}
	}
}