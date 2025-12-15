package repo

import (
	"errors"

	"golang.org/x/crypto/bcrypt"
)

type UserRecord struct {
	ID    int64
	Email string
	Role  string
	Hash  []byte
}

type UserMem struct {
	users map[string]UserRecord // key = email
	byID  map[int64]UserRecord  // key = ID
}

func NewUserMem() *UserMem {
	// заранее захэшированные пароли (пример: "secret123")
	hash := func(s string) []byte {
		h, _ := bcrypt.GenerateFromPassword([]byte(s), bcrypt.DefaultCost)
		return h
	}
	
	users := map[string]UserRecord{
		"admin@example.com": {ID: 1, Email: "admin@example.com", Role: "admin", Hash: hash("secret123")},
		"user@example.com":  {ID: 2, Email: "user@example.com", Role: "user", Hash: hash("secret123")},
		"user2@example.com": {ID: 3, Email: "user2@example.com", Role: "user", Hash: hash("secret123")},
	}
	
	byID := make(map[int64]UserRecord)
	for _, u := range users {
		byID[u.ID] = u
	}
	
	return &UserMem{users: users, byID: byID}
}

var ErrNotFound = errors.New("user not found")
var ErrBadCreds = errors.New("bad credentials")

func (r *UserMem) ByEmail(email string) (UserRecord, error) {
	u, ok := r.users[email]
	if !ok {
		return UserRecord{}, ErrNotFound
	}
	return u, nil
}

func (r *UserMem) ByID(id int64) (UserRecord, error) {
	u, ok := r.byID[id]
	if !ok {
		return UserRecord{}, ErrNotFound
	}
	return u, nil
}

func (r *UserMem) CheckPassword(email, pass string) (UserRecord, error) {
	u, err := r.ByEmail(email)
	if err != nil {
		return UserRecord{}, ErrNotFound
	}
	if bcrypt.CompareHashAndPassword(u.Hash, []byte(pass)) != nil {
		return UserRecord{}, ErrBadCreds
	}
	return u, nil
}