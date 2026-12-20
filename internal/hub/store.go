package hub

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"frpdeck/internal/flock"
)

const (
	hubStateVersion = 1
	encPrefix       = "enc:v1:"
	RoleAdmin       = "admin"
	RoleUser        = "user"
	sessionTTL      = 30 * 24 * time.Hour
)

var (
	ErrInvalidKey     = errors.New("注册 Key 无效")
	ErrUserExists     = errors.New("用户名已存在")
	ErrInvalidCreds   = errors.New("用户名或密码错误")
	ErrUserDisabled   = errors.New("该账号已被管理员停用")
	ErrUnauthorized   = errors.New("未登录或登录已过期")
	ErrForbidden      = errors.New("权限不足，仅管理员可执行此操作")
	ErrNotFound       = errors.New("目标不存在")
	ErrLastAdmin      = errors.New("不能停用、降权或删除最后一个可用管理员账号")
	ErrCannotDelSelf  = errors.New("不能删除当前登录的管理员账号")
	ErrInvalidRequest = errors.New("请求参数无效")
)

var usernameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{1,31}$`)

// User represents a registered account on the remote hub.
type User struct {
	ID           string    `json:"id"`
	Username     string    `json:"username"`
	PasswordHash string    `json:"passwordHash"`
	Role         string    `json:"role"` // admin | user
	Disabled     bool      `json:"disabled,omitempty"`
	FrpcToken    string    `json:"frpcToken"` // encrypted at rest
	CreatedAt    time.Time `json:"createdAt"`
	UpdatedAt    time.Time `json:"updatedAt"`
}

// PublicUser is the safe projection returned in API responses.
type PublicUser struct {
	ID        string    `json:"id"`
	Username  string    `json:"username"`
	Role      string    `json:"role"`
	Disabled  bool      `json:"disabled"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

func (u *User) Public() PublicUser {
	return PublicUser{
		ID:        u.ID,
		Username:  u.Username,
		Role:      u.Role,
		Disabled:  u.Disabled,
		CreatedAt: u.CreatedAt,
		UpdatedAt: u.UpdatedAt,
	}
}

type Session struct {
	TokenHash string    `json:"tokenHash"`
	UserID    string    `json:"userId"`
	CreatedAt time.Time `json:"createdAt"`
	ExpiresAt time.Time `json:"expiresAt"`
}

type hubState struct {
	Version     int        `json:"version"`
	RegisterKey string     `json:"registerKey"` // encrypted at rest
	Users       []*User    `json:"users"`
	Sessions    []*Session `json:"sessions"`
}

// HubStore persists hub accounts, sessions, and registration key encrypted at rest.
type HubStore struct {
	dir    string
	key    []byte
	lockMu sync.Mutex
}

// OpenStore opens (or initializes) the encrypted hub state directory.
// If initRegisterKey is non-empty and no state exists yet, it seeds the key;
// otherwise a fresh cryptographically random registerKey is generated.
func OpenStore(dir, initRegisterKey string) (*HubStore, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	unlock, err := flock.OpenAndLock(filepath.Join(dir, "hub.lock"), true)
	if err != nil {
		return nil, err
	}
	masterKey, err := loadOrCreateMasterKey(filepath.Join(dir, "hub.key"))
	unlock()
	if err != nil {
		return nil, err
	}
	hs := &HubStore{dir: dir, key: masterKey}
	err = hs.update(func(st *hubState) error {
		if st.RegisterKey == "" {
			rk := strings.TrimSpace(initRegisterKey)
			if rk == "" {
				rk = GenerateRegisterKey()
			}
			enc, err := hs.encrypt(rk)
			if err != nil {
				return err
			}
			st.RegisterKey = enc
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return hs, nil
}

func GenerateRegisterKey() string {
	buf := make([]byte, 24)
	_, _ = io.ReadFull(rand.Reader, buf)
	return "fdk_" + base64.RawURLEncoding.EncodeToString(buf)
}

func randomSecret(n int) string {
	buf := make([]byte, n)
	_, _ = io.ReadFull(rand.Reader, buf)
	return base64.RawURLEncoding.EncodeToString(buf)
}

func newID(prefix string) string {
	buf := make([]byte, 6)
	_, _ = io.ReadFull(rand.Reader, buf)
	return prefix + "_" + base64.RawURLEncoding.EncodeToString(buf)
}

func hashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func (s *HubStore) Initialized() (bool, error) {
	var hasUsers bool
	err := s.read(func(st *hubState) error {
		hasUsers = len(st.Users) > 0
		return nil
	})
	return hasUsers, err
}

func (s *HubStore) UserCount() (int, error) {
	var n int
	err := s.read(func(st *hubState) error {
		n = len(st.Users)
		return nil
	})
	return n, err
}

// Register creates a new user using the reusable registerKey.
// The very first registered account automatically receives RoleAdmin; all
// subsequent accounts receive RoleUser.
func (s *HubStore) Register(registerKey, username, password string) (PublicUser, string, string, error) {
	username = strings.TrimSpace(username)
	if !usernameRe.MatchString(username) {
		return PublicUser{}, "", "", fmt.Errorf("%w: 用户名需为 2-32 位字母、数字、点、下划线或连字符，且以字母或数字开头", ErrInvalidRequest)
	}
	if len(password) < 6 || len(password) > 128 {
		return PublicUser{}, "", "", fmt.Errorf("%w: 密码长度需在 6-128 位之间", ErrInvalidRequest)
	}
	registerKey = strings.TrimSpace(registerKey)
	if registerKey == "" {
		return PublicUser{}, "", "", ErrInvalidKey
	}

	pwHash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return PublicUser{}, "", "", err
	}

	var outUser PublicUser
	var sessionTok string
	var frpcTok string

	err = s.update(func(st *hubState) error {
		storedKey, err := s.decrypt(st.RegisterKey)
		if err != nil {
			return err
		}
		if subtle.ConstantTimeCompare([]byte(storedKey), []byte(registerKey)) != 1 {
			return ErrInvalidKey
		}
		for _, u := range st.Users {
			if strings.EqualFold(u.Username, username) {
				return ErrUserExists
			}
		}

		role := RoleUser
		if len(st.Users) == 0 {
			role = RoleAdmin
		}
		frpcTok = randomSecret(24)
		encFrpc, err := s.encrypt(frpcTok)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		u := &User{
			ID:           newID("usr"),
			Username:     username,
			PasswordHash: string(pwHash),
			Role:         role,
			FrpcToken:    encFrpc,
			CreatedAt:    now,
			UpdatedAt:    now,
		}
		st.Users = append(st.Users, u)

		sessionTok = randomSecret(32)
		st.Sessions = append(pruneExpiredSessions(st.Sessions, now), &Session{
			TokenHash: hashToken(sessionTok),
			UserID:    u.ID,
			CreatedAt: now,
			ExpiresAt: now.Add(sessionTTL),
		})
		outUser = u.Public()
		return nil
	})
	if err != nil {
		return PublicUser{}, "", "", err
	}
	return outUser, sessionTok, frpcTok, nil
}

// Login authenticates username/password and issues a new persistent bearer token.
func (s *HubStore) Login(username, password string) (PublicUser, string, string, error) {
	username = strings.TrimSpace(username)
	if username == "" || password == "" {
		return PublicUser{}, "", "", ErrInvalidCreds
	}

	// Read hash first outside exclusive lock to avoid blocking writers during bcrypt.
	var targetID, pwHash string
	var disabled bool
	err := s.read(func(st *hubState) error {
		for _, u := range st.Users {
			if strings.EqualFold(u.Username, username) {
				targetID = u.ID
				pwHash = u.PasswordHash
				disabled = u.Disabled
				return nil
			}
		}
		return ErrInvalidCreds
	})
	if err != nil {
		return PublicUser{}, "", "", err
	}
	if err := bcrypt.CompareHashAndPassword([]byte(pwHash), []byte(password)); err != nil {
		return PublicUser{}, "", "", ErrInvalidCreds
	}
	if disabled {
		return PublicUser{}, "", "", ErrUserDisabled
	}

	var outUser PublicUser
	var sessionTok string
	var frpcTok string

	err = s.update(func(st *hubState) error {
		u := findUserByID(st.Users, targetID)
		if u == nil {
			return ErrInvalidCreds
		}
		if u.Disabled {
			return ErrUserDisabled
		}
		ft, err := s.decrypt(u.FrpcToken)
		if err != nil {
			return err
		}
		frpcTok = ft
		now := time.Now().UTC()
		sessionTok = randomSecret(32)
		st.Sessions = append(pruneExpiredSessions(st.Sessions, now), &Session{
			TokenHash: hashToken(sessionTok),
			UserID:    u.ID,
			CreatedAt: now,
			ExpiresAt: now.Add(sessionTTL),
		})
		outUser = u.Public()
		return nil
	})
	if err != nil {
		return PublicUser{}, "", "", err
	}
	return outUser, sessionTok, frpcTok, nil
}

// Authenticate validates a bearer token and returns the active user and their personal frpc token.
func (s *HubStore) Authenticate(rawToken string) (PublicUser, string, error) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return PublicUser{}, "", ErrUnauthorized
	}
	th := hashToken(rawToken)
	now := time.Now().UTC()
	var out PublicUser
	var frpcTok string
	err := s.read(func(st *hubState) error {
		var uid string
		for _, sess := range st.Sessions {
			if subtle.ConstantTimeCompare([]byte(sess.TokenHash), []byte(th)) == 1 {
				if now.After(sess.ExpiresAt) {
					return ErrUnauthorized
				}
				uid = sess.UserID
				break
			}
		}
		if uid == "" {
			return ErrUnauthorized
		}
		u := findUserByID(st.Users, uid)
		if u == nil {
			return ErrUnauthorized
		}
		if u.Disabled {
			return ErrUserDisabled
		}
		ft, err := s.decrypt(u.FrpcToken)
		if err != nil {
			return err
		}
		out = u.Public()
		frpcTok = ft
		return nil
	})
	if err != nil {
		return PublicUser{}, "", err
	}
	return out, frpcTok, nil
}

// Logout revokes a single bearer token.
func (s *HubStore) Logout(rawToken string) error {
	th := hashToken(strings.TrimSpace(rawToken))
	return s.update(func(st *hubState) error {
		now := time.Now().UTC()
		kept := make([]*Session, 0, len(st.Sessions))
		for _, sess := range st.Sessions {
			if now.After(sess.ExpiresAt) || subtle.ConstantTimeCompare([]byte(sess.TokenHash), []byte(th)) == 1 {
				continue
			}
			kept = append(kept, sess)
		}
		st.Sessions = kept
		return nil
	})
}

// ChangePassword verifies oldPassword, sets newPassword, revokes all prior sessions
// for that user, and issues a fresh bearer token.
func (s *HubStore) ChangePassword(userID, oldPassword, newPassword string) (string, error) {
	if len(newPassword) < 6 || len(newPassword) > 128 {
		return "", fmt.Errorf("%w: 新密码长度需在 6-128 位之间", ErrInvalidRequest)
	}
	var currentHash string
	err := s.read(func(st *hubState) error {
		u := findUserByID(st.Users, userID)
		if u == nil {
			return ErrNotFound
		}
		currentHash = u.PasswordHash
		return nil
	})
	if err != nil {
		return "", err
	}
	if err := bcrypt.CompareHashAndPassword([]byte(currentHash), []byte(oldPassword)); err != nil {
		return "", ErrInvalidCreds
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	var newTok string
	err = s.update(func(st *hubState) error {
		u := findUserByID(st.Users, userID)
		if u == nil {
			return ErrNotFound
		}
		now := time.Now().UTC()
		u.PasswordHash = string(newHash)
		u.UpdatedAt = now
		kept := revokeUserSessions(st.Sessions, userID, now)
		newTok = randomSecret(32)
		st.Sessions = append(kept, &Session{
			TokenHash: hashToken(newTok),
			UserID:    userID,
			CreatedAt: now,
			ExpiresAt: now.Add(sessionTTL),
		})
		return nil
	})
	return newTok, err
}

// RotateFrpcToken issues a new personal frpc token for userID.
func (s *HubStore) RotateFrpcToken(userID string) (string, error) {
	tok := randomSecret(24)
	enc, err := s.encrypt(tok)
	if err != nil {
		return "", err
	}
	err = s.update(func(st *hubState) error {
		u := findUserByID(st.Users, userID)
		if u == nil {
			return ErrNotFound
		}
		u.FrpcToken = enc
		u.UpdatedAt = time.Now().UTC()
		return nil
	})
	return tok, err
}

// VerifyFrpcAuth checks username + personal frpcToken for the frps HTTP plugin.
func (s *HubStore) VerifyFrpcAuth(username, frpcToken string) (PublicUser, bool) {
	username = strings.TrimSpace(username)
	frpcToken = strings.TrimSpace(frpcToken)
	if username == "" || frpcToken == "" {
		return PublicUser{}, false
	}
	var out PublicUser
	var ok bool
	_ = s.read(func(st *hubState) error {
		for _, u := range st.Users {
			if u.Username == username {
				if u.Disabled {
					return nil
				}
				stored, err := s.decrypt(u.FrpcToken)
				if err != nil || stored == "" {
					return nil
				}
				if subtle.ConstantTimeCompare([]byte(stored), []byte(frpcToken)) == 1 {
					out = u.Public()
					ok = true
				}
				return nil
			}
		}
		return nil
	})
	return out, ok
}

// ListUsers returns all registered users (admin only).
func (s *HubStore) ListUsers() ([]PublicUser, error) {
	out := []PublicUser{}
	err := s.read(func(st *hubState) error {
		for _, u := range st.Users {
			out = append(out, u.Public())
		}
		return nil
	})
	return out, err
}

// UpdateUser updates role and/or disabled state (admin only), enforcing that at
// least one active admin remains.
func (s *HubStore) UpdateUser(targetID string, role *string, disabled *bool) (PublicUser, error) {
	var out PublicUser
	err := s.update(func(st *hubState) error {
		u := findUserByID(st.Users, targetID)
		if u == nil {
			return ErrNotFound
		}
		newRole := u.Role
		if role != nil {
			r := strings.TrimSpace(*role)
			if r != RoleAdmin && r != RoleUser {
				return fmt.Errorf("%w: 角色仅支持 admin 或 user", ErrInvalidRequest)
			}
			newRole = r
		}
		newDisabled := u.Disabled
		if disabled != nil {
			newDisabled = *disabled
		}
		if u.Role == RoleAdmin && !u.Disabled && (newRole != RoleAdmin || newDisabled) {
			if countActiveAdmins(st.Users) <= 1 {
				return ErrLastAdmin
			}
		}
		now := time.Now().UTC()
		u.Role = newRole
		u.Disabled = newDisabled
		u.UpdatedAt = now
		if newDisabled {
			st.Sessions = revokeUserSessions(st.Sessions, u.ID, now)
		}
		out = u.Public()
		return nil
	})
	return out, err
}

// DeleteUser removes a user and revokes all of their sessions (admin only).
func (s *HubStore) DeleteUser(actorID, targetID string) error {
	if actorID == targetID {
		return ErrCannotDelSelf
	}
	return s.update(func(st *hubState) error {
		idx := -1
		for i, u := range st.Users {
			if u.ID == targetID {
				idx = i
				break
			}
		}
		if idx < 0 {
			return ErrNotFound
		}
		u := st.Users[idx]
		if u.Role == RoleAdmin && !u.Disabled && countActiveAdmins(st.Users) <= 1 {
			return ErrLastAdmin
		}
		st.Users = append(st.Users[:idx], st.Users[idx+1:]...)
		st.Sessions = revokeUserSessions(st.Sessions, targetID, time.Now().UTC())
		return nil
	})
}

// GetRegisterKey returns the current reusable registration key (admin only).
func (s *HubStore) GetRegisterKey() (string, error) {
	var rk string
	err := s.read(func(st *hubState) error {
		var err error
		rk, err = s.decrypt(st.RegisterKey)
		return err
	})
	return rk, err
}

// RotateRegisterKey replaces the registration key with a fresh random key (admin only).
func (s *HubStore) RotateRegisterKey() (string, error) {
	rk := GenerateRegisterKey()
	enc, err := s.encrypt(rk)
	if err != nil {
		return "", err
	}
	err = s.update(func(st *hubState) error {
		st.RegisterKey = enc
		return nil
	})
	return rk, err
}

func findUserByID(users []*User, id string) *User {
	for _, u := range users {
		if u.ID == id {
			return u
		}
	}
	return nil
}

func countActiveAdmins(users []*User) int {
	n := 0
	for _, u := range users {
		if u.Role == RoleAdmin && !u.Disabled {
			n++
		}
	}
	return n
}

func pruneExpiredSessions(sessions []*Session, now time.Time) []*Session {
	out := make([]*Session, 0, len(sessions))
	for _, s := range sessions {
		if now.Before(s.ExpiresAt) {
			out = append(out, s)
		}
	}
	return out
}

func revokeUserSessions(sessions []*Session, userID string, now time.Time) []*Session {
	out := make([]*Session, 0, len(sessions))
	for _, s := range sessions {
		if s.UserID == userID || now.After(s.ExpiresAt) {
			continue
		}
		out = append(out, s)
	}
	return out
}

func (s *HubStore) read(fn func(*hubState) error) error {
	return s.withLock(false, fn)
}

func (s *HubStore) update(fn func(*hubState) error) error {
	return s.withLock(true, func(st *hubState) error {
		if err := fn(st); err != nil {
			return err
		}
		return s.save(st)
	})
}

func (s *HubStore) withLock(exclusive bool, fn func(*hubState) error) error {
	s.lockMu.Lock()
	defer s.lockMu.Unlock()

	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	unlock, err := flock.OpenAndLock(filepath.Join(s.dir, "hub.lock"), exclusive)
	if err != nil {
		return err
	}
	defer unlock()

	st, err := s.load()
	if err != nil {
		return err
	}
	return fn(st)
}

func (s *HubStore) statePath() string {
	return filepath.Join(s.dir, "hub-state.json")
}

func (s *HubStore) load() (*hubState, error) {
	data, err := os.ReadFile(s.statePath())
	if errors.Is(err, os.ErrNotExist) {
		return &hubState{Version: hubStateVersion, Users: []*User{}, Sessions: []*Session{}}, nil
	}
	if err != nil {
		return nil, err
	}
	var st hubState
	if len(data) > 0 {
		if err := json.Unmarshal(data, &st); err != nil {
			return nil, fmt.Errorf("解析 hub-state.json 失败: %w", err)
		}
	}
	if st.Version == 0 {
		st.Version = hubStateVersion
	}
	if st.Users == nil {
		st.Users = []*User{}
	}
	if st.Sessions == nil {
		st.Sessions = []*Session{}
	}
	return &st, nil
}

func (s *HubStore) save(st *hubState) error {
	st.Version = hubStateVersion
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.dir, ".hub-state-*.json")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, s.statePath())
}

func (s *HubStore) encrypt(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plain), nil)
	return encPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

func (s *HubStore) decrypt(sec string) (string, error) {
	if sec == "" {
		return "", nil
	}
	if !strings.HasPrefix(sec, encPrefix) {
		return sec, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(sec, encPrefix))
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("hub secret too short")
	}
	nonce, ct := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

func loadOrCreateMasterKey(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		if len(data) == 32 {
			return data, nil
		}
		if b, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data))); decErr == nil && len(b) == 32 {
			return b, nil
		}
		return nil, fmt.Errorf("hub master key %s 格式损坏", path)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(key)), 0o600); err != nil {
		return nil, err
	}
	return key, nil
}
