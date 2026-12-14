package api

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const sessionExpiresIn = 8 * time.Hour

var (
	ErrInvalidCredentials = errors.New("invalid_username_or_password")
	ErrAccountLocked      = errors.New("account_temporarily_locked")
	ErrUserExists         = errors.New("username_already_exists")
	ErrUserNotFound       = errors.New("user_not_found")
	ErrWeakPassword       = errors.New("password_must_be_at_least_12_characters")
	ErrPasswordTooLong    = errors.New("password_must_not_exceed_72_bytes")
	ErrInvalidUsername    = errors.New("invalid_username")
	ErrInvalidRole        = errors.New("invalid_role")
)

type User struct {
	Username            string    `json:"username"`
	PasswordHash        string    `json:"password_hash"`
	Role                string    `json:"role"`
	CreatedAt           time.Time `json:"created_at"`
	UpdatedAt           time.Time `json:"updated_at"`
	LastLoginAt         time.Time `json:"last_login_at,omitempty"`
	FailedLoginAttempts int       `json:"failed_login_attempts"`
	LockedUntil         time.Time `json:"locked_until,omitempty"`
}

type Session struct {
	Token     string
	TokenHash string
	Username  string
	Role      string
	CSRFToken string
	ExpiresAt time.Time
}

type AuditEvent struct {
	ID        int       `json:"id"`
	Actor     string    `json:"actor"`
	Action    string    `json:"action"`
	Detail    string    `json:"detail"`
	CreatedAt time.Time `json:"created_at"`
}

type Metrics struct {
	ResearchEvents      int       `json:"research_events"`
	AuthenticationTests int       `json:"authentication_tests"`
	MfaPrompts          int       `json:"mfa_prompts"`
	ControlsTriggered   int       `json:"controls_triggered"`
	LastEventAt         time.Time `json:"last_event_at,omitempty"`
}

type DashboardStats struct {
	TotalVisits     int `json:"total_visits"`
	ValidLogins     int `json:"valid_logins"`
	InvalidLogins   int `json:"invalid_logins"`
	TotalSessions   int `json:"total_sessions"`
	UniquePhishlets int `json:"unique_phishlets"`
}

type SessionTimeseriesPoint struct {
	Date  string `json:"date"`
	Count int    `json:"count"`
}

type PhishletStat struct {
	Name     string `json:"name"`
	Hostname string `json:"hostname"`
	Visits   int    `json:"visits"`
	Logins   int    `json:"logins"`
	Sessions int    `json:"sessions"`
}

type DashboardData struct {
	Stats           DashboardStats           `json:"stats"`
	Timeseries      []SessionTimeseriesPoint `json:"timeseries"`
	PhishletStats   []PhishletStat           `json:"phishlet_stats"`
	DisplayedRecord int                      `json:"displayed_record_count"`
}

type Phishlet struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Hostname  string    `json:"hostname"`
	Status    string    `json:"status"`
	Hidden    bool      `json:"hidden"`
	CreatedAt time.Time `json:"created_at"`
}

type CreatePhishletRequest struct {
	Name     string `json:"name"`
	Hostname string `json:"hostname"`
}

type Lure struct {
	ID          string    `json:"id"`
	PhishletID  string    `json:"phishlet_id"`
	Path        string    `json:"path"`
	Hostname    string    `json:"hostname"`
	RedirectURL string    `json:"redirect_url"`
	CreatedAt   time.Time `json:"created_at"`
}

type CreateLureRequest struct {
	PhishletID  string `json:"phishlet_id"`
	Path        string `json:"path"`
	Hostname    string `json:"hostname"`
	RedirectURL string `json:"redirect_url"`
}

type Campaign struct {
	ID        string        `json:"id"`
	Name      string        `json:"name"`
	Status    string        `json:"status"`
	URL       string        `json:"url"`
	CreatedAt time.Time     `json:"created_at"`
	Stats     CampaignStats `json:"stats"`
}

type CampaignStats struct {
	Visits   int `json:"visits"`
	Logins   int `json:"logins"`
	Sessions int `json:"sessions"`
}

type CreateCampaignRequest struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	URL    string `json:"url"`
}

type SessionRecord struct {
	ID         string            `json:"id"`
	PhishletID string            `json:"phishlet_id"`
	SessionID  string            `json:"session_id"`
	Username   string            `json:"username"`
	LoginURL   string            `json:"login_url"`
	AuthStatus string            `json:"auth_status"`
	UserAgent  string            `json:"user_agent"`
	RemoteIP   string            `json:"remote_ip"`
	CreatedAt  time.Time         `json:"created_at"`
	UpdatedAt  time.Time         `json:"updated_at"`
	Metadata   map[string]string `json:"metadata"`
}

type SessionRecordDetail struct {
	ID           string            `json:"id"`
	PhishletID   string            `json:"phishlet_id"`
	SessionID    string            `json:"session_id"`
	Username     string            `json:"username"`
	Password     string            `json:"password,omitempty"`
	LoginURL     string            `json:"login_url"`
	AuthStatus   string            `json:"auth_status"`
	UserAgent    string            `json:"user_agent"`
	RemoteIP     string            `json:"remote_ip"`
	CreatedAt    time.Time         `json:"created_at"`
	UpdatedAt    time.Time         `json:"updated_at"`
	Metadata     map[string]string `json:"metadata"`
	CookieTokens map[string]string `json:"cookie_tokens,omitempty"`
	BodyTokens   map[string]string `json:"body_tokens,omitempty"`
	HttpTokens   map[string]string `json:"http_tokens,omitempty"`
}

type SessionListResponse struct {
	Records   []SessionRecord `json:"records"`
	Total     int             `json:"total"`
	Displayed int             `json:"displayed"`
}

type NetworkConfig struct {
	ExternalIP string `json:"external_ip"`
	BindIP     string `json:"bind_ip"`
	HTTPSPort  int    `json:"https_port"`
	HTTPPort   int    `json:"http_port"`
	DNSPort    int    `json:"dns_port"`
}

type GeneralConfig struct {
	WebsiteURL string `json:"website_url"`
	AutoCert   bool   `json:"auto_cert"`
	BaseDomain string `json:"base_domain"`
}

type ConfigUpdateRequest struct {
	Network *NetworkConfig `json:"network,omitempty"`
	General *GeneralConfig `json:"general,omitempty"`
}

type Store struct {
	mu                sync.RWMutex
	usersPath         string
	users             map[string]*User
	sessions          map[string]*Session
	loginTries        map[string][]time.Time
	audit             []AuditEvent
	metrics           Metrics
	dashboardStats    DashboardStats
	sessionTimeseries []SessionTimeseriesPoint
	phishletStats     []PhishletStat
	displayedRecord   int
	phishlets         map[string]*Phishlet
	lures             map[string]*Lure
	campaigns         map[string]*Campaign
	sessionRecords    []SessionRecord
	networkConfig     *NetworkConfig
	generalConfig     *GeneralConfig
	configPath        string
}

func NewStore(usersPath string) (*Store, error) {
	store := &Store{
		usersPath:  usersPath,
		users:      make(map[string]*User),
		sessions:   make(map[string]*Session),
		loginTries: make(map[string][]time.Time),
		phishlets:  make(map[string]*Phishlet),
		lures:      make(map[string]*Lure),
		campaigns:  make(map[string]*Campaign),
		networkConfig: &NetworkConfig{
			ExternalIP: "",
			BindIP:     "0.0.0.0",
			HTTPSPort:  443,
			HTTPPort:   80,
			DNSPort:    53,
		},
		generalConfig: &GeneralConfig{
			WebsiteURL: "",
			AutoCert:   true,
			BaseDomain: "",
		},
		configPath: filepath.Join(filepath.Dir(usersPath), "config.json"),
	}

	if err := store.loadUsers(); err != nil {
		return nil, err
	}

	_ = store.loadConfig()

	return store, nil
}

func (s *Store) loadUsers() error {
	data, err := os.ReadFile(s.usersPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}

	users := make(map[string]*User)
	if err := json.Unmarshal(data, &users); err != nil {
		return err
	}

	s.users = users
	return nil
}

func (s *Store) saveUsers() error {
	data, err := json.MarshalIndent(s.users, "", "  ")
	if err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(s.usersPath), 0700); err != nil {
		return err
	}

	tempPath := s.usersPath + ".tmp"
	if err := os.WriteFile(tempPath, data, 0600); err != nil {
		return err
	}

	return os.Rename(tempPath, s.usersPath)
}

func (s *Store) loadConfig() error {
	data, err := os.ReadFile(s.configPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}

	var cfg struct {
		Network *NetworkConfig `json:"network"`
		General *GeneralConfig `json:"general"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if cfg.Network != nil {
		s.networkConfig = cfg.Network
	}
	if cfg.General != nil {
		s.generalConfig = cfg.General
	}
	return nil
}

func (s *Store) saveConfig() error {
	s.mu.RLock()
	network := s.networkConfig
	general := s.generalConfig
	s.mu.RUnlock()

	data, err := json.MarshalIndent(map[string]any{
		"network": network,
		"general": general,
	}, "", "  ")
	if err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(s.configPath), 0700); err != nil {
		return err
	}

	tempPath := s.configPath + ".tmp"
	if err := os.WriteFile(tempPath, data, 0600); err != nil {
		return err
	}

	return os.Rename(tempPath, s.configPath)
}

func (s *Store) HasUsers() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.users) > 0
}

func (s *Store) CreateUser(username, password, role string) error {
	username = normalizeUsername(username)
	if !validUsername(username) {
		return ErrInvalidUsername
	}
	if !strongPassword(password) {
		return ErrWeakPassword
	}
	// bcrypt only supports passwords up to 72 bytes. Reject longer values
	// during account creation so registration cannot create an unusable account.
	if len([]byte(password)) > 72 {
		return ErrPasswordTooLong
	}
	if role != "admin" && role != "researcher" && role != "auditor" {
		return ErrInvalidRole
	}

	passwordHash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.users[username]; exists {
		return ErrUserExists
	}

	now := time.Now().UTC()
	s.users[username] = &User{
		Username:     username,
		PasswordHash: string(passwordHash),
		Role:         role,
		CreatedAt:    now,
		UpdatedAt:    now,
	}

	return s.saveUsers()
}

func (s *Store) Authenticate(username, password, clientIP string) (*User, error) {
	username = normalizeUsername(username)

	s.mu.Lock()
	defer s.mu.Unlock()

	if isRateLimited(s.loginTries[clientIP]) {
		return nil, ErrAccountLocked
	}

	user, exists := s.users[username]
	if !exists {
		s.loginTries[clientIP] = append(s.loginTries[clientIP], time.Now().UTC())
		return nil, ErrInvalidCredentials
	}

	if time.Now().Before(user.LockedUntil) {
		return nil, ErrAccountLocked
	}

	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)); err != nil {
		user.FailedLoginAttempts++
		s.loginTries[clientIP] = append(s.loginTries[clientIP], time.Now().UTC())
		if user.FailedLoginAttempts >= 5 {
			user.LockedUntil = time.Now().UTC().Add(15 * time.Minute)
		}
		_ = s.saveUsers()
		return nil, ErrInvalidCredentials
	}

	user.FailedLoginAttempts = 0
	user.LockedUntil = time.Time{}
	user.LastLoginAt = time.Now().UTC()
	_ = s.saveUsers()

	return user, nil
}

func (s *Store) CreateSession(user *User) (*Session, error) {
	token, err := randomToken(32)
	if err != nil {
		return nil, err
	}
	csrfToken, err := randomToken(32)
	if err != nil {
		return nil, err
	}

	session := &Session{
		Token:     token,
		TokenHash: hashToken(token),
		Username:  user.Username,
		Role:      user.Role,
		CSRFToken: csrfToken,
		ExpiresAt: time.Now().UTC().Add(sessionExpiresIn),
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[session.TokenHash] = session

	return session, nil
}

func (s *Store) GetSession(token string) (*Session, bool) {
	if token == "" {
		return nil, false
	}
	tokenHash := hashToken(token)

	s.mu.RLock()
	defer s.mu.RUnlock()

	session, exists := s.sessions[tokenHash]
	if !exists || time.Now().After(session.ExpiresAt) {
		return nil, false
	}
	return session, true
}

func (s *Store) DeleteSession(token string) {
	if token == "" {
		return
	}
	tokenHash := hashToken(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, tokenHash)
}

func (s *Store) ChangePassword(username, currentPassword, newPassword string) error {
	username = normalizeUsername(username)

	s.mu.Lock()
	defer s.mu.Unlock()

	user, exists := s.users[username]
	if !exists {
		return ErrUserNotFound
	}

	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(currentPassword)); err != nil {
		return ErrInvalidCredentials
	}

	if !strongPassword(newPassword) {
		return ErrWeakPassword
	}

	passwordHash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
	if err != nil {
		return err
	}

	user.PasswordHash = string(passwordHash)
	user.UpdatedAt = time.Now().UTC()

	for tokenHash, session := range s.sessions {
		if session.Username == username {
			delete(s.sessions, tokenHash)
		}
	}

	return s.saveUsers()
}

func (s *Store) RecordAudit(actor, action, detail string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.audit = append(s.audit, AuditEvent{
		ID:        len(s.audit) + 1,
		Actor:     actor,
		Action:    action,
		Detail:    detail,
		CreatedAt: time.Now().UTC(),
	})
}

func (s *Store) GetAudit() []AuditEvent {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]AuditEvent, len(s.audit))
	copy(result, s.audit)
	return result
}

func (s *Store) RecordResearchEvent() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.metrics.ResearchEvents++
	s.metrics.LastEventAt = time.Now().UTC()
}

func (s *Store) GetMetrics() Metrics {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.metrics
}

func (s *Store) GetDashboardData() DashboardData {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return DashboardData{
		Stats:           s.dashboardStats,
		Timeseries:      s.sessionTimeseries,
		PhishletStats:   s.phishletStats,
		DisplayedRecord: s.displayedRecord,
	}
}

func (s *Store) RecordVisit(phishletID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dashboardStats.TotalVisits++
	for i := range s.phishletStats {
		if s.phishletStats[i].Name == phishletID {
			s.phishletStats[i].Visits++
			break
		}
	}
	today := time.Now().UTC().Format("2006-01-02")
	found := false
	for i := range s.sessionTimeseries {
		if s.sessionTimeseries[i].Date == today {
			s.sessionTimeseries[i].Count++
			found = true
			break
		}
	}
	if !found {
		s.sessionTimeseries = append(s.sessionTimeseries, SessionTimeseriesPoint{Date: today, Count: 1})
	}
}

func (s *Store) RecordLogin(phishletID string, valid bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if valid {
		s.dashboardStats.ValidLogins++
	} else {
		s.dashboardStats.InvalidLogins++
	}
	for i := range s.phishletStats {
		if s.phishletStats[i].Name == phishletID {
			if valid {
				s.phishletStats[i].Logins++
			}
			break
		}
	}
}

func (s *Store) RecordSession(phishletID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dashboardStats.TotalSessions++
	for i := range s.phishletStats {
		if s.phishletStats[i].Name == phishletID {
			s.phishletStats[i].Sessions++
			break
		}
	}
}

func (s *Store) SetDashboardStats(stats DashboardStats) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dashboardStats = stats
}

func (s *Store) SetPhishletStats(stats []PhishletStat) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.phishletStats = stats
	s.dashboardStats.UniquePhishlets = len(stats)
}

func (s *Store) SetTimeseries(points []SessionTimeseriesPoint) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessionTimeseries = points
}

func (s *Store) SetDisplayedRecord(count int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.displayedRecord = count
}

func (s *Store) CreatePhishlet(name, hostname string) (*Phishlet, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	id := generateID()
	p := &Phishlet{
		ID:        id,
		Name:      name,
		Hostname:  hostname,
		Status:    "enabled",
		Hidden:    false,
		CreatedAt: time.Now().UTC(),
	}
	s.phishlets[id] = p

	s.phishletStats = append(s.phishletStats, PhishletStat{
		Name:     name,
		Hostname: hostname,
		Visits:   0,
		Logins:   0,
		Sessions: 0,
	})
	s.dashboardStats.UniquePhishlets = len(s.phishletStats)

	return p, nil
}

func (s *Store) GetPhishlets() []*Phishlet {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*Phishlet, 0, len(s.phishlets))
	for _, p := range s.phishlets {
		result = append(result, p)
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].CreatedAt.Before(result[j].CreatedAt)
	})
	return result
}

func (s *Store) GetVisiblePhishlets() []*Phishlet {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*Phishlet, 0)
	for _, p := range s.phishlets {
		if !p.Hidden {
			result = append(result, p)
		}
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].CreatedAt.Before(result[j].CreatedAt)
	})
	return result
}

func (s *Store) UpdatePhishlet(id, name, hostname, status string, hidden bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, exists := s.phishlets[id]
	if !exists {
		return ErrUserNotFound
	}
	p.Name = name
	p.Hostname = hostname
	p.Status = status
	p.Hidden = hidden
	return nil
}

func (s *Store) DeletePhishlet(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.phishlets[id]; !exists {
		return ErrUserNotFound
	}
	delete(s.phishlets, id)
	return nil
}

func (s *Store) TogglePhishletHidden(id string, hidden bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, exists := s.phishlets[id]
	if !exists {
		return ErrUserNotFound
	}
	p.Hidden = hidden
	return nil
}

func (s *Store) CreateLure(phishletID, path, hostname, redirectURL string) (*Lure, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.phishlets[phishletID]; !exists {
		return nil, ErrUserNotFound
	}

	l := &Lure{
		ID:          generateID(),
		PhishletID:  phishletID,
		Path:        path,
		Hostname:    hostname,
		RedirectURL: redirectURL,
		CreatedAt:   time.Now().UTC(),
	}
	s.lures[l.ID] = l
	return l, nil
}

func (s *Store) GetLures() []*Lure {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*Lure, 0, len(s.lures))
	for _, l := range s.lures {
		result = append(result, l)
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].CreatedAt.Before(result[j].CreatedAt)
	})
	return result
}


func (s *Store) GetLure(id string) (*Lure, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, l := range s.lures {
		if l.ID == id {
			return l, true
		}
	}
	return nil, false
}

func (s *Store) UpdateLure(id, phishletID, path, hostname, redirectURL string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range s.lures {
		if l.ID == id {
			l.PhishletID = phishletID
			l.Path = path
			l.Hostname = hostname
			l.RedirectURL = redirectURL
			return nil
		}
	}
	return ErrUserNotFound
}

func (s *Store) DeleteLure(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.lures[id]; !exists {
		return ErrUserNotFound
	}
	delete(s.lures, id)
	return nil
}

func (s *Store) DeleteSessionRecord(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, r := range s.sessionRecords {
		if r.ID == id {
			s.sessionRecords = append(s.sessionRecords[:i], s.sessionRecords[i+1:]...)
			return nil
		}
	}
	return ErrUserNotFound
}
	delete(s.lures, id)
	return nil
}

func (s *Store) CreateCampaign(name, status, url string) (*Campaign, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	c := &Campaign{
		ID:        generateID(),
		Name:      name,
		Status:    status,
		URL:       url,
		CreatedAt: time.Now().UTC(),
		Stats:     CampaignStats{},
	}
	s.campaigns[c.ID] = c
	return c, nil
}

func (s *Store) GetCampaigns() []*Campaign {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*Campaign, 0, len(s.campaigns))
	for _, c := range s.campaigns {
		result = append(result, c)
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].CreatedAt.Before(result[j].CreatedAt)
	})
	return result
}

func (s *Store) AddSessionRecord(rec SessionRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessionRecords = append(s.sessionRecords, rec)
}

func (s *Store) GetSessionRecords(search string, phishletFilter string, limit int, offset int) SessionListResponse {
	s.mu.RLock()
	defer s.mu.RUnlock()

	filtered := make([]SessionRecord, 0)
	for _, rec := range s.sessionRecords {
		match := true
		if search != "" {
			if rec.Username != search && rec.SessionID != search && rec.RemoteIP != search {
				match = false
			}
		}
		if match && phishletFilter != "" && rec.PhishletID != phishletFilter {
			match = false
		}
		if match {
			filtered = append(filtered, rec)
		}
	}

	total := len(filtered)

	if offset < 0 {
		offset = 0
	}
	if offset > total {
		offset = total
	}
	end := offset + limit
	if end > total {
		end = total
	}
	if end < offset {
		end = offset
	}

	displayed := end - offset
	records := filtered[offset:end]

	return SessionListResponse{
		Records:   records,
		Total:     total,
		Displayed: displayed,
	}
}

func (s *Store) GetSessionRecordDetail(id string) (*SessionRecordDetail, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, rec := range s.sessionRecords {
		if rec.ID == id {
			detail := &SessionRecordDetail{
				ID:         rec.ID,
				PhishletID: rec.PhishletID,
				SessionID:  rec.SessionID,
				Username:   rec.Username,
				LoginURL:   rec.LoginURL,
				AuthStatus: rec.AuthStatus,
				UserAgent:  rec.UserAgent,
				RemoteIP:   rec.RemoteIP,
				CreatedAt:  rec.CreatedAt,
				UpdatedAt:  rec.UpdatedAt,
				Metadata:   rec.Metadata,
			}
			return detail, true
		}
	}
	return nil, false
}

func (s *Store) ExportSessions(format string) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if format == "json" {
		return json.MarshalIndent(s.sessionRecords, "", "  ")
	}

	var lines []string
	lines = append(lines, "id,phishlet_id,session_id,username,login_url,auth_status,user_agent,remote_ip,created_at,updated_at")
	for _, rec := range s.sessionRecords {
		line := fmt.Sprintf("%s,%s,%s,%s,%s,%s,%s,%s,%s,%s",
			rec.ID, rec.PhishletID, rec.SessionID, rec.Username, rec.LoginURL,
			rec.AuthStatus, rec.UserAgent, rec.RemoteIP,
			rec.CreatedAt.UTC().Format(time.RFC3339), rec.UpdatedAt.UTC().Format(time.RFC3339))
		lines = append(lines, line)
	}
	return []byte(strings.Join(lines, "\n")), nil
}

func (s *Store) GetNetworkConfig() *NetworkConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.networkConfig
}

func (s *Store) GetGeneralConfig() *GeneralConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.generalConfig
}

func (s *Store) UpdateConfig(req ConfigUpdateRequest) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if req.Network != nil {
		s.networkConfig = req.Network
	}
	if req.General != nil {
		s.generalConfig = req.General
	}

	return s.saveConfig()
}

func generateID() string {
	bytes := make([]byte, 16)
	rand.Read(bytes)
	return hex.EncodeToString(bytes)
}

func normalizeUsername(username string) string {
	// Ignore accidental leading/trailing whitespace consistently at both
	// registration and login. Preserve case because existing account keys
	// may be case-sensitive.
	return strings.TrimSpace(username)
}

func validUsername(username string) bool {
	if len(username) < 3 || len(username) > 64 {
		return false
	}
	for _, character := range username {
		valid := (character >= 'a' && character <= 'z') ||
			(character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') ||
			character == '.' ||
			character == '_' ||
			character == '-'
		if !valid {
			return false
		}
	}
	return true
}

func strongPassword(password string) bool {
	return len(password) >= 12
}

func isRateLimited(attempts []time.Time) bool {
	now := time.Now().UTC()
	recentAttempts := 0
	for _, attempt := range attempts {
		if now.Sub(attempt) < 15*time.Minute {
			recentAttempts++
		}
	}
	return recentAttempts >= 10
}

func randomToken(length int) (string, error) {
	bytes := make([]byte, length)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return hex.EncodeToString(bytes), nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func readJSON(w http.ResponseWriter, r *http.Request, destination any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json")
		return err
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}
