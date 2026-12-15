package api

import (
	"context"
	"encoding/csv"
	"io"
	"net/http"
	"strconv"
	"time"
)

type Server struct {
	addr  string
	store *Store
	http  *http.Server
}

func NewServer(addr, usersPath string) (*Server, error) {
	store, err := NewStore(usersPath)
	if err != nil {
		return nil, err
	}

	server := &Server{
		addr:  addr,
		store: store,
	}

	mux := http.NewServeMux()

	// Auth routes (no auth required)
	mux.HandleFunc("GET /api/auth/status", server.authStatus)
	mux.HandleFunc("POST /api/auth/register", server.register)
	mux.HandleFunc("POST /api/auth/login", server.login)

	// Protected API routes
	mux.HandleFunc("POST /api/auth/logout", server.requireAuth(server.logout))
	mux.HandleFunc("GET /api/auth/me", server.requireAuth(server.currentUser))
	mux.HandleFunc("POST /api/auth/change-password", server.requireAuth(server.changePassword))

	mux.HandleFunc("GET /api/config", server.requireAuth(server.getConfig))
	mux.HandleFunc("GET /api/metrics", server.requireAuth(server.getMetrics))
	mux.HandleFunc("POST /api/metrics/research-event", server.requireAuth(server.recordResearchEvent))
	mux.HandleFunc("GET /api/audit", server.requireAuth(server.getAudit))

	// Dashboard
	mux.HandleFunc("GET /api/dashboard/stats", server.requireAuth(server.getDashboardStats))
	mux.HandleFunc("GET /api/dashboard/timeseries", server.requireAuth(server.getDashboardTimeseries))
	mux.HandleFunc("GET /api/dashboard/phishlets", server.requireAuth(server.getDashboardPhishlets))

	// Phishlet Management
	mux.HandleFunc("GET /api/phishlets", server.requireAuth(server.getPhishlets))
	mux.HandleFunc("POST /api/phishlets", server.requireAuth(server.createPhishlet))
	mux.HandleFunc("PUT /api/phishlets/{id}", server.requireAuth(server.updatePhishlet))
	mux.HandleFunc("DELETE /api/phishlets/{id}", server.requireAuth(server.deletePhishlet))
	mux.HandleFunc("PATCH /api/phishlets/{id}/hidden", server.requireAuth(server.togglePhishletHidden))

	// Lure Management
	mux.HandleFunc("GET /api/lures", server.requireAuth(server.getLures))
	mux.HandleFunc("GET /api/lures/{id}", server.requireAuth(server.getLureDetail))
	mux.HandleFunc("PUT /api/lures/{id}", server.requireAuth(server.updateLure))
	mux.HandleFunc("DELETE /api/lures/{id}", server.requireAuth(server.deleteLure))
	mux.HandleFunc("GET /api/lures/{id}/get-url", server.requireAuth(server.getLureUrl))

	// Campaign Management
	mux.HandleFunc("GET /api/campaigns", server.requireAuth(server.getCampaigns))
	mux.HandleFunc("POST /api/campaigns", server.requireAuth(server.createCampaign))

	// Session Records
	mux.HandleFunc("GET /api/sessions", server.requireAuth(server.getSessions))
	mux.HandleFunc("GET /api/sessions/{id}", server.requireAuth(server.getSessionDetail))
	mux.HandleFunc("DELETE /api/sessions/{id}", server.requireAuth(server.deleteSession))
	mux.HandleFunc("GET /api/sessions/export", server.requireAuth(server.exportSessions))

	// Configuration
	mux.HandleFunc("GET /api/config/network", server.requireAuth(server.getNetworkConfig))
	mux.HandleFunc("GET /api/config/general", server.requireAuth(server.getGeneralConfig))
	mux.HandleFunc("POST /api/config", server.requireAuth(server.updateConfig))

	// Health (public)
	mux.HandleFunc("GET /api/health", server.health)

	// Static file server with auth middleware for HTML pages
fileServer := http.FileServer(http.Dir("./web"))

// Serve CSS without authentication
mux.Handle("/css/", fileServer)

// Protect all other web files with authentication
mux.Handle("/", server.requireAuthHTML(fileServer))

	server.http = &http.Server{
		Addr:              addr,
		Handler:           server.securityHeaders(mux),
		ReadHeaderTimeout: 5 * time.Second,
	}

	return server, nil
}

func (s *Server) Start() error {
	return s.http.ListenAndServe()
}

func (s *Server) Shutdown(ctx context.Context) error {
	return s.http.Shutdown(ctx)
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set(
			"Content-Security-Policy",
			"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'",
		)

		next.ServeHTTP(w, r)
	})
}


func (s *Server) requireAuthHTML(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(sessionCookieName)

		var valid bool
		var session *Session

		if err == nil && cookie.Value != "" {
			session, valid = s.store.GetSession(cookie.Value)
		}

		// Login page remains publicly accessible.
		if r.URL.Path == "/login.html" {
			if valid {
				http.Redirect(w, r, "/", http.StatusFound)
				return
			}
			next.ServeHTTP(w, r)
			return
		}

		// Root serves the dashboard index for authenticated users.
		if r.URL.Path == "/" {
			if !valid {
				http.Redirect(w, r, "/login.html", http.StatusFound)
				return
			}
			r = r.WithContext(withSession(r.Context(), session))
			next.ServeHTTP(w, r)
			return
		}

		// All other web pages require authentication.
		if !valid {
			http.Redirect(w, r, "/login.html", http.StatusFound)
			return
		}

		if r.Method == http.MethodPost || r.Method == http.MethodPut ||
			r.Method == http.MethodPatch || r.Method == http.MethodDelete {
			csrfCookie, err := r.Cookie(csrfCookieName)
			csrfHeader := r.Header.Get("X-CSRF-Token")

			if err != nil || csrfCookie.Value == "" || csrfHeader == "" ||
				!constantTimeEqual(csrfCookie.Value, csrfHeader) {
				writeError(w, http.StatusForbidden, "invalid_csrf_token")
				return
			}
		}

		r = r.WithContext(withSession(r.Context(), session))
		next.ServeHTTP(w, r)
	})
}


func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status":  "ok",
		"service": "evilginx-research-control-panel",
	})
}

func (s *Server) authStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{
		"setup_required": !s.store.HasUsers(),
	})
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	if s.store.HasUsers() {
		writeError(w, http.StatusForbidden, "setup_already_completed")
		return
	}

	var input struct {
		Username        string `json:"username"`
		Password        string `json:"password"`
		ConfirmPassword string `json:"confirm_password"`
	}

	if err := readJSON(w, r, &input); err != nil {
		return
	}

	if input.Password != input.ConfirmPassword {
		writeError(w, http.StatusBadRequest, "passwords_do_not_match")
		return
	}

	if err := s.store.CreateUser(input.Username, input.Password, "admin"); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	s.store.RecordAudit(input.Username, "initial_admin_created", "")

	writeJSON(w, http.StatusCreated, map[string]string{
		"status": "administrator_created",
	})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}

	if err := readJSON(w, r, &input); err != nil {
		return
	}

	clientIP := clientIP(r)

	user, err := s.store.Authenticate(input.Username, input.Password, clientIP)
	if err != nil {
		s.store.RecordAudit("anonymous", "login_failed", clientIP)
		writeError(w, http.StatusUnauthorized, "invalid_username_or_password")
		return
	}

	session, err := s.store.CreateSession(user)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "session_creation_failed")
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    session.Token,
		Path:     "/",
		HttpOnly: true,
		Secure:   false,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(sessionExpiresIn.Seconds()),
	})

	http.SetCookie(w, &http.Cookie{
		Name:     csrfCookieName,
		Value:    session.CSRFToken,
		Path:     "/",
		HttpOnly: false,
		Secure:   false,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(sessionExpiresIn.Seconds()),
	})

	s.store.RecordAudit(user.Username, "login_success", clientIP)

	writeJSON(w, http.StatusOK, map[string]string{
		"username": user.Username,
		"role":     user.Role,
	})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(sessionCookieName)
	if err == nil {
		s.store.DeleteSession(cookie.Value)
	}

	session := sessionFromContext(r.Context())
	if session != nil {
		s.store.RecordAudit(session.Username, "logout", "")
	}

	clearAuthCookies(w)

	writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

func (s *Server) currentUser(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())

	writeJSON(w, http.StatusOK, map[string]string{
		"username": session.Username,
		"role":     session.Role,
	})
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())

	var input struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
		ConfirmPassword string `json:"confirm_password"`
	}

	if err := readJSON(w, r, &input); err != nil {
		return
	}

	if input.NewPassword != input.ConfirmPassword {
		writeError(w, http.StatusBadRequest, "passwords_do_not_match")
		return
	}

	if err := s.store.ChangePassword(session.Username, input.CurrentPassword, input.NewPassword); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	s.store.RecordAudit(session.Username, "password_changed", "")
	clearAuthCookies(w)

	writeJSON(w, http.StatusOK, map[string]string{"status": "password_changed"})
}

func (s *Server) getConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"panel_mode":           "authorized_research",
		"data_retention_days":  7,
		"remote_admin_enabled": false,
		"credential_export":    false,
		"session_export":       false,
		"raw_request_logging":  false,
	})
}

func (s *Server) getMetrics(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.store.GetMetrics())
}

func (s *Server) recordResearchEvent(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())

	if session.Role != "admin" && session.Role != "researcher" {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}

	var input struct {
		CampaignID    string `json:"campaign_id"`
		ControlTested string `json:"control_tested"`
		Outcome       string `json:"outcome"`
	}

	if err := readJSON(w, r, &input); err != nil {
		return
	}

	if input.CampaignID == "" || input.ControlTested == "" || input.Outcome == "" {
		writeError(w, http.StatusBadRequest, "missing_fields")
		return
	}

	s.store.RecordResearchEvent()
	s.store.RecordAudit(
		session.Username,
		"research_event_recorded",
		input.ControlTested+" / "+input.Outcome,
	)

	writeJSON(w, http.StatusCreated, map[string]string{"status": "recorded"})
}

func (s *Server) getAudit(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())

	if session.Role != "admin" && session.Role != "auditor" {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}

	writeJSON(w, http.StatusOK, s.store.GetAudit())
}

// ============ Dashboard Handlers ============

func (s *Server) getDashboardStats(w http.ResponseWriter, r *http.Request) {
	data := s.store.GetDashboardData()
	writeJSON(w, http.StatusOK, data.Stats)
}

func (s *Server) getDashboardTimeseries(w http.ResponseWriter, r *http.Request) {
	data := s.store.GetDashboardData()
	writeJSON(w, http.StatusOK, data.Timeseries)
}

func (s *Server) getDashboardPhishlets(w http.ResponseWriter, r *http.Request) {
	data := s.store.GetDashboardData()
	writeJSON(w, http.StatusOK, data.PhishletStats)
}

// ============ Phishlet Handlers ============

func (s *Server) getPhishlets(w http.ResponseWriter, r *http.Request) {
	phishlets := s.store.GetPhishlets()
	writeJSON(w, http.StatusOK, phishlets)
}

func (s *Server) createPhishlet(w http.ResponseWriter, r *http.Request) {
	var req CreatePhishletRequest
	if err := readJSON(w, r, &req); err != nil {
		return
	}

	if req.Name == "" || req.Hostname == "" {
		writeError(w, http.StatusBadRequest, "missing_fields")
		return
	}

	p, err := s.store.CreatePhishlet(req.Name, req.Hostname)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.store.RecordAudit(sessionFromContext(r.Context()).Username, "phishlet_created", p.Name)

	writeJSON(w, http.StatusCreated, p)
}

func (s *Server) updatePhishlet(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "missing_id")
		return
	}

	var req struct {
		Name     string `json:"name"`
		Hostname string `json:"hostname"`
		Status   string `json:"status"`
		Hidden   bool   `json:"hidden"`
	}

	if err := readJSON(w, r, &req); err != nil {
		return
	}

	if err := s.store.UpdatePhishlet(id, req.Name, req.Hostname, req.Status, req.Hidden); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}

	s.store.RecordAudit(sessionFromContext(r.Context()).Username, "phishlet_updated", id)

	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (s *Server) deletePhishlet(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "missing_id")
		return
	}

	if err := s.store.DeletePhishlet(id); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}

	s.store.RecordAudit(sessionFromContext(r.Context()).Username, "phishlet_deleted", id)

	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) togglePhishletHidden(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "missing_id")
		return
	}

	var req struct {
		Hidden bool `json:"hidden"`
	}

	if err := readJSON(w, r, &req); err != nil {
		return
	}

	if err := s.store.TogglePhishletHidden(id, req.Hidden); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}

	action := "phishlet_shown"
	if req.Hidden {
		action = "phishlet_hidden"
	}
	s.store.RecordAudit(sessionFromContext(r.Context()).Username, action, id)

	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

// ============ Lure Handlers ============

func (s *Server) getLures(w http.ResponseWriter, r *http.Request) {
	lures := s.store.GetLures()
	writeJSON(w, http.StatusOK, lures)
}

func (s *Server) createLure(w http.ResponseWriter, r *http.Request) {
	var req CreateLureRequest
	if err := readJSON(w, r, &req); err != nil {
		return
	}

	if req.PhishletID == "" || req.Path == "" {
		writeError(w, http.StatusBadRequest, "missing_fields")
		return
	}

	l, err := s.store.CreateLure(req.PhishletID, req.Path, req.Hostname, req.RedirectURL)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}

	s.store.RecordAudit(sessionFromContext(r.Context()).Username, "lure_created", l.ID)

	writeJSON(w, http.StatusCreated, l)
}

func (s *Server) deleteLure(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "missing_id")
		return
	}

	if err := s.store.DeleteLure(id); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}

	s.store.RecordAudit(sessionFromContext(r.Context()).Username, "lure_deleted", id)

	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// ============ Campaign Handlers ============

func (s *Server) getCampaigns(w http.ResponseWriter, r *http.Request) {
	campaigns := s.store.GetCampaigns()
	writeJSON(w, http.StatusOK, campaigns)
}

func (s *Server) createCampaign(w http.ResponseWriter, r *http.Request) {
	var req CreateCampaignRequest
	if err := readJSON(w, r, &req); err != nil {
		return
	}

	if req.Name == "" || req.Status == "" || req.URL == "" {
		writeError(w, http.StatusBadRequest, "missing_fields")
		return
	}

	c, err := s.store.CreateCampaign(req.Name, req.Status, req.URL)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.store.RecordAudit(sessionFromContext(r.Context()).Username, "campaign_created", c.Name)

	writeJSON(w, http.StatusCreated, c)
}

// ============ Session Record Handlers ============

func (s *Server) getSessions(w http.ResponseWriter, r *http.Request) {
	search := r.URL.Query().Get("search")
	phishletFilter := r.URL.Query().Get("phishlet")

	limit := 50
	offset := 0
	if l := r.URL.Query().Get("limit"); l != "" {
		if n, err := strconv.Atoi(l); err == nil && n > 0 {
			limit = n
		}
	}
	if o := r.URL.Query().Get("offset"); o != "" {
		if n, err := strconv.Atoi(o); err == nil && n >= 0 {
			offset = n
		}
	}

	response := s.store.GetSessionRecords(search, phishletFilter, limit, offset)

	s.store.SetDisplayedRecord(response.Displayed)

	writeJSON(w, http.StatusOK, response)
}

func (s *Server) getSessionDetail(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "missing_id")
		return
	}

	detail, found := s.store.GetSessionRecordDetail(id)
	if !found {
		writeError(w, http.StatusNotFound, "session_not_found")
		return
	}

	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) exportSessions(w http.ResponseWriter, r *http.Request) {
	format := r.URL.Query().Get("format")
	if format != "csv" && format != "json" {
		format = "json"
	}

	data, err := s.store.ExportSessions(format)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "export_failed")
		return
	}

	if format == "csv" {
		w.Header().Set("Content-Type", "text/csv")
		w.Header().Set("Content-Disposition", `attachment; filename="sessions.csv"`)
	} else {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="sessions.json"`)
	}

	w.Write(data)
}

// ============ Lure Detail / Edit / URL Handlers ============

func (s *Server) getLureDetail(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "missing_id")
		return
	}
	lure, found := s.store.GetLure(id)
	if !found {
		writeError(w, http.StatusNotFound, "lure_not_found")
		return
	}
	writeJSON(w, http.StatusOK, lure)
}

func (s *Server) updateLure(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "missing_id")
		return
	}
	var req struct {
		PhishletID  string `json:"phishlet_id"`
		Path        string `json:"path"`
		Hostname    string `json:"hostname"`
		RedirectURL string `json:"redirect_url"`
	}
	if err := readJSON(w, r, &req); err != nil {
		return
	}
	if err := s.store.UpdateLure(id, req.PhishletID, req.Path, req.Hostname, req.RedirectURL); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	s.store.RecordAudit(sessionFromContext(r.Context()).Username, "lure_updated", id)
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (s *Server) getLureUrl(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "missing_id")
		return
	}
	lure, found := s.store.GetLure(id)
	if !found {
		writeError(w, http.StatusNotFound, "lure_not_found")
		return
	}
	base := s.store.GetGeneralConfig().WebsiteURL
	if base == "" {
		base = "https://" + s.store.GetNetworkConfig().ExternalIP
	}
	url := base + lure.Path
	writeJSON(w, http.StatusOK, map[string]string{"id": id, "phishlet_id": lure.PhishletID, "path": lure.Path, "url": url})
}

// ============ Session Delete Handler ============

func (s *Server) deleteSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "missing_id")
		return
	}
	if err := s.store.DeleteSessionRecord(id); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	s.store.RecordAudit(sessionFromContext(r.Context()).Username, "session_deleted", id)
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// ============ Configuration Handlers ============

func (s *Server) getNetworkConfig(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.GetNetworkConfig()
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) getGeneralConfig(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.GetGeneralConfig()
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) updateConfig(w http.ResponseWriter, r *http.Request) {
	var req ConfigUpdateRequest
	if err := readJSON(w, r, &req); err != nil {
		return
	}

	if err := s.store.UpdateConfig(req); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.store.RecordAudit(sessionFromContext(r.Context()).Username, "config_updated", "")

	writeJSON(w, http.StatusOK, map[string]string{"status": "saved"})
}

// ============ Helper for CSV export ============

func writeCSV(w io.Writer, records [][]string) error {
	writer := csv.NewWriter(w)
	defer writer.Flush()
	for _, row := range records {
		if err := writer.Write(row); err != nil {
			return err
		}
	}
	return nil
}
