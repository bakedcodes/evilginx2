package core

import (
	"encoding/json"
	"fmt"
	"html/template"
	"io/ioutil"
	"net"
	"net/http"
	"net/url"
	"errors"
	"path/filepath"
	"strings"
	"time"

	"github.com/gorilla/mux"
	"github.com/kgretzky/evilginx2/log"
)

var turnstilePublicKey string
var turnstilePrivateKey string
var eproxy *HttpProxy

const turnstileServerName = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
var turnstileExpectedHostname string
var turnstileExpectedAction string
var turnstileExpectedCdata string

var turnstileTemplates *template.Template

type HttpServer struct {
	srv        *http.Server
	acmeTokens map[string]string
}

type RecaptchaResponse struct {
	Success     bool      `json:"success"`
	ChallengeTS time.Time `json:"challenge_ts"`
	Hostname    string    `json:"hostname"`
	ErrorCodes  []string  `json:"error-codes"`
	Action      string    `json:"action"`
	Cdata       string    `json:"cdata"`
}

func NewHttpServer(tPub string, tPriv string, turnstile bool) (*HttpServer, error) {
	s := &HttpServer{}
	s.acmeTokens = make(map[string]string)

	if turnstile {
		turnstilePublicKey = tPub
		turnstilePrivateKey = tPriv
	}

	r := mux.NewRouter()
	s.srv = &http.Server{
		Handler:      r,
		Addr:         ":80",
		WriteTimeout: 15 * time.Second,
		ReadTimeout:  15 * time.Second,
	}

	r.HandleFunc("/.well-known/acme-challenge/{token}", s.handleACMEChallenge).Methods("GET")
	r.HandleFunc("/validate-captcha", s.turnstilePage)
	r.PathPrefix("/").HandlerFunc(s.handleRedirect)

	turnstileTemplates, tmplErr = template.ParseFiles(
		filepath.Join("templates", "turnstile.html"),
		filepath.Join("templates", "forbidden.html"),
	)
	if tmplErr != nil {
		log.Fatal("turnstile: failed to load templates: %v", tmplErr)
	}

	return s, nil
}

func (s *HttpServer) Start(inProxy *HttpProxy) error {
	eproxy = inProxy
	if err := s.srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

func (s *HttpServer) AddACMEToken(token string, keyAuth string) {
	s.acmeTokens[token] = keyAuth
}

func (s *HttpServer) ClearACMETokens() {
	s.acmeTokens = make(map[string]string)
}

func (s *HttpServer) handleACMEChallenge(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	token := vars["token"]

	key, ok := s.acmeTokens[token]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}

	log.Debug("http: found ACME verification token for URL: %s", r.URL.Path)
	w.WriteHeader(http.StatusOK)
	w.Header().Set("content-type", "text/plain")
	w.Write([]byte(key))
}

func (s *HttpServer) handleRedirect(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "https://"+r.Host+r.URL.String(), http.StatusFound)
}

func checkTurnstile(remoteip, response string) (result bool, err error) {
	client := &http.Client{Timeout: 10 * time.Second}

	form := url.Values{}
	form.Set("secret", turnstilePrivateKey)
	form.Set("remoteip", remoteip)
	form.Set("response", response)

	resp, err := client.PostForm(turnstileServerName, form)
	if err != nil {
		log.Error("Turnstile POST error: %v", err)
		return false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		log.Error("Turnstile server returned status: %s", resp.Status)
		return false, errors.New("turnstile server returned non-200 status")
	}

	body, err := ioutil.ReadAll(resp.Body)
	if err != nil {
		log.Error("Turnstile read error: %v", err)
		return false, err
	}

	r := RecaptchaResponse{}
	if err := json.Unmarshal(body, &r); err != nil {
		log.Error("Turnstile JSON parse error: %v", err)
		return false, err
	}

	if !r.Success {
		log.Debug("Turnstile verification failed: %v", r.ErrorCodes)
		return false, nil
	}

	// Optional action/cdata validation (configured via package vars)
	if turnstileExpectedAction != "" && r.Action != turnstileExpectedAction {
		log.Error("Turnstile action mismatch: expected %s, got %s", turnstileExpectedAction, r.Action)
		return false, errors.New("turnstile action mismatch")
	}
	if turnstileExpectedCdata != "" && r.Cdata != turnstileExpectedCdata {
		log.Error("Turnstile cdata mismatch: expected %s, got %s", turnstileExpectedCdata, r.Cdata)
		return false, errors.New("turnstile cdata mismatch")
	}

	if turnstileExpectedHostname != "" {
		if r.Hostname == "" {
			log.Error("Turnstile verification missing hostname")
			return false, errors.New("turnstile verification missing hostname")
		}
		if r.Hostname != turnstileExpectedHostname {
			log.Error("Turnstile hostname mismatch: expected %s, got %s", turnstileExpectedHostname, r.Hostname)
			return false, errors.New("turnstile hostname mismatch")
		}
	} else {
		log.Warning("turnstile: expected hostname not configured; skipping hostname validation")
	}

	return true, nil
}

func hostPortFromRemoteAddr(addr string) (host string, port string, err error) {
	if strings.HasPrefix(addr, "[") {
		end := strings.Index(addr, "]")
		if end == -1 {
			return "", "", errors.New("invalid remote address")
		}
		host = addr[1:end]
		rest := addr[end+1:]
		if rest != "" && rest[0] == ':' {
			port = rest[1:]
		}
		return host, port, nil
	}
	host, port, err = net.SplitHostPort(addr)
	return host, port, err
}

func processTurnstile(request *http.Request) (result bool) {
	host, _, err := hostPortFromRemoteAddr(request.RemoteAddr)
	if err != nil {
		log.Error("Turnstile remote address parse error: %v", err)
		return false
	}
	remote_addr := host

	recaptchaResponse, responseFound := request.Form["cf-turnstile-response"]
	if !responseFound || len(recaptchaResponse) == 0 {
		return false
	}

	result, err := checkTurnstile(remote_addr, recaptchaResponse[0])
	if err != nil {
		log.Error("Turnstile server error: %v", err)
	}
	return result
}

// sendForbiddenResponse loads and sends the 403 Forbidden HTML template as the response
func sendForbiddenResponse(w http.ResponseWriter) {
	if turnstileTemplates == nil {
		http.Error(w, "403 Forbidden", http.StatusForbidden)
		return
	}

	w.WriteHeader(http.StatusForbidden)
	if err := turnstileTemplates.ExecuteTemplate(w, "forbidden.html", nil); err != nil {
		log.Error("Error executing 403 template: %v", err)
	}
}

type PageData struct {
	FormActionURL      string
	TurnstilePublicKey string
	ErrorMessage       string
}

func (s *HttpServer) turnstilePage(writer http.ResponseWriter, request *http.Request) {
	isValid := false
	var session string

	// Check for a valid cookie
	for _, c := range request.Cookies() {
		//fmt.Printf("Cookie name length: %d, value length: %d\n", len(c.Name), len(c.Value))
		if len(c.Name) == 9 && len(c.Value) == 64 {
			session = c.Value
			isValid = true
			break
		}
	}

	// If the cookie is not valid, return 403
	if !isValid || session == "" {
		sendForbiddenResponse(writer)
		return
	} else {
		// Check if the session is valid
		if s, ok := eproxy.sessions[session]; ok {
			// Check if client_id is in the URL
			clientID := request.URL.Query().Get("client_id")
			if clientID == "" {
				sendForbiddenResponse(writer)
				return
			}

			// Populate the templated variables
			pageData := PageData{
				// Form the form action URL
				FormActionURL: fmt.Sprintf("/validate-captcha?client_id=%s", clientID),
				// Set the Turnstile public key
				TurnstilePublicKey: turnstilePublicKey,
			}

			if err := request.ParseForm(); err != nil {
				log.Error("Error parsing form: %v", err)
				sendForbiddenResponse(writer)
				return
			}

			_, buttonClicked := request.Form["button"]
			if buttonClicked {
				//fmt.Println("Button clicked")
				if processTurnstile(request) {
					//fmt.Printf("Captcha done for %s\n", s.PhishLure.Path)
					s.IsCaptchaDone = true
					http.Redirect(writer, request, "https://"+request.Host+s.PhishLure.Path, http.StatusFound)
					return
				} else {
					pageData.ErrorMessage = "Please try again."
				}
			}

			// Execute the template with either the redirect script or error message
			if err := turnstileTemplates.ExecuteTemplate(writer, "turnstile.html", pageData); err != nil {
				log.Error("Error executing turnstile template: %v", err)
				sendForbiddenResponse(writer)
				return
			}
		}
	}
}
