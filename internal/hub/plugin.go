package hub

import (
	"encoding/json"
	"net/http"
	"strings"
)

type pluginRequest struct {
	Version string          `json:"version"`
	Op      string          `json:"op"`
	Content json.RawMessage `json:"content"`
}

type pluginLoginContent struct {
	Version string            `json:"version"`
	User    string            `json:"user"`
	Metas   map[string]string `json:"metas"`
}

type pluginNewProxyContent struct {
	User struct {
		User  string            `json:"user"`
		Metas map[string]string `json:"metas"`
		RunID string            `json:"run_id"`
	} `json:"user"`
	ProxyName  string `json:"proxy_name"`
	ProxyType  string `json:"proxy_type"`
	RemotePort int    `json:"remote_port"`
}

type pluginResponse struct {
	Reject       bool   `json:"reject"`
	RejectReason string `json:"reject_reason,omitempty"`
	Unchange     bool   `json:"unchange"`
}

// PluginHandler returns an http.Handler intended to be bound ONLY on 127.0.0.1
// for frps [[httpPlugins]] callbacks (Login, NewProxy).
func (s *Server) PluginHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/plugin", s.handleFrpsPlugin)
	return mux
}

func (s *Server) handleFrpsPlugin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writePluginResp(w, true, "method not allowed")
		return
	}
	var req pluginRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writePluginResp(w, true, "invalid plugin payload")
		return
	}
	op := strings.TrimSpace(req.Op)
	if op == "" {
		op = strings.TrimSpace(r.URL.Query().Get("op"))
	}

	switch op {
	case "Login":
		var c pluginLoginContent
		if err := json.Unmarshal(req.Content, &c); err != nil {
			writePluginResp(w, true, "invalid login content")
			return
		}
		user := strings.TrimSpace(c.User)
		tok := ""
		if c.Metas != nil {
			tok = strings.TrimSpace(c.Metas["token"])
		}
		// Legacy frpc clients authenticate with frps auth.token only (no user /
		// metadatas.token). frps validates auth.token BEFORE calling this plugin;
		// when AllowLegacyTokenClients is enabled, allow anonymous token-only
		// clients while still strictly enforcing per-user auth for any named user.
		if user == "" && tok == "" && s.cfg.AllowLegacyTokenClients {
			writePluginResp(w, false, "")
			return
		}
		if _, ok := s.store.VerifyFrpcAuth(user, tok); !ok {
			writePluginResp(w, true, "invalid frpdeck user or frpc token")
			return
		}
		writePluginResp(w, false, "")

	case "NewProxy":
		var c pluginNewProxyContent
		if err := json.Unmarshal(req.Content, &c); err != nil {
			writePluginResp(w, true, "invalid newproxy content")
			return
		}
		user := strings.TrimSpace(c.User.User)
		tok := ""
		if c.User.Metas != nil {
			tok = strings.TrimSpace(c.User.Metas["token"])
		}
		if user == "" && tok == "" && s.cfg.AllowLegacyTokenClients {
			writePluginResp(w, false, "")
			return
		}
		u, ok := s.store.VerifyFrpcAuth(user, tok)
		if !ok {
			writePluginResp(w, true, "user disabled or token revoked")
			return
		}
		// frps prefixes proxy_name with "<user>." when user is set in frpc.toml.
		if !strings.HasPrefix(c.ProxyName, u.Username+".") {
			writePluginResp(w, true, "proxy name must belong to authenticated user")
			return
		}
		writePluginResp(w, false, "")

	default:
		writePluginResp(w, false, "")
	}
}

func writePluginResp(w http.ResponseWriter, reject bool, reason string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	resp := pluginResponse{
		Reject:       reject,
		RejectReason: reason,
		Unchange:     !reject,
	}
	_ = json.NewEncoder(w).Encode(resp)
}
