package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"nexusvpn/shared/protocol"
)

// APIError é um erro HTTP do servidor de controle.
type APIError struct {
	Status int
	Code   string
	Msg    string
}

func (e *APIError) Error() string {
	if e.Msg != "" {
		return e.Msg
	}
	return fmt.Sprintf("erro HTTP %d", e.Status)
}

func IsAPICode(err error, code string) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Code == code
}

// ValidateServerURL exige HTTPS, exceto para endereços locais/privados de desenvolvimento.
func ValidateServerURL(s string, allowInsecure bool) (string, error) {
	s = strings.TrimRight(strings.TrimSpace(s), "/")
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return "", errors.New("endereço do servidor inválido (ex.: https://vpn.suaempresa.com.br)")
	}
	if u.Scheme == "http" && !allowInsecure {
		h := u.Hostname()
		ip := net.ParseIP(h)
		local := h == "localhost" || (ip != nil && (ip.IsLoopback() || ip.IsPrivate()))
		if !local {
			return "", errors.New("use https:// — HTTP sem criptografia só é aceito em rede local de desenvolvimento")
		}
	}
	return s, nil
}

// Control é o cliente HTTP do plano de controle.
type Control struct {
	Base    string
	Version string
	OS      string
	hc      *http.Client
	poll    *http.Client
}

func NewControl(base, version, osName string, dial func(ctx context.Context, network, addr string) (net.Conn, error)) *Control {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.MaxIdleConnsPerHost = 4
	tr.ResponseHeaderTimeout = 40 * time.Second
	if dial != nil {
		tr.DialContext = dial
	}
	return &Control{Base: base, Version: version, OS: osName,
		hc:   &http.Client{Transport: tr, Timeout: 20 * time.Second},
		poll: &http.Client{Transport: tr, Timeout: 45 * time.Second}}
}

func (c *Control) Do(ctx context.Context, method, path, authz string, in, out any) error {
	_, _, err := c.raw(ctx, c.hc, method, path, authz, in, out)
	return err
}

func (c *Control) raw(ctx context.Context, hc *http.Client, method, path, authz string, in, out any) (int, []byte, error) {
	var body io.Reader
	switch v := in.(type) {
	case nil:
	case []byte:
		body = bytes.NewReader(v)
	default:
		b, err := json.Marshal(in)
		if err != nil {
			return 0, nil, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, body)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if authz != "" {
		req.Header.Set("Authorization", authz)
	}
	req.Header.Set("X-Nexus-Version", c.Version)
	req.Header.Set("User-Agent", "NEXUS-VPN/"+c.Version+" ("+c.OS+")")
	resp, err := hc.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("servidor inacessível: %w", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return 0, nil, err
	}
	if resp.StatusCode >= 300 {
		var er protocol.ErrorResponse
		_ = json.Unmarshal(b, &er)
		return resp.StatusCode, b, &APIError{Status: resp.StatusCode, Code: er.Code, Msg: er.Error}
	}
	if out != nil && len(b) > 0 {
		if err := json.Unmarshal(b, out); err != nil {
			return resp.StatusCode, b, fmt.Errorf("resposta inválida do servidor: %w", err)
		}
	}
	return resp.StatusCode, b, nil
}

// Raw devolve o corpo bruto (proxy da API do usuário para a interface).
func (c *Control) Raw(ctx context.Context, method, path, authz string, body []byte) (int, []byte, error) {
	st, b, err := c.raw(ctx, c.hc, method, path, authz, body, nil)
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.Status, b, nil
	}
	if err != nil {
		return 0, nil, err
	}
	return st, b, nil
}

func (c *Control) Netmap(ctx context.Context, deviceToken, hash string, wait int) (*protocol.Netmap, error) {
	var nm protocol.Netmap
	q := url.Values{"hash": {hash}, "wait": {fmt.Sprint(wait)}}
	_, _, err := c.raw(ctx, c.poll, "GET", "/v1/device/netmap?"+q.Encode(), "Device "+deviceToken, nil, &nm)
	if err != nil {
		return nil, err
	}
	return &nm, nil
}
